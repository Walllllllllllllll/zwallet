"""External signer: a separate process holds the seed and signs requests.

Transport is newline-delimited JSON over a Unix domain socket (mode 0600,
peer UID checked via SO_PEERCRED on Linux). This lets a networked CLI build
and broadcast transactions without ever touching private key material, and is
the integration point for hardware/air-gapped signers.

Methods: ping, getAddress, signMessage, signTransaction, lock.
No request or response contains a private key. The server locks (wipes the
seed and exits) after ``idle_timeout`` seconds without traffic.

Protocol (request):   {"id": 1, "method": "getAddress",
                       "params": {"path": "m/44'/60'/0'/0/0"}}
Protocol (response):  {"id": 1, "result": {...}} or {"id": 1, "error": {...}}
"""

from __future__ import annotations

import json
import os
import signal
import socket
import struct
import sys
import time
from pathlib import Path

from .bip32 import derive_path
from .bip39 import mnemonic_to_seed, validate_mnemonic
from .ethereum import private_key_to_address, public_key_bytes, sign_message
from .securemem import wipe
from .tx import Tx1559, sign_transaction
from .vault import unlock_vault

__all__ = [
    "DEFAULT_PATH",
    "SignerClient",
    "SignerError",
    "SignerServer",
]

DEFAULT_PATH = "m/44'/60'/0'/0/0"
PROTOCOL = "zwallet-signer/1"
_MAX_MESSAGE_BYTES = 64 * 1024


class SignerError(Exception):
    """Protocol, transport, or signer-state error."""


def _decode_hex(text: object, field: str) -> bytes:
    if text in ("", "0x", "0X"):
        return b""
    if not isinstance(text, str) or not text.startswith(("0x", "0X")):
        raise SignerError(f"{field} 必须是 0x 开头的十六进制")
    try:
        return bytes.fromhex(text[2:])
    except ValueError as exc:
        raise SignerError(f"{field} 不是有效的十六进制") from exc


def _tx_from_params(params: object) -> Tx1559:
    if not isinstance(params, dict):
        raise SignerError("tx 必须是对象")
    if params.get("accessList"):
        raise SignerError("暂不支持非空 accessList")
    return Tx1559(
        chain_id=int(params["chainId"]),
        nonce=int(params["nonce"]),
        max_priority_fee_per_gas=int(params["maxPriorityFeePerGas"]),
        max_fee_per_gas=int(params["maxFeePerGas"]),
        gas=int(params["gas"]),
        to=_decode_hex(params.get("to"), "to"),
        value=int(params.get("value", 0)),
        data=_decode_hex(params.get("data", "0x"), "data"),
    )


def _tx_to_params(tx: Tx1559) -> dict:
    return {
        "chainId": tx.chain_id,
        "nonce": tx.nonce,
        "maxPriorityFeePerGas": tx.max_priority_fee_per_gas,
        "maxFeePerGas": tx.max_fee_per_gas,
        "gas": tx.gas,
        "to": "0x" + tx.to.hex(),
        "value": tx.value,
        "data": "0x" + tx.data.hex(),
        "accessList": [],
    }


class SignerServer:
    """Serve signing requests while the seed is unlocked in this process."""

    def __init__(
        self,
        vault_path: str | Path,
        password: str,
        socket_path: str | Path,
        passphrase: str = "",
        idle_timeout: float = 300.0,
    ) -> None:
        if not hasattr(socket, "SO_PEERCRED"):
            raise SignerError("当前平台不支持 SO_PEERCRED，拒绝启动签名器")
        if idle_timeout <= 0:
            raise ValueError("idle_timeout 必须大于 0")
        mnemonic = unlock_vault(vault_path, password)
        if not validate_mnemonic(mnemonic):
            raise ValueError("vault 中的助记词无效")
        self._seed: bytearray | None = bytearray(mnemonic_to_seed(mnemonic, passphrase))
        self.socket_path = Path(socket_path)
        self.idle_timeout = float(idle_timeout)
        self._sock: socket.socket | None = None
        self._stop = False
        self._last_activity = time.monotonic()

    @property
    def locked(self) -> bool:
        return self._seed is None

    def serve_forever(self) -> None:
        self._prepare_socket()
        print(
            f"signer ready: {self.socket_path} (idle lock after {self.idle_timeout:g}s)",
            file=sys.stderr,
            flush=True,
        )
        old_handler = None
        try:
            old_handler = signal.signal(signal.SIGTERM, self._on_signal)
        except (ValueError, OSError):
            old_handler = None
        try:
            assert self._sock is not None
            self._sock.settimeout(0.5)
            while not self._stop and not self.locked:
                try:
                    connection, _ = self._sock.accept()
                except socket.timeout:
                    pass
                else:
                    with connection:
                        self._handle_connection(connection)
                    self._last_activity = time.monotonic()
                if time.monotonic() - self._last_activity > self.idle_timeout:
                    self._lock()
                    print("signer locked (idle timeout)", file=sys.stderr, flush=True)
        finally:
            self.close()
            if old_handler is not None:
                try:
                    signal.signal(signal.SIGTERM, old_handler)
                except (ValueError, OSError):
                    pass

    def close(self) -> None:
        self._lock()
        if self._sock is not None:
            try:
                self._sock.close()
            except OSError:
                pass
            self._sock = None
        try:
            self.socket_path.unlink()
        except OSError:
            pass

    def _lock(self) -> None:
        if self._seed is not None:
            wipe(self._seed)
            self._seed = None

    def _on_signal(self, signum, frame) -> None:
        self._stop = True

    def _prepare_socket(self) -> None:
        path = self.socket_path
        if path.exists():
            probe = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
            probe.settimeout(0.3)
            try:
                probe.connect(str(path))
            except OSError:
                path.unlink(missing_ok=True)  # stale socket
            else:
                raise SignerError(f"signer socket 已被占用：{path}")
            finally:
                probe.close()

        sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
        try:
            sock.bind(str(path))
        except OSError as exc:
            raise SignerError(f"无法创建 signer socket：{exc}") from exc
        os.chmod(path, 0o600)
        sock.listen(4)
        self._sock = sock

    def _handle_connection(self, connection: socket.socket) -> None:
        connection.settimeout(5.0)
        try:
            raw = self._read_line(connection)
            request = json.loads(raw.decode("utf-8"))
        except (OSError, ValueError):
            self._safe_send(connection, {"id": None, "error": {"code": -32700, "message": "invalid request"}})
            return

        request_id = request.get("id") if isinstance(request, dict) else None
        try:
            if not self._peer_allowed(connection):
                raise SignerError("peer uid 不匹配")
            result = self._dispatch(request)
            self._safe_send(connection, {"id": request_id, "result": result})
            if request.get("method") == "lock":
                self._lock()
        except SignerError as exc:
            self._safe_send(connection, {"id": request_id, "error": {"code": -32000, "message": str(exc)}})
        except (KeyError, TypeError, ValueError) as exc:
            self._safe_send(
                connection,
                {"id": request_id, "error": {"code": -32602, "message": f"invalid params: {exc}"}},
            )
        except Exception as exc:  # a broken request must not kill the signer
            self._safe_send(
                connection,
                {"id": request_id, "error": {"code": -32603, "message": "internal error"}},
            )
            print(f"signer internal error: {type(exc).__name__}", file=sys.stderr, flush=True)

    def _dispatch(self, request: object) -> dict:
        if not isinstance(request, dict):
            raise SignerError("invalid request")
        method = request.get("method")
        if method not in ("ping", "lock", "getAddress", "signMessage", "signTransaction"):
            raise SignerError(f"unknown method: {method}")
        params = request.get("params") or {}
        if not isinstance(params, dict):
            raise SignerError("params 必须是对象")

        if method == "ping":
            return {
                "protocol": PROTOCOL,
                "locked": self.locked,
                "idleTimeout": self.idle_timeout,
            }
        if method == "lock":
            return {"locked": True}
        if self._seed is None:
            raise SignerError("signer is locked")

        path = params.get("path", DEFAULT_PATH)
        if not isinstance(path, str):
            raise SignerError("path 必须是字符串")
        secret, _ = derive_path(bytes(self._seed), path)
        address = private_key_to_address(secret)

        if method == "getAddress":
            return {
                "address": address,
                "publicKey": "0x" + public_key_bytes(secret).hex(),
            }
        if method == "signMessage":
            message = _decode_hex(params.get("message"), "message")
            return {"address": address, "signature": sign_message(secret, message)}
        if method == "signTransaction":
            signed = sign_transaction(_tx_from_params(params.get("tx")), secret)
            return {
                "address": address,
                "raw": "0x" + signed.raw.hex(),
                "hash": "0x" + signed.hash.hex(),
            }
        raise SignerError(f"unknown method: {method}")

    def _peer_allowed(self, connection: socket.socket) -> bool:
        if not hasattr(socket, "SO_PEERCRED"):
            return False
        try:
            raw = connection.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")
            )
            _pid, uid, _gid = struct.unpack("3i", raw)
        except OSError:
            return False
        return uid == os.geteuid()

    @staticmethod
    def _safe_send(connection: socket.socket, payload: dict) -> None:
        try:
            SignerServer._send(connection, payload)
        except OSError:
            pass

    @staticmethod
    def _read_line(connection: socket.socket) -> bytes:
        data = bytearray()
        while b"\n" not in data:
            chunk = connection.recv(4096)
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > _MAX_MESSAGE_BYTES:
                raise ValueError("request too large")
        line, _, _ = bytes(data).partition(b"\n")
        return line

    @staticmethod
    def _send(connection: socket.socket, payload: dict) -> None:
        data = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
        connection.sendall(data)


class SignerClient:
    """Talk to a running :class:`SignerServer`."""

    def __init__(self, socket_path: str | Path, timeout: float = 15.0) -> None:
        self.socket_path = str(socket_path)
        self.timeout = timeout

    def call(self, method: str, params: dict | None = None) -> dict:
        payload = json.dumps(
            {"id": 1, "method": method, "params": params or {}},
            separators=(",", ":"),
        ).encode("utf-8") + b"\n"
        try:
            with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as sock:
                sock.settimeout(self.timeout)
                sock.connect(self.socket_path)
                sock.sendall(payload)
                raw = self._read_line(sock)
        except FileNotFoundError as exc:
            raise SignerError("signer socket 不存在（签名器未启动？）") from exc
        except ConnectionRefusedError as exc:
            raise SignerError("signer 拒绝连接（未解锁或已锁定？）") from exc
        except socket.timeout as exc:
            raise SignerError("signer 超时") from exc
        except OSError as exc:
            raise SignerError(f"signer 连接失败：{exc}") from exc

        try:
            response = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError) as exc:
            raise SignerError("signer 返回了无效响应") from exc
        if not isinstance(response, dict):
            raise SignerError("signer 返回了无效响应")
        if response.get("error") is not None:
            error = response["error"]
            message = error.get("message") if isinstance(error, dict) else str(error)
            raise SignerError(f"signer 错误：{message}")
        result = response.get("result")
        if not isinstance(result, dict):
            raise SignerError("signer 响应缺少 result")
        return result

    def ping(self) -> dict:
        return self.call("ping")

    def get_address(self, path: str = DEFAULT_PATH) -> dict:
        return self.call("getAddress", {"path": path})

    def sign_message(self, path: str, message: bytes) -> dict:
        return self.call("signMessage", {"path": path, "message": "0x" + message.hex()})

    def sign_transaction(self, path: str, tx: Tx1559) -> dict:
        return self.call("signTransaction", {"path": path, "tx": _tx_to_params(tx)})

    def lock(self) -> dict:
        return self.call("lock")

    def _read_line(self, sock: socket.socket) -> bytes:
        data = bytearray()
        while b"\n" not in data:
            chunk = sock.recv(4096)
            if not chunk:
                break
            data.extend(chunk)
            if len(data) > _MAX_MESSAGE_BYTES:
                raise SignerError("signer 响应过大")
        line, _, _ = bytes(data).partition(b"\n")
        return line
