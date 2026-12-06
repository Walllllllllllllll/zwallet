"""Minimal JSON-RPC client over HTTP (standard library only).

The RPC endpoint is untrusted: it can lie about balances, nonces, fees and
simulation results, and it sees your addresses. The CLI therefore pins the
chain id explicitly and treats RPC data as inputs to be checked, not truth.
"""

from __future__ import annotations

import json
import urllib.error
import urllib.parse
import urllib.request

__all__ = ["Rpc", "RpcError", "hex_quantity"]

_MAX_RESPONSE_BYTES = 4 * 1024 * 1024  # a malicious endpoint must not exhaust memory


class RpcError(Exception):
    """Transport or JSON-RPC error."""


def hex_quantity(value: int) -> str:
    """Encode a non-negative integer as a JSON-RPC quantity."""
    if value < 0:
        raise ValueError("quantity 不能为负")
    return hex(value)


def _hex_to_int(value: object, field: str) -> int:
    if not isinstance(value, str) or not value.startswith("0x"):
        raise RpcError(f"RPC 返回的 {field} 不是十六进制字符串")
    try:
        return int(value, 16)
    except ValueError as exc:
        raise RpcError(f"RPC 返回的 {field} 格式错误") from exc


class Rpc:
    def __init__(self, url: str, timeout: float = 10.0) -> None:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("RPC URL 必须是 http(s)://host[:port]/...")
        self.url = url
        self.timeout = timeout
        self._next_id = 0

    def call(self, method: str, params: list | None = None) -> object:
        self._next_id += 1
        body = json.dumps(
            {"jsonrpc": "2.0", "id": self._next_id, "method": method, "params": params or []}
        ).encode("utf-8")
        request = urllib.request.Request(
            self.url,
            data=body,
            headers={"Content-Type": "application/json"},
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=self.timeout) as response:
                raw = response.read(_MAX_RESPONSE_BYTES + 1)
        except urllib.error.HTTPError as exc:
            raise RpcError(f"RPC HTTP {exc.code}: {exc.reason}") from exc
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            raise RpcError(f"无法连接 RPC：{exc}") from exc

        if len(raw) > _MAX_RESPONSE_BYTES:
            raise RpcError("RPC 响应过大（超过 4 MiB）")

        try:
            payload = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise RpcError("RPC 返回了非 JSON 内容") from exc

        if isinstance(payload, dict) and payload.get("error") is not None:
            error = payload["error"]
            message = error.get("message") if isinstance(error, dict) else str(error)
            raise RpcError(f"RPC 错误：{message}")
        if not isinstance(payload, dict) or "result" not in payload:
            raise RpcError("RPC 响应缺少 result")
        return payload["result"]

    def get_chain_id(self) -> int:
        return _hex_to_int(self.call("eth_chainId"), "chainId")

    def get_balance(self, address: str) -> int:
        return _hex_to_int(
            self.call("eth_getBalance", [address, "latest"]), "balance"
        )

    def get_transaction_count(self, address: str, block: str = "pending") -> int:
        return _hex_to_int(
            self.call("eth_getTransactionCount", [address, block]), "nonce"
        )

    def get_base_fee_per_gas(self) -> int:
        block = self.call("eth_getBlockByNumber", ["latest", False])
        if not isinstance(block, dict) or "baseFeePerGas" not in block:
            raise RpcError("RPC 未返回 baseFeePerGas（该链可能不是 EIP-1559）")
        return _hex_to_int(block["baseFeePerGas"], "baseFeePerGas")

    def get_max_priority_fee_per_gas(self) -> int:
        return _hex_to_int(
            self.call("eth_maxPriorityFeePerGas"), "maxPriorityFeePerGas"
        )

    def estimate_gas(self, transaction: dict) -> int:
        return _hex_to_int(self.call("eth_estimateGas", [transaction]), "gas estimate")

    def send_raw_transaction(self, raw: bytes) -> str:
        result = self.call("eth_sendRawTransaction", ["0x" + raw.hex()])
        if not isinstance(result, str):
            raise RpcError("RPC 返回的交易哈希格式错误")
        return result
