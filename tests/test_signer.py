"""P2 tests: external signer protocol, auto-lock, and CLI integration."""

from __future__ import annotations

import json
import socket
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from zwallet.bip32 import derive_path
from zwallet.bip39 import mnemonic_to_seed
from zwallet.ethereum import private_key_to_address, recover_address, sign_message, verify_message
from zwallet.keccak import keccak256
from zwallet.signer import DEFAULT_PATH, SignerClient, SignerError
from zwallet.tx import Tx1559, sign_transaction
from zwallet.vault import KdfParams, create_vault

REPO_ROOT = Path(__file__).resolve().parents[1]
MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon about"
)
PASSWORD = "correct horse battery staple"
TEST_KDF = KdfParams(memory_kib=8192, iterations=1, parallelism=1)
TEST_TO = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
SECRET, _ = derive_path(mnemonic_to_seed(MNEMONIC, ""), DEFAULT_PATH)
ADDRESS = private_key_to_address(SECRET)


class SignerProcess:
    def __init__(self, vault: Path, socket_path: Path, idle_timeout: float = 30.0):
        self.socket_path = socket_path
        self.proc = subprocess.Popen(
            [
                sys.executable, "-m", "zwallet", "signer", "serve",
                "--vault", str(vault),
                "--socket", str(socket_path),
                "--idle-timeout", str(idle_timeout),
                "--password-stdin",
            ],
            cwd=REPO_ROOT,
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
        )
        assert self.proc.stdin is not None
        self.proc.stdin.write(PASSWORD + "\n")
        self.proc.stdin.flush()

    def wait_ready(self, timeout: float = 10.0) -> None:
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if self.proc.poll() is not None:
                stderr = self.proc.stderr.read() if self.proc.stderr else ""
                raise AssertionError(f"signer exited early: {stderr}")
            try:
                SignerClient(self.socket_path, timeout=1.0).ping()
                return
            except SignerError:
                time.sleep(0.05)
        raise AssertionError("signer did not become ready")

    def stop(self) -> None:
        if self.proc.poll() is None:
            self.proc.terminate()
        try:
            self.proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            self.proc.kill()
            self.proc.wait()
        for stream in (self.proc.stdin, self.proc.stdout, self.proc.stderr):
            try:
                if stream is not None:
                    stream.close()
            except OSError:
                pass
        try:
            self.socket_path.unlink()
        except OSError:
            pass


class TestSignerProtocol(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        tmp = Path(self._tmp.name)
        self.vault = tmp / "wallet.json"
        create_vault(self.vault, MNEMONIC, PASSWORD, params=TEST_KDF)
        self.socket_path = tmp / "signer.sock"
        self.server = SignerProcess(self.vault, self.socket_path)
        self.addCleanup(self.server.stop)
        self.server.wait_ready()
        self.client = SignerClient(self.socket_path)

    def test_ping(self):
        info = self.client.ping()
        self.assertEqual(info["protocol"], "zwallet-signer/1")
        self.assertFalse(info["locked"])

    def test_get_address(self):
        info = self.client.get_address(DEFAULT_PATH)
        self.assertEqual(info["address"], ADDRESS)
        self.assertTrue(info["publicKey"].startswith("0x"))
        self.assertEqual(len(info["publicKey"]), 2 + 128)

    def test_sign_message_matches_local(self):
        message = b"signer test"
        result = self.client.sign_message(DEFAULT_PATH, message)
        self.assertEqual(result["address"], ADDRESS)
        self.assertEqual(result["signature"], sign_message(SECRET, message))
        self.assertEqual(recover_address(result["signature"], message), ADDRESS)
        self.assertTrue(verify_message(ADDRESS, result["signature"], message))

    def test_sign_transaction_matches_local(self):
        tx = Tx1559(
            chain_id=11155111,
            nonce=7,
            max_priority_fee_per_gas=10**9,
            max_fee_per_gas=2 * 10**9,
            gas=30000,
            to=bytes.fromhex(TEST_TO[2:]),
            value=10**16,
            data=bytes.fromhex("a9059cbb") + bytes(64),
        )
        result = self.client.sign_transaction(DEFAULT_PATH, tx)
        expected = sign_transaction(tx, SECRET)
        self.assertEqual(result["address"], ADDRESS)
        self.assertEqual(result["raw"], "0x" + expected.raw.hex())
        self.assertEqual(result["hash"], "0x" + expected.hash.hex())

    def test_unknown_method_is_an_error(self):
        with self.assertRaises(SignerError):
            self.client.call("deleteEverything")

    def test_bad_params_are_an_error(self):
        with self.assertRaises(SignerError):
            self.client.call("signMessage", {"path": DEFAULT_PATH, "message": "zz"})

    def test_lock_terminates_signer(self):
        self.client.lock()
        deadline = time.monotonic() + 5
        while self.server.proc.poll() is None and time.monotonic() < deadline:
            time.sleep(0.05)
        self.assertIsNotNone(self.server.proc.poll())
        self.assertFalse(self.socket_path.exists())
        with self.assertRaises(SignerError):
            SignerClient(self.socket_path, timeout=1).ping()

    def test_second_signer_on_same_socket_fails(self):
        result = subprocess.run(
            [
                sys.executable, "-m", "zwallet", "signer", "serve",
                "--vault", str(self.vault),
                "--socket", str(self.socket_path),
                "--password-stdin",
            ],
            cwd=REPO_ROOT,
            input=PASSWORD + "\n",
            capture_output=True,
            text=True,
            timeout=20,
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("已被占用", result.stderr)


class TestSignerAutoLock(unittest.TestCase):
    def test_idle_timeout_locks_and_exits(self):
        with tempfile.TemporaryDirectory() as tmp:
            tmp = Path(tmp)
            vault = tmp / "wallet.json"
            create_vault(vault, MNEMONIC, PASSWORD, params=TEST_KDF)
            socket_path = tmp / "signer.sock"
            server = SignerProcess(vault, socket_path, idle_timeout=0.7)
            self.addCleanup(server.stop)
            server.wait_ready()

            deadline = time.monotonic() + 6
            while server.proc.poll() is None and time.monotonic() < deadline:
                time.sleep(0.1)
            self.assertIsNotNone(server.proc.poll(), "signer did not auto-lock")
            self.assertEqual(server.proc.returncode, 0)
            self.assertFalse(socket_path.exists())


class _Stub:
    def __init__(self):
        self.methods: list[str] = []
        self.sent: list[bytes] = []

    def __call__(self, method, params):
        self.methods.append(method)
        if method == "eth_chainId":
            return hex(11155111)
        if method == "eth_getBalance":
            return hex(10**18)
        if method == "eth_getTransactionCount":
            return hex(0)
        if method == "eth_getBlockByNumber":
            return {"baseFeePerGas": hex(10**9)}
        if method == "eth_maxPriorityFeePerGas":
            return hex(10**9)
        if method == "eth_estimateGas":
            return hex(21000)
        if method == "eth_sendRawTransaction":
            raw = bytes.fromhex(params[0][2:])
            self.sent.append(raw)
            return "0x" + keccak256(raw).hex()
        raise AssertionError(f"unexpected method {method}")


class _Handler(BaseHTTPRequestHandler):
    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        request = json.loads(self.rfile.read(length).decode("utf-8"))
        try:
            result = self.server.stub(request["method"], request.get("params") or [])
            payload = {"jsonrpc": "2.0", "id": request.get("id"), "result": result}
        except Exception as exc:
            payload = {
                "jsonrpc": "2.0",
                "id": request.get("id"),
                "error": {"code": -32000, "message": str(exc)},
            }
        body = json.dumps(payload).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class TestSignerCli(unittest.TestCase):
    def setUp(self):
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        tmp = Path(self._tmp.name)
        self.vault = tmp / "wallet.json"
        create_vault(self.vault, MNEMONIC, PASSWORD, params=TEST_KDF)
        self.socket_path = tmp / "signer.sock"
        self.server = SignerProcess(self.vault, self.socket_path)
        self.addCleanup(self.server.stop)
        self.server.wait_ready()

        self.stub = _Stub()
        self.rpc_server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.rpc_server.stub = self.stub
        self.thread = threading.Thread(target=self.rpc_server.serve_forever, daemon=True)
        self.thread.start()
        self.addCleanup(self.rpc_server.server_close)
        self.addCleanup(self.rpc_server.shutdown)
        self.url = f"http://127.0.0.1:{self.rpc_server.server_address[1]}/"

    def _run(self, *args: str):
        return subprocess.run(
            [sys.executable, "-m", "zwallet", *args],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_cli_derive(self):
        result = self._run("derive", "--signer-socket", str(self.socket_path))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(ADDRESS, result.stdout)
        self.assertIn("public:", result.stdout)

    def test_cli_derive_refuses_private_key(self):
        result = self._run(
            "derive", "--signer-socket", str(self.socket_path), "--show-private"
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("不会导出私钥", result.stderr)

    def test_cli_sign(self):
        result = self._run(
            "sign", "--signer-socket", str(self.socket_path), "--message", "signer cli"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        signature = result.stdout.split("signature:", 1)[1].strip()
        self.assertTrue(verify_message(ADDRESS, signature, b"signer cli"))

    def test_cli_send_dry_run_uses_signer(self):
        result = self._run(
            "send",
            "--signer-socket", str(self.socket_path),
            "--rpc", self.url,
            "--chain-id", "11155111",
            "--to", TEST_TO,
            "--value", "0.01",
            "--dry-run",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"from:     {ADDRESS}", result.stdout)
        raw_line = next(line for line in result.stdout.splitlines() if line.startswith("raw tx:"))
        raw = bytes.fromhex(raw_line.split()[-1][2:])
        expected_tx = Tx1559(
            chain_id=11155111,
            nonce=0,
            max_priority_fee_per_gas=10**9,
            max_fee_per_gas=3 * 10**9,  # 2 * base(1 gwei) + priority(1 gwei)
            gas=25200,
            to=bytes.fromhex(TEST_TO[2:]),
            value=10**16,
        )
        self.assertEqual(raw, sign_transaction(expected_tx, SECRET).raw)
        self.assertEqual(self.stub.sent, [])

    def test_cli_send_broadcasts_via_signer(self):
        result = self._run(
            "send",
            "--signer-socket", str(self.socket_path),
            "--rpc", self.url,
            "--chain-id", "11155111",
            "--to", TEST_TO,
            "--value", "0.01",
            "--yes",
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.stub.sent), 1)
        self.assertIn("tx hash: 0x" + keccak256(self.stub.sent[0]).hex(), result.stdout)


if __name__ == "__main__":
    unittest.main()
