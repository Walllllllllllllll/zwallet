"""P1 tests: RLP, units, calldata preview, EIP-1559 signing, RPC and send CLI."""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
import threading
import unittest
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from zwallet.bip32 import derive_path
from zwallet.bip39 import mnemonic_to_seed
from zwallet.ethereum import normalize_address, private_key_to_address
from zwallet.keccak import keccak256
from zwallet.preview import decode_call
from zwallet.rlp import encode
from zwallet.rpc import Rpc, RpcError
from zwallet.tx import Tx1559, intrinsic_gas, sign_transaction
from zwallet.units import format_ether, format_gwei, parse_ether, parse_gwei
from zwallet.vault import KdfParams, create_vault

REPO_ROOT = Path(__file__).resolve().parents[1]
MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon about"
)
PASSWORD = "correct horse battery staple"
PATH = "m/44'/60'/0'/0/0"
TEST_KDF = KdfParams(memory_kib=8192, iterations=1, parallelism=1)
TEST_KEY = bytes.fromhex(
    "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
)
TEST_TO = "0x9858EfFD232B4033E47d90003D41EC34EcaEda94"
UNLIMITED = 2**256 - 1

# Cross-checked against eth-account 0.14.0 (2026-12-06).
SIGNED_RAW = (
    "02f87483aa36a780843b9aca008477359400825208949858effd232b4033e47d90003d41ec34ec"
    "aeda94872386f26fc1000080c001a09ffecdb2f6c23e6385d018baf0afe3883052ef751a5c5b89"
    "d9c8cb5680284f5ca020a891e2c285f6a53d6e2aa7b4a2e5fe94bf997e5f15c6f45395b1eb4864"
    "d60b"
)
SIGNED_HASH = "5fd8621d3fc18216a8cff45017cf8fac249e2622e5cb4d202fad908bf2d36e27"
SIGNING_HASH = "0737c95aad5f9c266dd634a20a92245e29379188185777ce019ae01a39d084d2"


def _word_address(address: str) -> bytes:
    return bytes.fromhex(address[2:]).rjust(32, b"\x00")


def _word_uint(value: int) -> bytes:
    return value.to_bytes(32, "big")


def _expected_sender() -> str:
    secret, _ = derive_path(mnemonic_to_seed(MNEMONIC, ""), PATH)
    return private_key_to_address(secret)


class TestRlp(unittest.TestCase):
    def test_vectors(self):
        self.assertEqual(encode(b"dog").hex(), "83646f67")
        self.assertEqual(encode([]).hex(), "c0")
        self.assertEqual(encode(0).hex(), "80")
        self.assertEqual(encode(b"").hex(), "80")
        self.assertEqual(encode(15).hex(), "0f")
        self.assertEqual(encode(1024).hex(), "820400")
        self.assertEqual(encode([b"cat", b"dog"]).hex(), "c88363617483646f67")
        self.assertEqual(encode([[], [[]], [[], [[]]]]).hex(), "c7c0c1c0c3c0c1c0")

    def test_rejects_negative_and_unknown(self):
        with self.assertRaises(ValueError):
            encode(-1)
        with self.assertRaises(TypeError):
            encode("dog")


class TestUnits(unittest.TestCase):
    def test_parse_and_format(self):
        self.assertEqual(parse_ether("1"), 10**18)
        self.assertEqual(parse_ether("0.01"), 10**16)
        self.assertEqual(parse_ether("0.000000000000000001"), 1)
        self.assertEqual(parse_ether("123.456"), 123_456 * 10**15)
        self.assertEqual(format_ether(10**18), "1")
        self.assertEqual(format_ether(10**16), "0.01")
        self.assertEqual(format_ether(1), "0.000000000000000001")
        self.assertEqual(parse_gwei("1"), 10**9)
        self.assertEqual(parse_gwei("1.5"), 1_500_000_000)
        self.assertEqual(format_gwei(2_000_000_000), "2")

    def test_invalid_amounts(self):
        for bad in ("", "-1", "1e18", "1.", ".5", "1.0000000000000000001", "abc"):
            with self.subTest(value=bad):
                with self.assertRaises(ValueError):
                    parse_ether(bad)
        with self.assertRaises(ValueError):
            parse_gwei("1.0000000001")


class TestAddress(unittest.TestCase):
    def test_accepts_lower_and_upper(self):
        self.assertEqual(normalize_address(TEST_TO.lower()), TEST_TO)
        self.assertEqual(normalize_address(TEST_TO.upper()), TEST_TO)
        self.assertEqual(normalize_address(TEST_TO), TEST_TO)
        self.assertEqual(normalize_address(TEST_TO[2:]), TEST_TO)

    def test_rejects_bad(self):
        with self.assertRaises(ValueError):
            normalize_address("0x1234")
        with self.assertRaises(ValueError):
            normalize_address("0x" + "zz" * 20)
        # Flip the case of one letter so the EIP-55 checksum no longer matches.
        broken = TEST_TO.replace("Ef", "ef", 1)
        with self.assertRaises(ValueError):
            normalize_address(broken)


class TestPreview(unittest.TestCase):
    def test_transfer(self):
        data = bytes.fromhex("a9059cbb") + _word_address(TEST_TO) + _word_uint(123)
        call = decode_call(data)
        self.assertIn("ERC-20 transfer", call.summary)
        self.assertIn(TEST_TO, call.summary)
        self.assertIn("123", call.summary)
        self.assertFalse(call.requires_ack)

    def test_approve_unlimited_blocks(self):
        data = bytes.fromhex("095ea7b3") + _word_address(TEST_TO) + _word_uint(UNLIMITED)
        call = decode_call(data)
        self.assertTrue(call.requires_ack)
        self.assertTrue(any("无限授权" in warning for warning in call.warnings))

    def test_near_unlimited_approval_blocks(self):
        amount = 2**255  # economically infinite, but not 2^256-1
        data = bytes.fromhex("095ea7b3") + _word_address(TEST_TO) + _word_uint(amount)
        call = decode_call(data)
        self.assertTrue(call.requires_ack)
        self.assertTrue(any("超大额度" in warning for warning in call.warnings))

    def test_approve_limited_is_not_blocking(self):
        data = bytes.fromhex("095ea7b3") + _word_address(TEST_TO) + _word_uint(100)
        call = decode_call(data)
        self.assertFalse(call.requires_ack)
        self.assertFalse(call.warnings)

    def test_set_approval_for_all(self):
        data = bytes.fromhex("a22cb465") + _word_address(TEST_TO) + _word_uint(1)
        call = decode_call(data)
        self.assertTrue(call.requires_ack)
        self.assertTrue(any("NFT" in warning for warning in call.warnings))

    def test_unknown_and_truncated(self):
        call = decode_call(bytes.fromhex("deadbeef") + bytes(32))
        self.assertTrue(call.warnings)
        self.assertIn("无法解码", call.warnings[0])

        call = decode_call(bytes.fromhex("a9059cbb") + bytes(10))
        self.assertTrue(call.warnings)

        call = decode_call(b"")
        self.assertIn("纯转账", call.summary)


class TestTxSigning(unittest.TestCase):
    def test_matches_eth_account_vector(self):
        tx = Tx1559(
            chain_id=11155111,
            nonce=0,
            max_priority_fee_per_gas=10**9,
            max_fee_per_gas=2 * 10**9,
            gas=21000,
            to=bytes.fromhex(TEST_TO[2:]),
            value=10**16,
        )
        self.assertEqual(tx.signing_hash().hex(), SIGNING_HASH)
        signed = sign_transaction(tx, TEST_KEY)
        self.assertEqual(signed.raw.hex(), SIGNED_RAW)
        self.assertEqual(signed.hash.hex(), SIGNED_HASH)
        self.assertEqual(signed.raw[0], 2)

    def test_invalid_fields(self):
        base = dict(
            chain_id=1,
            nonce=0,
            max_priority_fee_per_gas=2,
            max_fee_per_gas=1,
            gas=21000,
            to=bytes(20),
        )
        with self.assertRaises(ValueError):
            Tx1559(**base)
        with self.assertRaises(ValueError):
            Tx1559(**{**base, "max_fee_per_gas": 3, "to": bytes(19)})
        with self.assertRaises(ValueError):
            Tx1559(**{**base, "max_fee_per_gas": 3, "gas": 0})

    def test_different_chain_ids_change_hash(self):
        tx1 = Tx1559(1, 0, 1, 2, 21000, bytes(20), value=1)
        tx2 = Tx1559(11155111, 0, 1, 2, 21000, bytes(20), value=1)
        self.assertNotEqual(tx1.signing_hash(), tx2.signing_hash())

    def test_intrinsic_gas_floor(self):
        self.assertEqual(intrinsic_gas(b""), 21000)
        self.assertEqual(intrinsic_gas(b"\x00" * 2), 21008)
        self.assertEqual(intrinsic_gas(b"\xff" * 3), 21048)


class _Stub:
    def __init__(
        self,
        chain_id: int = 11155111,
        balance: int = 10**18,
        nonce: int = 0,
        base_fee: int = 10**9,
        priority: int | None = 10**9,
        estimate: int = 21000,
    ) -> None:
        self.chain_id = chain_id
        self.balance = balance
        self.nonce = nonce
        self.base_fee = base_fee
        self.priority = priority
        self.estimate = estimate
        self.methods: list[str] = []
        self.sent: list[bytes] = []

    def __call__(self, method: str, params: list) -> object:
        self.methods.append(method)
        if method == "eth_chainId":
            return hex(self.chain_id)
        if method == "eth_getBalance":
            return hex(self.balance)
        if method == "eth_getTransactionCount":
            return hex(self.nonce)
        if method == "eth_getBlockByNumber":
            return {"baseFeePerGas": hex(self.base_fee)}
        if method == "eth_maxPriorityFeePerGas":
            if self.priority is None:
                raise RuntimeError("method not available")
            return hex(self.priority)
        if method == "eth_estimateGas":
            return hex(self.estimate)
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
        except Exception as exc:  # surface as JSON-RPC error, like a real node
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


class RpcTestCase(unittest.TestCase):
    def setUp(self):
        self.stub = _Stub()
        self.server = ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.server.stub = self.stub
        self.thread = threading.Thread(target=self.server.serve_forever, daemon=True)
        self.thread.start()
        self.url = f"http://127.0.0.1:{self.server.server_address[1]}/"

    def tearDown(self):
        self.server.shutdown()
        self.server.server_close()


class TestRpc(RpcTestCase):
    def test_methods(self):
        rpc = Rpc(self.url)
        self.assertEqual(rpc.get_chain_id(), 11155111)
        self.assertEqual(rpc.get_balance(TEST_TO), 10**18)
        self.assertEqual(rpc.get_transaction_count(TEST_TO), 0)
        self.assertEqual(rpc.get_base_fee_per_gas(), 10**9)
        self.assertEqual(rpc.get_max_priority_fee_per_gas(), 10**9)
        self.assertEqual(rpc.estimate_gas({"to": TEST_TO}), 21000)

    def test_errors(self):
        rpc = Rpc(self.url)
        with self.assertRaises(RpcError):
            rpc.call("eth_unknownMethod")
        with self.assertRaises(ValueError):
            Rpc("ftp://example.com")

    def test_bad_hex(self):
        class BadStub(_Stub):
            def __call__(self, method, params):
                if method == "eth_chainId":
                    return "not-hex"
                return super().__call__(method, params)

        self.server.stub = BadStub()
        with self.assertRaises(RpcError):
            Rpc(self.url).get_chain_id()

    def test_response_size_limit(self):
        class HugeStub(_Stub):
            def __call__(self, method, params):
                if method == "eth_chainId":
                    return "0x" + "1" * (5 * 1024 * 1024)
                return super().__call__(method, params)

        self.server.stub = HugeStub()
        with self.assertRaises(RpcError):
            Rpc(self.url).get_chain_id()


class TestSendCli(RpcTestCase):
    def setUp(self):
        super().setUp()
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.vault = Path(self._tmp.name) / "wallet.json"
        create_vault(self.vault, MNEMONIC, PASSWORD, params=TEST_KDF)

    def _run(self, *args: str, stdin: str = PASSWORD + "\n"):
        return subprocess.run(
            [sys.executable, "-m", "zwallet", *args],
            cwd=REPO_ROOT,
            input=stdin,
            capture_output=True,
            text=True,
            check=False,
        )

    def _send_args(self, *extra: str) -> list[str]:
        return [
            "send",
            "--vault", str(self.vault),
            "--password-stdin",
            "--rpc", self.url,
            "--chain-id", "11155111",
            "--to", TEST_TO,
            "--value", "0.01",
            *extra,
        ]

    def test_dry_run_signs_without_broadcast(self):
        result = self._run(*self._send_args("--dry-run"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(f"from:     {_expected_sender()}", result.stdout)
        raw_line = next(line for line in result.stdout.splitlines() if line.startswith("raw tx:"))
        raw = bytes.fromhex(raw_line.split()[-1][2:])
        hash_line = next(line for line in result.stdout.splitlines() if line.startswith("tx hash:"))
        self.assertEqual(hash_line.split()[-1], "0x" + keccak256(raw).hex())
        self.assertIn("dry-run", result.stdout)
        self.assertEqual(self.stub.sent, [])

    def test_broadcast(self):
        result = self._run(*self._send_args("--yes"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(self.stub.sent), 1)
        raw = self.stub.sent[0]
        self.assertEqual(raw[0], 2)
        self.assertIn("tx hash: 0x" + keccak256(raw).hex(), result.stdout)
        self.assertIn("广播返回:", result.stdout)

    def test_chain_id_mismatch_refuses(self):
        args = self._send_args("--dry-run")
        args[args.index("11155111")] = "1"
        result = self._run(*args)
        self.assertEqual(result.returncode, 2)
        self.assertIn("不一致", result.stderr)
        self.assertEqual(self.stub.sent, [])

    def test_insufficient_balance(self):
        self.stub.balance = 1000
        result = self._run(*self._send_args("--yes"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("余额不足", result.stderr)
        self.assertEqual(self.stub.sent, [])

    def test_max_fee_below_base_fee(self):
        result = self._run(*self._send_args("--dry-run", "--max-fee-gwei", "0.5"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("低于 base fee", result.stderr)

    def test_unlimited_approval_requires_ack(self):
        data = "0x095ea7b3" + _word_address(TEST_TO).hex() + _word_uint(UNLIMITED).hex()
        result = self._run(
            *self._send_args("--dry-run", "--data", data, "--gas-limit", "100000")
        )
        self.assertEqual(result.returncode, 2)
        self.assertIn("高风险授权", result.stderr)

        allowed = self._run(
            *self._send_args(
                "--dry-run", "--data", data, "--gas-limit", "100000", "--allow-unlimited"
            )
        )
        self.assertEqual(allowed.returncode, 0, allowed.stderr)
        self.assertIn("无限授权", allowed.stdout)
        self.assertIn("raw tx:  0x02", allowed.stdout)

    def test_priority_fee_fallback(self):
        self.stub.priority = None
        result = self._run(*self._send_args("--dry-run"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 gwei", result.stderr)
        self.assertIn("priority: 1 gwei", result.stdout)

    def test_gas_estimate_below_intrinsic_is_rejected(self):
        self.stub.estimate = 15000  # seen from a real public RPC
        result = self._run(*self._send_args("--dry-run"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("低于理论下限", result.stderr)
        self.assertEqual(self.stub.sent, [])

    def test_manual_gas_limit_proceeds(self):
        self.stub.estimate = 15000
        result = self._run(*self._send_args("--dry-run", "--gas-limit", "21000"))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("gas:      21000", result.stdout)

    def test_manual_gas_limit_below_intrinsic_rejected(self):
        result = self._run(*self._send_args("--dry-run", "--gas-limit", "20000"))
        self.assertEqual(result.returncode, 2)
        self.assertIn("低于 intrinsic", result.stderr)


if __name__ == "__main__":
    unittest.main()
