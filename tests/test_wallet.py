"""Regression tests: public BIP-39 vectors, known addresses, EIP-191 round trips.

Run with:  python3 -m unittest discover -s tests -v
"""

from __future__ import annotations

import subprocess
import sys
import unittest
from pathlib import Path

from zwallet.bip32 import derive_child, derive_path, master_from_seed, parse_path
from zwallet.bip39 import (
    entropy_to_mnemonic,
    generate_mnemonic,
    mnemonic_to_seed,
    validate_mnemonic,
)
from zwallet.ethereum import (
    checksum_address,
    eip191_digest,
    private_key_to_address,
    public_key_bytes,
    recover_address,
    sign_message,
    verify_message,
)
from zwallet.keccak import keccak256

REPO_ROOT = Path(__file__).resolve().parents[1]

# Public BIP-39 vectors (Trezor): entropy, mnemonic, seed with passphrase "TREZOR".
BIP39_VECTORS = [
    (
        "00000000000000000000000000000000",
        "abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about",
        "c55257c360c07c72029aebc1b53c05ed0362ada38ead3e3e9efa3708e53495531f09a6987599d18264c1e1c92f2cf141630c7a3c4ab7c81b2f001698e7463b04",
    ),
    (
        "7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f7f",
        "legal winner thank year wave sausage worth useful legal winner thank yellow",
        "2e8905819b8723fe2c1d161860e5ee1830318dbf49a83bd451cfb8440c28bd6fa457fe1296106559a3c80937a1c1069be3a3a5bd381ee6260e8d9739fce1f607",
    ),
    (
        "80808080808080808080808080808080",
        "letter advice cage absurd amount doctor acoustic avoid letter advice cage above",
        "d71de856f81a8acc65e6fc851a38d4d7ec216fd0796d0a6827a3ad6ed5511a30fa280f12eb2e47ed2ac03b5c462a0358d18d69fe4f985ec81778c1b370b652a8",
    ),
    (
        "ffffffffffffffffffffffffffffffff",
        "zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo wrong",
        "ac27495480225222079d7be181583751e86f571027b0497b5b5d11218e0a8a13332572917f0f8e5a589620c6f15b11c61dee327651a14c34e18231052e48c069",
    ),
]

MNEMONIC = BIP39_VECTORS[0][1]
TEST_PRIVATE_KEY = bytes.fromhex(
    "4c0883a69102937d6231471b5dbb6204fe5129617082792ae468d01a3f362318"
)
# eth-account 0.14.0 cross-checked values for MNEMONIC (2026-12-06).
KNOWN_ADDRESSES = {
    "m/44'/60'/0'/0/0": "0x9858EfFD232B4033E47d90003D41EC34EcaEda94",
    "m/44'/60'/0'/0/1": "0x6Fac4D18c912343BF86fa7049364Dd4E424Ab9C0",
    "m/44'/60'/1'/0/0": "0x78839F6054d7ed13918bAe0473BA31b1Ca9D7265",
}


class TestKeccak(unittest.TestCase):
    def test_standard_vectors(self):
        self.assertEqual(
            keccak256(b"").hex(),
            "c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470",
        )
        self.assertEqual(
            keccak256(b"abc").hex(),
            "4e03657aea45a94fc7d47ba826c8d667c0d1e6e33a64a036ec44f58fa12d6c45",
        )
        self.assertEqual(
            keccak256(b"hello").hex(),
            "1c8aff950685c2ed4bc3174f3472287b56d9517b9c948127319a09a7a36deac8",
        )

    def test_block_boundaries_are_stable(self):
        # 136 bytes is one Keccak rate block; padding changes at the edge.
        self.assertNotEqual(keccak256(bytes(136)), keccak256(bytes(137)))
        self.assertEqual(len(keccak256(bytes(272))), 32)


class TestBip39(unittest.TestCase):
    def test_entropy_to_mnemonic_vectors(self):
        for entropy, mnemonic, _ in BIP39_VECTORS:
            with self.subTest(mnemonic=mnemonic):
                self.assertEqual(entropy_to_mnemonic(bytes.fromhex(entropy)), mnemonic)
                self.assertTrue(validate_mnemonic(mnemonic))

    def test_mnemonic_to_seed_vectors(self):
        for _, mnemonic, seed in BIP39_VECTORS:
            with self.subTest(mnemonic=mnemonic):
                self.assertEqual(mnemonic_to_seed(mnemonic, "TREZOR").hex(), seed)

    def test_checksum_rejected(self):
        self.assertFalse(validate_mnemonic("abandon " * 12))
        words = MNEMONIC.split()
        words[0] = "zoo"
        self.assertFalse(validate_mnemonic(" ".join(words)))

    def test_unknown_word_rejected(self):
        self.assertFalse(validate_mnemonic(MNEMONIC.replace("about", "aboutt")))
        self.assertFalse(validate_mnemonic("abandon " * 11))  # wrong word count

    def test_generated_mnemonics_validate(self):
        twelve = generate_mnemonic(128)
        twenty_four = generate_mnemonic(256)
        self.assertEqual(len(twelve.split()), 12)
        self.assertEqual(len(twenty_four.split()), 24)
        self.assertTrue(validate_mnemonic(twelve))
        self.assertTrue(validate_mnemonic(twenty_four))

    def test_seed_is_deterministic(self):
        self.assertEqual(
            mnemonic_to_seed(MNEMONIC), mnemonic_to_seed("  " + MNEMONIC + "\n")
        )


class TestBip32(unittest.TestCase):
    def test_known_addresses(self):
        seed = mnemonic_to_seed(MNEMONIC)
        for path, expected in KNOWN_ADDRESSES.items():
            with self.subTest(path=path):
                secret, _ = derive_path(seed, path)
                self.assertEqual(private_key_to_address(secret), expected)

    def test_parse_path(self):
        self.assertEqual(parse_path("m"), [])
        self.assertEqual(
            parse_path("m/44'/60'/0'/0/0"),
            [0x80000000 + 44, 0x80000000 + 60, 0x80000000, 0, 0],
        )
        self.assertEqual(parse_path("m/44h/60H/0"), parse_path("m/44'/60'/0"))

    def test_parse_path_rejects_garbage(self):
        for bad in ("", "44'/60'", "m/abc", "m/-1", "m/2147483648'"):
            with self.subTest(path=bad):
                with self.assertRaises(ValueError):
                    parse_path(bad)

    def test_hardened_and_normal_differ(self):
        secret, chain = master_from_seed(bytes(range(16)))
        hardened, _ = derive_child(secret, chain, 0x80000000)
        normal, _ = derive_child(secret, chain, 0)
        self.assertNotEqual(hardened, normal)

    def test_derivation_is_deterministic(self):
        seed = bytes(range(16))
        self.assertEqual(derive_path(seed, "m/0'/1/2'")[0], derive_path(seed, "m/0'/1/2'")[0])


class TestEthereum(unittest.TestCase):
    def test_private_key_to_address_vector(self):
        self.assertEqual(
            private_key_to_address(TEST_PRIVATE_KEY),
            "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23",
        )

    def test_checksum_format(self):
        raw = bytes.fromhex("2c7536e3605d9c16a7a3d7b1898e529396a65c23")
        self.assertEqual(checksum_address(raw), "0x2c7536E3605D9C16a7a3D7b1898e529396a65c23")
        with self.assertRaises(ValueError):
            checksum_address(b"\x00" * 19)

    def test_public_key_is_64_bytes(self):
        public = public_key_bytes(TEST_PRIVATE_KEY)
        self.assertEqual(len(public), 64)
        self.assertTrue(public.startswith(bytes.fromhex("4e3b81af")))

    def test_eip191_digest(self):
        self.assertEqual(
            eip191_digest(b"hello web3").hex(),
            "e3e360a2dfdc192aab166c39d3a71be74e5c4dd62e634696bd60abc215aae8c8",
        )

    def test_sign_recover_roundtrip(self):
        signature = sign_message(TEST_PRIVATE_KEY, b"hello web3")
        self.assertEqual(len(signature), 2 + 130)
        self.assertIn(signature[-2:], ("1b", "1c"))
        self.assertEqual(recover_address(signature, b"hello web3"),
                         private_key_to_address(TEST_PRIVATE_KEY))
        self.assertTrue(verify_message(
            private_key_to_address(TEST_PRIVATE_KEY), signature, b"hello web3"
        ))
        self.assertFalse(verify_message(
            private_key_to_address(TEST_PRIVATE_KEY), signature, b"hello web4"
        ))

    def test_signature_matches_cross_checked_vector(self):
        # eth-account 0.14.0 produced the same 65 bytes for this key and message.
        secret, _ = derive_path(mnemonic_to_seed(MNEMONIC), "m/44'/60'/0'/0/0")
        self.assertEqual(
            sign_message(secret, b"hello web3"),
            "0x4b48866445cecd0c3a64c85f8fe62dfd91a7c3ece723bea9346dae4dee33fc78"
            "7a0d591d43f597da47a33d55656f37133b1b4f32cd12b8abeb461d33dc113bd01b",
        )

    def test_accepts_v_0_1_and_case_insensitive_addresses(self):
        signature = sign_message(TEST_PRIVATE_KEY, b"msg")
        compact = bytes.fromhex(signature[2:])
        low_v = compact[:64] + bytes([0 if compact[64] == 27 else 1])
        address = private_key_to_address(TEST_PRIVATE_KEY)
        self.assertEqual(recover_address(low_v, b"msg"), address)
        self.assertTrue(verify_message(address.lower().removeprefix("0x"), signature, b"msg"))

    def test_verify_rejects_malformed(self):
        address = private_key_to_address(TEST_PRIVATE_KEY)
        self.assertFalse(verify_message(address, "0x1234", b"msg"))
        self.assertFalse(verify_message("0xnothex", "0x" + "00" * 65, b"msg"))
        self.assertFalse(verify_message(address, "0x" + "00" * 65, b"msg"))


class TestCli(unittest.TestCase):
    def _run(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "zwallet", *args],
            cwd=REPO_ROOT,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_derive(self):
        result = self._run("derive", "--mnemonic", MNEMONIC)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn(KNOWN_ADDRESSES["m/44'/60'/0'/0/0"], result.stdout)

    def test_sign_then_verify(self):
        sign = self._run("sign", "--mnemonic", MNEMONIC, "--message", "cli roundtrip")
        self.assertEqual(sign.returncode, 0, sign.stderr)
        signature = sign.stdout.split("signature:", 1)[1].strip()
        address = KNOWN_ADDRESSES["m/44'/60'/0'/0/0"]

        good = self._run(
            "verify", "--address", address, "--signature", signature, "--message", "cli roundtrip"
        )
        self.assertEqual(good.returncode, 0, good.stderr)
        self.assertIn("OK", good.stdout)

        bad = self._run(
            "verify", "--address", address, "--signature", signature, "--message", "tampered"
        )
        self.assertEqual(bad.returncode, 1)

    def test_bad_mnemonic_is_rejected(self):
        result = self._run("derive", "--mnemonic", "abandon " * 12)
        self.assertEqual(result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
