"""P0 tests: encrypted vault format, KDF bounds, tamper detection, CLI flow."""

from __future__ import annotations

import base64
import json
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

from zwallet.bip32 import derive_path
from zwallet.bip39 import mnemonic_to_seed, validate_mnemonic
from zwallet.ethereum import private_key_to_address
from zwallet.vault import (
    KdfParams,
    VaultCorrupted,
    VaultExists,
    WrongPassword,
    change_password,
    create_vault,
    read_kdf_params,
    seal,
    unlock_vault,
    unseal,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
MNEMONIC = (
    "abandon abandon abandon abandon abandon abandon abandon abandon "
    "abandon abandon abandon about"
)
PASSWORD = "correct horse battery staple"
PATH = "m/44'/60'/0'/0/0"
# Fast parameters for unit tests; the CLI uses the 64 MiB default.
TEST_KDF = KdfParams(memory_kib=8192, iterations=1, parallelism=1)


def _expected_address(mnemonic: str = MNEMONIC) -> str:
    secret, _ = derive_path(mnemonic_to_seed(mnemonic, ""), PATH)
    return private_key_to_address(secret)


class TestVaultUnit(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self._tmp.cleanup)
        self.dir = Path(self._tmp.name)

    def test_roundtrip_and_file_mode(self):
        path = self.dir / "vault.json"
        create_vault(path, MNEMONIC, PASSWORD, params=TEST_KDF)
        self.assertEqual(unlock_vault(path, PASSWORD), MNEMONIC)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)

        document = json.loads(path.read_text(encoding="utf-8"))
        self.assertEqual(document["format"], "zwallet-vault")
        self.assertEqual(document["kdf"]["name"], "argon2id")
        self.assertEqual(document["cipher"]["name"], "aes-256-gcm")
        # The plaintext mnemonic must not appear anywhere in the file.
        self.assertNotIn(MNEMONIC.split()[0], path.read_text(encoding="utf-8"))

    def test_wrong_password(self):
        path = self.dir / "vault.json"
        create_vault(path, MNEMONIC, PASSWORD, params=TEST_KDF)
        with self.assertRaises(WrongPassword):
            unlock_vault(path, PASSWORD + "x")

    def test_tampered_ciphertext(self):
        path = self.dir / "vault.json"
        create_vault(path, MNEMONIC, PASSWORD, params=TEST_KDF)
        document = json.loads(path.read_text(encoding="utf-8"))
        ciphertext = bytearray(base64.b64decode(document["ciphertext"]))
        ciphertext[0] ^= 0xFF
        document["ciphertext"] = base64.b64encode(bytes(ciphertext)).decode("ascii")
        path.write_text(json.dumps(document), encoding="utf-8")
        with self.assertRaises(WrongPassword):
            unlock_vault(path, PASSWORD)

    def test_tampered_kdf_parameters(self):
        path = self.dir / "vault.json"
        create_vault(path, MNEMONIC, PASSWORD, params=TEST_KDF)
        document = json.loads(path.read_text(encoding="utf-8"))
        document["kdf"]["memory_kib"] = 2**40  # must be rejected before Argon2 runs
        path.write_text(json.dumps(document), encoding="utf-8")
        with self.assertRaises(VaultCorrupted):
            unlock_vault(path, PASSWORD)

    def test_malformed_files(self):
        path = self.dir / "vault.json"
        path.write_bytes(b"{not json")
        with self.assertRaises(VaultCorrupted):
            unseal(path, PASSWORD)

        path.write_text(json.dumps(["not", "a", "dict"]), encoding="utf-8")
        with self.assertRaises(VaultCorrupted):
            unseal(path, PASSWORD)

        path.write_text(json.dumps({"format": "other"}), encoding="utf-8")
        with self.assertRaises(VaultCorrupted):
            unseal(path, PASSWORD)

    def test_payload_without_mnemonic(self):
        path = self.dir / "vault.json"
        seal(path, b'{"foo": 1}', PASSWORD, params=TEST_KDF)
        with self.assertRaises(VaultCorrupted):
            unlock_vault(path, PASSWORD)

    def test_existing_vault_is_not_overwritten(self):
        path = self.dir / "vault.json"
        create_vault(path, MNEMONIC, PASSWORD, params=TEST_KDF)
        original = path.read_bytes()
        with self.assertRaises(VaultExists):
            create_vault(path, MNEMONIC, "another password", params=TEST_KDF)
        self.assertEqual(path.read_bytes(), original)

    def test_empty_password_rejected(self):
        with self.assertRaises(ValueError):
            create_vault(self.dir / "vault.json", MNEMONIC, "", params=TEST_KDF)

    def test_kdf_parameter_bounds_rejected(self):
        with self.assertRaises(ValueError):
            create_vault(
                self.dir / "vault.json",
                MNEMONIC,
                PASSWORD,
                params=KdfParams(memory_kib=1024, iterations=1, parallelism=1),
            )

    def test_mnemonic_whitespace_is_normalized(self):
        path = self.dir / "vault.json"
        create_vault(path, "  " + MNEMONIC + "\n", PASSWORD, params=TEST_KDF)
        self.assertEqual(unlock_vault(path, PASSWORD), MNEMONIC)

    def test_change_password_rekeys(self):
        path = self.dir / "vault.json"
        create_vault(path, MNEMONIC, PASSWORD, params=TEST_KDF)
        before = path.read_bytes()

        change_password(path, PASSWORD, "a much stronger new password")

        self.assertNotEqual(path.read_bytes(), before)
        with self.assertRaises(WrongPassword):
            unlock_vault(path, PASSWORD)
        self.assertEqual(unlock_vault(path, "a much stronger new password"), MNEMONIC)
        self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o600)
        # The original KDF parameters are preserved, not silently upgraded.
        self.assertEqual(read_kdf_params(path), TEST_KDF)
        self.assertEqual(list(self.dir.glob(".zwallet-rekey-*")), [])

    def test_change_password_wrong_old_leaves_file_untouched(self):
        path = self.dir / "vault.json"
        create_vault(path, MNEMONIC, PASSWORD, params=TEST_KDF)
        before = path.read_bytes()
        with self.assertRaises(WrongPassword):
            change_password(path, PASSWORD + "x", "new password 123")
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(unlock_vault(path, PASSWORD), MNEMONIC)

    def test_change_password_rejects_empty_new(self):
        path = self.dir / "vault.json"
        create_vault(path, MNEMONIC, PASSWORD, params=TEST_KDF)
        before = path.read_bytes()
        with self.assertRaises(ValueError):
            change_password(path, PASSWORD, "")
        self.assertEqual(path.read_bytes(), before)
        self.assertEqual(unlock_vault(path, PASSWORD), MNEMONIC)

    def test_change_password_missing_file(self):
        with self.assertRaises(VaultCorrupted):
            change_password(self.dir / "missing.json", PASSWORD, "new password 123")


class TestVaultCli(unittest.TestCase):
    def _run(self, *args: str, stdin: str | None = None) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-m", "zwallet", *args],
            cwd=REPO_ROOT,
            input=stdin,
            capture_output=True,
            text=True,
            check=False,
        )

    def test_init_derive_sign_verify(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "wallet.json"
            backup = Path(tmp) / "seed.txt"

            init = self._run(
                "init",
                "--vault", str(vault),
                "--backup", str(backup),
                "--password-stdin",
                stdin=PASSWORD + "\n",
            )
            self.assertEqual(init.returncode, 0, init.stderr)
            self.assertTrue(validate_mnemonic(backup.read_text(encoding="utf-8").strip()))
            self.assertIn("address:", init.stdout)
            self.assertEqual(stat.S_IMODE(vault.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(backup.stat().st_mode), 0o600)

            mnemonic = backup.read_text(encoding="utf-8").strip()
            self.assertNotIn(mnemonic.split()[0], vault.read_text(encoding="utf-8"))
            self.assertNotIn(mnemonic.split()[0], init.stdout)
            expected = _expected_address(mnemonic)
            self.assertIn(expected, init.stdout)

            derive = self._run(
                "derive", "--vault", str(vault), "--password-stdin", stdin=PASSWORD + "\n"
            )
            self.assertEqual(derive.returncode, 0, derive.stderr)
            self.assertIn(expected, derive.stdout)

            sign = self._run(
                "sign", "--vault", str(vault), "--message", "vault roundtrip",
                "--password-stdin", stdin=PASSWORD + "\n",
            )
            self.assertEqual(sign.returncode, 0, sign.stderr)
            signature = sign.stdout.split("signature:", 1)[1].strip()

            verify = self._run(
                "verify", "--address", expected, "--signature", signature,
                "--message", "vault roundtrip",
            )
            self.assertEqual(verify.returncode, 0, verify.stderr)
            self.assertIn("OK", verify.stdout)

    def test_wrong_password_exits_2(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "wallet.json"
            backup = Path(tmp) / "seed.txt"
            init = self._run(
                "init", "--vault", str(vault), "--backup", str(backup),
                "--password-stdin", stdin=PASSWORD + "\n",
            )
            self.assertEqual(init.returncode, 0, init.stderr)

            derive = self._run(
                "derive", "--vault", str(vault), "--password-stdin",
                stdin="definitely wrong\n",
            )
            self.assertEqual(derive.returncode, 2)
            self.assertIn("密码错误", derive.stderr)

    def test_init_requires_backup_output(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "wallet.json"
            result = self._run(
                "init", "--vault", str(vault), "--password-stdin", stdin=PASSWORD + "\n"
            )
            self.assertEqual(result.returncode, 2)
            self.assertFalse(vault.exists())

    def test_existing_vault_not_overwritten(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "wallet.json"
            backup = Path(tmp) / "seed.txt"
            first = self._run(
                "init", "--vault", str(vault), "--backup", str(backup),
                "--password-stdin", stdin=PASSWORD + "\n",
            )
            self.assertEqual(first.returncode, 0, first.stderr)
            original = vault.read_bytes()

            second = self._run(
                "init", "--vault", str(vault), "--backup", str(Path(tmp) / "seed2.txt"),
                "--password-stdin", stdin=PASSWORD + "\n",
            )
            self.assertEqual(second.returncode, 2)
            self.assertIn("已存在", second.stderr)
            self.assertEqual(vault.read_bytes(), original)

    def test_verify_backup(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "wallet.json"
            backup = Path(tmp) / "seed.txt"
            init = self._run(
                "init", "--vault", str(vault), "--backup", str(backup),
                "--password-stdin", stdin=PASSWORD + "\n",
            )
            self.assertEqual(init.returncode, 0, init.stderr)

            ok = self._run(
                "verify-backup", "--vault", str(vault), "--backup", str(backup),
                "--password-stdin", stdin=PASSWORD + "\n",
            )
            self.assertEqual(ok.returncode, 0, ok.stderr)
            self.assertIn("OK", ok.stdout)

            words = backup.read_text(encoding="utf-8").split()
            words[0] = "zoo"
            backup.write_text(" ".join(words) + "\n", encoding="utf-8")
            bad = self._run(
                "verify-backup", "--vault", str(vault), "--backup", str(backup),
                "--password-stdin", stdin=PASSWORD + "\n",
            )
            self.assertEqual(bad.returncode, 1)
            self.assertIn("FAIL", bad.stderr)

            wrong = self._run(
                "verify-backup", "--vault", str(vault), "--backup", str(backup),
                "--password-stdin", stdin="wrong password!\n",
            )
            self.assertEqual(wrong.returncode, 2)

    def test_change_password_cli(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "wallet.json"
            backup = Path(tmp) / "seed.txt"
            init = self._run(
                "init", "--vault", str(vault), "--backup", str(backup),
                "--password-stdin", stdin=PASSWORD + "\n",
            )
            self.assertEqual(init.returncode, 0, init.stderr)
            old_address = next(
                line.split("address:", 1)[1].strip()
                for line in init.stdout.splitlines()
                if line.startswith("address:")
            )
            new_password = "a much stronger new password"

            change = self._run(
                "change-password", "--vault", str(vault), "--password-stdin",
                stdin=PASSWORD + "\n" + new_password + "\n",
            )
            self.assertEqual(change.returncode, 0, change.stderr)
            self.assertIn("OK", change.stdout)

            old = self._run(
                "derive", "--vault", str(vault), "--password-stdin",
                stdin=PASSWORD + "\n",
            )
            self.assertEqual(old.returncode, 2)

            new = self._run(
                "derive", "--vault", str(vault), "--password-stdin",
                stdin=new_password + "\n",
            )
            self.assertEqual(new.returncode, 0, new.stderr)
            self.assertIn(old_address, new.stdout)

            drill = self._run(
                "verify-backup", "--vault", str(vault), "--backup", str(backup),
                "--password-stdin", stdin=new_password + "\n",
            )
            self.assertEqual(drill.returncode, 0, drill.stderr)

    def test_change_password_wrong_old_password(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "wallet.json"
            backup = Path(tmp) / "seed.txt"
            init = self._run(
                "init", "--vault", str(vault), "--backup", str(backup),
                "--password-stdin", stdin=PASSWORD + "\n",
            )
            self.assertEqual(init.returncode, 0, init.stderr)

            bad = self._run(
                "change-password", "--vault", str(vault), "--password-stdin",
                stdin="definitely wrong\nreplacement password\n",
            )
            self.assertEqual(bad.returncode, 2)
            self.assertIn("密码错误", bad.stderr)

            still_old = self._run(
                "derive", "--vault", str(vault), "--password-stdin",
                stdin=PASSWORD + "\n",
            )
            self.assertEqual(still_old.returncode, 0, still_old.stderr)

    def test_change_password_rejects_short_new_password(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "wallet.json"
            backup = Path(tmp) / "seed.txt"
            init = self._run(
                "init", "--vault", str(vault), "--backup", str(backup),
                "--password-stdin", stdin=PASSWORD + "\n",
            )
            self.assertEqual(init.returncode, 0, init.stderr)

            weak = self._run(
                "change-password", "--vault", str(vault), "--password-stdin",
                stdin=PASSWORD + "\nshort\n",
            )
            self.assertEqual(weak.returncode, 2)
            self.assertIn("密码太短", weak.stderr)

            still_old = self._run(
                "derive", "--vault", str(vault), "--password-stdin",
                stdin=PASSWORD + "\n",
            )
            self.assertEqual(still_old.returncode, 0, still_old.stderr)

    def test_short_password_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "wallet.json"
            result = self._run(
                "init", "--vault", str(vault), "--show-mnemonic",
                "--password-stdin", stdin="short\n",
            )
            self.assertEqual(result.returncode, 2)
            self.assertFalse(vault.exists())

    def test_init_show_mnemonic(self):
        with tempfile.TemporaryDirectory() as tmp:
            vault = Path(tmp) / "wallet.json"
            result = self._run(
                "init", "--vault", str(vault), "--show-mnemonic",
                "--password-stdin", stdin=PASSWORD + "\n",
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            phrases = [
                line for line in result.stdout.splitlines()
                if len(line.split()) in (12, 24)
            ]
            self.assertEqual(len(phrases), 1)
            self.assertTrue(validate_mnemonic(phrases[0]))


if __name__ == "__main__":
    unittest.main()
