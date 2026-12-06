"""Encrypted local vault: Argon2id + AES-256-GCM.

The file is JSON with base64 fields::

    {
      "format": "zwallet-vault",
      "version": 1,
      "kdf": {"name": "argon2id", "salt": "...",
              "memory_kib": 65536, "iterations": 3, "parallelism": 1},
      "cipher": {"name": "aes-256-gcm", "nonce": "..."},
      "ciphertext": "..."
    }

Design notes:

* The KDF parameters live in the file, so old vaults stay readable if the
  defaults change. Decrypting with tampered parameters derives a different key
  and fails authentication; there is nothing to "downgrade".
* Wrong password and tampering are deliberately indistinguishable to callers:
  both surface as :class:`WrongPassword`. A malformed *file* is
  :class:`VaultCorrupted`.
* Parameter bounds are enforced before Argon2 runs, so a hostile file cannot
  force an out-of-memory allocation.
* Files are created with ``O_EXCL`` and mode 0600; existing vaults are never
  overwritten.
"""

from __future__ import annotations

import base64
import binascii
import json
import os
import tempfile
from dataclasses import dataclass
from pathlib import Path

from argon2.low_level import Type, hash_secret_raw
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from .securemem import wipe

__all__ = [
    "DEFAULT_KDF",
    "KdfParams",
    "VaultCorrupted",
    "VaultError",
    "VaultExists",
    "WrongPassword",
    "change_password",
    "create_vault",
    "read_kdf_params",
    "seal",
    "unlock_vault",
    "unseal",
]

_FORMAT = "zwallet-vault"
_VERSION = 1
_AAD = b"zwallet-vault:v1"
_SALT_BYTES = 16
_NONCE_BYTES = 12
_KEY_BYTES = 32
_MAX_CIPHERTEXT = 1 << 20  # 1 MiB; a vault holds a mnemonic, not a disk image

# Bounds are checked before Argon2 runs (hostile-file protection).
_MIN_MEMORY_KIB = 8 * 1024
_MAX_MEMORY_KIB = 256 * 1024
_MAX_ITERATIONS = 16
_MAX_PARALLELISM = 8


@dataclass(frozen=True)
class KdfParams:
    """Argon2id cost parameters. ``memory_kib`` is in KiB (65536 = 64 MiB)."""

    memory_kib: int = 65536
    iterations: int = 3
    parallelism: int = 1


DEFAULT_KDF = KdfParams()


class VaultError(Exception):
    """Base class for vault failures."""


class VaultExists(VaultError):
    """A file already exists at the target path."""


class WrongPassword(VaultError):
    """Wrong password, or the ciphertext/header was tampered with."""


class VaultCorrupted(VaultError):
    """The file is not a well-formed vault."""


def _params_ok(params: KdfParams) -> bool:
    return (
        _MIN_MEMORY_KIB <= params.memory_kib <= _MAX_MEMORY_KIB
        and 1 <= params.iterations <= _MAX_ITERATIONS
        and 1 <= params.parallelism <= _MAX_PARALLELISM
    )


def _b64encode(data: bytes) -> str:
    return base64.b64encode(data).decode("ascii")


def _b64decode(text: object) -> bytes:
    if not isinstance(text, str):
        raise VaultCorrupted("vault 字段类型错误")
    try:
        return base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise VaultCorrupted("vault 包含无效的 base64 数据") from exc


def _derive_key(password: str, salt: bytes, params: KdfParams) -> bytes:
    return hash_secret_raw(
        secret=password.encode("utf-8"),
        salt=salt,
        time_cost=params.iterations,
        memory_cost=params.memory_kib,
        parallelism=params.parallelism,
        hash_len=_KEY_BYTES,
        type=Type.ID,
    )


def _write_new_file(path: Path, data: bytes) -> None:
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError as exc:
        raise VaultExists(f"vault 已存在：{path}") from exc
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(path, 0o600)
    except BaseException:
        try:
            os.unlink(path)
        except OSError:
            pass
        raise


def seal(
    path: str | Path,
    plaintext: bytes,
    password: str,
    params: KdfParams = DEFAULT_KDF,
) -> None:
    """Encrypt ``plaintext`` into a new vault file at ``path``."""
    if not password:
        raise ValueError("密码不能为空")
    if not _params_ok(params):
        raise ValueError("KDF 参数超出允许范围")

    salt = os.urandom(_SALT_BYTES)
    nonce = os.urandom(_NONCE_BYTES)
    key = _derive_key(password, salt, params)
    ciphertext = AESGCM(key).encrypt(nonce, plaintext, _AAD)

    document = {
        "format": _FORMAT,
        "version": _VERSION,
        "kdf": {
            "name": "argon2id",
            "salt": _b64encode(salt),
            "memory_kib": params.memory_kib,
            "iterations": params.iterations,
            "parallelism": params.parallelism,
        },
        "cipher": {
            "name": "aes-256-gcm",
            "nonce": _b64encode(nonce),
        },
        "ciphertext": _b64encode(ciphertext),
    }
    payload = json.dumps(document, ensure_ascii=False, separators=(",", ":")).encode("utf-8") + b"\n"
    _write_new_file(Path(path), payload)


def unseal(path: str | Path, password: str) -> bytes:
    """Decrypt a vault file and return the plaintext payload bytes."""
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise VaultCorrupted(f"无法读取 vault：{exc}") from exc

    params, salt, nonce, ciphertext = _parse_document(raw)
    key = _derive_key(password, salt, params)
    try:
        return AESGCM(key).decrypt(nonce, ciphertext, _AAD)
    except InvalidTag as exc:
        # Deliberately the same message for a wrong password and tampering.
        raise WrongPassword("密码错误或 vault 已被篡改") from exc


def _parse_document(raw: bytes) -> tuple[KdfParams, bytes, bytes, bytes]:
    try:
        document = json.loads(raw)
        if not isinstance(document, dict):
            raise VaultCorrupted("vault 文件损坏或格式不受支持")
        if document.get("format") != _FORMAT:
            raise VaultCorrupted("不是 zwallet vault 文件")
        if document.get("version") != _VERSION:
            raise VaultCorrupted("不支持的 vault 版本")

        kdf = document["kdf"]
        cipher = document["cipher"]
        if kdf.get("name") != "argon2id" or cipher.get("name") != "aes-256-gcm":
            raise VaultCorrupted("不支持的 KDF 或加密算法")

        params = KdfParams(
            memory_kib=int(kdf["memory_kib"]),
            iterations=int(kdf["iterations"]),
            parallelism=int(kdf["parallelism"]),
        )
        if not _params_ok(params):
            raise VaultCorrupted("KDF 参数超出允许范围")

        salt = _b64decode(kdf["salt"])
        nonce = _b64decode(cipher["nonce"])
        ciphertext = _b64decode(document["ciphertext"])
        if len(salt) != _SALT_BYTES:
            raise VaultCorrupted("salt 长度错误")
        if len(nonce) != _NONCE_BYTES:
            raise VaultCorrupted("nonce 长度错误")
        if not 0 < len(ciphertext) <= _MAX_CIPHERTEXT:
            raise VaultCorrupted("ciphertext 长度错误")
    except VaultCorrupted:
        raise
    except (AttributeError, KeyError, TypeError, ValueError) as exc:  # JSON errors are ValueErrors
        raise VaultCorrupted("vault 文件损坏或格式不受支持") from exc

    return params, salt, nonce, ciphertext


def read_kdf_params(path: str | Path) -> KdfParams:
    """Read the Argon2id parameters from a vault header (no decryption)."""
    try:
        raw = Path(path).read_bytes()
    except OSError as exc:
        raise VaultCorrupted(f"无法读取 vault：{exc}") from exc
    params, _, _, _ = _parse_document(raw)
    return params


def create_vault(
    path: str | Path,
    mnemonic: str,
    password: str,
    params: KdfParams = DEFAULT_KDF,
) -> None:
    """Create a vault holding a BIP-39 mnemonic."""
    payload = json.dumps(
        {"mnemonic": " ".join(mnemonic.split())},
        ensure_ascii=False,
        separators=(",", ":"),
    ).encode("utf-8")
    seal(path, payload, password, params=params)


def unlock_vault(path: str | Path, password: str) -> str:
    """Decrypt a vault and return its mnemonic."""
    plaintext = bytearray(unseal(path, password))
    try:
        document = json.loads(plaintext)
        mnemonic = document.get("mnemonic") if isinstance(document, dict) else None
        if not isinstance(mnemonic, str):
            raise VaultCorrupted("vault 内容缺少助记词")
        return " ".join(mnemonic.split())
    except VaultCorrupted:
        raise
    except (ValueError, TypeError) as exc:
        raise VaultCorrupted("vault 内容损坏") from exc
    finally:
        wipe(plaintext)


def change_password(
    path: str | Path,
    old_password: str,
    new_password: str,
) -> None:
    """Re-encrypt the same mnemonic under a new password.

    The vault's existing Argon2id parameters are preserved. The new file is
    written next to the old one and atomically swapped in, so a crash or wrong
    old password leaves the original vault untouched.
    """
    if not new_password:
        raise ValueError("新密码不能为空")

    params = read_kdf_params(path)
    mnemonic = unlock_vault(path, old_password)

    directory = Path(path).parent
    fd, tmp_name = tempfile.mkstemp(prefix=".zwallet-rekey-", dir=str(directory))
    os.close(fd)
    os.unlink(tmp_name)
    try:
        create_vault(tmp_name, mnemonic, new_password, params=params)
        os.replace(tmp_name, path)  # atomic within the same directory
        try:
            dir_fd = os.open(directory, os.O_RDONLY)
            try:
                os.fsync(dir_fd)
            finally:
                os.close(dir_fd)
        except OSError:
            pass
    finally:
        try:
            os.unlink(tmp_name)
        except OSError:
            pass
