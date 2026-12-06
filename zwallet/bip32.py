"""BIP-32 hierarchical deterministic key derivation (secp256k1, private side).

Only what an EVM wallet needs: seed -> master key -> child keys along a path
such as ``m/44'/60'/0'/0/0``.  Extended keys (xprv/xpub, base58check) are not
implemented; nothing here needs them.
"""

from __future__ import annotations

import hashlib
import hmac

from coincurve import PrivateKey

__all__ = ["HARDENED", "derive_child", "derive_path", "master_from_seed", "parse_path"]

HARDENED = 1 << 31
# Order of the secp256k1 group; valid private keys live in [1, n).
_CURVE_ORDER = 0xFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFFEBAAEDCE6AF48A03BBFD25E8CD0364141


def master_from_seed(seed: bytes) -> tuple[bytes, bytes]:
    """Return ``(private key, chain code)`` for the master node."""
    digest = hmac.new(b"Bitcoin seed", seed, hashlib.sha512).digest()
    return digest[:32], digest[32:]


def _compressed_public(secret: bytes) -> bytes:
    return PrivateKey(secret).public_key.format(compressed=True)


def derive_child(secret: bytes, chain_code: bytes, index: int) -> tuple[bytes, bytes]:
    """Derive one child node (BIP-32 CKDpriv)."""
    if not 0 <= index < 1 << 32:
        raise ValueError("child index out of range")

    if index >= HARDENED:
        # Hardened: HMAC input is 0x00 || parent private key || index.
        data = b"\x00" + secret + index.to_bytes(4, "big")
    else:
        # Normal: HMAC input is parent compressed public key || index.
        data = _compressed_public(secret) + index.to_bytes(4, "big")

    digest = hmac.new(chain_code, data, hashlib.sha512).digest()
    tweak, next_chain = digest[:32], digest[32:]

    if int.from_bytes(tweak, "big") >= _CURVE_ORDER:
        raise ValueError("invalid child: tweak >= curve order")
    try:
        child = PrivateKey(secret).add(tweak)
    except ValueError as exc:  # libsecp256k1 raises when k + tweak == 0 (mod n)
        raise ValueError("invalid child: zero private key") from exc
    return child.secret, next_chain


def parse_path(path: str) -> list[int]:
    """Parse ``m/44'/60'/0'/0/0`` into child indexes ('h' and 'H' also accepted)."""
    path = path.strip()
    parts = path.split("/")
    if not path or parts[0] not in ("m", "M"):
        raise ValueError('derivation path must start with "m"')

    indexes: list[int] = []
    for part in parts[1:]:
        hardened = part.endswith(("'", "h", "H"))
        number = part[:-1] if hardened else part
        if not number.isdigit():
            raise ValueError(f"invalid path component: {part!r}")
        value = int(number)
        if value >= HARDENED:
            raise ValueError(f"path component out of range: {part!r}")
        indexes.append(value | HARDENED if hardened else value)
    return indexes


def derive_path(seed: bytes, path: str) -> tuple[bytes, bytes]:
    """Walk ``path`` from the master node and return ``(private key, chain code)``."""
    secret, chain_code = master_from_seed(seed)
    for index in parse_path(path):
        secret, chain_code = derive_child(secret, chain_code, index)
    return secret, chain_code
