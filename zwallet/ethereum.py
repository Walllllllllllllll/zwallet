"""Ethereum addresses and EIP-191 ``personal_sign`` message signing."""

from __future__ import annotations

from coincurve import PrivateKey, PublicKey
from coincurve.ecdsa import deserialize_recoverable, recover

from .keccak import keccak256

__all__ = [
    "checksum_address",
    "eip191_digest",
    "normalize_address",
    "private_key_to_address",
    "public_key_bytes",
    "recover_address",
    "sign_message",
    "verify_message",
]

_EIP191_PREFIX = b"\x19Ethereum Signed Message:\n"


def public_key_bytes(secret: bytes) -> bytes:
    """Uncompressed public key without the 0x04 prefix: 64 bytes (x || y)."""
    return PrivateKey(secret).public_key.format(compressed=False)[1:]


def checksum_address(address: bytes) -> str:
    """Format a 20-byte address with the EIP-55 mixed-case checksum."""
    if len(address) != 20:
        raise ValueError("address must be 20 bytes")
    hex_address = address.hex()
    digest = keccak256(hex_address.encode("ascii")).hex()
    return "0x" + "".join(
        char.upper() if int(digest[i], 16) >= 8 else char
        for i, char in enumerate(hex_address)
    )


def private_key_to_address(secret: bytes) -> str:
    """EIP-55 address for a 32-byte private key: last 20 bytes of keccak(pubkey)."""
    return checksum_address(keccak256(public_key_bytes(secret))[-20:])


def normalize_address(text: str) -> str:
    """Validate an address and return its EIP-55 form.

    All-lowercase and all-uppercase inputs are accepted; mixed-case input must
    match the EIP-55 checksum, which catches most transcription errors.
    """
    cleaned = text.strip()
    if cleaned.startswith(("0x", "0X")):
        cleaned = cleaned[2:]
    if len(cleaned) != 40:
        raise ValueError("地址必须是 20 字节（40 个十六进制字符）")
    try:
        raw = bytes.fromhex(cleaned)
    except ValueError as exc:
        raise ValueError("地址包含非十六进制字符") from exc

    checksummed = checksum_address(raw)
    if (
        cleaned != cleaned.lower()
        and cleaned != cleaned.upper()
        and cleaned != checksummed[2:]
    ):
        raise ValueError("地址 EIP-55 校验和不匹配（可能是抄写错误）")
    return checksummed


def eip191_digest(message: bytes) -> bytes:
    """Hash a message the way ``personal_sign`` does (EIP-191 version 0x45)."""
    return keccak256(_EIP191_PREFIX + str(len(message)).encode("ascii") + message)


def sign_message(secret: bytes, message: bytes) -> str:
    """Sign ``message`` and return 65-byte ``0x`` hex: r || s || v (v = 27/28)."""
    signature = PrivateKey(secret).sign_recoverable(eip191_digest(message), hasher=None)
    recovery_id = signature[64]
    if recovery_id not in (0, 1):
        raise ValueError(f"unexpected recovery id: {recovery_id}")
    return "0x" + signature[:64].hex() + f"{27 + recovery_id:02x}"


def _signature_parts(signature: str | bytes) -> tuple[bytes, int]:
    if isinstance(signature, str):
        text = signature[2:] if signature.startswith(("0x", "0X")) else signature
        try:
            raw = bytes.fromhex(text)
        except ValueError as exc:
            raise ValueError("signature is not valid hex") from exc
    else:
        raw = signature

    if len(raw) != 65:
        raise ValueError("signature must be 65 bytes (r || s || v)")
    v = raw[64]
    recovery_id = v - 27 if v >= 27 else v
    if recovery_id not in (0, 1):
        raise ValueError(f"unsupported v value: {v}")
    return raw[:64], recovery_id


def recover_address(signature: str | bytes, message: bytes) -> str:
    """Recover the signer's EIP-55 address from a message signature."""
    compact, recovery_id = _signature_parts(signature)
    recoverable = compact + bytes([recovery_id])
    public = PublicKey(
        recover(eip191_digest(message), deserialize_recoverable(recoverable), hasher=None)
    )
    return checksum_address(keccak256(public.format(compressed=False)[1:])[-20:])


def verify_message(address: str, signature: str | bytes, message: bytes) -> bool:
    """True if ``signature`` over ``message`` recovers to ``address``."""
    normalized = address.strip().lower().removeprefix("0x")
    if len(normalized) != 40:
        return False
    try:
        recovered = recover_address(signature, message)
    except ValueError:
        return False
    return recovered.lower().removeprefix("0x") == normalized
