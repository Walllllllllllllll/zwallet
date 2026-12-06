"""Minimal RLP (Recursive Length Prefix) encoding, as used by Ethereum.

Only encoding is implemented: transactions are built locally and then handed
to the network, so a decoder would add attack surface without being needed.
"""

from __future__ import annotations

from typing import Any

__all__ = ["encode"]


def _length_prefix(length: int, offset: int) -> bytes:
    if length <= 55:
        return bytes([offset + length])
    length_bytes = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([offset + 55 + len(length_bytes)]) + length_bytes


def encode(item: Any) -> bytes:
    """RLP-encode bytes, non-negative ints, or (nested) lists/tuples."""
    if isinstance(item, int):
        if item < 0:
            raise ValueError("RLP 不能编码负数")
        # 0 encodes as the empty byte string; ints have no leading zeros.
        raw = item.to_bytes((item.bit_length() + 7) // 8, "big") if item else b""
        return _encode_bytes(raw)
    if isinstance(item, (bytes, bytearray)):
        return _encode_bytes(bytes(item))
    if isinstance(item, (list, tuple)):
        payload = b"".join(encode(element) for element in item)
        return _length_prefix(len(payload), 0xC0) + payload
    raise TypeError(f"不支持的 RLP 类型：{type(item).__name__}")


def _encode_bytes(raw: bytes) -> bytes:
    if len(raw) == 1 and raw[0] < 0x80:
        return raw  # single byte below 0x80 is its own encoding
    return _length_prefix(len(raw), 0x80) + raw
