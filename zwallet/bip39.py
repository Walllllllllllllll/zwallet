"""BIP-39 mnemonics: entropy <-> words, and mnemonic -> 64-byte seed.

English wordlist only (2048 words, shipped in ``wordlist/english.txt``).
Test vectors: https://github.com/trezor/python-mnemonic/blob/master/vectors.json
"""

from __future__ import annotations

import hashlib
import os
import unicodedata
from pathlib import Path

__all__ = [
    "entropy_to_mnemonic",
    "generate_mnemonic",
    "mnemonic_to_seed",
    "validate_mnemonic",
]

_WORDLIST_FILE = Path(__file__).with_name("wordlist") / "english.txt"
_VALID_ENTROPY_BYTES = (16, 20, 24, 28, 32)
_ENTROPY_BITS_BY_WORDS = {12: 128, 15: 160, 18: 192, 21: 224, 24: 256}

_words: list[str] | None = None
_index: dict[str, int] | None = None


def _load() -> tuple[list[str], dict[str, int]]:
    global _words, _index
    if _words is None:
        words = _WORDLIST_FILE.read_text(encoding="utf-8").split()
        if len(words) != 2048 or len(set(words)) != 2048:
            raise RuntimeError(f"corrupt BIP-39 wordlist: {_WORDLIST_FILE}")
        _words = words
        _index = {word: position for position, word in enumerate(words)}
    return _words, _index


def entropy_to_mnemonic(entropy: bytes) -> str:
    """Encode 16/20/24/28/32 bytes of entropy as a 12/15/18/21/24 word phrase."""
    if len(entropy) not in _VALID_ENTROPY_BYTES:
        raise ValueError("entropy must be 16, 20, 24, 28 or 32 bytes")
    words, _ = _load()

    entropy_bits = len(entropy) * 8
    checksum_bits = entropy_bits // 32
    checksum = hashlib.sha256(entropy).digest()[0] >> (8 - checksum_bits)
    combined = (int.from_bytes(entropy, "big") << checksum_bits) | checksum

    count = (entropy_bits + checksum_bits) // 11
    return " ".join(
        words[(combined >> (11 * (count - 1 - i))) & 0x7FF] for i in range(count)
    )


def generate_mnemonic(strength: int = 128) -> str:
    """Generate a fresh mnemonic using the OS CSPRNG (``os.urandom``)."""
    if strength % 32 or not 128 <= strength <= 256:
        raise ValueError("strength must be 128, 160, 192, 224 or 256 bits")
    return entropy_to_mnemonic(os.urandom(strength // 8))


def validate_mnemonic(mnemonic: str) -> bool:
    """Return True if every word is in the wordlist and the checksum matches."""
    _, index = _load()
    parts = unicodedata.normalize("NFKD", mnemonic).split()
    if len(parts) not in _ENTROPY_BITS_BY_WORDS:
        return False

    positions = []
    for part in parts:
        position = index.get(part.lower())
        if position is None:
            return False
        positions.append(position)

    combined = 0
    for position in positions:
        combined = (combined << 11) | position

    entropy_bits = _ENTROPY_BITS_BY_WORDS[len(parts)]
    checksum_bits = entropy_bits // 32
    checksum = combined & ((1 << checksum_bits) - 1)
    entropy = (combined >> checksum_bits).to_bytes(entropy_bits // 8, "big")
    expected = hashlib.sha256(entropy).digest()[0] >> (8 - checksum_bits)
    return checksum == expected


def mnemonic_to_seed(mnemonic: str, passphrase: str = "") -> bytes:
    """Derive the 64-byte BIP-39 seed: PBKDF2-HMAC-SHA512, 2048 iterations."""
    sentence = unicodedata.normalize("NFKD", " ".join(mnemonic.split()))
    salt = "mnemonic" + unicodedata.normalize("NFKD", passphrase)
    return hashlib.pbkdf2_hmac(
        "sha512",
        sentence.encode("utf-8"),
        salt.encode("utf-8"),
        iterations=2048,
        dklen=64,
    )
