"""EIP-1559 (type 0x02) transaction signing.

Signed payload::

    chain_id, nonce, max_priority_fee_per_gas, max_fee_per_gas,
    gas_limit, to, value, data, access_list

``chain_id`` is part of the signed body, so replay across chains is prevented
by construction (no legacy EIP-155 v encoding is needed for typed
transactions; ``y_parity`` is 0 or 1).
"""

from __future__ import annotations

from dataclasses import dataclass

from coincurve import PrivateKey

from . import rlp
from .keccak import keccak256

__all__ = [
    "TX_TYPE",
    "SignedTransaction",
    "Tx1559",
    "intrinsic_gas",
    "sign_transaction",
    "transaction_hash",
]

TX_TYPE = 2


def intrinsic_gas(data: bytes) -> int:
    """Minimum gas a transaction with ``data`` must pay (EIP-2028 constants).

    21000 base + 4 per zero byte + 16 per non-zero byte. Access lists are not
    supported, so their cost is not included. This is only the pre-state-gas
    floor: under Glamsterdam (2026), EIP-8037 adds state gas when a transfer
    first touches/creates an account, and EIP-7708 emits a Transfer log for
    value transfers. Always prefer a higher ``eth_estimateGas`` result; an RPC
    that estimates below this floor is wrong, but the floor alone can be too
    low for a first-touch value transfer.
    """
    gas = 21000
    for byte in data:
        gas += 4 if byte == 0 else 16
    return gas


@dataclass(frozen=True)
class Tx1559:
    chain_id: int
    nonce: int
    max_priority_fee_per_gas: int
    max_fee_per_gas: int
    gas: int
    to: bytes
    value: int = 0
    data: bytes = b""
    access_list: tuple = ()

    def __post_init__(self) -> None:
        for name in (
            "chain_id",
            "nonce",
            "max_priority_fee_per_gas",
            "max_fee_per_gas",
            "gas",
            "value",
        ):
            value = getattr(self, name)
            if not isinstance(value, int) or value < 0:
                raise ValueError(f"{name} 必须是非负整数")
        if self.gas == 0:
            raise ValueError("gas 必须大于 0")
        if self.max_fee_per_gas < self.max_priority_fee_per_gas:
            raise ValueError("max_fee_per_gas 不能小于 max_priority_fee_per_gas")
        if len(self.to) != 20:
            raise ValueError("to 必须是 20 字节地址")
        if not isinstance(self.data, (bytes, bytearray)):
            raise ValueError("data 必须是 bytes")

    def unsigned_fields(self) -> list:
        return [
            self.chain_id,
            self.nonce,
            self.max_priority_fee_per_gas,
            self.max_fee_per_gas,
            self.gas,
            self.to,
            self.value,
            self.data,
            list(self.access_list),
        ]

    def signing_hash(self) -> bytes:
        """keccak256(0x02 || rlp(unsigned fields))."""
        return keccak256(bytes([TX_TYPE]) + rlp.encode(self.unsigned_fields()))


@dataclass(frozen=True)
class SignedTransaction:
    raw: bytes
    hash: bytes


def sign_transaction(tx: Tx1559, secret: bytes) -> SignedTransaction:
    """Sign ``tx`` and return the raw typed transaction and its hash."""
    digest = tx.signing_hash()
    signature = PrivateKey(secret).sign_recoverable(digest, hasher=None)
    y_parity = signature[64]
    r = int.from_bytes(signature[:32], "big")
    s = int.from_bytes(signature[32:64], "big")

    raw = bytes([TX_TYPE]) + rlp.encode(tx.unsigned_fields() + [y_parity, r, s])
    return SignedTransaction(raw=raw, hash=keccak256(raw))


def transaction_hash(raw: bytes) -> bytes:
    """Hash of an already-encoded transaction."""
    return keccak256(raw)
