"""Optional development cross-check against eth-account (not a runtime dependency).

    python3 -m venv .venv
    .venv/bin/pip install eth-account coincurve
    .venv/bin/python scripts/crosscheck_eth_account.py

Compares, for random mnemonics and several derivation paths:
addresses, 65-byte message signatures, and recovered addresses.
"""

from __future__ import annotations

import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from eth_account import Account
from eth_account.messages import encode_defunct

from zwallet.bip32 import derive_path
from zwallet.bip39 import generate_mnemonic, mnemonic_to_seed, validate_mnemonic
from zwallet.ethereum import (
    checksum_address,
    private_key_to_address,
    recover_address,
    sign_message,
)
from zwallet.keccak import keccak256
from zwallet.tx import Tx1559, sign_transaction

Account.enable_unaudited_hdwallet_features()

PATHS = [
    "m/44'/60'/0'/0/0",
    "m/44'/60'/0'/0/3",
    "m/44'/60'/0'/0/12",
    "m/0'/1/2'/2/1000000000",
    "m/60'",
    "m/44'/60'/0'",
]

failures: list[str] = []


def check(name: str, mine: object, reference: object) -> None:
    if mine == reference:
        print("ok  ", name)
    else:
        failures.append(name)
        print("FAIL", name, "\n  mine =", mine, "\n  ref  =", reference)


def main() -> int:
    import eth_utils

    for data in (b"", b"abc", b"hello web3", bytes(range(64)), bytes(136), bytes(137)):
        check(f"keccak len={len(data)}", keccak256(data), eth_utils.keccak(data))

    for trial in range(8):
        mnemonic = generate_mnemonic(128 if trial % 2 == 0 else 256)
        check(f"mnemonic accepted t{trial}", validate_mnemonic(mnemonic), True)
        seed = mnemonic_to_seed(mnemonic, "")
        for path in PATHS:
            reference = Account.from_mnemonic(mnemonic, account_path=path)
            secret, _ = derive_path(seed, path)
            check(f"address t{trial} {path}", private_key_to_address(secret), reference.address)

            message = f"cross-check {trial} {path}"
            mine = sign_message(secret, message.encode())
            theirs = "0x" + Account.from_key(secret).sign_message(
                encode_defunct(text=message)
            ).signature.hex()
            check(f"signature t{trial} {path}", mine.lower(), theirs.lower())
            check(f"recover t{trial} {path}", recover_address(mine, message.encode()), reference.address)

    # EIP-1559 typed transactions: raw bytes and hashes must match exactly.
    secret = derive_path(mnemonic_to_seed(
        "abandon abandon abandon abandon abandon abandon abandon abandon "
        "abandon abandon abandon about", ""), "m/44'/60'/0'/0/0")[0]
    tx_cases = [
        (1, 0, 1_000_000_000, 2_000_000_000, 21000,
         bytes.fromhex("9858effd232b4033e47d90003d41ec34ecaeda94"), 10**16, b""),
        (11155111, 7, 1_500_000_000, 3_000_000_000, 50000,
         bytes(range(20)), 0, bytes.fromhex("a9059cbb") + bytes(64)),
        (137, 42, 30_000_000_000, 60_000_000_000, 100000,
         bytes(20), 123456789, bytes(range(37))),
    ]
    for i, case in enumerate(tx_cases):
        tx = Tx1559(*case)
        mine = sign_transaction(tx, secret)
        reference = Account.from_key(secret).sign_transaction(
            {
                "type": 2,
                "chainId": tx.chain_id,
                "nonce": tx.nonce,
                "maxPriorityFeePerGas": tx.max_priority_fee_per_gas,
                "maxFeePerGas": tx.max_fee_per_gas,
                "gas": tx.gas,
                "to": checksum_address(tx.to),
                "value": tx.value,
                "data": tx.data,
                "accessList": [],
            }
        )
        reference_raw = getattr(reference, "raw_transaction", None) or reference.rawTransaction
        check(f"tx raw {i}", "0x" + mine.raw.hex(), "0x" + reference_raw.hex())
        check(f"tx hash {i}", mine.hash.hex(), reference.hash.hex().removeprefix("0x"))

    print("\nfailures:", len(failures))
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
