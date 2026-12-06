"""Decode common calldata into human-readable intent, with risk flags.

This is a safety aid, not a proof: unknown or malicious contracts can encode
anything. ``requires_ack`` marks operations that hand over broad control
(unlimited approvals / blanket NFT approval) and should never be signed
without an explicit opt-in.
"""

from __future__ import annotations

from dataclasses import dataclass, field

from .ethereum import checksum_address

__all__ = ["CallPreview", "decode_call"]

_SELECTORS = {
    "a9059cbb": "transfer(address,uint256)",
    "095ea7b3": "approve(address,uint256)",
    "23b872dd": "transferFrom(address,address,uint256)",
    "a22cb465": "setApprovalForAll(address,bool)",
    "42842e0e": "safeTransferFrom(address,address,uint256)",
    "d505accf": "permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
}

_UNLIMITED = 2**256 - 1
_NEAR_UNLIMITED = 2**200  # economically infinite for any real token


@dataclass
class CallPreview:
    selector: str | None
    summary: str
    warnings: list[str] = field(default_factory=list)
    requires_ack: bool = False


def _word(data: bytes, index: int) -> bytes | None:
    start = 4 + 32 * index
    word = data[start : start + 32]
    return word if len(word) == 32 else None


def _address(word: bytes) -> str:
    return checksum_address(word[12:])


def _uint(word: bytes) -> int:
    return int.from_bytes(word, "big")


def _truncated(selector: str) -> CallPreview:
    return CallPreview(
        selector=selector,
        summary=f"selector 0x{selector}（calldata 不完整，无法解码）",
        warnings=["calldata 长度不足，无法完整解码参数"],
    )


def decode_call(data: bytes) -> CallPreview:
    """Describe ``data`` and flag dangerous patterns."""
    if not data:
        return CallPreview(selector=None, summary="无 calldata（纯转账）")
    if len(data) < 4:
        return CallPreview(
            selector=None,
            summary="calldata 少于 4 字节",
            warnings=["calldata 不足一个 selector，无法识别"],
        )

    selector = data[:4].hex()
    word0 = _word(data, 0)
    word1 = _word(data, 1)

    if selector == "a9059cbb":
        if word0 is None or word1 is None:
            return _truncated(selector)
        return CallPreview(
            selector=selector,
            summary=f"ERC-20 transfer(to={_address(word0)}, amount={_uint(word1)})",
        )

    if selector == "095ea7b3":
        if word0 is None or word1 is None:
            return _truncated(selector)
        amount = _uint(word1)
        warnings: list[str] = []
        requires_ack = False
        if amount >= _NEAR_UNLIMITED:
            if amount == _UNLIMITED:
                warnings.append(
                    "无限授权：approve(2^256-1)，对方可以转走该代币的全部余额"
                )
            else:
                warnings.append(
                    "超大额度授权（接近 2^256，实际等同无限），"
                    "对方可以转走几乎全部余额"
                )
            requires_ack = True
        return CallPreview(
            selector=selector,
            summary=f"ERC-20 approve(spender={_address(word0)}, amount={amount})",
            warnings=warnings,
            requires_ack=requires_ack,
        )

    if selector == "a22cb465":
        if word0 is None or word1 is None:
            return _truncated(selector)
        approved = _uint(word1) != 0
        warnings = []
        if approved:
            warnings.append("全量 NFT 授权：该地址可转移你持有的该集合全部 NFT")
        return CallPreview(
            selector=selector,
            summary=f"setApprovalForAll(operator={_address(word0)}, approved={approved})",
            warnings=warnings,
            requires_ack=approved,
        )

    if selector == "23b872dd":
        if word0 is None or word1 is None or _word(data, 2) is None:
            return _truncated(selector)
        return CallPreview(
            selector=selector,
            summary=(
                f"ERC-20 transferFrom(from={_address(word0)}, "
                f"to={_address(word1)}, amount={_uint(_word(data, 2))})"
            ),
        )

    if selector == "42842e0e":
        if word0 is None or word1 is None or _word(data, 2) is None:
            return _truncated(selector)
        return CallPreview(
            selector=selector,
            summary=(
                f"ERC-721 safeTransferFrom(from={_address(word0)}, "
                f"to={_address(word1)}, tokenId={_uint(_word(data, 2))})"
            ),
        )

    if selector == "d505accf":
        return CallPreview(
            selector=selector,
            summary="EIP-2612 permit（链下授权）",
            warnings=["permit 会授予 spender 代币额度，请核对 spender、value 与 deadline"],
        )

    return CallPreview(
        selector=selector,
        summary=f"未知函数 selector 0x{selector}",
        warnings=["无法解码的 calldata：签名前请自行确认目标合约与参数"],
    )
