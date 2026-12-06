"""Exact ETH / gwei parsing and formatting (no floating point)."""

from __future__ import annotations

import re

__all__ = ["format_ether", "format_gwei", "parse_ether", "parse_gwei"]

_WEI_PER_ETH = 10**18
_WEI_PER_GWEI = 10**9


def _parse_amount(text: str, decimals: int, unit: str) -> int:
    text = text.strip()
    pattern = rf"\d+(?:\.\d{{1,{decimals}}})?"
    if not re.fullmatch(pattern, text):
        raise ValueError(f"{unit} 金额格式错误：需要非负十进制数，最多 {decimals} 位小数")
    whole, _, fraction = text.partition(".")
    fraction = fraction.ljust(decimals, "0")
    return int(whole) * 10**decimals + (int(fraction) if fraction else 0)


def parse_ether(text: str) -> int:
    """Parse a decimal ETH string into wei."""
    return _parse_amount(text, 18, "ETH")


def parse_gwei(text: str) -> int:
    """Parse a decimal gwei string into wei (gwei * 1e9)."""
    return _parse_amount(text, 9, "gwei")


def _format_amount(value: int, decimals: int) -> str:
    if value < 0:
        raise ValueError("金额不能为负")
    whole, fraction = divmod(value, 10**decimals)
    if not fraction:
        return str(whole)
    return f"{whole}.{fraction:0{decimals}d}".rstrip("0")


def format_ether(wei: int) -> str:
    """Format wei as a decimal ETH string without trailing zeros."""
    return _format_amount(wei, 18)


def format_gwei(wei: int) -> str:
    """Format wei as a decimal gwei string without trailing zeros."""
    return _format_amount(wei, 9)
