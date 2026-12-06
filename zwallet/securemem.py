"""Best-effort process and memory hygiene.

CPython cannot guarantee that a secret never survives in a copy: ``bytes`` and
``str`` are immutable and the interpreter may duplicate them (exceptions,
logging, JSON decoding). These helpers shrink the window; they do not turn
CPython into a hardened secret store. For high-value keys, use an external
signer or a memory-safe implementation.
"""

from __future__ import annotations

import ctypes
import resource
import sys

__all__ = ["harden_process", "wipe"]

_PR_SET_DUMPABLE = 4


def harden_process() -> None:
    """Disable core dumps and (on Linux) process dumping / non-root ptrace."""
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except (ValueError, OSError):
        pass

    if sys.platform.startswith("linux"):
        try:
            libc = ctypes.CDLL(None, use_errno=True)
            libc.prctl(_PR_SET_DUMPABLE, 0, 0, 0, 0)
        except Exception:
            pass


def wipe(buffer: bytearray) -> None:
    """Overwrite a bytearray in place, without creating a copy of the secret."""
    if not buffer:
        return
    try:
        ctypes.memset((ctypes.c_char * len(buffer)).from_buffer(buffer), 0, len(buffer))
    except (TypeError, ValueError):
        buffer[:] = b"\x00" * len(buffer)
