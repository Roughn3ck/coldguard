"""Process hardening helpers shared by the CLI and the UI."""

from __future__ import annotations

import ctypes
import os
import resource

# Linux prctl constants.
PR_SET_DUMPABLE = 4
PR_GET_DUMPABLE = 3

# Hardening marker so `coldguard doctor` can verify the entry path ran.
HARDENING_ENV_VAR = "COLDGUARD_HARDENING_APPLIED"


def state() -> dict[str, object]:
    """Return the current hardening state without mutating the process.

    Keys:
      * ``dumpable``: current prctl dumpable flag (int/None).
      * ``rlimit_core``: current RLIMIT_CORE tuple (soft, hard) or (None, None).
      * ``hardened_env``: value of the hardening marker env var, or None.
    """
    dumpable: int | None = None
    try:
        libc = ctypes.CDLL(None)
        dumpable = libc.prctl(PR_GET_DUMPABLE, 0, 0, 0, 0)
    except Exception:
        pass

    rlimit: tuple[int | None, int | None] = (None, None)
    try:
        raw = resource.getrlimit(resource.RLIMIT_CORE)
        rlimit = (raw[0], raw[1])
    except Exception:
        pass

    return {
        "dumpable": dumpable,
        "rlimit_core": rlimit,
        "hardened_env": os.environ.get(HARDENING_ENV_VAR),
    }


def apply() -> dict[str, object]:
    """Disable core dumps, mark the process non-dumpable, and record it.

    Returns the *effective* hardening state after the calls, in the same
    shape as :func:`state`.  Failures are best-effort and are reflected in the
    returned state rather than raised.
    """
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except Exception:
        pass

    try:
        libc = ctypes.CDLL(None)
        libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
    except Exception:
        pass

    os.environ[HARDENING_ENV_VAR] = "1"

    return state()
