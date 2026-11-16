"""Argon2id key derivation for Coldguard.

Default parameters are tuned for an interactive unlock (~1 s on slow
sanctioned devices) and are stored in the vault header so they can be
raised later without breaking older files.
"""

from __future__ import annotations

from typing import Final

import argon2.low_level

KEK_LEN: Final = 32

# Default Argon2id parameters.  Memory is expressed in KiB in the vault
# header to keep the on-disk integer small.
DEFAULT_M_KIB: Final = 64 * 1024  # 64 MiB
DEFAULT_T: Final = 3
DEFAULT_P: Final = 4


def derive_kek(
    passphrase: bytes,
    salt: bytes,
    m_kib: int,
    t: int,
    p: int,
) -> bytearray:
    """Derive the 256-bit KEK from ``passphrase`` using Argon2id.

    ``m_kib`` is the memory cost in KiB.  The result is returned as a
    mutable ``bytearray`` so it can be zeroized after use.
    """
    if m_kib < 1 or t < 1 or p < 1:
        raise ValueError("invalid Argon2id parameters")
    if len(salt) < 8:
        raise ValueError("salt too short")

    # argon2-cffi low-level API: time_cost=t, memory_cost=m_kib, parallelism=p.
    raw = argon2.low_level.hash_secret_raw(
        secret=passphrase,
        salt=salt,
        time_cost=t,
        memory_cost=m_kib,
        parallelism=p,
        hash_len=KEK_LEN,
        type=argon2.low_level.Type.ID,
    )
    return bytearray(raw)
