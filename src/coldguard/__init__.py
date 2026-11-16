"""Coldguard — local-first password vault, milestone 1 crypto core."""

from __future__ import annotations


class VaultError(Exception):
    """Generic vault failure used for all user-facing decryption errors.

    This deliberately does not distinguish a wrong master passphrase from
    a corrupted vault file, preventing oracles.
    """


class VaultLockedError(Exception):
    """Raised when an operation is attempted on a locked vault."""


__all__ = ["VaultError", "VaultLockedError"]
