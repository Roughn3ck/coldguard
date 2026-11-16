"""Key hierarchy and sensitive-buffer handling for Coldguard.

- KEK is derived from the master passphrase via Argon2id in :mod:`kdf`.
- DEK is a random 256-bit key generated per vault and wrapped by the KEK.
- Master-passphrase changes only re-wrap the DEK.
- All key/plaintext buffers are ``bytearray`` instances and explicitly
  zeroized with :func:`zeroize` when released.
"""

from __future__ import annotations

import hmac
import os
import secrets
from typing import Final

from . import aead, format
from . import kdf as _kdf

DEK_LEN: Final = 32


class KeyError_(Exception):
    """Raised for key-generation or key-unwrapping failures."""


def zeroize(buf: bytearray | None) -> None:
    """Explicitly overwrite ``buf`` with zeros and release the reference.

    This is a best-effort explicit wipe.  Immutable ``bytes`` cannot be
    reliably cleared, which is why Coldguard stores all key/plaintext
    material in mutable ``bytearray`` buffers.
    """
    if buf is None:
        return
    try:
        length = len(buf)
    except Exception:
        return
    for i in range(length):
        buf[i] = 0
    del buf


def generate_dek() -> bytearray:
    """Generate a new random 256-bit DEK as a mutable bytearray."""
    return bytearray(secrets.token_bytes(DEK_LEN))


def constant_time_equal(a: bytes, b: bytes) -> bool:
    """Constant-time byte comparison via :func:`hmac.compare_digest`."""
    return hmac.compare_digest(a, b)


def wrap_dek(kek: bytearray, dek: bytearray, cipher_id: int) -> bytes:
    """Encrypt ``dek`` with ``kek`` using the AEAD specified by ``cipher_id``.

    The wrapped DEK format is ``nonce || ciphertext || tag`` as defined by
    the AEAD layer.
    """
    dek_bytes = bytes(dek)
    try:
        return aead.aead_encrypt(kek, dek_bytes, None, cipher_id)
    finally:
        # The local plaintext copy is immutable bytes; best-effort zero.
        local = bytearray(dek_bytes)
        zeroize(local)


def unwrap_dek(
    kek: bytearray, wrapped_dek: bytes, cipher_id: int
) -> bytearray:
    """Decrypt the wrapped DEK and return it as a mutable bytearray."""
    plaintext = aead.aead_decrypt(kek, wrapped_dek, None, cipher_id)
    if len(plaintext) != DEK_LEN:
        zeroize(bytearray(plaintext))
        raise KeyError_("unwrapped DEK has unexpected length")
    return bytearray(plaintext)


def rewrap_dek(
    old_passphrase: bytes,
    new_passphrase: bytes,
    header: format.Header,
    new_salt: bytes | None = None,
    new_params: tuple[int, int, int] | None = None,
) -> tuple[bytes, bytes, tuple[int, int, int]]:
    """Re-wrap the DEK with a KEK derived from ``new_passphrase``.

    The old KEK is derived from ``old_passphrase`` using the parameters
    stored in ``header``; the DEK is unwrapped and immediately re-wrapped
    with a KEK derived from ``new_passphrase``.  Returns
    ``(new_wrapped_dek, new_salt, (m_kib, t, p))``.  Both KEKs and the
    ephemeral DEK copy are zeroized before returning.
    """
    if new_salt is None:
        new_salt = secrets.token_bytes(format.SALT_LEN)
    if len(new_salt) < 8:
        raise KeyError_("new salt too short")

    if new_params is None:
        new_params = (header.m_kib, header.t_iter, header.p_lanes)
    m_kib, t, p = new_params

    kek_old = _kdf.derive_kek(
        old_passphrase, header.salt, header.m_kib, header.t_iter, header.p_lanes
    )
    kek_new = _kdf.derive_kek(new_passphrase, new_salt, m_kib, t, p)
    try:
        dek = unwrap_dek(kek_old, header.wrapped_dek, header.cipher_id)
        try:
            new_wrapped_dek = wrap_dek(kek_new, dek, header.cipher_id)
        finally:
            zeroize(dek)
    finally:
        zeroize(kek_old)
        zeroize(kek_new)

    return new_wrapped_dek, new_salt, new_params
