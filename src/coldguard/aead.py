"""Authenticated encryption layer for Coldguard.

Supports AES-256-GCM via ``cryptography`` and (when available)
XChaCha20-Poly1305 via PyNaCl.  The vault format stores a ``cipher_id``
so the same code path can decrypt either.

Ciphertext layout depends on whether the caller supplies a nonce:

- When no nonce is provided the returned blob is ``nonce || ciphertext || tag``.
  This is used for the wrapped DEK, which carries its own nonce.
- When a nonce is provided the returned blob is ``ciphertext || tag`` only.
  This is used for the vault body, whose nonce lives in the header.

All failures raise the generic :class:`~coldguard.VaultError`.
"""

from __future__ import annotations

import os
from typing import Final

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives.ciphers.aead import AESGCM

from . import VaultError, format

AES_GCM_NONCE_LEN: Final = format.AES_GCM_NONCE_LEN
AES_GCM_TAG_LEN: Final = format.AES_GCM_TAG_LEN
XCHACHA_NONCE_LEN: Final = format.XCHACHA_NONCE_LEN
XCHACHA_TAG_LEN: Final = format.XCHACHA_TAG_LEN


class _AEADError(VaultError):
    """Internal wrapper raised by the AEAD layer; always mapped to VaultError."""


def _select_aead(cipher_id: int):
    if cipher_id == format.CIPHER_AES_256_GCM:
        return _AESGCMBackend()
    if cipher_id == format.CIPHER_XCHACHA20_POLY1305:
        try:
            return _XChaChaBackend()
        except ImportError as exc:
            raise _AEADError("XChaCha20-Poly1305 backend unavailable") from exc
    raise _AEADError(f"unsupported cipher_id: {cipher_id}")


class _AESGCMBackend:
    nonce_len = AES_GCM_NONCE_LEN
    tag_len = AES_GCM_TAG_LEN

    def encrypt(
        self,
        key: bytes,
        plaintext: bytes,
        associated_data: bytes | None,
        nonce: bytes | None,
    ) -> bytes:
        include_nonce = nonce is None
        if include_nonce:
            nonce = os.urandom(self.nonce_len)
        if len(nonce) != self.nonce_len:
            raise _AEADError("invalid nonce length")
        aesgcm = AESGCM(key)
        ciphertext_with_tag = aesgcm.encrypt(nonce, plaintext, associated_data)
        # AESGCM appends the 16-byte tag to the ciphertext.
        if include_nonce:
            return nonce + ciphertext_with_tag
        return ciphertext_with_tag

    def decrypt(
        self,
        key: bytes,
        nonce: bytes,
        ciphertext_with_tag: bytes,
        associated_data: bytes | None,
    ) -> bytes:
        aesgcm = AESGCM(key)
        try:
            return aesgcm.decrypt(nonce, ciphertext_with_tag, associated_data)
        except InvalidTag as exc:
            raise _AEADError("wrong master password or corrupted vault") from exc


class _XChaChaBackend:
    nonce_len = XCHACHA_NONCE_LEN
    tag_len = XCHACHA_TAG_LEN

    def __init__(self) -> None:
        # Local import so PyNaCl is optional at module-load time.
        from nacl.secret import SecretBox

        self._SecretBox = SecretBox

    def encrypt(
        self,
        key: bytes,
        plaintext: bytes,
        associated_data: bytes | None,
        nonce: bytes | None,
    ) -> bytes:
        if associated_data is not None:
            raise _AEADError("PyNaCl SecretBox does not support associated data")
        include_nonce = nonce is None
        if include_nonce:
            nonce = os.urandom(self.nonce_len)
        if len(nonce) != self.nonce_len:
            raise _AEADError("invalid nonce length")
        box = self._SecretBox(key)
        ciphertext_with_tag = box.encrypt(plaintext, nonce)
        # SecretBox returns nonce || ciphertext || tag; strip the leading nonce.
        if include_nonce:
            return nonce + ciphertext_with_tag[self.nonce_len :]
        return ciphertext_with_tag[self.nonce_len :]

    def decrypt(
        self,
        key: bytes,
        nonce: bytes,
        ciphertext_with_tag: bytes,
        associated_data: bytes | None,
    ) -> bytes:
        if associated_data is not None:
            raise _AEADError("PyNaCl SecretBox does not support associated data")
        box = self._SecretBox(key)
        try:
            return box.decrypt(nonce + ciphertext_with_tag)
        except Exception as exc:
            raise _AEADError("wrong master password or corrupted vault") from exc


def _split_ciphertext(ciphertext: bytes, cipher_id: int) -> tuple[bytes, bytes]:
    backend = _select_aead(cipher_id)
    if len(ciphertext) < backend.nonce_len + backend.tag_len:
        raise _AEADError("ciphertext too short")
    nonce = ciphertext[: backend.nonce_len]
    ct_with_tag = ciphertext[backend.nonce_len :]
    return nonce, ct_with_tag


def aead_encrypt(
    key: bytearray,
    plaintext: bytes,
    associated_data: bytes | None,
    cipher_id: int,
    nonce: bytes | None = None,
) -> bytes:
    """Encrypt ``plaintext`` with ``key``.

    If ``nonce`` is supplied, returns ``ciphertext || tag``.  Otherwise returns
    ``nonce || ciphertext || tag``.

    ``associated_data`` is authenticated but not encrypted.  ``key`` is
    passed as a mutable bytearray so callers can zeroize it after use.
    """
    backend = _select_aead(cipher_id)
    try:
        return backend.encrypt(bytes(key), plaintext, associated_data, nonce)
    except _AEADError:
        raise
    except Exception as exc:
        raise _AEADError("encryption failed") from exc


def aead_decrypt(
    key: bytearray,
    ciphertext: bytes,
    associated_data: bytes | None,
    cipher_id: int,
    nonce: bytes | None = None,
) -> bytes:
    """Decrypt ``ciphertext`` with ``key``.

    If ``nonce`` is supplied it is used directly and ``ciphertext`` is
    expected to be ``ciphertext || tag``.  Otherwise ``ciphertext`` is
    expected to be ``nonce || ciphertext || tag`` and is split internally.

    ``associated_data`` must match what was supplied at encryption time.
    Any failure raises :class:`~coldguard.VaultError` with the generic
    message.
    """
    backend = _select_aead(cipher_id)
    if nonce is None:
        nonce, ct_with_tag = _split_ciphertext(ciphertext, cipher_id)
    else:
        if len(nonce) != backend.nonce_len:
            raise _AEADError("invalid nonce length")
        ct_with_tag = ciphertext
    try:
        return backend.decrypt(bytes(key), nonce, ct_with_tag, associated_data)
    except _AEADError:
        raise
    except Exception as exc:
        raise _AEADError("wrong master password or corrupted vault") from exc
