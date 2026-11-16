"""Coldguard vault file format v1.

Binary header layout (all multi-byte integers little-endian):

    magic          4 bytes   b"CGRD"
    format_version 2 bytes   uint16 == 1
    kdf_id         2 bytes   uint16 == 1 (Argon2id)
    salt          16 bytes
    m_kib          4 bytes   uint32 (memory cost in KiB)
    t_iter         4 bytes   uint32 (time iterations)
    p_lanes        4 bytes   uint32 (parallelism lanes)
    cipher_id      2 bytes   uint16 == 1 (AES-256-GCM) or == 2 (XChaCha20-Poly1305)
    wrapped_dek   variable   nonce || AEAD ciphertext+tag of the 32-byte DEK
    body_nonce    variable   12 bytes for AES-256-GCM, 24 bytes for XChaCha20-Poly1305
    body          variable   AEAD ciphertext+tag of the JSON payload

The header (excluding ``wrapped_dek`` and ``body_nonce``) is used as
associated data when encrypting/decrypting the body, so tampering with any
header field is detected as an AEAD failure.
"""

from __future__ import annotations

import struct
from dataclasses import dataclass
from typing import Final

MAGIC: Final = b"CGRD"
FORMAT_VERSION: Final = 1
KDF_ARGON2ID: Final = 1
CIPHER_AES_256_GCM: Final = 1
CIPHER_XCHACHA20_POLY1305: Final = 2
SALT_LEN: Final = 16
DEK_LEN: Final = 32

# AES-256-GCM: 12-byte nonce, 16-byte tag.
AES_GCM_NONCE_LEN: Final = 12
AES_GCM_TAG_LEN: Final = 16
# When wrapping the 32-byte DEK with AES-256-GCM the output is nonce + ct+tag.
AES_GCM_WRAPPED_DEK_LEN: Final = AES_GCM_NONCE_LEN + DEK_LEN + AES_GCM_TAG_LEN

# XChaCha20-Poly1305: 24-byte nonce, 16-byte tag.
XCHACHA_NONCE_LEN: Final = 24
XCHACHA_TAG_LEN: Final = 16
XCHACHA_WRAPPED_DEK_LEN: Final = XCHACHA_NONCE_LEN + DEK_LEN + XCHACHA_TAG_LEN


class FormatError(Exception):
    """Raised when a vault header is malformed or unsupported."""


@dataclass(frozen=True)
class Header:
    """Parsed, validated vault header (no key material)."""

    format_version: int
    kdf_id: int
    salt: bytes
    m_kib: int
    t_iter: int
    p_lanes: int
    cipher_id: int
    wrapped_dek: bytes
    body_nonce: bytes

    @property
    def aead_nonce_len(self) -> int:
        if self.cipher_id == CIPHER_AES_256_GCM:
            return AES_GCM_NONCE_LEN
        if self.cipher_id == CIPHER_XCHACHA20_POLY1305:
            return XCHACHA_NONCE_LEN
        raise FormatError(f"unsupported cipher_id: {self.cipher_id}")

    @property
    def aead_tag_len(self) -> int:
        if self.cipher_id == CIPHER_AES_256_GCM:
            return AES_GCM_TAG_LEN
        if self.cipher_id == CIPHER_XCHACHA20_POLY1305:
            return XCHACHA_TAG_LEN
        raise FormatError(f"unsupported cipher_id: {self.cipher_id}")


def _unpack(fmt: str, data: bytes, offset: int) -> tuple[int, int]:
    """Unpack a little-endian struct at ``offset``; return (value, new_offset)."""
    size = struct.calcsize(fmt)
    if offset + size > len(data):
        raise FormatError("truncated vault header")
    (value,) = struct.unpack_from(fmt, data, offset)
    return value, offset + size


def parse_header(data: bytes) -> tuple[Header, int]:
    """Parse and validate the vault header.

    Returns the validated ``Header`` and the byte offset where the body
    ciphertext begins.  No KDF work is performed by this function.
    """
    if len(data) < 4:
        raise FormatError("vault file too small to contain magic")
    if not data.startswith(MAGIC):
        raise FormatError("invalid vault magic")

    offset = len(MAGIC)
    try:
        format_version, offset = _unpack("<H", data, offset)
        kdf_id, offset = _unpack("<H", data, offset)
        salt = data[offset : offset + SALT_LEN]
        if len(salt) != SALT_LEN:
            raise FormatError("truncated salt")
        offset += SALT_LEN
        m_kib, offset = _unpack("<I", data, offset)
        t_iter, offset = _unpack("<I", data, offset)
        p_lanes, offset = _unpack("<I", data, offset)
        cipher_id, offset = _unpack("<H", data, offset)
    except struct.error as exc:
        raise FormatError("truncated vault header") from exc

    if format_version != FORMAT_VERSION:
        raise FormatError(f"unsupported format version: {format_version}")
    if kdf_id != KDF_ARGON2ID:
        raise FormatError(f"unsupported KDF: {kdf_id}")
    if cipher_id == CIPHER_AES_256_GCM:
        wrapped_len = AES_GCM_WRAPPED_DEK_LEN
        body_nonce_len = AES_GCM_NONCE_LEN
    elif cipher_id == CIPHER_XCHACHA20_POLY1305:
        wrapped_len = XCHACHA_WRAPPED_DEK_LEN
        body_nonce_len = XCHACHA_NONCE_LEN
    else:
        raise FormatError(f"unsupported cipher: {cipher_id}")

    if offset + wrapped_len + body_nonce_len > len(data):
        raise FormatError("truncated wrapped_dek or body_nonce")
    wrapped_dek = data[offset : offset + wrapped_len]
    offset += wrapped_len
    body_nonce = data[offset : offset + body_nonce_len]
    offset += body_nonce_len

    header = Header(
        format_version=format_version,
        kdf_id=kdf_id,
        salt=salt,
        m_kib=m_kib,
        t_iter=t_iter,
        p_lanes=p_lanes,
        cipher_id=cipher_id,
        wrapped_dek=wrapped_dek,
        body_nonce=body_nonce,
    )
    return header, offset


def build_header(
    salt: bytes,
    m_kib: int,
    t_iter: int,
    p_lanes: int,
    cipher_id: int,
    wrapped_dek: bytes,
    body_nonce: bytes,
) -> bytes:
    """Serialize a vault header from its constituent fields."""
    if len(salt) != SALT_LEN:
        raise FormatError("salt must be 16 bytes")
    if cipher_id == CIPHER_AES_256_GCM:
        if len(wrapped_dek) != AES_GCM_WRAPPED_DEK_LEN:
            raise FormatError(f"wrapped_dek must be {AES_GCM_WRAPPED_DEK_LEN} bytes for AES-256-GCM")
        if len(body_nonce) != AES_GCM_NONCE_LEN:
            raise FormatError(f"body_nonce must be {AES_GCM_NONCE_LEN} bytes for AES-256-GCM")
    elif cipher_id == CIPHER_XCHACHA20_POLY1305:
        if len(wrapped_dek) != XCHACHA_WRAPPED_DEK_LEN:
            raise FormatError(f"wrapped_dek must be {XCHACHA_WRAPPED_DEK_LEN} bytes for XChaCha20-Poly1305")
        if len(body_nonce) != XCHACHA_NONCE_LEN:
            raise FormatError(f"body_nonce must be {XCHACHA_NONCE_LEN} bytes for XChaCha20-Poly1305")
    else:
        raise FormatError(f"unsupported cipher: {cipher_id}")

    return b"".join(
        [
            MAGIC,
            struct.pack("<H", FORMAT_VERSION),
            struct.pack("<H", KDF_ARGON2ID),
            salt,
            struct.pack("<I", m_kib),
            struct.pack("<I", t_iter),
            struct.pack("<I", p_lanes),
            struct.pack("<H", cipher_id),
            wrapped_dek,
            body_nonce,
        ]
    )


def header_associated_data(header: Header) -> bytes:
    """Return the portion of the header used as AEAD associated data.

    This deliberately excludes ``wrapped_dek`` and ``body_nonce`` because those
    are produced by the AEAD itself and must not be self-authenticated.
    """
    return b"".join(
        [
            MAGIC,
            struct.pack("<H", header.format_version),
            struct.pack("<H", header.kdf_id),
            header.salt,
            struct.pack("<I", header.m_kib),
            struct.pack("<I", header.t_iter),
            struct.pack("<I", header.p_lanes),
            struct.pack("<H", header.cipher_id),
        ]
    )
