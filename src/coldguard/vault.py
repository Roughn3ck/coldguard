"""Vault file lifecycle: create, unlock, save, lock, and passphrase change.

All file writes are atomic (temp file + fsync + rename + dir fsync) and
preceded by a local ciphertext backup rotation (.1 .. .10).  Concurrent
writers are excluded by a ``fcntl.flock`` lock on ``<vault>.lock``.
"""

from __future__ import annotations

import errno
import fcntl
import json
import os
import secrets
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any, Final

from . import VaultError, VaultLockedError, aead, format, keys, kdf

DEFAULT_BACKUPS: Final = 10
FAIL_DELAY_SECONDS: Final = 0.3


def _random_salt() -> bytes:
    return secrets.token_bytes(format.SALT_LEN)


def _acquire_lock(path: str | Path) -> int:
    """Acquire an exclusive non-blocking flock on ``path.lock``.

    Returns the lock-file descriptor.  Raises :class:`VaultLockedError` if
    another process holds the lock.
    """
    path = str(path)
    lock_path = path + ".lock"
    fd = os.open(lock_path, os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except (IOError, OSError) as exc:
        os.close(fd)
        if exc.errno in (errno.EAGAIN, errno.EWOULDBLOCK):
            raise VaultLockedError("vault is already open in another process")
        raise
    return fd


def _release_lock(fd: int) -> None:
    if fd is not None and fd >= 0:
        try:
            fcntl.flock(fd, fcntl.LOCK_UN)
        finally:
            os.close(fd)


def _atomic_write(path: str, data: bytes) -> None:
    """Write ``data`` to ``path`` atomically using a same-directory temp file."""
    directory = os.path.dirname(os.path.abspath(path)) or "."
    fd, tmp_path = tempfile.mkstemp(
        dir=directory,
        prefix="." + os.path.basename(path) + ".tmp-",
    )
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.replace(tmp_path, path)
    except Exception:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise
    finally:
        dir_fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)


def _rotate_backups(path: str, max_backups: int = DEFAULT_BACKUPS) -> None:
    """Shift existing ciphertext backups ``.1`` .. ``.max_backups`` before overwrite."""
    if not os.path.exists(path):
        return
    for i in range(max_backups, 0, -1):
        dst = f"{path}.{i}"
        if i == 1:
            src = path
        else:
            src = f"{path}.{i - 1}"
        if os.path.exists(src):
            shutil.copy2(src, dst)


def _derive_and_unlock(
    path: str,
    passphrase: bytes,
    header: format.Header,
    ciphertext: bytes,
    lock_fd: int,
) -> "Vault":
    """Derive KEK, unwrap DEK, decrypt body, and build a Vault object."""
    try:
        kdf.validate_params(
            header.m_kib, header.t_iter, header.p_lanes, strict=False
        )
    except ValueError:
        _release_lock(lock_fd)
        time.sleep(FAIL_DELAY_SECONDS)
        raise VaultError("wrong master password or corrupted vault") from None

    kek = kdf.derive_kek(
        passphrase,
        header.salt,
        header.m_kib,
        header.t_iter,
        header.p_lanes,
    )
    try:
        dek = keys.unwrap_dek(kek, header.wrapped_dek, header.cipher_id)
        aad = format.header_associated_data(header)
        plaintext = aead.aead_decrypt(
            dek, ciphertext, aad, header.cipher_id, nonce=header.body_nonce
        )
        payload = json.loads(plaintext.decode("utf-8"))
    except (VaultError, keys.KeyError_, json.JSONDecodeError, UnicodeDecodeError, ValueError) as exc:
        keys.zeroize(kek)
        _release_lock(lock_fd)
        time.sleep(FAIL_DELAY_SECONDS)
        if isinstance(exc, VaultError):
            raise
        raise VaultError("wrong master password or corrupted vault") from exc
    finally:
        # KEK is no longer needed once DEK is unwrapped; always wipe it.
        try:
            keys.zeroize(kek)
        except NameError:
            pass

    return Vault(path, header, dek, payload, lock_fd)


class Vault:
    """In-memory unlocked vault instance.

    Holds the DEK and serialized plaintext as mutable ``bytearray`` buffers
    that are explicitly zeroized by :meth:`lock`.
    """

    def __init__(
        self,
        path: str,
        header: format.Header,
        dek: bytearray,
        plaintext_dict: dict[str, Any],
        lock_fd: int,
    ) -> None:
        self._path = path
        self._header = header
        self._dek = dek
        self._plaintext = bytearray(json.dumps(plaintext_dict).encode("utf-8"))
        self._lock_fd = lock_fd
        self._locked = False

    # ------------------------------------------------------------------
    # Debug/test inspection (intentionally not part of the public API)
    # ------------------------------------------------------------------
    def _debug_dek_copy(self) -> bytearray:
        """Return a copy of the DEK buffer for zeroize tests only."""
        if self._locked:
            raise VaultLockedError("vault is locked")
        return bytearray(self._dek)

    def _debug_plaintext_copy(self) -> bytearray:
        """Return a copy of the plaintext buffer for zeroize tests only."""
        if self._locked:
            raise VaultLockedError("vault is locked")
        return bytearray(self._plaintext)

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------
    @property
    def path(self) -> str:
        return self._path

    @property
    def locked(self) -> bool:
        return self._locked

    def _require_unlocked(self) -> None:
        if self._locked:
            raise VaultLockedError("vault is locked")

    def entries(self) -> dict[str, Any]:
        """Return a deep copy of the vault's decrypted payload."""
        self._require_unlocked()
        return json.loads(self._plaintext.decode("utf-8"))

    def set_entries(self, data: dict[str, Any]) -> None:
        """Replace the in-memory payload; does not persist until ``save()``."""
        self._require_unlocked()
        new_plain = bytearray(json.dumps(data).encode("utf-8"))
        keys.zeroize(self._plaintext)
        self._plaintext = new_plain

    def save(self) -> None:
        """Persist the vault atomically, rotating a local ciphertext backup first."""
        self._require_unlocked()

        # Random nonce for this encryption of the body.
        body_nonce = secrets.token_bytes(self._header.aead_nonce_len)
        aad = format.header_associated_data(self._header)
        body = aead.aead_encrypt(
            self._dek, bytes(self._plaintext), aad, self._header.cipher_id, nonce=body_nonce
        )

        header_bytes = format.build_header(
            self._header.salt,
            self._header.m_kib,
            self._header.t_iter,
            self._header.p_lanes,
            self._header.cipher_id,
            self._header.wrapped_dek,
            body_nonce,
        )

        _rotate_backups(self._path)
        _atomic_write(self._path, header_bytes + body)

        # Update the in-memory header to reflect the new body nonce.
        self._header = format.Header(
            format_version=self._header.format_version,
            kdf_id=self._header.kdf_id,
            salt=self._header.salt,
            m_kib=self._header.m_kib,
            t_iter=self._header.t_iter,
            p_lanes=self._header.p_lanes,
            cipher_id=self._header.cipher_id,
            wrapped_dek=self._header.wrapped_dek,
            body_nonce=body_nonce,
        )

    def lock(self) -> None:
        """Zeroize key material, release the file lock, and mark the vault locked."""
        if self._locked:
            return
        keys.zeroize(self._dek)
        keys.zeroize(self._plaintext)
        self._dek = bytearray()
        self._plaintext = bytearray()
        self._locked = True
        _release_lock(self._lock_fd)
        self._lock_fd = -1

    def __enter__(self) -> "Vault":
        return self

    def __exit__(self, exc_type, exc, tb) -> None:
        self.lock()


def create_vault(
    path: str | Path,
    passphrase: bytes,
    params: dict[str, int] | None = None,
) -> Vault:
    """Create a new vault file at ``path`` and return an unlocked Vault instance.

    ``params`` may override the default Argon2id parameters with keys
    ``m_kib``, ``t``, and ``p``.
    """
    path = str(path)
    params = params or {}
    m_kib = params.get("m_kib", kdf.DEFAULT_M_KIB)
    t = params.get("t", kdf.DEFAULT_T)
    p = params.get("p", kdf.DEFAULT_P)

    # Enforce the production defaults as minimums for default-created vaults;
    # explicit parameter overrides are allowed down to the test floor.
    kdf.validate_params(m_kib, t, p, strict=not params)

    salt = _random_salt()
    cipher_id = format.CIPHER_AES_256_GCM  # cryptography backend
    dek = keys.generate_dek()
    body_nonce = secrets.token_bytes(format.AES_GCM_NONCE_LEN)

    kek = kdf.derive_kek(passphrase, salt, m_kib, t, p)
    try:
        wrapped_dek = keys.wrap_dek(kek, dek, cipher_id)
    finally:
        keys.zeroize(kek)

    payload: dict[str, Any] = {"entries": []}
    plaintext = bytearray(json.dumps(payload).encode("utf-8"))
    # Use the parsed-header helper to produce identical associated data.
    header = format.Header(
        format_version=format.FORMAT_VERSION,
        kdf_id=format.KDF_ARGON2ID,
        salt=salt,
        m_kib=m_kib,
        t_iter=t,
        p_lanes=p,
        cipher_id=cipher_id,
        wrapped_dek=wrapped_dek,
        body_nonce=body_nonce,
    )
    aad = format.header_associated_data(header)
    body = aead.aead_encrypt(dek, bytes(plaintext), aad, cipher_id, nonce=body_nonce)

    data = format.build_header(salt, m_kib, t, p, cipher_id, wrapped_dek, body_nonce) + body

    lock_fd = _acquire_lock(path)
    try:
        _atomic_write(path, data)
    except Exception:
        _release_lock(lock_fd)
        keys.zeroize(dek)
        keys.zeroize(plaintext)
        raise

    vault = Vault(path, header, dek, payload, lock_fd)
    keys.zeroize(plaintext)
    return vault


def unlock(path: str | Path, passphrase: bytes) -> Vault:
    """Open an existing vault file and return an unlocked Vault instance."""
    path = str(path)
    lock_fd = _acquire_lock(path)
    try:
        with open(path, "rb") as f:
            data = f.read()
        header, body_offset = format.parse_header(data)
        ciphertext = data[body_offset:]
    except Exception as exc:
        _release_lock(lock_fd)
        if isinstance(exc, format.FormatError):
            time.sleep(FAIL_DELAY_SECONDS)
            raise VaultError("wrong master password or corrupted vault") from exc
        raise

    return _derive_and_unlock(path, passphrase, header, ciphertext, lock_fd)


def change_passphrase(path: str | Path, old_passphrase: bytes, new_passphrase: bytes) -> None:
    """Change the master passphrase without re-encrypting the vault body.

    The DEK is unwrapped with the old KEK and re-wrapped with a KEK derived
    from ``new_passphrase`` and a fresh salt.  A new random salt and the
    current default Argon2id parameters are stored in the header.
    """
    path = str(path)
    vault = unlock(path, old_passphrase)
    try:
        new_salt = _random_salt()
        new_wrapped_dek, new_salt, new_params = keys.rewrap_dek(
            old_passphrase,
            new_passphrase,
            vault._header,
            new_salt=new_salt,
            new_params=(kdf.DEFAULT_M_KIB, kdf.DEFAULT_T, kdf.DEFAULT_P),
        )
        m_new, t_new, p_new = new_params
        new_body_nonce = secrets.token_bytes(vault._header.aead_nonce_len)
        new_header = format.Header(
            format_version=format.FORMAT_VERSION,
            kdf_id=format.KDF_ARGON2ID,
            salt=new_salt,
            m_kib=m_new,
            t_iter=t_new,
            p_lanes=p_new,
            cipher_id=vault._header.cipher_id,
            wrapped_dek=new_wrapped_dek,
            body_nonce=new_body_nonce,
        )
        # Re-encrypt the current body under the new header associated data.
        aad = format.header_associated_data(new_header)
        body = aead.aead_encrypt(
            vault._dek,
            bytes(vault._plaintext),
            aad,
            new_header.cipher_id,
            nonce=new_body_nonce,
        )
        data = format.build_header(
            new_header.salt,
            new_header.m_kib,
            new_header.t_iter,
            new_header.p_lanes,
            new_header.cipher_id,
            new_header.wrapped_dek,
            new_header.body_nonce,
        ) + body
        _rotate_backups(path)
        _atomic_write(path, data)
    finally:
        vault.lock()
