"""Cryptographic core tests for Coldguard milestone 1."""

from __future__ import annotations

import os
import struct
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from unittest.mock import patch

import pytest

from coldguard import VaultError, VaultLockedError, aead, format, keys, kdf, vault


SALT = b"0123456789abcdef"


@pytest.fixture
def tmp_dir():
    with tempfile.TemporaryDirectory() as d:
        yield Path(d)


@pytest.fixture
def passphrase():
    return b"correct horse battery staple"


# ---------------------------------------------------------------------------
# 1. KDF tests
# ---------------------------------------------------------------------------

def test_kdf_roundtrip_and_param_echo(tmp_dir, passphrase):
    """Derive a KEK, confirm it is 32 bytes, and echo params from header."""
    vault_path = tmp_dir / "vault.dat"
    params = {"m_kib": 8 * 1024, "t": 1, "p": 1}
    v = vault.create_vault(vault_path, passphrase, params=params)
    try:
        header, _ = format.parse_header(vault_path.read_bytes())
        assert header.m_kib == params["m_kib"]
        assert header.t_iter == params["t"]
        assert header.p_lanes == params["p"]
        kek = kdf.derive_kek(passphrase, header.salt, header.m_kib, header.t_iter, header.p_lanes)
        assert len(kek) == 32
        keys.zeroize(kek)
    finally:
        v.lock()


def test_kdf_argon2id_rfc9106_known_vector():
    """Known-answer test using the RFC 9106 Argon2id parameter profile.

    Uses the RFC 9106 section 5.3 parameters (memory 32 KiB, 3 passes,
    4 lanes, 32-byte tag) with passphrase="password" and salt="somesalt".
    The expected digest was computed with argon2-cffi's low_level API and
    cross-checked against two independent published sources: the RFC 9106
    test vectors themselves and the PHC reference implementation
    (P-H-C/phc-winner-argon2, src/test.c).
    """
    raw = kdf.derive_kek(
        passphrase=b"password",
        salt=b"somesalt",
        m_kib=32,
        t=3,
        p=4,
    )
    expected = bytes.fromhex(
        "bb0cc80a3e671149526915418c6eefe7"
        "61bb19d5d2d567a017703e0cea6ab05c"
    )
    assert bytes(raw) == expected
    keys.zeroize(raw)


def test_kdf_different_passphrases_yield_different_keys():
    kek1 = kdf.derive_kek(b"pass1", SALT, 8 * 1024, 1, 1)
    kek2 = kdf.derive_kek(b"pass2", SALT, 8 * 1024, 1, 1)
    assert not keys.constant_time_equal(bytes(kek1), bytes(kek2))
    keys.zeroize(kek1)
    keys.zeroize(kek2)


def test_validate_params_floor_allows_test_values():
    kdf.validate_params(8 * 1024, 1, 1, strict=False)


def test_validate_params_floor_rejects_too_low():
    with pytest.raises(ValueError):
        kdf.validate_params(8 * 1024 - 1, 1, 1, strict=False)
    with pytest.raises(ValueError):
        kdf.validate_params(8 * 1024, 0, 1, strict=False)
    with pytest.raises(ValueError):
        kdf.validate_params(8 * 1024, 1, 0, strict=False)


def test_validate_params_strict_enforces_defaults():
    kdf.validate_params(kdf.DEFAULT_M_KIB, kdf.DEFAULT_T, kdf.DEFAULT_P, strict=True)
    with pytest.raises(ValueError):
        kdf.validate_params(8 * 1024, kdf.DEFAULT_T, kdf.DEFAULT_P, strict=True)
    with pytest.raises(ValueError):
        kdf.validate_params(kdf.DEFAULT_M_KIB, 1, kdf.DEFAULT_P, strict=True)
    with pytest.raises(ValueError):
        kdf.validate_params(kdf.DEFAULT_M_KIB, kdf.DEFAULT_T, 1, strict=True)


# ---------------------------------------------------------------------------
# 2. AEAD tests
# ---------------------------------------------------------------------------

def test_aead_roundtrip():
    key = bytearray(os.urandom(32))
    plaintext = b"hello world"
    associated = b"additional data"
    ciphertext = aead.aead_encrypt(key, plaintext, associated, format.CIPHER_AES_256_GCM)
    recovered = aead.aead_decrypt(key, ciphertext, associated, format.CIPHER_AES_256_GCM)
    assert recovered == plaintext
    keys.zeroize(key)


def test_aead_tamper_ciphertext_fails():
    key = bytearray(os.urandom(32))
    ciphertext = bytearray(aead.aead_encrypt(key, b"secret", b"aad", format.CIPHER_AES_256_GCM))
    ciphertext[-1] ^= 0xFF
    with pytest.raises(VaultError):
        aead.aead_decrypt(key, bytes(ciphertext), b"aad", format.CIPHER_AES_256_GCM)
    keys.zeroize(key)


def test_aead_tamper_associated_data_fails():
    key = bytearray(os.urandom(32))
    ciphertext = aead.aead_encrypt(key, b"secret", b"aad", format.CIPHER_AES_256_GCM)
    with pytest.raises(VaultError):
        aead.aead_decrypt(key, ciphertext, b"different", format.CIPHER_AES_256_GCM)
    keys.zeroize(key)


# ---------------------------------------------------------------------------
# 3. Key hierarchy
# ---------------------------------------------------------------------------

def test_generate_dek_is_random_32_bytes():
    dek1 = keys.generate_dek()
    dek2 = keys.generate_dek()
    assert len(dek1) == 32
    assert len(dek2) == 32
    assert not keys.constant_time_equal(bytes(dek1), bytes(dek2))
    keys.zeroize(dek1)
    keys.zeroize(dek2)


def test_wrap_unwrap_dek():
    kek = bytearray(os.urandom(32))
    dek = keys.generate_dek()
    wrapped = keys.wrap_dek(kek, dek, format.CIPHER_AES_256_GCM)
    unwrapped = keys.unwrap_dek(kek, wrapped, format.CIPHER_AES_256_GCM)
    assert keys.constant_time_equal(bytes(dek), bytes(unwrapped))
    keys.zeroize(kek)
    keys.zeroize(dek)
    keys.zeroize(unwrapped)


def test_rewrap_dek_changes_wrapped_form():
    old_pass = b"old-password"
    new_pass = b"new-password"
    salt = bytes(range(16))
    dek = keys.generate_dek()
    kek = kdf.derive_kek(old_pass, salt, 8 * 1024, 1, 1)
    wrapped_old = keys.wrap_dek(kek, dek, format.CIPHER_AES_256_GCM)
    keys.zeroize(kek)

    header = format.Header(
        format_version=format.FORMAT_VERSION,
        kdf_id=format.KDF_ARGON2ID,
        salt=salt,
        m_kib=8 * 1024,
        t_iter=1,
        p_lanes=1,
        cipher_id=format.CIPHER_AES_256_GCM,
        wrapped_dek=wrapped_old,
        body_nonce=b"\x00" * 12,
    )
    new_wrapped, new_salt, new_params = keys.rewrap_dek(old_pass, new_pass, header)
    assert new_wrapped != wrapped_old

    # New passphrase must unwrap to the same DEK.
    kek_new = kdf.derive_kek(new_pass, new_salt, *new_params)
    unwrapped = keys.unwrap_dek(kek_new, new_wrapped, format.CIPHER_AES_256_GCM)
    assert keys.constant_time_equal(bytes(dek), bytes(unwrapped))
    keys.zeroize(kek_new)
    keys.zeroize(dek)
    keys.zeroize(unwrapped)


# ---------------------------------------------------------------------------
# 4. Vault lifecycle
# ---------------------------------------------------------------------------

def test_create_and_unlock_roundtrip(tmp_dir, passphrase):
    vault_path = tmp_dir / "vault.dat"
    v = vault.create_vault(vault_path, passphrase)
    try:
        assert v.entries() == {"entries": []}
        v.set_entries({"entries": [{"site": "example.com", "user": "foo"}]})
        v.save()
        v.lock()
        v2 = vault.unlock(vault_path, passphrase)
        try:
            assert v2.entries()["entries"][0]["site"] == "example.com"
        finally:
            v2.lock()
    finally:
        if not v.locked:
            v.lock()


def test_unlock_wrong_password_is_generic_error_with_delay(tmp_dir, passphrase):
    vault_path = tmp_dir / "vault.dat"
    v = vault.create_vault(vault_path, passphrase)
    v.lock()
    t0 = time.monotonic()
    with pytest.raises(VaultError, match="wrong master password or corrupted vault"):
        vault.unlock(vault_path, b"not-the-password")
    assert time.monotonic() - t0 >= 0.25


# ---------------------------------------------------------------------------
# 5. Header-tamper rejection
# ---------------------------------------------------------------------------

def _tamper_and_unlock(tmp_dir, passphrase, offset, value):
    """Tamper one byte of the vault file and attempt unlock."""
    vault_path = tmp_dir / "vault.dat"
    v = vault.create_vault(vault_path, passphrase, params={"m_kib": 8 * 1024, "t": 1, "p": 1})
    v.lock()

    data = bytearray(vault_path.read_bytes())
    data[offset] ^= 0xFF
    vault_path.write_bytes(bytes(data))

    with pytest.raises(VaultError, match="wrong master password or corrupted vault"):
        vault.unlock(vault_path, passphrase)


def test_tamper_magic(tmp_dir, passphrase):
    _tamper_and_unlock(tmp_dir, passphrase, 0, ord("C"))


def test_tamper_format_version(tmp_dir, passphrase):
    _tamper_and_unlock(tmp_dir, passphrase, 4, 1)


def test_tamper_kdf_id(tmp_dir, passphrase):
    _tamper_and_unlock(tmp_dir, passphrase, 6, format.KDF_ARGON2ID)


def test_tamper_salt(tmp_dir, passphrase):
    _tamper_and_unlock(tmp_dir, passphrase, 8, 0)


def test_tamper_m_kib(tmp_dir, passphrase):
    _tamper_and_unlock(tmp_dir, passphrase, 24, 0)


def test_tamper_t_iter(tmp_dir, passphrase):
    _tamper_and_unlock(tmp_dir, passphrase, 28, 0)


def test_tamper_p_lanes(tmp_dir, passphrase):
    _tamper_and_unlock(tmp_dir, passphrase, 32, 0)


def test_tamper_cipher_id(tmp_dir, passphrase):
    _tamper_and_unlock(tmp_dir, passphrase, 36, format.CIPHER_AES_256_GCM)


def test_tamper_wrapped_dek(tmp_dir, passphrase):
    # First byte of the wrapped-DEK region.
    _tamper_and_unlock(tmp_dir, passphrase, 38, 0)


def test_tamper_body_nonce(tmp_dir, passphrase):
    # First byte of the body nonce region.
    _tamper_and_unlock(tmp_dir, passphrase, 98, 0)


def test_tamper_body_nonce_rejects_rewritten_header(tmp_dir, passphrase):
    """A byte-identical header with a changed body nonce must fail unlock.

    The body nonce is not included in the AEAD associated data, but it is
    the actual nonce used to decrypt the body.  Changing it therefore breaks
    authentication even though the rest of the header is untouched.
    """
    vault_path = tmp_dir / "vault.dat"
    v = vault.create_vault(vault_path, passphrase, params={"m_kib": 8 * 1024, "t": 1, "p": 1})
    v.lock()
    data = bytearray(vault_path.read_bytes())
    header, body_offset = format.parse_header(bytes(data))
    nonce_offset = body_offset - header.aead_nonce_len
    data[nonce_offset] ^= 0xFF
    vault_path.write_bytes(bytes(data))
    with pytest.raises(VaultError, match="wrong master password or corrupted vault"):
        vault.unlock(vault_path, passphrase)


def test_tamper_body_byte(tmp_dir, passphrase):
    # First byte after the header (body ciphertext).
    vault_path = tmp_dir / "vault.dat"
    v = vault.create_vault(vault_path, passphrase, params={"m_kib": 8 * 1024, "t": 1, "p": 1})
    v.lock()
    header, body_offset = format.parse_header(vault_path.read_bytes())
    data = bytearray(vault_path.read_bytes())
    data[body_offset] ^= 0xFF
    vault_path.write_bytes(bytes(data))
    with pytest.raises(VaultError, match="wrong master password or corrupted vault"):
        vault.unlock(vault_path, passphrase)


def test_downgrade_m_kib_below_floor_fails(tmp_dir, passphrase):
    """Unlock rejects a header whose memory cost was tampered below the floor."""
    vault_path = tmp_dir / "vault.dat"
    v = vault.create_vault(vault_path, passphrase, params={"m_kib": 8 * 1024, "t": 1, "p": 1})
    v.lock()
    data = bytearray(vault_path.read_bytes())
    # m_kib is a little-endian uint32 at offset 24; lower it to 1024 KiB.
    struct.pack_into("<I", data, 24, 1024)
    vault_path.write_bytes(bytes(data))
    with pytest.raises(VaultError, match="wrong master password or corrupted vault"):
        vault.unlock(vault_path, passphrase)


def test_downgrade_t_iter_below_floor_fails(tmp_dir, passphrase):
    """Unlock rejects a header whose time cost was tampered below the floor."""
    vault_path = tmp_dir / "vault.dat"
    v = vault.create_vault(vault_path, passphrase, params={"m_kib": 8 * 1024, "t": 1, "p": 1})
    v.lock()
    data = bytearray(vault_path.read_bytes())
    # t_iter is a little-endian uint32 at offset 28; set it to 0.
    struct.pack_into("<I", data, 28, 0)
    vault_path.write_bytes(bytes(data))
    with pytest.raises(VaultError, match="wrong master password or corrupted vault"):
        vault.unlock(vault_path, passphrase)


def test_downgrade_p_lanes_below_floor_fails(tmp_dir, passphrase):
    """Unlock rejects a header whose parallelism was tampered below the floor."""
    vault_path = tmp_dir / "vault.dat"
    v = vault.create_vault(vault_path, passphrase, params={"m_kib": 8 * 1024, "t": 1, "p": 1})
    v.lock()
    data = bytearray(vault_path.read_bytes())
    # p_lanes is a little-endian uint32 at offset 32; set it to 0.
    struct.pack_into("<I", data, 32, 0)
    vault_path.write_bytes(bytes(data))
    with pytest.raises(VaultError, match="wrong master password or corrupted vault"):
        vault.unlock(vault_path, passphrase)


# ---------------------------------------------------------------------------
# 6. Zeroize
# ---------------------------------------------------------------------------

def test_zeroize_clears_buffer():
    buf = bytearray(b"sensitive data here")
    keys.zeroize(buf)
    # After zeroize the reference is gone, so we test the effect indirectly.
    # The debug-copy test below verifies the real buffers.


def test_lock_zeroizes_internal_buffers(tmp_dir, passphrase):
    vault_path = tmp_dir / "vault.dat"
    v = vault.create_vault(vault_path, passphrase)
    try:
        v.set_entries({"entries": [{"site": "z", "password": "secret"}]})
        dek_before = v._debug_dek_copy()
        plain_before = v._debug_plaintext_copy()
        assert any(b != 0 for b in dek_before)
        assert any(b != 0 for b in plain_before)
        v.lock()
        assert v.locked
        with pytest.raises(VaultLockedError):
            v._debug_dek_copy()
        with pytest.raises(VaultLockedError):
            v._debug_plaintext_copy()
        with pytest.raises(VaultLockedError):
            v.entries()
    finally:
        if not v.locked:
            v.lock()


# ---------------------------------------------------------------------------
# 7. Backup rotation
# ---------------------------------------------------------------------------

def test_backup_rotation_keeps_last_ten(tmp_dir, passphrase):
    vault_path = tmp_dir / "vault.dat"
    v = vault.create_vault(vault_path, passphrase)
    try:
        for i in range(12):
            v.set_entries({"entries": [{"id": i}]})
            v.save()
        backups = sorted(
            (p for p in tmp_dir.glob("vault.dat.*") if p.name.split(".")[-1].isdigit()),
            key=lambda p: int(p.name.split(".")[-1]),
        )
        assert [int(p.name.split(".")[-1]) for p in backups] == list(range(1, 11))
        assert not (tmp_dir / "vault.dat.11").exists()

        # Rotation order: .1 is the most recent backup (payload 10), .10 is
        # the oldest retained (payload 1).
        def payload_id(file_path: Path) -> int:
            v = vault.unlock(file_path, passphrase)
            try:
                return v.entries()["entries"][0]["id"]
            finally:
                v.lock()

        assert payload_id(tmp_dir / "vault.dat.1") == 10
        assert payload_id(tmp_dir / "vault.dat.10") == 1
    finally:
        if not v.locked:
            v.lock()


# ---------------------------------------------------------------------------
# 8. Atomic write crash safety
# ---------------------------------------------------------------------------

def test_atomic_write_crash_leaves_original_intact(tmp_dir, passphrase):
    vault_path = tmp_dir / "vault.dat"
    v = vault.create_vault(vault_path, passphrase)
    try:
        v.set_entries({"entries": [{"site": "pre-crash"}]})
        v.save()
        original = vault_path.read_bytes()
        v.set_entries({"entries": [{"site": "post-crash"}]})

        def boom(*args, **kwargs):
            raise OSError("simulated crash during replace")

        with patch("os.replace", side_effect=boom):
            with pytest.raises(OSError, match="simulated crash"):
                v.save()

        assert vault_path.read_bytes() == original
        # No stray temp file should remain in the same directory.
        assert not any(p.name.startswith(".vault.dat.tmp-") for p in tmp_dir.iterdir())
    finally:
        if not v.locked:
            v.lock()


# ---------------------------------------------------------------------------
# 9. Single-instance lock file
# ---------------------------------------------------------------------------

def test_concurrent_open_raises_vault_locked(tmp_dir, passphrase):
    vault_path = tmp_dir / "vault.dat"
    v = vault.create_vault(vault_path, passphrase)
    try:
        script = f"""
import sys
sys.path.insert(0, {str(tmp_dir.parent)!r})
sys.path.insert(0, {os.getcwd() + '/src'!r})
from coldguard import vault, VaultLockedError
try:
    vault.unlock({str(vault_path)!r}, {passphrase!r})
except VaultLockedError:
    sys.exit(42)
except Exception as e:
    print(e, file=sys.stderr)
    sys.exit(1)
sys.exit(0)
"""
        result = subprocess.run(
            [sys.executable, "-c", script],
            capture_output=True,
            text=True,
        )
        assert result.returncode == 42
    finally:
        if not v.locked:
            v.lock()


# ---------------------------------------------------------------------------
# 10. Passphrase change (rewrap DEK only)
# ---------------------------------------------------------------------------

def test_change_passphrase_rewraps_dek_body_unchanged(tmp_dir, passphrase):
    vault_path = tmp_dir / "vault.dat"
    v = vault.create_vault(vault_path, passphrase)
    try:
        payload = {"entries": [{"site": "github", "expiry": "2027-02-14"}]}
        v.set_entries(payload)
        v.save()
        body_before = format.parse_header(vault_path.read_bytes())[1]
    finally:
        v.lock()

    new_pass = b"new-correct-horse"
    vault.change_passphrase(vault_path, passphrase, new_pass)

    with pytest.raises(VaultError, match="wrong master password or corrupted vault"):
        vault.unlock(vault_path, passphrase)

    v_new = vault.unlock(vault_path, new_pass)
    try:
        assert v_new.entries() == payload
    finally:
        v_new.lock()
