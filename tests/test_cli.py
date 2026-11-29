"""CLI tests for Coldguard milestone 2."""

from __future__ import annotations

import os
import re
import string
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from coldguard import format, keys, kdf, vault
from coldguard.cli import (
    _COMMON_PASSWORDS,
    _HARDENING_ENV_VAR,
    _check_no_cli_secrets,
    _dumpable_state,
    _generate_password,
    _validate_passphrase_strength,
)


PASSPHRASE = "Good passphrase here 123"
PASSPHRASE_NEW = "New passphrase here 456"


@pytest.fixture
def tmp_dir():
    with tempfile.TemporaryDirectory() as d:
        yield Path(d)


@pytest.fixture
def python():
    return sys.executable


@pytest.fixture
def cli_env():
    """Environment for subprocess CLI invocations."""
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).parent.parent / "src")
    return env


def _run(python: str, env: dict[str, str], args: list[str], stdin: str = ""):
    """Run the CLI in a subprocess and return (returncode, stdout, stderr)."""
    result = subprocess.run(
        [python, "-m", "coldguard.cli", *args],
        input=stdin,
        capture_output=True,
        text=True,
        env=env,
    )
    return result.returncode, result.stdout, result.stderr


# ---------------------------------------------------------------------------
# Hardening & doctor
# ---------------------------------------------------------------------------


def test_doctor_reports_hardening(python, cli_env):
    """doctor must show RLIMIT_CORE=(0,0) and dumpable=0 (MB-1)."""
    code, out, err = _run(python, cli_env, ["doctor"])
    combined = out + err
    assert code == 0
    assert "RLIMIT_CORE:" in combined
    assert "dumpable flag: 0" in combined
    assert "hardened:      1" in combined


def test_doctor_shows_vault_header(python, cli_env, tmp_dir):
    vault_path = tmp_dir / "vault.dat"
    v = vault.create_vault(vault_path, PASSPHRASE.encode("utf-8"))
    try:
        v.save()
    finally:
        v.lock()

    code, out, err = _run(python, cli_env, ["doctor", str(vault_path)])
    combined = out + err
    assert code == 0
    assert "Vault header:" in combined
    assert f"m_kib:          {kdf.DEFAULT_M_KIB}" in combined
    assert f"t_iter:         {kdf.DEFAULT_T}" in combined
    assert f"p_lanes:        {kdf.DEFAULT_P}" in combined


# ---------------------------------------------------------------------------
# Security rules
# ---------------------------------------------------------------------------


def test_password_in_argv_rejected(python, cli_env):
    """MB-4: secrets must not be accepted on the command line."""
    code, out, err = _run(python, cli_env, ["init", "/tmp/should-not-run", "--password=secret"])
    combined = out + err
    assert code != 0
    assert "secrets must not be passed on the command line" in combined


def test_check_no_cli_secrets_rejects_common_prefixes():
    with pytest.raises(SystemExit):
        _check_no_cli_secrets(["--password=secret"])
    with pytest.raises(SystemExit):
        _check_no_cli_secrets(["--passphrase=secret"])
    with pytest.raises(SystemExit):
        _check_no_cli_secrets(["--master-password=secret"])
    with pytest.raises(SystemExit):
        _check_no_cli_secrets(["--password"])


# ---------------------------------------------------------------------------
# Passphrase strength
# ---------------------------------------------------------------------------


def test_weak_passphrase_too_short():
    with pytest.raises(SystemExit):
        _validate_passphrase_strength(b"short1")


def test_weak_passphrase_common():
    assert "Password1234" in _COMMON_PASSWORDS
    with pytest.raises(SystemExit):
        _validate_passphrase_strength(b"Password1234")


def test_weak_passphrase_no_case_mix():
    with pytest.raises(SystemExit):
        _validate_passphrase_strength(b"alllowercase12345")
    with pytest.raises(SystemExit):
        _validate_passphrase_strength(b"ALLUPPERCASE12345")


# ---------------------------------------------------------------------------
# Password generator
# ---------------------------------------------------------------------------


def test_generate_password_length_and_charset():
    pw = _generate_password(length=32, include_digits=True, include_symbols=True)
    assert len(pw) == 32
    assert any(c in string.ascii_uppercase for c in pw)
    assert any(c in string.ascii_lowercase for c in pw)
    assert any(c in string.digits for c in pw)
    assert any(c in "!@#$%^&*()-_=+[]{}|;:,./<>?" for c in pw)


def test_generate_password_excludes_digits():
    pw = _generate_password(length=24, include_digits=False, include_symbols=True)
    assert len(pw) == 24
    assert not any(c in string.digits for c in pw)


def test_generate_password_excludes_symbols():
    pw = _generate_password(length=24, include_digits=True, include_symbols=False)
    assert len(pw) == 24
    assert not any(c in "!@#$%^&*()-_=+[]{}|;:,./<>?" for c in pw)


def test_generate_command_honors_flags(python, cli_env):
    code, out, err = _run(
        python,
        cli_env,
        ["generate", "--length", "16", "--no-digits", "--no-symbols"],
    )
    pw = (out + err).strip().splitlines()[-1]
    assert code == 0
    assert len(pw) == 16
    assert any(c in string.ascii_uppercase for c in pw)
    assert any(c in string.ascii_lowercase for c in pw)
    assert not any(c in string.digits for c in pw)
    assert not any(c in "!@#$%^&*()-_=+[]{}|;:,./<>?" for c in pw)


# ---------------------------------------------------------------------------
# End-to-end CLI vault lifecycle
# ---------------------------------------------------------------------------


def test_cli_full_lifecycle(python, cli_env, tmp_dir):
    """init → add → get → list → expiring → changepass (old fails, new works)."""
    vault_path = tmp_dir / "vault.dat"

    # init
    code, out, err = _run(
        python,
        cli_env,
        ["init", str(vault_path)],
        stdin=f"{PASSPHRASE}\n{PASSPHRASE}\n",
    )
    assert code == 0, err
    assert "Created vault" in out
    assert vault_path.exists()

    # add
    code, out, err = _run(
        python,
        cli_env,
        [
            "add",
            str(vault_path),
            "--site",
            "github.com",
            "--user",
            "kris",
            "--tags",
            "dev,pat",
            "--expiry",
            "2027-02-14",
            "--generate",
        ],
        stdin=f"{PASSPHRASE}\n",
    )
    assert code == 0, err
    assert "Added entry for 'github.com'" in out

    # list
    code, out, err = _run(
        python,
        cli_env,
        ["list", str(vault_path)],
        stdin=f"{PASSPHRASE}\n",
    )
    combined = out + err
    assert code == 0, combined
    assert "github.com" in out
    assert "kris" in out
    assert "dev, pat" in out
    assert "expires in" in out
    # Password must never appear in the list output (stdout only; stderr is getpass).
    assert "Password:" not in out

    # expiring
    code, out, err = _run(
        python,
        cli_env,
        ["expiring", str(vault_path)],
        stdin=f"{PASSPHRASE}\n",
    )
    combined = out + err
    assert code == 0, combined
    assert "github.com" in combined

    # get --show
    code, out, err = _run(
        python,
        cli_env,
        ["get", str(vault_path), "--site", "github.com", "--show"],
        stdin=f"{PASSPHRASE}\n",
    )
    combined = out + err
    assert code == 0, combined
    assert "WARNING: printing password to stdout" in combined
    # Password line should be present after the warning and have reasonable length.
    lines = combined.splitlines()
    pw_line = lines[-1]
    assert len(pw_line) >= 8

    # changepass
    code, out, err = _run(
        python,
        cli_env,
        ["changepass", str(vault_path)],
        stdin=f"{PASSPHRASE}\n{PASSPHRASE_NEW}\n{PASSPHRASE_NEW}\n",
    )
    assert code == 0, err
    assert "Master passphrase changed" in out

    # old passphrase must fail
    code, out, err = _run(
        python,
        cli_env,
        ["get", str(vault_path), "--site", "github.com", "--show"],
        stdin=f"{PASSPHRASE}\n",
    )
    combined = out + err
    assert code == 1, combined
    assert "wrong master password or corrupted vault" in combined

    # new passphrase must work
    code, out, err = _run(
        python,
        cli_env,
        ["get", str(vault_path), "--site", "github.com", "--show"],
        stdin=f"{PASSPHRASE_NEW}\n",
    )
    combined = out + err
    assert code == 0, combined
    assert "github.com" in combined
    assert "kris" in combined


def test_changepass_routes_through_vault_change_passphrase(tmp_dir, monkeypatch):
    """MB-2: cmd_changepass must call the audited vault.change_passphrase, not reimplement it."""
    from argparse import Namespace

    from coldguard.cli import cmd_changepass

    vault_path = tmp_dir / "vault.dat"
    v = vault.create_vault(vault_path, PASSPHRASE.encode("utf-8"))
    try:
        v.save()
    finally:
        v.lock()

    prompts = iter([PASSPHRASE, PASSPHRASE_NEW, PASSPHRASE_NEW])
    monkeypatch.setattr("coldguard.cli.getpass.getpass", lambda _prompt: next(prompts))

    original = vault.change_passphrase
    calls = []

    def spy(path, old, new):
        calls.append((path, old, new))
        original(path, old, new)

    monkeypatch.setattr("coldguard.vault.change_passphrase", spy)

    ns = Namespace(path=str(vault_path))
    assert cmd_changepass(ns) == 0
    assert len(calls) == 1
    assert calls[0][0] == vault_path
    assert calls[0][1] == PASSPHRASE.encode("utf-8")
    assert calls[0][2] == PASSPHRASE_NEW.encode("utf-8")

    # New passphrase must unlock the vault afterwards.
    v_new = vault.unlock(vault_path, PASSPHRASE_NEW.encode("utf-8"))
    try:
        assert v_new.entries() == {"entries": []}
    finally:
        v_new.lock()


# ---------------------------------------------------------------------------
# Clipboard fallback
# ---------------------------------------------------------------------------


def test_get_without_clipboard_tool_falls_back_with_message(python, cli_env, tmp_dir, monkeypatch):
    """When no clipboard tool is present, get without --show exits with a helpful message."""
    vault_path = tmp_dir / "vault.dat"
    v = vault.create_vault(vault_path, PASSPHRASE.encode("utf-8"))
    try:
        payload = {
            "entries": [
                {
                    "site": "example.com",
                    "user": "test",
                    "password": "secret-password-123",
                }
            ]
        }
        v.set_entries(payload)
        v.save()
    finally:
        v.lock()

    # Ensure no clipboard tool is found by clearing PATH.
    env = cli_env.copy()
    env["PATH"] = "/nonexistent"

    code, out, err = _run(
        python,
        env,
        ["get", str(vault_path), "--site", "example.com"],
        stdin=f"{PASSPHRASE}\n",
    )
    combined = out + err
    assert code == 1, combined
    assert "No clipboard tool found" in combined
    assert "--show" in combined
    assert "secret-password-123" not in combined


# ---------------------------------------------------------------------------
# CSV import (milestone 4)
# ---------------------------------------------------------------------------


def test_cli_import_command_routes_through_csv_import(tmp_dir, monkeypatch, capsys):
    """M4: cmd_import must use the headless csv_import module and not reimplement parsing."""
    from argparse import Namespace

    from coldguard.cli import cmd_import
    from coldguard import csv_import

    vault_path = tmp_dir / "vault.dat"
    csv_path = tmp_dir / "import.csv"
    csv_path.write_text("site,user,password\nExample,alice,P@ssw0rd1\n", encoding="utf-8")

    v = vault.create_vault(vault_path, PASSPHRASE.encode("utf-8"))
    try:
        v.save()
    finally:
        v.lock()

    monkeypatch.setattr("coldguard.cli.getpass.getpass", lambda _prompt: PASSPHRASE)

    classify_calls = []
    original_classify = csv_import.classify_against_vault

    def spy_classify(path, existing, overwrite=False):
        classify_calls.append((path, existing, overwrite))
        return original_classify(path, existing, overwrite)

    monkeypatch.setattr("coldguard.csv_import.classify_against_vault", spy_classify)

    apply_calls = []
    original_apply = csv_import.apply_import

    def spy_apply(vault, rows):
        apply_calls.append((vault, rows))
        return original_apply(vault, rows)

    monkeypatch.setattr("coldguard.csv_import.apply_import", spy_apply)

    ns = Namespace(path=str(vault_path), file=str(csv_path), dry_run=False, overwrite=False)
    assert cmd_import(ns) == 0
    captured = capsys.readouterr()
    combined = captured.out + captured.err

    assert len(classify_calls) == 1
    assert str(classify_calls[0][0]) == str(csv_path)
    assert len(apply_calls) == 1
    assert "CSV import summary" in combined
    assert "P@ssw0rd1" not in combined
    assert "alice" not in combined

    # Verify the vault actually contains the imported entry.
    v2 = vault.unlock(vault_path, PASSPHRASE.encode("utf-8"))
    try:
        entries = v2.entries()["entries"]
        assert len(entries) == 1
        assert entries[0]["site"] == "Example"
        assert entries[0]["user"] == "alice"
        assert entries[0]["password"] == "P@ssw0rd1"
    finally:
        v2.lock()
