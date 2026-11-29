"""CSV import tests for Coldguard milestone 4.

These tests exercise the headless ``coldguard.csv_import`` module and the CLI
``import`` command.  They follow the §11 fuzz discipline: malformed rows must
never crash, and no captured output may contain secret cell values.
"""

from __future__ import annotations

import os
import subprocess
import sys
import tempfile
from pathlib import Path

import pytest

from coldguard import csv_import, vault


PASSPHRASE = "Good passphrase here 123"


@pytest.fixture
def tmp_dir():
    with tempfile.TemporaryDirectory() as d:
        yield Path(d)


@pytest.fixture
def python():
    return sys.executable


@pytest.fixture
def cli_env():
    env = os.environ.copy()
    env["PYTHONPATH"] = str(Path(__file__).parent.parent / "src")
    env["COLDGUARD_HARDENING_APPLIED"] = "1"
    return env


def _run_csv(python: str, env: dict[str, str], args: list[str], stdin: str = ""):
    result = subprocess.run(
        [python, "-m", "coldguard.cli", *args],
        input=stdin,
        capture_output=True,
        text=True,
        env=env,
    )
    return result.returncode, result.stdout, result.stderr


def _make_csv(path: Path, content: str, encoding: str = "utf-8") -> None:
    path.write_text(content, encoding=encoding)


# ---------------------------------------------------------------------------
# Header parsing
# ---------------------------------------------------------------------------


def test_parse_header_flexible_matching():
    result = csv_import.parse_header(
        ["Name", "User Name", "Pass", "URI", "Notes", "Tags", "Expiry Date"]
    )
    assert result.ok
    assert result.columns["site"] == 0
    assert result.columns["user"] == 1
    assert result.columns["password"] == 2
    assert result.columns["uri"] == 3
    assert result.columns["notes"] == 4
    assert result.columns["tags"] == 5
    assert result.columns["expiry"] == 6


def test_parse_header_missing_required():
    result = csv_import.parse_header(["site", "user"])
    assert not result.ok
    assert "password" in result.missing


# ---------------------------------------------------------------------------
# Happy path
# ---------------------------------------------------------------------------


def test_happy_path_imports_all_rows(tmp_dir):
    csv_path = tmp_dir / "import.csv"
    _make_csv(
        csv_path,
        "name,username,password,url,notes,tags,expiry\n"
        "Example,alice,P@ssw0rd,https://ex.com,notes,dev,2027-01-01\n"
        "Other,bob,Secret123,,,work,2027-06-15\n",
    )
    result = csv_import.read_csv(csv_path)
    assert result.header_error is None
    assert result.summary.total == 2
    assert result.summary.imported == 2
    assert result.summary.skipped == 0

    first, second = result.rows
    assert first.site == "Example"
    assert first.user == "alice"
    assert first.password == "P@ssw0rd"
    assert first.uri == "https://ex.com"
    assert first.notes == "notes"
    assert first.tags == ["dev"]
    assert first.expiry == "2027-01-01"

    assert second.site == "Other"
    assert second.tags == ["work"]


def test_happy_path_via_vault(tmp_dir):
    csv_path = tmp_dir / "import.csv"
    vault_path = tmp_dir / "vault.dat"
    _make_csv(
        csv_path,
        "name,username,password,url,notes,tags,expiry\n"
        "Example,alice,P@ssw0rd,https://ex.com,notes,dev,2027-01-01\n",
    )

    v = vault.create_vault(vault_path, PASSPHRASE.encode("utf-8"))
    try:
        v.save()
    finally:
        v.lock()

    v = vault.unlock(vault_path, PASSPHRASE.encode("utf-8"))
    try:
        existing = v.entries().get("entries", [])
        result = csv_import.classify_against_vault(csv_path, existing)
        assert result.summary.imported == 1
        csv_import.apply_import(v, result.rows)
        entries = v.entries()["entries"]
        assert len(entries) == 1
        assert entries[0]["site"] == "Example"
        assert entries[0]["user"] == "alice"
        assert entries[0]["password"] == "P@ssw0rd"
    finally:
        v.lock()


# ---------------------------------------------------------------------------
# Header variants
# ---------------------------------------------------------------------------


def test_header_variants(tmp_dir):
    csv_path = tmp_dir / "import.csv"
    # Different names, mixed case, different order.
    _make_csv(
        csv_path,
        "TITLE,LOGIN,PASS,LINK,COMMENT,FOLDER,EXPIRES\n"
        "site1,u1,p1,l1,c1,t1,2027-01-01\n",
    )
    result = csv_import.read_csv(csv_path)
    assert result.header_error is None
    assert result.summary.imported == 1
    row = result.rows[0]
    assert row.site == "site1"
    assert row.user == "u1"
    assert row.password == "p1"
    assert row.uri == "l1"
    assert row.notes == "c1"
    assert row.tags == ["t1"]
    assert row.expiry == "2027-01-01"


# ---------------------------------------------------------------------------
# Fuzz set
# ---------------------------------------------------------------------------


def test_ragged_rows_skipped(tmp_dir):
    csv_path = tmp_dir / "import.csv"
    _make_csv(
        csv_path,
        "site,user,password\n"
        "ok,u1,p1\n"
        "too,few\n"
        "too,many,cols,extra\n",
    )
    result = csv_import.read_csv(csv_path)
    assert result.summary.total == 3
    assert result.summary.imported == 1
    assert result.summary.skipped == 2
    skipped = [r for r in result.rows if not r.is_imported()]
    assert all(r.reason == csv_import.ImportReason.SKIP_WRONG_COLUMN_COUNT for r in skipped)


def test_unclosed_quotes_do_not_crash(tmp_dir):
    csv_path = tmp_dir / "import.csv"
    _make_csv(
        csv_path,
        'site,user,password\n'
        'ok,u1,p1\n'
        '"bad,u2,p2\n'
        'ok2,u3,p3\n',
    )
    result = csv_import.read_csv(csv_path)
    # The file must parse without crashing and the malformed row must be skipped.
    assert result.summary.total >= 2
    assert any(not r.is_imported() for r in result.rows)


def test_embedded_newlines_in_quoted_field(tmp_dir):
    csv_path = tmp_dir / "import.csv"
    _make_csv(
        csv_path,
        'site,user,password,notes\n'
        'ok,u1,p1,"line1\nline2"\n'
        'ok2,u2,p2,plain\n',
    )
    result = csv_import.read_csv(csv_path)
    assert result.summary.total == 2
    assert result.summary.imported == 2
    row = result.rows[0]
    assert "line1" in row.notes
    assert "line2" in row.notes


def test_bom_handled(tmp_dir):
    csv_path = tmp_dir / "import.csv"
    csv_path.write_bytes(
        b"\xef\xbb\xbfname,user,password\nsite1,u1,p1\n"
    )
    result = csv_import.read_csv(csv_path)
    assert result.header_error is None
    assert result.summary.imported == 1
    assert result.rows[0].site == "site1"


def test_latin1_fallback(tmp_dir):
    csv_path = tmp_dir / "import.csv"
    # 0xC3 is a UTF-8 lead byte without a valid continuation, forcing latin-1.
    csv_path.write_bytes(
        b"name,user,password\ns\xc3te,u1,p1\n"
    )
    result = csv_import.read_csv(csv_path)
    assert result.header_error is None
    assert result.summary.imported == 1
    assert result.rows[0].site == "sÃte"


def test_blank_passwords_skipped(tmp_dir):
    csv_path = tmp_dir / "import.csv"
    _make_csv(
        csv_path,
        "site,user,password\n"
        "ok,u1,p1\n"
        "bad,u2,\n"
        "bad2,u3,   \n",
    )
    result = csv_import.read_csv(csv_path)
    assert result.summary.imported == 1
    assert result.summary.skipped == 2
    skipped = [r for r in result.rows if not r.is_imported()]
    assert all(r.reason == csv_import.ImportReason.SKIP_BLANK_PASSWORD for r in skipped)


def test_invalid_dates_skipped(tmp_dir):
    csv_path = tmp_dir / "import.csv"
    _make_csv(
        csv_path,
        "site,user,password,expiry\n"
        "ok,u1,p1,2027-01-01\n"
        "bad,u2,p2,not-a-date\n",
    )
    result = csv_import.read_csv(csv_path)
    assert result.summary.imported == 1
    skipped = [r for r in result.rows if not r.is_imported()][0]
    assert skipped.reason == csv_import.ImportReason.SKIP_INVALID_DATE


def test_ambiguous_slash_dates_skipped(tmp_dir):
    csv_path = tmp_dir / "import.csv"
    _make_csv(
        csv_path,
        "site,user,password,expiry\n"
        "ok,u1,p1,2027-01-01\n"
        "bad,u2,p2,01/02/2027\n",
    )
    result = csv_import.read_csv(csv_path)
    assert result.summary.imported == 1
    skipped = [r for r in result.rows if not r.is_imported()][0]
    assert skipped.reason == csv_import.ImportReason.SKIP_AMBIGUOUS_DATE


def test_duplicate_rows_in_csv_skipped(tmp_dir):
    csv_path = tmp_dir / "import.csv"
    _make_csv(
        csv_path,
        "site,user,password\n"
        "dup,u1,p1\n"
        "dup,u1,p2\n"
        "uniq,u2,p3\n",
    )
    result = csv_import.read_csv(csv_path)
    assert result.summary.imported == 2
    assert result.summary.skipped == 1
    skipped = [r for r in result.rows if not r.is_imported()][0]
    assert skipped.reason == csv_import.ImportReason.SKIP_DUPLICATE


def test_duplicate_against_vault_skipped(tmp_dir):
    csv_path = tmp_dir / "import.csv"
    _make_csv(csv_path, "site,user,password\nExample,alice,newpass\n")
    existing = [{"site": "Example", "user": "alice", "password": "oldpass"}]
    result = csv_import.classify_against_vault(csv_path, existing)
    assert result.summary.imported == 0
    assert result.summary.skipped == 1
    assert result.rows[0].reason == csv_import.ImportReason.SKIP_DUPLICATE


def test_duplicate_overwrite_replaces_entry(tmp_dir):
    csv_path = tmp_dir / "import.csv"
    _make_csv(csv_path, "site,user,password,notes\nExample,alice,newpass,newnotes\n")
    existing = [{"site": "Example", "user": "alice", "password": "oldpass"}]
    result = csv_import.classify_against_vault(csv_path, existing, overwrite=True)
    assert result.summary.imported == 0
    assert result.summary.overwritten == 1
    assert result.rows[0].decision == csv_import.ImportReason.OVERWRITE

    merged = csv_import.merge_entries(existing, result.rows)
    assert len(merged) == 1
    assert merged[0]["password"] == "newpass"
    assert merged[0]["notes"] == "newnotes"


def test_empty_file(tmp_dir):
    csv_path = tmp_dir / "import.csv"
    csv_path.write_text("")
    result = csv_import.read_csv(csv_path)
    assert result.header_error is not None
    assert result.summary.total == 0


def test_header_only_file(tmp_dir):
    csv_path = tmp_dir / "import.csv"
    _make_csv(csv_path, "site,user,password\n")
    result = csv_import.read_csv(csv_path)
    assert result.header_error is None
    assert result.summary.total == 0
    assert result.summary.imported == 0


def test_huge_field_does_not_crash(tmp_dir):
    csv_path = tmp_dir / "import.csv"
    huge = "x" * (1024 * 1024)
    _make_csv(csv_path, f"site,user,password\nok,u1,{huge}\n")
    result = csv_import.read_csv(csv_path)
    assert result.summary.total == 1
    assert result.rows[0].password == huge


# ---------------------------------------------------------------------------
# Secret hygiene: no cell values in CLI captured output
# ---------------------------------------------------------------------------


def _create_vault_for_cli(tmp_dir: Path) -> Path:
    vault_path = tmp_dir / "vault.dat"
    v = vault.create_vault(vault_path, PASSPHRASE.encode("utf-8"))
    try:
        v.save()
    finally:
        v.lock()
    return vault_path


def test_cli_import_no_secrets_in_output(python, cli_env, tmp_dir):
    canary = "canary-password-unique-7391"
    vault_path = _create_vault_for_cli(tmp_dir)
    csv_path = tmp_dir / "import.csv"
    _make_csv(
        csv_path,
        f"site,user,password\nExample,alice,{canary}\nBad,u2,\n",
    )

    code, out, err = _run_csv(
        python,
        cli_env,
        ["import", str(vault_path), "--file", str(csv_path), "--dry-run"],
        stdin=f"{PASSPHRASE}\n",
    )
    combined = out + err
    assert code == 0, combined
    assert canary not in combined
    assert "alice" not in combined  # usernames are also kept out of CLI reports


def test_cli_import_dry_run_matches_real_import(python, cli_env, tmp_dir):
    vault_path = _create_vault_for_cli(tmp_dir)
    csv_path = tmp_dir / "import.csv"
    _make_csv(
        csv_path,
        "site,user,password,expiry\n"
        "ok,u1,p1,2027-01-01\n"
        "bad,u2,,\n"
        "bad2,u3,p2,01/02/2027\n",
    )

    code_dry, out_dry, err_dry = _run_csv(
        python,
        cli_env,
        ["import", str(vault_path), "--file", str(csv_path), "--dry-run"],
        stdin=f"{PASSPHRASE}\n",
    )
    combined_dry = out_dry + err_dry
    assert code_dry == 0, combined_dry

    code_real, out_real, err_real = _run_csv(
        python,
        cli_env,
        ["import", str(vault_path), "--file", str(csv_path)],
        stdin=f"{PASSPHRASE}\n",
    )
    combined_real = out_real + err_real
    assert code_real == 0, combined_real

    # Both runs report the same row-level skip reasons.
    for combined in (combined_dry, combined_real):
        assert "CSV import summary: 3 rows, 1 to import, 2 skipped" in combined
        assert "row 3: blank_password" in combined
        assert "row 4: ambiguous_date" in combined

    assert "Dry run - no changes made." in combined_dry
    assert "Imported 1 entries." in combined_real


def test_cli_import_overwrite_flag(python, cli_env, tmp_dir):
    vault_path = _create_vault_for_cli(tmp_dir)
    csv_path = tmp_dir / "import.csv"
    _make_csv(csv_path, "site,user,password\nExample,alice,newpass\n")

    # Seed vault with existing entry.
    v = vault.unlock(vault_path, PASSPHRASE.encode("utf-8"))
    try:
        v.set_entries({"entries": [{"site": "Example", "user": "alice", "password": "old"}]})
        v.save()
    finally:
        v.lock()

    # Without --overwrite the duplicate is skipped.
    code, out, err = _run_csv(
        python,
        cli_env,
        ["import", str(vault_path), "--file", str(csv_path)],
        stdin=f"{PASSPHRASE}\n",
    )
    assert code == 0, out + err
    assert "0 to import, 1 skipped" in out + err

    # With --overwrite the entry is replaced.
    code, out, err = _run_csv(
        python,
        cli_env,
        ["import", str(vault_path), "--file", str(csv_path), "--overwrite"],
        stdin=f"{PASSPHRASE}\n",
    )
    assert code == 0, out + err
    assert "0 to import, 0 skipped, 1 overwritten" in out + err

    v = vault.unlock(vault_path, PASSPHRASE.encode("utf-8"))
    try:
        entries = v.entries()["entries"]
        assert len(entries) == 1
        assert entries[0]["password"] == "newpass"
    finally:
        v.lock()


# ---------------------------------------------------------------------------
# Preview helpers
# ---------------------------------------------------------------------------


def test_preview_rows_never_include_password(tmp_dir):
    csv_path = tmp_dir / "import.csv"
    secret = "super-secret-preview-test"
    _make_csv(csv_path, f"site,user,password\nExample,alice,{secret}\n")
    result = csv_import.read_csv(csv_path)
    previews = csv_import.preview_rows(result.rows)
    assert len(previews) == 1
    preview = previews[0]
    assert preview.site == "Example"
    assert preview.user == "alice"
    assert secret not in str(preview)
    assert preview.expiry_status == "none"
    assert preview.decision == csv_import.ImportReason.IMPORT


def test_preview_expiry_statuses():
    from datetime import date, timedelta

    today = date.today()
    rows = [
        csv_import.ClassifiedRow(1, "a", "u", "p", expiry=(today + timedelta(days=90)).isoformat(), decision=csv_import.ImportReason.IMPORT),
        csv_import.ClassifiedRow(2, "b", "u", "p", expiry=(today + timedelta(days=14)).isoformat(), decision=csv_import.ImportReason.IMPORT),
        csv_import.ClassifiedRow(3, "c", "u", "p", expiry=(today + timedelta(days=3)).isoformat(), decision=csv_import.ImportReason.IMPORT),
        csv_import.ClassifiedRow(4, "d", "u", "p", expiry=(today - timedelta(days=5)).isoformat(), decision=csv_import.ImportReason.IMPORT),
        csv_import.ClassifiedRow(5, "e", "u", "p", expiry="bad", decision=csv_import.ImportReason.IMPORT),
        csv_import.ClassifiedRow(6, "f", "u", "p", expiry=None, decision=csv_import.ImportReason.IMPORT),
    ]
    previews = csv_import.preview_rows(rows)
    statuses = [p.expiry_status for p in previews]
    assert statuses == ["ok", "warn", "urgent", "expired", "invalid", "none"]
