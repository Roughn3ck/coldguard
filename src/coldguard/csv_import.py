"""Headless CSV import logic for Coldguard.

All parsing, classification, and validation live here so the CLI and UI share
a single implementation.  The module uses only the Python standard library and
never logs, prints, or raises secret values.  Error messages reference row
numbers and column names only.
"""

from __future__ import annotations

import csv
import datetime
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

# Allow 2 MiB per field so fuzz tests with huge cells do not crash.
_MAX_FIELD_SIZE = 2 * 1024 * 1024
csv.field_size_limit(_MAX_FIELD_SIZE)

# Flexible header matching.  Keys are canonical column names; values are
# accepted aliases (case-insensitive).  Aliases are stripped of spaces,
# underscores, and hyphens before comparison.
_HEADER_ALIASES: dict[str, tuple[str, ...]] = {
    "site": ("name", "site", "title"),
    "user": ("username", "user", "login", "email"),
    "password": ("password", "pass", "passwd"),
    "uri": ("uri", "url", "link", "website"),
    "notes": ("notes", "note", "comment", "comments"),
    "tags": ("tags", "tag", "category", "folder"),
    "expiry": ("expiry", "expiration", "expires", "expiredate", "expire_date", "expdate", "exp_date", "dateexpires", "expirydate", "expiry_date"),
}

_REQUIRED_COLUMNS = ("site", "user", "password")


# ---------------------------------------------------------------------------
# Data classes
# ---------------------------------------------------------------------------

class ImportReason:
    """Decision / reason codes for import classification."""

    IMPORT = "import"
    OVERWRITE = "overwrite"
    SKIP_MALFORMED_CSV = "malformed_csv"
    SKIP_WRONG_COLUMN_COUNT = "wrong_column_count"
    SKIP_MISSING_SITE = "missing_site"
    SKIP_MISSING_USERNAME = "missing_username"
    SKIP_BLANK_PASSWORD = "blank_password"
    SKIP_INVALID_DATE = "invalid_date"
    SKIP_AMBIGUOUS_DATE = "ambiguous_date"
    SKIP_DUPLICATE = "duplicate"


@dataclass
class HeaderResult:
    """Result of parsing a CSV header row."""

    columns: dict[str, int]  # canonical name -> column index
    missing: list[str]  # required canonical names missing from the header
    ok: bool


@dataclass
class ClassifiedRow:
    """One CSV row after parsing and classification."""

    row_number: int
    site: str
    user: str
    password: str
    uri: str | None = None
    notes: str | None = None
    tags: list[str] = field(default_factory=list)
    expiry: str | None = None
    decision: str = ImportReason.IMPORT
    reason: str | None = ImportReason.IMPORT

    def is_imported(self) -> bool:
        return self.decision in (ImportReason.IMPORT, ImportReason.OVERWRITE)


@dataclass
class PreviewRow:
    """Non-secret preview of a classified row for the UI dry-run table."""

    row_number: int
    site: str
    user: str
    expiry_status: str
    decision: str
    reason: str | None


@dataclass
class ImportSummary:
    """Counts produced by a classification."""

    total: int
    imported: int
    skipped: int
    overwritten: int


@dataclass
class ImportResult:
    """Complete result of a CSV import classification."""

    rows: list[ClassifiedRow]
    summary: ImportSummary
    header_error: str | None = None


# ---------------------------------------------------------------------------
# Header parsing
# ---------------------------------------------------------------------------


def _normalize_header(value: str) -> str:
    """Normalize a header cell for flexible matching."""
    return re.sub(r"[\s_\-]", "", value).lower()


def parse_header(headers: list[str]) -> HeaderResult:
    """Map raw CSV headers to canonical column names.

    Returns a :class:`HeaderResult` describing which canonical columns were
    found and which required columns are missing.  The result never contains
    cell values from data rows.
    """
    columns: dict[str, int] = {}
    seen: set[str] = set()
    for idx, raw in enumerate(headers):
        normalized = _normalize_header(raw)
        for canonical, aliases in _HEADER_ALIASES.items():
            if normalized in aliases and canonical not in seen:
                columns[canonical] = idx
                seen.add(canonical)
                break

    missing = [col for col in _REQUIRED_COLUMNS if col not in columns]
    return HeaderResult(columns=columns, missing=missing, ok=len(missing) == 0)


# ---------------------------------------------------------------------------
# Decoding
# ---------------------------------------------------------------------------


def _decode_bytes(data: bytes) -> str:
    """Decode CSV bytes, preferring UTF-8 with BOM support.

    If strict UTF-8 decoding fails, falls back to latin-1, which is defined for
    every byte value.  This makes the import resilient to legacy exports
    without crashing or exposing cell contents.
    """
    for encoding in ("utf-8-sig", "utf-8"):
        try:
            return data.decode(encoding)
        except UnicodeDecodeError:
            continue
    return data.decode("latin-1")


# ---------------------------------------------------------------------------
# CSV parsing (never raises on malformed rows)
# ---------------------------------------------------------------------------


def _read_csv_rows(text: str) -> tuple[list[str] | None, list[tuple[int, list[str]]], list[tuple[int, str]]]:
    """Parse CSV text into a header and data rows.

    Returns ``(header_row, data_rows, parse_errors)`` where each data row is a
    ``(logical_row_number, cells)`` tuple and each parse error is a
    ``(row_number, reason_code)`` pair.  The parser tries a full-file parse
    first so embedded newlines inside quoted fields work; if the file is
    malformed (e.g. unclosed quotes) it falls back to line-by-line parsing and
    skips the offending physical lines.
    """
    lines = text.splitlines()
    if not lines:
        return None, [], []

    try:
        header_row = next(csv.reader([lines[0]]))
    except csv.Error:
        return None, [], [(1, ImportReason.SKIP_MALFORMED_CSV)]

    data_lines = lines[1:]
    data_rows: list[tuple[int, list[str]]] = []
    parse_errors: list[tuple[int, str]] = []

    # Full-file parse: supports embedded newlines inside quoted fields.
    try:
        reader = csv.reader(data_lines)
        for row_number, row in enumerate(reader, start=2):
            data_rows.append((row_number, row))
        return header_row, data_rows, []
    except csv.Error:
        data_rows.clear()
        parse_errors.clear()

    # Fallback: parse each physical line independently.  Lines that still
    # fail (unclosed quotes, etc.) are recorded as skip reasons.
    for offset, line in enumerate(data_lines, start=2):
        if not line.strip():
            continue
        try:
            row = next(csv.reader([line]))
            data_rows.append((offset, row))
        except csv.Error:
            parse_errors.append((offset, ImportReason.SKIP_MALFORMED_CSV))

    return header_row, data_rows, parse_errors


def read_csv(path: str | Path) -> ImportResult:
    """Read and classify a CSV file without touching a vault.

    This is the primary headless entry point.  It decodes the file, parses the
    header, classifies every data row, and returns an :class:`ImportResult`.
    Malformed rows are recorded as skip reasons rather than raised.
    """
    path = Path(path)
    text = _decode_bytes(path.read_bytes())
    raw_headers, data_rows, parse_errors = _read_csv_rows(text)

    if raw_headers is None:
        return ImportResult(
            rows=[],
            summary=ImportSummary(total=0, imported=0, skipped=0, overwritten=0),
            header_error="header: empty or unreadable CSV file",
        )

    if not any(cell.strip() for cell in raw_headers):
        return ImportResult(
            rows=[],
            summary=ImportSummary(total=0, imported=0, skipped=0, overwritten=0),
            header_error="header: empty or unreadable CSV file",
        )

    header = parse_header(raw_headers)
    if not header.ok:
        names = ", ".join(header.missing)
        return ImportResult(
            rows=[],
            summary=ImportSummary(total=0, imported=0, skipped=0, overwritten=0),
            header_error=f"header: missing required column(s): {names}",
        )

    classified: list[ClassifiedRow] = []
    seen_keys: set[tuple[str, str]] = set()

    for row_number, raw_row in data_rows:
        result = _classify_one_row(raw_row, row_number, header, seen_keys)
        if result.is_imported():
            seen_keys.add((result.site.lower(), result.user.lower()))
        classified.append(result)

    for row_number, reason in parse_errors:
        classified.append(
            ClassifiedRow(
                row_number=row_number,
                site="",
                user="",
                password="",
                decision=reason,
                reason=reason,
            )
        )

    # Keep rows in logical order for stable reporting.
    classified.sort(key=lambda r: r.row_number)
    summary = _summarize(classified)
    return ImportResult(rows=classified, summary=summary, header_error=None)


def classify_against_vault(
    path: str | Path,
    existing_entries: list[dict[str, Any]],
    overwrite: bool = False,
) -> ImportResult:
    """Read a CSV file and classify rows against an existing vault.

    Duplicate detection uses ``(site, user)`` case-insensitive.  Existing
    entries are checked before CSV rows are processed, so a CSV row that
    duplicates a vault entry is skipped (or marked for overwrite when
    ``overwrite`` is True).
    """
    base = read_csv(path)
    if base.header_error is not None:
        return base

    existing_keys: set[tuple[str, str]] = set()
    for entry in existing_entries:
        site = str(entry.get("site", "")).strip()
        user = str(entry.get("user", "")).strip()
        if site and user:
            existing_keys.add((site.lower(), user.lower()))

    seen_keys: set[tuple[str, str]] = set(existing_keys)
    reclassified: list[ClassifiedRow] = []

    for row in base.rows:
        if not row.is_imported():
            reclassified.append(row)
            continue

        key = (row.site.lower(), row.user.lower())
        if key in seen_keys:
            if overwrite:
                row.decision = ImportReason.OVERWRITE
                row.reason = ImportReason.OVERWRITE
            else:
                row.decision = ImportReason.SKIP_DUPLICATE
                row.reason = ImportReason.SKIP_DUPLICATE
        else:
            row.reason = ImportReason.IMPORT
            seen_keys.add(key)
        reclassified.append(row)

    summary = _summarize(reclassified)
    return ImportResult(rows=reclassified, summary=summary, header_error=None)


def _classify_one_row(
    raw_row: list[str],
    row_number: int,
    header: HeaderResult,
    seen_keys: set[tuple[str, str]],
) -> ClassifiedRow:
    """Parse and classify a single CSV data row."""
    expected = len(header.columns)
    actual = len(raw_row)
    if actual != expected:
        return ClassifiedRow(
            row_number=row_number,
            site="",
            user="",
            password="",
            decision=ImportReason.SKIP_WRONG_COLUMN_COUNT,
            reason=ImportReason.SKIP_WRONG_COLUMN_COUNT,
        )

    def col(name: str) -> str:
        idx = header.columns.get(name)
        if idx is None or idx >= actual:
            return ""
        return raw_row[idx].strip()

    site = col("site")
    user = col("user")
    password = col("password")
    uri = col("uri") or None
    notes = col("notes") or None
    tags = _parse_tags(col("tags"))
    expiry_raw = col("expiry")
    expiry, expiry_reason = _parse_expiry(expiry_raw)

    if not site:
        return ClassifiedRow(
            row_number=row_number,
            site=site,
            user=user,
            password=password,
            decision=ImportReason.SKIP_MISSING_SITE,
            reason=ImportReason.SKIP_MISSING_SITE,
        )
    if not user:
        return ClassifiedRow(
            row_number=row_number,
            site=site,
            user=user,
            password=password,
            decision=ImportReason.SKIP_MISSING_USERNAME,
            reason=ImportReason.SKIP_MISSING_USERNAME,
        )
    if not password:
        return ClassifiedRow(
            row_number=row_number,
            site=site,
            user=user,
            password=password,
            decision=ImportReason.SKIP_BLANK_PASSWORD,
            reason=ImportReason.SKIP_BLANK_PASSWORD,
        )

    if expiry_raw and expiry is None:
        reason = (
            ImportReason.SKIP_AMBIGUOUS_DATE
            if expiry_reason == "ambiguous"
            else ImportReason.SKIP_INVALID_DATE
        )
        return ClassifiedRow(
            row_number=row_number,
            site=site,
            user=user,
            password=password,
            uri=uri,
            notes=notes,
            tags=tags,
            expiry=expiry_raw or None,
            decision=reason,
            reason=reason,
        )

    key = (site.lower(), user.lower())
    if key in seen_keys:
        return ClassifiedRow(
            row_number=row_number,
            site=site,
            user=user,
            password=password,
            uri=uri,
            notes=notes,
            tags=tags,
            expiry=expiry,
            decision=ImportReason.SKIP_DUPLICATE,
            reason=ImportReason.SKIP_DUPLICATE,
        )

    return ClassifiedRow(
        row_number=row_number,
        site=site,
        user=user,
        password=password,
        uri=uri,
        notes=notes,
        tags=tags,
        expiry=expiry,
        decision=ImportReason.IMPORT,
        reason=ImportReason.IMPORT,
    )


def _parse_tags(value: str) -> list[str]:
    if not value:
        return []
    return [t.strip() for t in value.split(",") if t.strip()]


def _parse_expiry(value: str) -> tuple[str | None, str | None]:
    """Parse an expiry date.

    Returns ``(iso_date, reason)``.  ``iso_date`` is None when the value is
    invalid or ambiguous.  ``reason`` is ``"ambiguous"`` for slash-separated
    dates and ``"invalid"`` for other unparseable values.
    """
    if not value:
        return None, None
    stripped = value.strip()
    if not stripped:
        return None, None

    # Slash-separated dates are always ambiguous (DD/MM/YYYY vs MM/DD/YYYY).
    if "/" in stripped:
        return None, "ambiguous"

    try:
        date = datetime.date.fromisoformat(stripped)
    except ValueError:
        return None, "invalid"

    return date.isoformat(), None


def _summarize(rows: list[ClassifiedRow]) -> ImportSummary:
    imported = sum(1 for r in rows if r.decision == ImportReason.IMPORT)
    overwritten = sum(1 for r in rows if r.decision == ImportReason.OVERWRITE)
    skipped = len(rows) - imported - overwritten
    return ImportSummary(
        total=len(rows),
        imported=imported,
        skipped=skipped,
        overwritten=overwritten,
    )


# ---------------------------------------------------------------------------
# Preview / application helpers
# ---------------------------------------------------------------------------


def preview_rows(rows: list[ClassifiedRow]) -> list[PreviewRow]:
    """Build non-secret preview rows for a dry-run table.

    Passwords are never included in the returned rows.  The expiry status is a
    short label such as ``ok``, ``warn``, ``urgent``, ``expired``, ``invalid``,
    or ``none``.
    """
    result: list[PreviewRow] = []
    for row in rows:
        expiry_status = _expiry_status(row.expiry)
        result.append(
            PreviewRow(
                row_number=row.row_number,
                site=row.site,
                user=row.user,
                expiry_status=expiry_status,
                decision=row.decision,
                reason=row.reason,
            )
        )
    return result


def _expiry_status(expiry: str | None) -> str:
    if not expiry:
        return "none"
    try:
        date = datetime.date.fromisoformat(expiry)
    except ValueError:
        return "invalid"
    today = datetime.date.today()
    delta = (date - today).days
    if delta < 0:
        return "expired"
    if delta <= 7:
        return "urgent"
    if delta <= 30:
        return "warn"
    return "ok"


def rows_to_entries(rows: list[ClassifiedRow]) -> list[dict[str, Any]]:
    """Convert classified rows that should be imported into vault entries."""
    entries: list[dict[str, Any]] = []
    for row in rows:
        if not row.is_imported():
            continue
        entry: dict[str, Any] = {
            "site": row.site,
            "user": row.user,
            "password": row.password,
        }
        if row.uri:
            entry["uri"] = row.uri
        if row.notes:
            entry["notes"] = row.notes
        if row.tags:
            entry["tags"] = row.tags
        if row.expiry:
            entry["expiry"] = row.expiry
        entries.append(entry)
    return entries


def merge_entries(
    existing_entries: list[dict[str, Any]],
    rows: list[ClassifiedRow],
) -> list[dict[str, Any]]:
    """Merge classified CSV rows into existing vault entries.

    Rows marked ``OVERWRITE`` replace the existing entry with the same
    ``(site, user)`` key; rows marked ``IMPORT`` are appended.  Skipped rows
    are ignored.
    """
    entries: list[dict[str, Any]] = list(existing_entries)
    index: dict[tuple[str, str], int] = {}
    for i, entry in enumerate(entries):
        site = str(entry.get("site", "")).strip()
        user = str(entry.get("user", "")).strip()
        if site and user:
            index[(site.lower(), user.lower())] = i

    for row in rows:
        if not row.is_imported():
            continue
        entry: dict[str, Any] = {
            "site": row.site,
            "user": row.user,
            "password": row.password,
        }
        if row.uri:
            entry["uri"] = row.uri
        if row.notes:
            entry["notes"] = row.notes
        if row.tags:
            entry["tags"] = row.tags
        if row.expiry:
            entry["expiry"] = row.expiry

        key = (row.site.lower(), row.user.lower())
        if row.decision == ImportReason.OVERWRITE and key in index:
            entries[index[key]] = entry
        else:
            entries.append(entry)
            index[key] = len(entries) - 1

    return entries


def apply_import(
    vault: Any,
    rows: list[ClassifiedRow],
) -> int:
    """Merge classified rows into an unlocked vault and save it.

    Returns the number of entries written.  The caller must unlock and lock
    the vault.  ``vault`` is typed as ``Any`` to avoid importing the crypto
    core from this headless module.
    """
    data = vault.entries()
    entries = data.get("entries", [])
    merged = merge_entries(entries, rows)
    if merged == entries:
        return 0
    data["entries"] = merged
    vault.set_entries(data)
    vault.save()
    return sum(1 for r in rows if r.is_imported())
