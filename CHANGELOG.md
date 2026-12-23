# Coldguard Changelog

## v1.0.0 — 2026-11-30

Milestone 4 (CSV import) completes the v1 feature set.

### Added

- `coldguard import <vault> --file <csv> [--dry-run] [--overwrite]` CLI command.
  - Standard-library CSV parser with flexible, case-insensitive header matching.
  - Resilient to BOM, latin-1 fallback, ragged rows, bad quoting, embedded newlines, blank passwords, and invalid/ambiguous dates.
  - Duplicate detection on `(site, username)`; `--overwrite` replaces existing entries.
  - Reports row numbers and reason codes only — never cell values.
- Desktop UI import dialog with dry-run preview table.
  - Columns: row, site, username, expiry status, decision, reason.
  - No password column is rendered.
  - Confirm import / Cancel flow with optional "Replace existing duplicates" toggle.
- Headless CSV import module (`coldguard.csv_import`) shared by CLI and UI.

### Audit trail

- M1 sign-off: crypto core frozen (format, kdf, keys, aead, vault).
- M2 pass: CLI vault commands layered on frozen core.
- M3 pass: Tkinter desktop UI + M3.1 fix for UI process hardening and clipboard exception scrubbing.
- M4: 91 tests passing; fuzz suite verifies malformed rows never crash and no captured output contains secret cell values.

## v1.1.0 — 2026-12-24

First public release, MIT licensed. v1.0.0 feature set (crypto core, CLI, desktop UI, CSV import) plus:

- UI polish: dark theme, icons, styled entry list, status bar with idle-lock countdown, password strength meter, keyboard shortcuts.
- Windows builds: standalone `Coldguard.exe` (desktop) and `coldguard-cli.exe` via GitHub Actions `windows-latest` + PyInstaller, attached to the v1.1.0 release.
- Release engineering: CI workflow (tag-push + dispatch), public README with honest threat model.
