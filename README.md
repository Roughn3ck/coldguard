# Coldguard

Local-first password vault. See [`docs/coldguard-scope-2026-11-16.md`](docs/coldguard-scope-2026-11-16.md).

## Milestone 1 status

The milestone 1 crypto core is complete and fully tested. The suite covers
Argon2id KDF known-answer vectors (RFC 9106 profile), AEAD round-trips and
tamper rejection, DEK wrapping/unwrapping, vault create/unlock/change
passphrase, header tamper detection including KDF downgrade defence, explicit
zeroize on lock, versioned backup rotation, atomic crash-safe writes, and
single-instance file locking. **35 tests passing.** See [`docs/SECURITY-NOTES.md`](docs/SECURITY-NOTES.md)
for the security model, `zeroize()` limitations, and the post-v1 upgrade path.

## v1 feature-complete

Coldguard v1 is feature-complete as of milestone 4.

### CLI commands (`coldguard`)

- `init <path>` — create a new encrypted vault.
- `add <path>` — add an entry (manual password or generated).
- `generate` — generate a strong password.
- `get <path> --site <site> [--show]` — copy password to clipboard or print it.
- `list <path> [--tag <tag>]` — list entries with expiry status.
- `expiring <path>` — show entries grouped by expiry urgency.
- `import <path> --file <csv> [--dry-run] [--overwrite]` — import from CSV.
- `changepass <path>` — change the master passphrase.
- `doctor [path]` — environment/hardening check and optional vault header inspection.

### Desktop UI (`coldguard-ui`)

- Unlock vault with master passphrase.
- Search/filter entry list.
- Add, edit, delete entries.
- Copy password to clipboard with configurable auto-clear timer.
- Reveal/hide password in detail pane.
- Import CSV with dry-run preview table (no password column).
- Settings: auto-lock idle time, lock on minimize, clipboard clear seconds.
- Change master passphrase.

### Security & storage

- Vault file is always ciphertext at rest.
- Argon2id KDF + AES-256-GCM, random nonces, KEK/DEK key hierarchy.
- Atomic writes with local versioned backups (`.1` … `.10`).
- Single-instance file lock prevents concurrent writers.
- Process hardening disables core dumps and marks the process non-dumpable.
- No secrets in logs, crash dumps, or command-line arguments.

See [`CHANGELOG.md`](CHANGELOG.md) for the milestone audit trail.
