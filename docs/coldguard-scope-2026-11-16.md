# Coldguard — Scope & Security Requirements (v1)

- **Date:** 2026-11-16
- **Builder:** Slater (code owner). **Spec/Audit/Approval:** Garrison. **Product calls:** Kris.
- **Status:** scope draft — Kris + Slater to begin work from this file.
- **Provenance:** born from the ColdTax lesson. The old vault file was NOT broken — it was encrypted at rest and held. The leak was the **endpoint** (LocalSystem RAT scraping unlocked memory / password entry / keystrokes). Coldguard's design therefore separates at-rest protection from in-use protection, and endpoint hygiene stays a standing rule.

## 1. Naming & hygiene

- Working name: **Coldguard** (approved by Kris 2026-11-16). Do not reference `coldstack` in Coldguard trees, logs, or greps — the quarantined malware keeps that name.
- Quarantined evidence: `/mnt/shared/openclaw-workspace/garrison/evidence/coldstack-20261116/` (read-only, SHA-256 manifest). **Never execute anything in there.** Static analysis only, offline VM, no network, Garrison approval.

## 2. Non-negotiables (red lines)

1. No real secret enters Coldguard until it passes Garrison's pre-production audit. Until then, real secrets live in Bitwarden.
2. Vault file is **always ciphertext at rest** — on disk, in sync copies, in backups.
3. No network listeners, no telemetry, no auto-update fetching content in v1. Local-only binary.
4. No secrets in logs, temp files, crash dumps, or clipboard beyond the timed window.
5. Any change to the crypto spec requires Garrison sign-off before merge.
6. Build on the clean Linux/WSL host (FishTank). **Not** on the rebuilt Windows daily-driver until it is re-verified clean.

## 3. v1 scope

**In:** single-device desktop vault (Linux first). Master passphrase unlock. Entry CRUD (site, username, password, URI, notes, tags). Password generator (configurable length/charset). CSV import (from the old spreadsheet). Search/filter. Lock/unlock, auto-lock. Versioned local backups. **Token expiry tracking** (see §8 — Kris's first feature request; GitHub PAT rotated 2026-11-16, expires 2027-02-14, goes in as the reference entry).

**Out (v1):** sync across devices, server, browser extension, mobile, sharing, SSO, biometrics, breach-check APIs.

## 4. Threat model

Adversary: (a) offline attacker with the vault file + cloud copies → must face KDF + AEAD only; (b) memory-scraping/keylogging malware on an unlocked session → minimize plaintext lifetime, clipboard window, minimize RAM exposure, zeroize on lock/exit; (c) sync-channel observer → sees ciphertext only; (d) supply chain → minimal deps, vendored + pinned, reproducible build where feasible.

Not in v1 threat model: physical attacker with the unlocked machine (OS-level problem), malicious OS.

## 5. Cryptography spec (fixed for v1)

- **KDF:** Argon2id. Target params: m=64–256 MiB, t≥3, p≥4, tuned so unlock ≈ 1s on the slowest sanctioned device. Params stored in the vault header (versioned) so they can be raised later. Never SHA-256(password).
- **Cipher:** XChaCha20-Poly1305 or AES-256-GCM, random nonce per encryption, all fields authenticated. No unauthenticated metadata inside the ciphertext.
- **Key hierarchy:** master passphrase (+ optional keyfile) → Argon2id → **KEK**; random per-vault **DEK** (256-bit); KEK wraps DEK in the header (so master-password change = re-wrap DEK, not re-encrypt vault); vault body = DEK-encrypted entry store.
- **Comparisons:** constant-time everywhere a secret is compared.
- **Wrong-password path:** AEAD open fails → single generic "wrong master password or corrupted vault" error, no oracle, rate-limited locally (small delay).

## 6. Storage format v1

Single file. Header: magic, format version, KDF id + params, salt, wrapped-DEK, body nonce. Body: authenticated encrypted JSON (entries + metadata). Atomic writes (temp + fsync + rename). Keep last N=10 versioned backups (`.1`..`.10`) beside the vault; backups are ciphertext too.

## 7. App behavior requirements

- Unlock derives keys in memory only; **zeroize** key material on lock/exit (explicit wiping, not just GC).
- Auto-lock after 5 min idle (configurable, min 1 min). Lock on minimize optional.
- Clipboard copy auto-clears after 30s; show countdown; "copy password" is the default action.
- No vault data in logs; crash handler scrubs before dump. No secrets in core dumps — disable core dumps for the process.
- Single-instance file lock (no concurrent writers).
- UI never echoes the master password; no password in process args/env/argv visibility.

## 8. Token expiry tracking (Kris requirement)

Entries may carry an optional **expiry date** (ISO). Dashboard/list shows a "Expiring" section: T-30 warning, T-7 urgent, expired = red. Non-secret semantics only (site name + expiry), usable for PATs/API tokens/any dated credential. First entry: GitHub PAT, expires 2027-02-14. Rotation checklist links the entry to its replacement.

## 9. Migration path

- Import the existing spreadsheet via CSV (never screenshot, never paste secrets into chat).
- Old `key_vault.encrypted` contents migrate **only after** the rotation sweep confirms every secret in it was rotated/burned (PAT revocation confirmed 2026-11-16).
- Purge the spreadsheet from disk **and** every sync copy/version history after import completes.

## 10. Cross-device (phase 2, not v1)

Ciphertext-only sync: the vault file syncs via Syncthing between own nodes or the existing SD-card rotation lane. Versioned backups make sync conflicts recoverable. **No zero-knowledge server, no escrow, no plaintext ever leaves the device.** B: is a single disk — the SD lane is the recovery path.

## 11. Testing requirements

KDF timing on target hardware; AEAD known-answer vectors; tamper rejection on every header field; wrong-password path; lock/zeroize verification; backup rotation; CSV import fuzz (malformed rows never crash, never log secrets); concurrency lock test.

## 12. Audit gate (pre-production)

Garrison audit before any real secret is stored: code review, crypto review vs §5, endpoint-hygiene tests (lock/zeroize/clipboard), backup/restore drill. Audit report filed to `garrison/evidence/`-style path. Only after a pass does Coldguard hold real secrets; Bitwarden remains the public recommendation throughout.

## 13. Roles & comms

- Slater: implementation, PRs, tests.
- Garrison: this spec, crypto sign-off, audit, key-custody rules.
- Kris: product decisions, naming, public comms.
- Protocol: crypto changes → Garrison before merge. Any execution of quarantined/anomalous binaries → denied by default.

## 14. Suggested milestones

1. Crypto core + format + known-answer tests (no UI).
2. CLI vault (create/unlock/add/get/list/lock) — proves the core.
3. Desktop UI (Linux), auto-lock, clipboard timer, backups.
4. CSV import + expiry tracking.
5. Garrison audit → real secrets allowed.
6. Phase 2: ciphertext-only sync.
