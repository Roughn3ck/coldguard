# Coldguard 🌊

**A local-first, offline, open-source password manager.** Your vault is one encrypted file on your own disk. No server, no account, no cloud, no network — ever.

```
██████╗ ██████╗  █████╗ ██████╗ ██╗   ██╗██╗
██╔══██╗██╔══██╗██╔══██╗██╔══██╗██║   ██║██║
██║  ██║██████╔╝███████║██████╔╝██║   ██║██║
██║  ██║██╔══██╗██╔══██║██╔══██╗██║   ██║██║
██████╔╝██║  ██║██║  ██║██████╔╝╚██████╔╝███████╗
╚═════╝ ╚═╝  ╚═╝╚═╝  ╚═╝╚═════╝  ╚═════╝ ╚══════╝
```

## Why Coldguard

- **Zero network.** Coldguard makes no network connections — no sync, no telemetry, no auto-update fetches, no breach-check APIs. It cannot leak your vault to the internet because it has no code path that talks to it.
- **One encrypted file.** Your whole vault is a single ciphertext file. Backups (`.1`–`.10`) are ciphertext too. Copy the file anywhere — a USB stick, your own cloud drive — and anyone holding it faces Argon2id and authenticated encryption, nothing else.
- **Auditable core.** The entire crypto core is ~600 lines of Python with three pinned dependencies. Small enough to actually read. Known-answer test vectors from RFC 9106 and tamper tests on every header field.

## Features

### Security model
- Argon2id key derivation (64 MiB / t=3 / p=4 defaults, parameters versioned in the vault header and raisable)
- KEK/DEK key hierarchy — changing your master passphrase re-wraps the key, never re-encrypts the vault
- AES-256-GCM authenticated encryption with the full header bound as associated data (tamper-evident)
- Single generic error on wrong passphrase — no oracle distinguishing wrong password from corruption
- Core dumps disabled and non-dumpable process at entry (CLI and desktop app)
- Explicit key zeroization on lock; auto-lock after idle (default 5 min, min 1)
- Clipboard copies auto-clear after 30 seconds (countdown shown); vault locks before the countdown starts
- Atomic writes — crash-safe; versioned ciphertext backups rotate automatically
- Single-instance file lock — no concurrent writers

### Password manager features
- Entry CRUD: site, username, password, URI, notes, tags
- Password generator (configurable length/charset)
- Search and tag filter
- **Token/credential expiry tracking** — T-30 warning, T-7 urgent, expired highlighted; never miss a PAT rotation again
- CSV import with dry-run preview (from spreadsheets or other managers)
- Password strength meter
- Dark theme desktop UI + full CLI — same vault file, both work everywhere

## Quick start

```bash
git clone https://github.com/executivemind/coldguard.git
cd coldguard
python3 -m venv .venv
.venv/bin/pip install -e .
.venv/bin/pip install argon2-cffi==25.1.0 cryptography==41.0.7

# Create a vault (Linux: also `sudo apt install python3-tk` for the UI)
.venv/bin/coldguard init ~/vault.dat

# Linux: use the desktop app
.venv/bin/coldguard-ui --vault ~/vault.dat

# Windows: download Coldguard.exe from the releases page and double-click

# Or the CLI
.venv/bin/coldguard add ~/vault.dat --site example.com --user you
.venv/bin/coldguard get ~/vault.dat --site example.com   # copies to clipboard, clears in 30s
.venv/bin/coldguard list ~/vault.dat
.venv/bin/coldguard expiring ~/vault.dat
```

Requirements: Python 3.11+, Linux (WSL works with WSLg). Windows: download the standalone `Coldguard.exe` from the [releases page](https://github.com/Roughn3ck/coldguard/releases) — no install needed.

## Threat model (honest limits)

**Coldguard defends against:**
- Offline attackers with your vault file (KDF + AEAD — they get ciphertext, nothing else)
- Memory-scraping attempts against a locked vault (keys are zeroized on lock; the process is non-dumpable)
- Vault file corruption and partial writes (atomic writes + authenticated encryption)
- Header tampering including KDF downgrade (every header field is authenticated)

**Coldguard does NOT defend against:**
- Malware already running as your user or root while the vault is **unlocked** (that's endpoint hygiene — keep your OS clean; this project exists because of exactly that lesson)
- A gun to your head (no duress features)
- Physical possession of an unlocked machine

See `docs/SECURITY-NOTES.md` for the full model, including the honest limits of Python-level zeroization.

## Crypto spec (short version)

```
master passphrase ──Argon2id──▶ KEK ──wrap──▶ header[wrapped_DEK]
                                     ▲
random 256-bit DEK ──────────────────┘
       │
       └──AES-256-GCM──▶ encrypted entry body (header bound as AAD)
```

## Development

```bash
.venv/bin/python -m pytest -q    # 97 tests
```

Tests cover: RFC 9106 KDF vectors, AEAD known-answer + tamper on every header field, wrong-password generic-error path, zeroize-on-lock, backup rotation, atomic-write crash simulation, single-instance locking, CLI end-to-end, CSV import fuzz (malformed input never crashes, never echoes cell values), UI logic headless.

## License

MIT — see [LICENSE](LICENSE). Use it, fork it, read it. The best password manager is one you can actually audit.

---

*Named for the cold storage it keeps your secrets in. Built local-first, released open.*
