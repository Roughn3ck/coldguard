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
