# Coldguard — Security Notes

**Scope:** milestone 1 crypto core hardening pass.  
**Auditor:** Garrison.  
**Context:** Bitwarden architecture review feedback and the follow-up hardening
pass for the crypto core.

## 1. `zeroize()` is best-effort at the Python level

`coldguard.keys.zeroize()` overwrites a mutable `bytearray` with zeros and then
deletes the local reference. This is the strongest wipe available to pure Python
code, but it cannot guarantee complete erasure of sensitive material:

- Immutable `bytes` objects (e.g., intermediate values produced by libraries)
  cannot be overwritten; only the `bytearray` references Coldguard controls can.
- The Python interpreter, memory allocator, and OS may keep copies in caches,
  swap, core dumps, or garbage-collected pages.
- Some libraries may internally duplicate key material.

Because of these limits, zeroize is a defence-in-depth measure, not a guarantee.
The real protection comes from minimising the lifetime of unlocked secrets (see
§2).

## 2. RAM-secret lifetime plan

### v1 (current)

- Keep the DEK and plaintext as mutable `bytearray` buffers only while the
  vault is unlocked.
- `Vault.lock()` explicitly zeroizes both buffers and releases the process file
  lock.
- Auto-lock after idle time (5 min default, configurable down to 1 min) and on
  minimise/lock signals.
- Disable core dumps for the process and scrub secrets from any crash handler.
- Clipboard copies auto-clear after 30 s with a visible countdown.

This model assumes a clean endpoint. It does not stop a memory-scraping RAT on
an already-unlocked machine; endpoint hygiene remains a standing rule.

### Post-v1 upgrade path

The Bitwarden-style target is to keep key material out of ordinary process
memory:

- Encrypted-in-RAM secret store: wrap the DEK with a per-session key held in an
  OS-protected enclave such as `memfd_secret`, the kernel keyring, or a
  mlock-ed region.
- Evaluate a Rust core for the crypto primitive layer. Rust enables explicit
  zeroization (`Zeroize`), avoids interpreter-level copies, and can expose a
  small C API/FFI surface to the Python UI.
- These upgrades require Garrison crypto sign-off before any real secret is
  migrated into Coldguard. Until then Bitwarden remains the recommended store
  for production credentials.

## 3. The `ctypes.memset` segfault story

During the hardening pass we tried replacing the Python `for`-loop wipe with
`ctypes.memset(addressof(buf), 0, len(buf))`. This approach was abandoned:

- A `bytearray` can move or be resized by the interpreter; its internal
  buffer address is not guaranteed stable.
- `ctypes` does not provide a safe, public way to pin the `bytearray` backing
  memory, so `memset` risked writing into the wrong memory and segfaulting.
- A simple loop assignment is equivalent at the Python object level and is
  deterministic across interpreters, so that is what `zeroize()` uses.

The loop is not a memory-security panacea (see §1), but it is the correct
choice given the v1 Python runtime constraints.

## 4. Audit flags closed in this pass

1. Argon2id known-answer test added using the RFC 9106 parameter profile and
   cross-checked against published sources.
2. KDF parameter minimums enforced on unlock (downgrade defence) and on create
   for default-parameter vaults.
3. AEAD associated-data coverage verified: tampering any header field or the
   body nonce causes a generic unlock failure.
4. `zeroize()` limitations documented with the post-v1 upgrade plan.
