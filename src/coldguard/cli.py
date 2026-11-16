"""Coldguard CLI — milestone 2.

A thin command-line interface layered on the audited crypto core.  The CLI
never accepts secrets via arguments or environment variables; all passwords
and passphrases are prompted with ``getpass`` or generated in-process.
"""

from __future__ import annotations

import argparse
import ctypes
import datetime
import getpass
import hmac
import os
import resource
import secrets
import shutil
import string
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

from . import VaultError, VaultLockedError, aead, format, keys, kdf, vault

# Linux prctl constants.
PR_SET_DUMPABLE = 4
PR_GET_DUMPABLE = 3

# Hardening marker so `coldguard doctor` can verify the entry path ran.
_HARDENING_ENV_VAR = "COLDGUARD_HARDENING_APPLIED"

# Default password generator settings.
_DEFAULT_PASSWORD_LENGTH = 24
_MIN_PASSWORD_LENGTH = 8
_MAX_PASSWORD_LENGTH = 128

# ---------------------------------------------------------------------------
# Common-password blocklist (embedded, ~100 entries).
# ---------------------------------------------------------------------------

_COMMON_PASSWORDS = frozenset(
    [
        "password",
        "password1",
        "password12",
        "password123",
        "password1234",
        "qwerty",
        "qwerty1",
        "qwerty12",
        "qwerty123",
        "qwertyuiop",
        "123456",
        "1234567",
        "12345678",
        "123456789",
        "1234567890",
        "123123",
        "111111",
        "000000",
        "abc123",
        "letmein",
        "welcome",
        "welcome1",
        "welcome12",
        "welcome123",
        "admin",
        "admin1",
        "admin12",
        "admin123",
        "root",
        "root123",
        "user",
        "user1",
        "user123",
        "login",
        "login1",
        "login123",
        "guest",
        "guest1",
        "guest123",
        "monkey",
        "dragon",
        "master",
        "master1",
        "master123",
        "sunshine",
        "sunshine1",
        "football",
        "baseball",
        "iloveyou",
        "iloveyou1",
        "trustno1",
        "princess",
        "princess1",
        "superman",
        "batman",
        "spiderman",
        "whatever",
        "whatever1",
        "starwars",
        "starwars1",
        "startrek",
        "startrek1",
        "harley",
        "hunter",
        "hunter1",
        "hunter12",
        "hunter123",
        "ranger",
        "ranger1",
        "thomas",
        "robert",
        "michael",
        "jordan",
        "maggie",
        "buster",
        "buster1",
        "buster12",
        "buster123",
        "daniel",
        "andrew",
        "joshua",
        "pepper",
        "ginger",
        "tigger",
        "matthew",
        "amanda",
        "ashley",
        "jessica",
        "abcd1234",
        "a1234567",
        "zaq12wsx",
        "1q2w3e4r",
        "1qaz2wsx",
        "qazwsx",
        "qazwsx1",
        "qazwsx12",
        "qazwsx123",
        "mynoob",
        "654321",
        "666666",
        "7777777",
        "888888",
        "999999",
        "passw0rd",
        "pass1234",
        "secret",
        "secret1",
        "secret12",
        "secret123",
        "access",
        "access1",
        "access123",
        "changeme",
        "changeme1",
        "changeme123",
        "default",
        "default1",
        "default123",
        "p@ssw0rd",
        "Password1",
        "Password12",
        "Password123",
        "Password1234",
        "Password12345",
    ]
)



# ---------------------------------------------------------------------------
# Hardening
# ---------------------------------------------------------------------------


def _harden_process() -> None:
    """Disable core dumps and mark the process non-dumpable at startup."""
    try:
        resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
    except Exception:
        # Best-effort; continue and report via doctor.
        pass
    try:
        libc = ctypes.CDLL(None)
        libc.prctl(PR_SET_DUMPABLE, 0, 0, 0, 0)
    except Exception:
        # May not be available in some environments; doctor will report it.
        pass
    os.environ[_HARDENING_ENV_VAR] = "1"


def _dumpable_state() -> tuple[int | None, tuple[int, int]]:
    """Return (dumpable_flag, (rlimit_core_soft, rlimit_core_hard))."""
    dumpable: int | None = None
    try:
        libc = ctypes.CDLL(None)
        dumpable = libc.prctl(PR_GET_DUMPABLE, 0, 0, 0, 0)
    except Exception:
        pass
    try:
        rlimit = resource.getrlimit(resource.RLIMIT_CORE)
    except Exception:
        rlimit = (None, None)
    return dumpable, rlimit


# ---------------------------------------------------------------------------
# Secret input helpers
# ---------------------------------------------------------------------------


def _check_no_cli_secrets(args: list[str]) -> None:
    """Reject obviously secret-bearing CLI arguments to prevent accidents."""
    forbidden_prefixes = (
        "--password=",
        "--passphrase=",
        "--master-password=",
        "-p=",
    )
    forbidden_flags = {
        "--password",
        "--passphrase",
        "--master-password",
        "--master-passphrase",
    }
    for arg in args:
        lower = arg.lower()
        if lower.startswith(forbidden_prefixes):
            _fail(
                "Refusing to run: secrets must not be passed on the command line. "
                "Use interactive prompts instead."
            )
        if lower in forbidden_flags:
            _fail(
                "Refusing to run: secrets must not be passed on the command line. "
                "Use interactive prompts instead."
            )


def _prompt_new_passphrase(what: str = "master passphrase") -> bytearray:
    """Prompt twice for a new secret and return it as a mutable bytearray."""
    first = getpass.getpass(f"Enter new {what}: ")
    second = getpass.getpass(f"Repeat new {what}: ")
    first_b = bytearray(first, "utf-8")
    second_b = bytearray(second, "utf-8")
    try:
        if not hmac.compare_digest(first_b, second_b):
            _fail("Entries do not match.")
    finally:
        keys.zeroize(second_b)
    return first_b


def _prompt_existing_passphrase(what: str = "master passphrase") -> bytearray:
    """Prompt once for an existing secret."""
    value = getpass.getpass(f"Enter {what}: ")
    return bytearray(value, "utf-8")


def _zeroize(buf: bytearray | None) -> None:
    """Best-effort zeroization wrapper."""
    if buf is not None:
        keys.zeroize(buf)


# ---------------------------------------------------------------------------
# Passphrase strength
# ---------------------------------------------------------------------------


def _validate_passphrase_strength(passphrase: bytearray) -> None:
    """Enforce the minimum passphrase policy for new vaults."""
    length = len(passphrase)
    if length < 12:
        _fail("Passphrase too short: minimum 12 characters.")
    # Decode once for blocklist checks; the decoded string is local.
    decoded = passphrase.decode("utf-8", errors="replace")
    if decoded.lower() in _COMMON_PASSWORDS:
        _fail("Passphrase is too common. Choose a unique phrase.")
    if decoded == decoded.lower() or decoded == decoded.upper():
        _fail("Passphrase must mix uppercase and lowercase characters.")


# ---------------------------------------------------------------------------
# Password generator
# ---------------------------------------------------------------------------


def _generate_password(
    length: int = _DEFAULT_PASSWORD_LENGTH,
    include_digits: bool = True,
    include_symbols: bool = True,
) -> str:
    """Generate a password using ``secrets`` with at least one char per set."""
    if not (_MIN_PASSWORD_LENGTH <= length <= _MAX_PASSWORD_LENGTH):
        _fail(f"Password length must be between {_MIN_PASSWORD_LENGTH} and {_MAX_PASSWORD_LENGTH}.")

    chars = list(string.ascii_letters)
    required: list[str] = [secrets.choice(string.ascii_lowercase), secrets.choice(string.ascii_uppercase)]
    if include_digits:
        chars.extend(string.digits)
        required.append(secrets.choice(string.digits))
    if include_symbols:
        # Restrict to visibly unambiguous printable ASCII symbols.
        symbols = "!@#$%^&*()-_=+[]{}|;:,.<>?"
        chars.extend(symbols)
        required.append(secrets.choice(symbols))

    if len(required) > length:
        _fail("Password length too short for selected character sets.")

    # Fill the remainder and shuffle deterministically in place.
    remaining = [secrets.choice(chars) for _ in range(length - len(required))]
    password_chars = required + remaining
    for i in range(len(password_chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        password_chars[i], password_chars[j] = password_chars[j], password_chars[i]
    return "".join(password_chars)


# ---------------------------------------------------------------------------
# Clipboard
# ---------------------------------------------------------------------------


def _find_clipboard_tool() -> str | None:
    """Return the first available Wayland/X11 clipboard tool, or None."""
    for tool in ("wl-copy", "xclip", "xsel"):
        if shutil.which(tool):
            return tool
    return None


def _copy_to_clipboard(tool: str, text: str) -> None:
    """Copy ``text`` to the system clipboard using ``tool``."""
    data = text.encode("utf-8")
    if tool == "wl-copy":
        subprocess.run(["wl-copy"], input=data, check=True)
    elif tool == "xclip":
        subprocess.run(
            ["xclip", "-selection", "clipboard", "-in"],
            input=data,
            check=True,
        )
    elif tool == "xsel":
        proc = subprocess.run(
            ["xsel", "--clipboard", "--input"],
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        if proc.returncode != 0:
            raise RuntimeError(proc.stderr.decode("utf-8", errors="replace"))


def _clear_clipboard(tool: str) -> None:
    """Overwrite the clipboard with an empty string."""
    empty = b""
    try:
        if tool == "wl-copy":
            subprocess.run(["wl-copy", "--clear"], input=empty, check=False)
        elif tool == "xclip":
            subprocess.run(
                ["xclip", "-selection", "clipboard", "-in"],
                input=empty,
                check=False,
            )
        elif tool == "xsel":
            subprocess.run(
                ["xsel", "--clipboard", "--input"],
                input=empty,
                check=False,
            )
    except Exception:
        pass


def _clipboard_countdown(tool: str, seconds: int = 30) -> None:
    """Print a countdown and clear the clipboard afterward.

    The secret must already have been sent to the clipboard and wiped from
    this process before this function is called.
    """
    try:
        for remaining in range(seconds, 0, -1):
            print(f"Clipboard will clear in {remaining} seconds...", end="\r", flush=True)
            time.sleep(1)
    except KeyboardInterrupt:
        pass
    finally:
        _clear_clipboard(tool)
        print("\nClipboard cleared.")


# ---------------------------------------------------------------------------
# Entry helpers
# ---------------------------------------------------------------------------


def _parse_tags(value: str | None) -> list[str]:
    if not value:
        return []
    return [t.strip() for t in value.split(",") if t.strip()]


def _format_expiry_status(expiry: str | None) -> str:
    if not expiry:
        return "no expiry"
    try:
        date = datetime.date.fromisoformat(expiry)
    except ValueError:
        return f"invalid expiry: {expiry}"
    today = datetime.date.today()
    delta = (date - today).days
    if delta < 0:
        return f"EXPIRED {abs(delta)} days ago ({expiry})"
    if delta <= 7:
        return f"URGENT expires in {delta} days ({expiry})"
    if delta <= 30:
        return f"WARN expires in {delta} days ({expiry})"
    return f"ok expires in {delta} days ({expiry})"


def _color_status(status: str) -> str:
    if status.startswith("EXPIRED"):
        return f"\033[91m{status}\033[0m"  # red
    if status.startswith("URGENT"):
        return f"\033[93m{status}\033[0m"  # yellow
    if status.startswith("WARN"):
        return f"\033[96m{status}\033[0m"  # cyan
    return status


def _find_entry(entries: list[dict[str, Any]], site: str) -> dict[str, Any] | None:
    for entry in entries:
        if entry.get("site") == site:
            return entry
    return None


def _entry_sort_key(entry: dict[str, Any]) -> str:
    return str(entry.get("site", "")).lower()


# ---------------------------------------------------------------------------
# Commands
# ---------------------------------------------------------------------------


def cmd_init(ns: argparse.Namespace) -> int:
    path = Path(ns.path)
    if path.exists():
        _fail(f"Vault already exists: {path}")

    passphrase = _prompt_new_passphrase("master passphrase")
    try:
        _validate_passphrase_strength(passphrase)
        # Use strict production defaults; no user-facing KDF overrides.
        v = vault.create_vault(path, bytes(passphrase))
    finally:
        _zeroize(passphrase)
    try:
        v.save()
    finally:
        v.lock()
    print(f"Created vault: {path}")
    return 0


def cmd_add(ns: argparse.Namespace) -> int:
    path = Path(ns.path)
    passphrase = _prompt_existing_passphrase("master passphrase")
    v = vault.unlock(path, bytes(passphrase))
    _zeroize(passphrase)
    try:
        data = v.entries()
        entries = data.get("entries", [])

        site = ns.site or _ask("Site: ")
        user = ns.user or _ask("Username: ")
        uri = ns.uri
        notes = ns.notes
        tags = ns.tags
        expiry = ns.expiry

        if ns.generate:
            length = ns.length if ns.length is not None else _DEFAULT_PASSWORD_LENGTH
            password = _generate_password(length=length, include_digits=not ns.no_digits, include_symbols=not ns.no_symbols)
            print(f"Generated password (length {length}).")
        else:
            password = _prompt_new_password("password")
            print("Password set.")

        entry: dict[str, Any] = {
            "site": site,
            "user": user,
            "password": password,
        }
        if uri:
            entry["uri"] = uri
        if notes:
            entry["notes"] = notes
        parsed_tags = _parse_tags(tags)
        if parsed_tags:
            entry["tags"] = parsed_tags
        if expiry:
            # Validate ISO date format.
            try:
                datetime.date.fromisoformat(expiry)
            except ValueError:
                _fail("Expiry must be in YYYY-MM-DD format.")
            entry["expiry"] = expiry

        entries.append(entry)
        data["entries"] = entries
        v.set_entries(data)
        v.save()
        print(f"Added entry for '{site}'.")
    finally:
        v.lock()
    return 0


def cmd_generate(ns: argparse.Namespace) -> int:
    length = ns.length if ns.length is not None else _DEFAULT_PASSWORD_LENGTH
    password = _generate_password(
        length=length,
        include_digits=not ns.no_digits,
        include_symbols=not ns.no_symbols,
    )
    print(password)
    # Best-effort wipe of the immutable string copy printed above.
    local = bytearray(password.encode("utf-8"))
    _zeroize(local)
    del password
    return 0


def cmd_get(ns: argparse.Namespace) -> int:
    path = Path(ns.path)
    passphrase = _prompt_existing_passphrase("master passphrase")
    v = vault.unlock(path, bytes(passphrase))
    _zeroize(passphrase)
    try:
        data = v.entries()
        entry = _find_entry(data.get("entries", []), ns.site)
        if entry is None:
            v.lock()
            _fail(f"No entry found for site: {ns.site}")

        print(f"Site:  {entry.get('site', '')}")
        print(f"User:  {entry.get('user', '')}")
        if "uri" in entry:
            print(f"URI:   {entry['uri']}")
        if "notes" in entry:
            print(f"Notes: {entry['notes']}")
        if "tags" in entry:
            print(f"Tags:  {', '.join(entry['tags'])}")
        if "expiry" in entry:
            print(f"Expiry: {_format_expiry_status(entry['expiry'])}")

        password = entry.get("password", "")
        if ns.show:
            print("\nWARNING: printing password to stdout. Clear your terminal history if needed.")
            print(password)
            local = bytearray(password.encode("utf-8"))
            _zeroize(local)
            del password
            v.lock()
        else:
            tool = _find_clipboard_tool()
            if tool is None:
                local = bytearray(password.encode("utf-8"))
                _zeroize(local)
                del password
                v.lock()
                print(
                    "No clipboard tool found. Install wl-copy, xclip, or xsel, "
                    "or use --show to print the password (less safe).",
                    file=sys.stderr,
                )
                sys.exit(1)
            _copy_to_clipboard(tool, password)
            local = bytearray(password.encode("utf-8"))
            _zeroize(local)
            del password
            # Lock the vault before the visible countdown so the DEK is not held
            # in memory throughout the 30-second clipboard window.
            v.lock()
            print("Password copied to clipboard.")
            _clipboard_countdown(tool, 30)
    except Exception:
        # Ensure the vault is locked on any unexpected error path.
        v.lock()
        raise
    return 0


def cmd_list(ns: argparse.Namespace) -> int:
    path = Path(ns.path)
    passphrase = _prompt_existing_passphrase("master passphrase")
    v = vault.unlock(path, bytes(passphrase))
    _zeroize(passphrase)
    try:
        data = v.entries()
        entries = data.get("entries", [])
        tag_filter = ns.tag.lower() if ns.tag else None
        entries = sorted(entries, key=_entry_sort_key)
        if not entries:
            print("No entries.")
            return 0
        for entry in entries:
            tags = entry.get("tags", [])
            if tag_filter and tag_filter not in [t.lower() for t in tags]:
                continue
            site = entry.get("site", "")
            user = entry.get("user", "")
            uri = entry.get("uri", "")
            expiry = _format_expiry_status(entry.get("expiry"))
            tag_str = ", ".join(tags) if tags else ""
            print(f"Site:  {site}")
            print(f"User:  {user}")
            if uri:
                print(f"URI:   {uri}")
            print(f"Tags:  {tag_str}")
            print(f"Expiry: {expiry}")
            print("-" * 40)
    finally:
        v.lock()
    return 0


def cmd_expiring(ns: argparse.Namespace) -> int:
    path = Path(ns.path)
    passphrase = _prompt_existing_passphrase("master passphrase")
    v = vault.unlock(path, bytes(passphrase))
    _zeroize(passphrase)
    try:
        data = v.entries()
        entries = sorted(data.get("entries", []), key=_entry_sort_key)
        today = datetime.date.today()
        expired = []
        urgent = []
        warning = []
        ok = []
        for entry in entries:
            expiry = entry.get("expiry")
            if not expiry:
                continue
            try:
                date = datetime.date.fromisoformat(expiry)
            except ValueError:
                continue
            delta = (date - today).days
            item = (entry.get("site", ""), entry.get("user", ""), expiry, delta)
            if delta < 0:
                expired.append(item)
            elif delta <= 7:
                urgent.append(item)
            elif delta <= 30:
                warning.append(item)
            else:
                ok.append(item)

        def print_group(title: str, items: list[tuple[str, str, str, int]], color: str) -> None:
            if not items:
                return
            print(f"\n{title}")
            for site, user, expiry, delta in items:
                if delta < 0:
                    line = f"  {site} ({user}) — EXPIRED {abs(delta)} days ago ({expiry})"
                else:
                    line = f"  {site} ({user}) — expires in {delta} days ({expiry})"
                print(_color_status(line) if color == "auto" else line)

        print_group("Expired", expired, "red")
        print_group("Urgent (≤7 days)", urgent, "yellow")
        print_group("Warning (≤30 days)", warning, "cyan")
        print_group("Future", ok, "auto")
    finally:
        v.lock()
    return 0


def cmd_changepass(ns: argparse.Namespace) -> int:
    path = Path(ns.path)
    old_passphrase = _prompt_existing_passphrase("old master passphrase")
    try:
        v = vault.unlock(path, bytes(old_passphrase))
    except Exception:
        _zeroize(old_passphrase)
        raise
    try:
        new_passphrase = _prompt_new_passphrase("new master passphrase")
        try:
            _validate_passphrase_strength(new_passphrase)
        except SystemExit:
            _zeroize(new_passphrase)
            raise
        try:
            new_salt = secrets.token_bytes(format.SALT_LEN)
            new_wrapped_dek, new_salt, new_params = keys.rewrap_dek(
                bytes(old_passphrase),
                bytes(new_passphrase),
                v._header,
                new_salt=new_salt,
                new_params=(kdf.DEFAULT_M_KIB, kdf.DEFAULT_T, kdf.DEFAULT_P),
            )
            m_new, t_new, p_new = new_params
            new_body_nonce = secrets.token_bytes(v._header.aead_nonce_len)
            new_header = format.Header(
                format_version=format.FORMAT_VERSION,
                kdf_id=format.KDF_ARGON2ID,
                salt=new_salt,
                m_kib=m_new,
                t_iter=t_new,
                p_lanes=p_new,
                cipher_id=v._header.cipher_id,
                wrapped_dek=new_wrapped_dek,
                body_nonce=new_body_nonce,
            )
            aad = format.header_associated_data(new_header)
            body = aead.aead_encrypt(
                v._dek,
                bytes(v._plaintext),
                aad,
                new_header.cipher_id,
                nonce=new_body_nonce,
            )
            data = format.build_header(
                new_header.salt,
                new_header.m_kib,
                new_header.t_iter,
                new_header.p_lanes,
                new_header.cipher_id,
                new_header.wrapped_dek,
                new_header.body_nonce,
            ) + body
            vault._rotate_backups(str(path))
            vault._atomic_write(str(path), data)
        finally:
            _zeroize(old_passphrase)
            _zeroize(new_passphrase)
    finally:
        v.lock()
    print("Master passphrase changed.")
    return 0


def cmd_doctor(ns: argparse.Namespace) -> int:
    dumpable, rlimit = _dumpable_state()
    print("Coldguard doctor")
    print(f"  Python:        {sys.version.split()[0]}")
    print(f"  Executable:    {sys.executable}")
    print(f"  RLIMIT_CORE:   soft={rlimit[0]!r}, hard={rlimit[1]!r}")
    print(f"  dumpable flag: {dumpable!r} (want 0)")
    print(f"  hardened:      {os.environ.get(_HARDENING_ENV_VAR, 'not set')}")

    try:
        import cryptography

        print(f"  cryptography:  {cryptography.__version__}")
    except Exception as exc:
        print(f"  cryptography:  unavailable ({exc})")
    try:
        import argon2

        print(f"  argon2-cffi:   {argon2.__version__}")
    except Exception as exc:
        print(f"  argon2-cffi:   unavailable ({exc})")

    if ns.path:
        vault_path = Path(ns.path)
        try:
            header, _ = format.parse_header(vault_path.read_bytes())
            print(f"\nVault header: {vault_path}")
            print(f"  format_version: {header.format_version}")
            print(f"  kdf_id:         {header.kdf_id}")
            print(f"  cipher_id:      {header.cipher_id}")
            print(f"  m_kib:          {header.m_kib}")
            print(f"  t_iter:         {header.t_iter}")
            print(f"  p_lanes:        {header.p_lanes}")
            kdf.validate_params(header.m_kib, header.t_iter, header.p_lanes, strict=True)
            print("  KDF params:     OK (production defaults)")
        except Exception as exc:
            print(f"\nVault header: {vault_path} — {exc}")
    return 0


# ---------------------------------------------------------------------------
# Interaction helpers
# ---------------------------------------------------------------------------


def _ask(prompt: str) -> str:
    return input(prompt).strip()


def _prompt_new_password(what: str) -> str:
    """Prompt twice for a new non-master password and return a plain string."""
    first = getpass.getpass(f"Enter {what}: ")
    second = getpass.getpass(f"Repeat {what}: ")
    if first != second:
        _fail("Entries do not match.")
    return first


def _fail(message: str) -> None:
    print(f"Error: {message}", file=sys.stderr)
    sys.exit(1)


# ---------------------------------------------------------------------------
# Argument parsing
# ---------------------------------------------------------------------------


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="coldguard",
        description="Coldguard — local-first password vault CLI.",
        epilog="Secrets are never accepted on the command line; use interactive prompts.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # init
    p_init = sub.add_parser("init", help="Create a new vault.")
    p_init.add_argument("path", help="Path to the new vault file.")

    # add
    p_add = sub.add_parser("add", help="Add a new entry to a vault.")
    p_add.add_argument("path", help="Path to the vault file.")
    p_add.add_argument("--site", help="Site name.")
    p_add.add_argument("--user", help="Username.")
    p_add.add_argument("--uri", help="URI.")
    p_add.add_argument("--notes", help="Notes.")
    p_add.add_argument("--tags", help="Comma-separated tags.")
    p_add.add_argument("--expiry", help="Expiry date in YYYY-MM-DD format.")
    gen = p_add.add_argument_group("password generation")
    gen.add_argument("--generate", action="store_true", help="Generate a password instead of prompting.")
    gen.add_argument("--length", type=int, help="Generated password length.")
    gen.add_argument("--no-symbols", action="store_true", help="Exclude symbols from generated password.")
    gen.add_argument("--no-digits", action="store_true", help="Exclude digits from generated password.")

    # generate
    p_gen = sub.add_parser(
        "generate",
        help="Generate a strong password and print it to stdout.",
        description=(
            "Generate a strong password and print it to stdout. "
            "WARNING: stdout may be logged by your shell or terminal; "
            "use only when clipboard tools are unavailable and clear your "
            "terminal history afterward if needed."
        ),
    )
    p_gen.add_argument("--length", type=int, help="Password length.")
    p_gen.add_argument("--no-symbols", action="store_true", help="Exclude symbols.")
    p_gen.add_argument("--no-digits", action="store_true", help="Exclude digits.")

    # get
    p_get = sub.add_parser("get", help="Retrieve an entry's password.")
    p_get.add_argument("path", help="Path to the vault file.")
    p_get.add_argument("--site", required=True, help="Site name to look up.")
    p_get.add_argument(
        "--show",
        action="store_true",
        help="Print the password to stdout instead of copying to clipboard (less safe).",
    )

    # list
    p_list = sub.add_parser("list", help="List vault entries.")
    p_list.add_argument("path", help="Path to the vault file.")
    p_list.add_argument("--tag", help="Filter by tag (case-insensitive).")

    # expiring
    p_exp = sub.add_parser("expiring", help="Show entries approaching expiry.")
    p_exp.add_argument("path", help="Path to the vault file.")

    # changepass
    p_cp = sub.add_parser("changepass", help="Change the vault master passphrase.")
    p_cp.add_argument("path", help="Path to the vault file.")

    # doctor
    p_doc = sub.add_parser("doctor", help="Environment and hardening check.")
    p_doc.add_argument("path", nargs="?", help="Optional vault path to inspect header.")

    return parser


# ---------------------------------------------------------------------------
# Main
# ---------------------------------------------------------------------------


_COMMANDS: dict[str, Any] = {
    "init": cmd_init,
    "add": cmd_add,
    "generate": cmd_generate,
    "get": cmd_get,
    "list": cmd_list,
    "expiring": cmd_expiring,
    "changepass": cmd_changepass,
    "doctor": cmd_doctor,
}


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]

    # Harden the process before any vault operation (MB-1).
    _harden_process()

    # Defend against accidental secret exposure on the command line (MB-4).
    _check_no_cli_secrets(argv)

    parser = _build_parser()
    ns = parser.parse_args(argv)

    command = _COMMANDS.get(ns.command)
    if command is None:
        parser.print_help()
        return 2
    try:
        return command(ns)
    except VaultError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1
    except VaultLockedError as exc:
        print(f"Error: {exc}", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
