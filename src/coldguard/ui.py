"""Coldguard desktop UI — milestone 3 / v1.1 polish.

A Tkinter application layered on the audited crypto core.  UI logic that does
not depend on a display is kept at module level and in plain classes so it can
be unit-tested in headless environments without creating Tk widgets.
"""

from __future__ import annotations

import argparse
import datetime
import logging
import secrets
import string
import sys
import time
import tkinter as tk
from pathlib import Path
from typing import Any, Callable

from . import VaultError, VaultLockedError, csv_import, harden, keys, vault
from . import assets as _assets
from . import ui_style

# Reuse the CLI's clipboard-tool discovery and invocation; the UI never
# reimplements the subprocess logic, and it never logs secret values.
from .cli import (
    _clear_clipboard,
    _copy_to_clipboard,
    _find_clipboard_tool,
)

logger = logging.getLogger(__name__)

# ---------------------------------------------------------------------------
# Password generator (same rules as the CLI, so the UI can run without cli.py).
# ---------------------------------------------------------------------------

_DEFAULT_PASSWORD_LENGTH = 24
_MIN_PASSWORD_LENGTH = 8
_MAX_PASSWORD_LENGTH = 128


def generate_password(
    length: int = _DEFAULT_PASSWORD_LENGTH,
    include_digits: bool = True,
    include_symbols: bool = True,
) -> str:
    """Generate a password using ``secrets`` with at least one char per set."""
    if not (_MIN_PASSWORD_LENGTH <= length <= _MAX_PASSWORD_LENGTH):
        raise ValueError(
            f"Password length must be between {_MIN_PASSWORD_LENGTH} and {_MAX_PASSWORD_LENGTH}."
        )

    chars = list(string.ascii_letters)
    required: list[str] = [
        secrets.choice(string.ascii_lowercase),
        secrets.choice(string.ascii_uppercase),
    ]
    if include_digits:
        chars.extend(string.digits)
        required.append(secrets.choice(string.digits))
    if include_symbols:
        # Restrict to visibly unambiguous printable ASCII symbols.
        symbols = "!@#$%^&*()-_=+[]{}|;:,.<>?"
        chars.extend(symbols)
        required.append(secrets.choice(symbols))

    if len(required) > length:
        raise ValueError("Password length too short for selected character sets.")

    # Fill the remainder and shuffle deterministically in place.
    remaining = [secrets.choice(chars) for _ in range(length - len(required))]
    password_chars = required + remaining
    for i in range(len(password_chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        password_chars[i], password_chars[j] = password_chars[j], password_chars[i]
    return "".join(password_chars)


# ---------------------------------------------------------------------------
# Headless-safe helpers (testable without Tk)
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


def classify_password_strength(password: str | None) -> tuple[str, int, str]:
    """Return (level, score, label) for a password.

    ``level`` is one of ``weak``, ``fair``, or ``strong``.  ``score`` is an
    integer 0-100 suitable for a progress bar.  The heuristic mirrors the CLI
    validation rules: length is the dominant factor, mixed case + digits +
    symbols are rewarded, and known common passwords are always ``weak``.
    """
    if not password:
        return ("weak", 0, "Very weak")

    length = len(password)
    if length < _MIN_PASSWORD_LENGTH:
        return ("weak", 10, "Too short")

    lowered = password.lower()
    if lowered in _COMMON_PASSWORDS:
        return ("weak", 15, "Common password")

    has_lower = any(c.islower() for c in password)
    has_upper = any(c.isupper() for c in password)
    has_digit = any(c.isdigit() for c in password)
    has_symbol = any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?" for c in password)

    classes = sum([bool(has_lower or has_upper), has_digit, has_symbol])
    if classes < 2:
        return ("weak", 25, "Add character types")

    if length < 12 or classes < 3:
        return ("fair", 55, "Fair")

    if length >= 16 and classes == 3:
        return ("strong", 90, "Strong")

    return ("fair", 65, "Fair")


def format_idle_countdown(seconds: int | float) -> str:
    """Format remaining idle-lock seconds as ``4m 12s`` or ``12s``."""
    seconds = max(0, int(seconds))
    minutes, rem = divmod(seconds, 60)
    if minutes > 0:
        return f"{minutes}m {rem:02d}s"
    return f"{rem}s"


# ---------------------------------------------------------------------------
# Keyboard shortcuts map (logic-level; the binder consumes this at runtime).
# ---------------------------------------------------------------------------

SHORTCUTS: dict[str, str] = {
    "new_entry": "<Control-n>",
    "focus_search": "<Control-f>",
    "lock_now": "<Control-l>",
    "quit": "<Control-q>",
    "copy_password": "<Control-c>",
}


# ---------------------------------------------------------------------------
# Entry helpers
# ---------------------------------------------------------------------------


def parse_tags(value: str | None) -> list[str]:
    """Parse a comma-separated tag string into a clean list."""
    if not value:
        return []
    return [t.strip() for t in value.split(",") if t.strip()]


def classify_expiry(expiry: str | None) -> tuple[str, int | None]:
    """Return (status, days) for an optional ISO expiry date.

    Status values: "ok", "warn", "urgent", "expired", "invalid", "none".
    ``days`` is None for invalid/none statuses; otherwise it is the signed
    delta from today (negative when expired).
    """
    if not expiry:
        return ("none", None)
    try:
        date = datetime.date.fromisoformat(expiry)
    except ValueError:
        return ("invalid", None)
    today = datetime.date.today()
    delta = (date - today).days
    if delta < 0:
        return ("expired", delta)
    if delta <= 7:
        return ("urgent", delta)
    if delta <= 30:
        return ("warn", delta)
    return ("ok", delta)


def expiry_label(status: str, days: int | None, expiry: str | None) -> str:
    """Human-readable expiry label for the detail pane."""
    if status == "none":
        return "No expiry"
    if status == "invalid":
        return f"Invalid expiry: {expiry}"
    if status == "expired":
        return f"EXPIRED {abs(days)} days ago ({expiry})"
    if status == "urgent":
        return f"Expires in {days} days ({expiry})"
    if status == "warn":
        return f"Expires in {days} days ({expiry})"
    return f"Expires in {days} days ({expiry})"


def entry_sort_key(entry: dict[str, Any]) -> str:
    return str(entry.get("site", "")).lower()


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


class Settings:
    """Mutable UI settings with bounds validation."""

    MIN_IDLE_MINUTES = 1
    DEFAULT_IDLE_MINUTES = 5
    DEFAULT_LOCK_ON_MINIMIZE = False
    DEFAULT_CLIPBOARD_CLEAR_SECONDS = 30

    def __init__(
        self,
        auto_lock_minutes: int = DEFAULT_IDLE_MINUTES,
        lock_on_minimize: bool = DEFAULT_LOCK_ON_MINIMIZE,
        clipboard_clear_seconds: int = DEFAULT_CLIPBOARD_CLEAR_SECONDS,
    ) -> None:
        self.auto_lock_minutes = auto_lock_minutes
        self.lock_on_minimize = lock_on_minimize
        self.clipboard_clear_seconds = clipboard_clear_seconds

    @property
    def auto_lock_minutes(self) -> int:
        return self._auto_lock_minutes

    @auto_lock_minutes.setter
    def auto_lock_minutes(self, value: int) -> None:
        if value < self.MIN_IDLE_MINUTES:
            raise ValueError(f"Idle lock must be at least {self.MIN_IDLE_MINUTES} minute")
        self._auto_lock_minutes = int(value)

    @property
    def clipboard_clear_seconds(self) -> int:
        return self._clipboard_clear_seconds

    @clipboard_clear_seconds.setter
    def clipboard_clear_seconds(self, value: int) -> None:
        if value < 0:
            raise ValueError("Clipboard clear seconds must be non-negative")
        self._clipboard_clear_seconds = int(value)

    def idle_seconds(self) -> int:
        return self.auto_lock_minutes * 60


# ---------------------------------------------------------------------------
# Idle timer (testable without Tk)
# ---------------------------------------------------------------------------


class IdleTimer:
    """Track user activity and fire a callback after a configurable idle time.

    The timer uses a monotonic clock source that can be replaced in tests.
    Activity bumps reset the idle window; the poller calls ``on_idle`` once
    per idle episode because ``_armed`` is cleared after firing.
    """

    def __init__(
        self,
        idle_seconds: int,
        on_idle: Callable[[], None],
        clock: Callable[[], float] = time.monotonic,
    ) -> None:
        self.idle_seconds = idle_seconds
        self.on_idle = on_idle
        self.clock = clock
        self._last_activity = clock()
        self._armed = True

    def bump(self) -> None:
        """Call whenever user activity is observed."""
        self._last_activity = self.clock()
        self._armed = True

    def check(self) -> bool:
        """Return True and fire ``on_idle`` if the idle threshold is reached."""
        if not self._armed:
            return False
        elapsed = self.clock() - self._last_activity
        if elapsed >= self.idle_seconds:
            self._armed = False
            self.on_idle()
            return True
        return False

    def reset(self) -> None:
        """Reset the idle window and re-arm."""
        self._last_activity = self.clock()
        self._armed = True

    def remaining_seconds(self, clock: Callable[[], float] | None = None) -> int:
        """Seconds left before the idle callback fires."""
        clock = clock or self.clock
        elapsed = clock() - self._last_activity
        return max(0, int(self.idle_seconds - elapsed))


# ---------------------------------------------------------------------------
# Tkinter application
# ---------------------------------------------------------------------------


def _safe_destroy(window: Any) -> None:
    """Destroy a Tk window without raising on an already-destroyed handle."""
    try:
        window.destroy()
    except Exception:
        pass


class ColdguardApp:
    """Main Tkinter application controller."""

    def __init__(
        self,
        root: Any,
        vault_path: str | Path | None = None,
        no_assets: bool = False,
    ) -> None:
        self.root = root
        self.vault_path = Path(vault_path) if vault_path else None
        self.vault: vault.Vault | None = None
        self.entries: list[dict[str, Any]] = []
        self.selected_index: int | None = None
        self._dirty = False
        self.settings = Settings()
        self._idle_timer: IdleTimer | None = None
        self._idle_job: str | None = None
        self._clipboard_tool: str | None = _find_clipboard_tool()
        self._clipboard_countdown_job: str | None = None
        self._clipboard_secret: bytearray | None = None
        self._reveal_shown = False
        self._no_assets = no_assets
        self._icons: dict[str, tk.PhotoImage] = {}

        # Widget references populated during build.
        self.unlock_frame: Any = None
        self.main_frame: Any = None
        self.path_var: Any = None
        self.passphrase_var: Any = None
        self.status_var: Any = None
        self.search_var: Any = None
        self.entries_tree: Any = None
        self.expiring_only_var: Any = None
        self._status_bar_labels: dict[str, Any] = {}
        self._countdown_label: Any = None
        self._dirty_label: Any = None
        self.reveal_btn: Any = None

        # Theme and window chrome.
        ui_style.configure_style(root)
        root.title("Coldguard")
        root.minsize(900, 600)
        root.geometry(self._centered_geometry(900, 600))
        root.protocol("WM_DELETE_WINDOW", self.on_close)

        # Load icons after style so the root exists; missing assets are ignored.
        self._icons = _assets.load_icons(no_assets=no_assets, root=root)
        if "coldguard" in self._icons:
            try:
                root.iconphoto(False, self._icons["coldguard"])
            except Exception:
                pass

        ui_style.set_window_colors(root)

        # Bind activity events globally so any keypress or click resets idle.
        root.bind_all("<Key>", self._on_activity)
        root.bind_all("<Button-1>", self._on_activity)
        root.bind("<Map>", self._on_map)
        root.bind("<Unmap>", self._on_unmap)

        self._build_unlock_frame()
        self._start_idle_poller()

    # ------------------------------------------------------------------
    # Window geometry
    # ------------------------------------------------------------------

    def _centered_geometry(self, width: int, height: int) -> str:
        """Return a Tk geometry string placing the window at screen center."""
        try:
            screen_w = self.root.winfo_screenwidth()
            screen_h = self.root.winfo_screenheight()
        except Exception:
            return f"{width}x{height}+0+0"
        x = max(0, (screen_w - width) // 2)
        y = max(0, (screen_h - height) // 2)
        return f"{width}x{height}+{x}+{y}"

    # ------------------------------------------------------------------
    # Theme helpers
    # ------------------------------------------------------------------

    def _icon(self, name: str) -> tk.PhotoImage | None:
        """Return a loaded icon by name, or None if assets are unavailable."""
        return self._icons.get(name)

    def _button_with_icon(
        self,
        parent: Any,
        text: str,
        icon_name: str,
        command: Callable[[], None],
        style: str = "TButton",
    ) -> Any:
        """Build a ttk.Button with an optional icon and text label."""
        from tkinter import ttk

        icon = self._icon(icon_name)
        if icon is not None:
            btn = ttk.Button(
                parent,
                text=f" {text}",
                image=icon,
                compound="left",
                command=command,
                style=style,
            )
        else:
            btn = ttk.Button(parent, text=text, command=command, style=style)
        return btn

    # ------------------------------------------------------------------
    # Idle / lock-on-minimize
    # ------------------------------------------------------------------

    def _on_activity(self, _event: Any = None) -> None:
        if self._idle_timer is not None:
            self._idle_timer.bump()
        self._update_status_bar()

    def _start_idle_poller(self) -> None:
        self._idle_timer = IdleTimer(
            idle_seconds=self.settings.idle_seconds(),
            on_idle=self._auto_lock,
            clock=time.monotonic,
        )
        self._schedule_idle_check()

    def _schedule_idle_check(self) -> None:
        if self._idle_timer is None:
            return
        self._idle_timer.check()
        self._idle_job = self.root.after(1000, self._schedule_idle_check)

    def _auto_lock(self) -> None:
        """Idle timeout handler: ask to save if dirty, then lock."""
        if self.vault is None or self.vault.locked:
            return
        if self._dirty:
            from tkinter import messagebox

            answer = messagebox.askyesnocancel(
                "Auto-lock",
                "Vault is idle. Save changes before locking?",
                default=messagebox.YES,
            )
            if answer is None:
                # Cancel = stay unlocked, reset idle window.
                self._idle_timer.reset() if self._idle_timer else None
                self._update_status_bar()
                return
            if answer:
                self._save_entries()
        self.lock_vault()

    def _on_map(self, _event: Any = None) -> None:
        # Window restored; if lock-on-minimize is on, restoring does not lock.
        pass

    def _on_unmap(self, _event: Any = None) -> None:
        if self.settings.lock_on_minimize and self.vault is not None and not self.vault.locked:
            self.lock_vault()

    # ------------------------------------------------------------------
    # Clipboard helpers
    # ------------------------------------------------------------------

    def _zeroize_secret(self) -> None:
        if self._clipboard_secret is not None:
            keys.zeroize(self._clipboard_secret)
            self._clipboard_secret = None

    def _copy_password(self, password: str) -> None:
        """Copy a password to the clipboard, zeroize the local copy, then start the countdown."""
        self._cancel_clipboard_countdown()
        self._zeroize_secret()
        if self._clipboard_tool is None:
            self._set_status("No clipboard tool found (install wl-copy, xclip, or xsel)")
            from tkinter import messagebox

            messagebox.showwarning(
                "Clipboard unavailable",
                "No clipboard tool found. Install wl-copy, xclip, or xsel.",
            )
            return

        # Keep a mutable copy only long enough to hand to the tool.
        secret = bytearray(password.encode("utf-8"))
        try:
            _copy_to_clipboard(self._clipboard_tool, password)
        except Exception as exc:
            keys.zeroize(secret)
            logger.error("Clipboard copy failed: %s", type(exc).__name__)
            self._set_status("Clipboard copy failed")
            return
        finally:
            # Immutable string copy cannot be wiped; the mutable bytearray is
            # zeroized and the local reference released before the countdown.
            keys.zeroize(secret)
            del secret, password

        self._set_status("Password copied; clipboard will clear shortly")
        self._start_clipboard_countdown(self.settings.clipboard_clear_seconds)

    def _start_clipboard_countdown(self, seconds: int) -> None:
        self._cancel_clipboard_countdown()
        if seconds <= 0:
            self._clear_clipboard_now()
            return
        self._clipboard_countdown_remaining = seconds
        self._tick_clipboard_countdown()

    def _tick_clipboard_countdown(self) -> None:
        remaining = getattr(self, "_clipboard_countdown_remaining", 0)
        if remaining > 0:
            self._set_status(f"Clipboard clears in {remaining}s")
            self._clipboard_countdown_remaining = remaining - 1
            self._clipboard_countdown_job = self.root.after(1000, self._tick_clipboard_countdown)
        else:
            self._clear_clipboard_now()

    def _cancel_clipboard_countdown(self) -> None:
        if self._clipboard_countdown_job is not None:
            try:
                self.root.after_cancel(self._clipboard_countdown_job)
            except Exception:
                pass
            self._clipboard_countdown_job = None

    def _clear_clipboard_now(self) -> None:
        if self._clipboard_tool is not None:
            _clear_clipboard(self._clipboard_tool)
        self._set_status("Clipboard cleared")

    # ------------------------------------------------------------------
    # Unlock frame
    # ------------------------------------------------------------------

    def _build_unlock_frame(self) -> None:
        from tkinter import ttk

        if self.unlock_frame is not None:
            self.unlock_frame.destroy()
        self.unlock_frame = ttk.Frame(self.root, padding="20")
        self.unlock_frame.pack(fill="both", expand=True)
        ui_style.set_window_colors(self.unlock_frame)

        title = ttk.Label(
            self.unlock_frame,
            text="Coldguard vault",
            style="Title.TLabel",
        )
        title.pack(pady=(0, ui_style.PADDING_LARGE))

        if "coldguard" in self._icons:
            icon_label = ttk.Label(self.unlock_frame, image=self._icons["coldguard"])
            icon_label.pack(pady=(0, ui_style.PADDING_MEDIUM))

        path_row = ttk.Frame(self.unlock_frame)
        path_row.pack(fill="x", pady=5)
        ttk.Label(path_row, text="Vault file:").pack(side="left")
        self.path_var = tk.StringVar(value=str(self.vault_path) if self.vault_path else "")
        path_entry = ttk.Entry(path_row, textvariable=self.path_var)
        path_entry.pack(side="left", fill="x", expand=True, padx=5)
        ttk.Button(path_row, text="Browse...", command=self._browse_vault).pack(side="left")

        pass_row = ttk.Frame(self.unlock_frame)
        pass_row.pack(fill="x", pady=5)
        ttk.Label(pass_row, text="Master passphrase:").pack(side="left")
        self.passphrase_var = tk.StringVar()
        pass_entry = ttk.Entry(pass_row, textvariable=self.passphrase_var, show="*", width=40)
        pass_entry.pack(side="left", fill="x", expand=True, padx=5)

        ttk.Button(
            self.unlock_frame,
            text="Unlock",
            command=self._unlock,
            style="Accent.TButton",
        ).pack(pady=20)

        self.status_var = tk.StringVar(value="")
        status_lbl = ttk.Label(self.unlock_frame, textvariable=self.status_var, foreground=ui_style.RED)
        status_lbl.pack()

        # Enter in passphrase field triggers unlock.
        pass_entry.bind("<Return>", lambda _e: self._unlock())

    def _browse_vault(self) -> None:
        from tkinter import filedialog

        chosen = filedialog.askopenfilename(
            title="Select Coldguard vault",
            filetypes=[("Coldguard vault", "*.dat *.cgv *.vault"), ("All files", "*.*")],
        )
        if chosen:
            self.path_var.set(chosen)
            self.vault_path = Path(chosen)

    def _unlock(self) -> None:
        self.status_var.set("")
        path = self.path_var.get().strip()
        if not path:
            self.status_var.set("Select a vault file.")
            return
        passphrase = self.passphrase_var.get()
        self.passphrase_var.set("")
        if not passphrase:
            self.status_var.set("Enter the master passphrase.")
            return

        try:
            self.vault_path = Path(path)
            v = vault.unlock(self.vault_path, passphrase.encode("utf-8"))
        except VaultLockedError as exc:
            self.status_var.set(str(exc))
            return
        except VaultError as exc:
            # Single generic error plus the core's small delay already applied.
            self.status_var.set(str(exc))
            return
        finally:
            # Best-effort wipe of the local passphrase string/bytes.
            local = bytearray(passphrase.encode("utf-8"))
            keys.zeroize(local)
            del passphrase, local

        self.vault = v
        self._load_entries()
        self.unlock_frame.pack_forget()
        self._build_main_frame()
        self._idle_timer.reset() if self._idle_timer else None

    # ------------------------------------------------------------------
    # Main frame
    # ------------------------------------------------------------------

    def _build_main_frame(self) -> None:
        from tkinter import ttk

        if self.main_frame is not None:
            self.main_frame.destroy()
        self.main_frame = ttk.Frame(self.root, padding=str(ui_style.PADDING_MEDIUM))
        self.main_frame.pack(fill="both", expand=True)

        # Toolbar
        toolbar = ttk.Frame(self.main_frame)
        toolbar.pack(fill="x", pady=(0, ui_style.PADDING_MEDIUM))

        search_lbl = ttk.Label(toolbar, text="Search:")
        search_lbl.pack(side="left")
        self.search_var = tk.StringVar()
        self.search_var.trace_add("write", lambda *_: self._filter_entries())
        search_entry = ttk.Entry(toolbar, textvariable=self.search_var, width=24)
        search_entry.pack(side="left", padx=5)

        self._button_with_icon(toolbar, "Add", "add", self._add_entry).pack(side="left", padx=2)
        self._button_with_icon(toolbar, "Edit", "edit", self._edit_entry).pack(side="left", padx=2)
        self._button_with_icon(toolbar, "Delete", "delete", self._delete_entry).pack(side="left", padx=2)
        self._button_with_icon(toolbar, "Import", "warning", self._import_entries).pack(side="left", padx=2)

        self.expiring_only_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(
            toolbar,
            text="Expiring only",
            variable=self.expiring_only_var,
            command=self._filter_entries,
        ).pack(side="left", padx=10)

        self._button_with_icon(toolbar, "Lock", "lock", self.lock_vault).pack(side="right", padx=2)

        settings_btn = ttk.Menubutton(toolbar, text="Settings ▾")
        settings_menu = tk.Menu(settings_btn, tearoff=0, bg=ui_style.SURFACE, fg=ui_style.TEXT)
        settings_btn.config(menu=settings_menu)
        settings_menu.add_command(label="Preferences...", command=self._show_settings)
        settings_menu.add_command(label="Change passphrase...", command=self._change_passphrase)
        settings_menu.add_separator()
        settings_menu.add_command(label="Keyboard shortcuts...", command=self._show_shortcuts)
        settings_btn.pack(side="right", padx=2)

        # Paned view
        paned = ttk.PanedWindow(self.main_frame, orient="horizontal")
        paned.pack(fill="both", expand=True)

        left = ttk.Frame(paned, width=250)
        paned.add(left, weight=1)

        self.entries_tree = ttk.Treeview(
            left,
            columns=("site", "user", "tags", "expiry"),
            show="headings",
            selectmode="browse",
        )
        self.entries_tree.heading("site", text="Site")
        self.entries_tree.heading("user", text="Username")
        self.entries_tree.heading("tags", text="Tags")
        self.entries_tree.heading("expiry", text="Expiry")
        self.entries_tree.column("site", width=180, minwidth=80)
        self.entries_tree.column("user", width=140, minwidth=60)
        self.entries_tree.column("tags", width=120, minwidth=60)
        self.entries_tree.column("expiry", width=100, minwidth=60, anchor="center")

        tree_scroll = ttk.Scrollbar(left, orient="vertical", command=self.entries_tree.yview)
        self.entries_tree.configure(yscrollcommand=tree_scroll.set)
        self.entries_tree.pack(side="left", fill="both", expand=True)
        tree_scroll.pack(side="right", fill="y")

        self.entries_tree.bind("<<TreeviewSelect>>", self._on_entry_select)
        self.entries_tree.bind("<Return>", lambda _e: self._copy_selected_password())
        self.entries_tree.bind("<Double-Button-1>", lambda _e: self._edit_entry())

        # Expiry / row styling tags.
        self.entries_tree.tag_configure("expired", foreground=ui_style.RED)
        self.entries_tree.tag_configure("urgent", foreground=ui_style.ORANGE)
        self.entries_tree.tag_configure("warn", foreground=ui_style.AMBER)
        self.entries_tree.tag_configure("ok", foreground=ui_style.GREEN)
        self.entries_tree.tag_configure("none", foreground=ui_style.SUBTEXT)
        self.entries_tree.tag_configure("even", background=ui_style.ROW_EVEN)
        self.entries_tree.tag_configure("odd", background=ui_style.ROW_ODD)

        right = ttk.Frame(paned, padding=str(ui_style.PADDING_MEDIUM))
        paned.add(right, weight=2)
        self.detail_text = tk.Text(
            right,
            wrap="word",
            state="disabled",
            height=20,
            bg=ui_style.SURFACE,
            fg=ui_style.TEXT,
            insertbackground=ui_style.TEXT,
            relief="flat",
            font=("TkDefaultFont", 10),
            padx=ui_style.PADDING_MEDIUM,
            pady=ui_style.PADDING_MEDIUM,
        )
        self.detail_text.pack(fill="both", expand=True)

        detail_btn_row = ttk.Frame(right)
        detail_btn_row.pack(fill="x", pady=(ui_style.PADDING_SMALL, 0))
        self._button_with_icon(detail_btn_row, "Copy password", "copy", self._copy_selected_password).pack(
            side="left", padx=2
        )
        self.reveal_btn = ttk.Button(
            detail_btn_row,
            text="Reveal",
            command=self._toggle_reveal,
        )
        self.reveal_btn.pack(side="left", padx=2)

        # Status bar with multiple sections.
        status_frame = ttk.Frame(self.main_frame)
        status_frame.pack(fill="x", pady=(ui_style.PADDING_SMALL, 0))

        self._status_bar_labels["vault"] = ttk.Label(
            status_frame,
            text="No vault",
            style="Status.TLabel",
            anchor="w",
        )
        self._status_bar_labels["vault"].pack(side="left", padx=(0, ui_style.PADDING_MEDIUM))

        sep1 = ttk.Separator(status_frame, orient="vertical")
        sep1.pack(side="left", fill="y", padx=2)

        self._status_bar_labels["lock"] = ttk.Label(
            status_frame,
            text="Locked",
            style="Status.TLabel",
            foreground=ui_style.GREEN,
            anchor="center",
        )
        self._status_bar_labels["lock"].pack(side="left", padx=ui_style.PADDING_MEDIUM)

        sep2 = ttk.Separator(status_frame, orient="vertical")
        sep2.pack(side="left", fill="y", padx=2)

        self._countdown_label = ttk.Label(
            status_frame,
            text="",
            style="Status.TLabel",
            foreground=ui_style.SUBTEXT,
            anchor="center",
        )
        self._countdown_label.pack(side="left", padx=ui_style.PADDING_MEDIUM)

        sep3 = ttk.Separator(status_frame, orient="vertical")
        sep3.pack(side="left", fill="y", padx=2)

        self._dirty_label = ttk.Label(
            status_frame,
            text="",
            style="Status.TLabel",
            foreground=ui_style.AMBER,
            anchor="center",
        )
        self._dirty_label.pack(side="left", padx=ui_style.PADDING_MEDIUM)

        self._status_bar_labels["status"] = ttk.Label(
            status_frame,
            textvariable=self.status_var,
            style="Status.TLabel",
            anchor="e",
        )
        self._status_bar_labels["status"].pack(side="right")

        self.status_var.set("")
        self._update_status_bar()
        self._bind_shortcuts()

        self._filter_entries()

    def _bind_shortcuts(self) -> None:
        """Bind the documented keyboard shortcuts in the main window."""
        self.root.bind(SHORTCUTS["new_entry"], lambda _e: self._add_entry())
        self.root.bind(SHORTCUTS["focus_search"], lambda _e: self._focus_search())
        self.root.bind(SHORTCUTS["lock_now"], lambda _e: self.lock_vault())
        self.root.bind(SHORTCUTS["quit"], lambda _e: self.on_close())
        self.root.bind(SHORTCUTS["copy_password"], lambda _e: self._copy_selected_password())

    def _focus_search(self) -> None:
        """Move focus to the search entry."""
        try:
            # Search entry is the second child of the toolbar.
            search_entry = self.main_frame.winfo_children()[0].winfo_children()[1]
            search_entry.focus_set()
            search_entry.selection_range(0, "end")
        except Exception:
            pass

    def _update_status_bar(self) -> None:
        """Refresh status-bar labels (vault name, lock state, idle countdown, dirty)."""
        if self.vault_path is not None:
            self._status_bar_labels["vault"].config(text=self.vault_path.name)
        else:
            self._status_bar_labels["vault"].config(text="No vault")

        if self.vault is None or self.vault.locked:
            self._status_bar_labels["lock"].config(text="Locked", foreground=ui_style.GREEN)
        else:
            self._status_bar_labels["lock"].config(text="Unlocked", foreground=ui_style.ACCENT)

        if self._dirty:
            self._dirty_label.config(text="● modified", foreground=ui_style.AMBER)
        else:
            self._dirty_label.config(text="")

        if (
            self._idle_timer is not None
            and self.vault is not None
            and not self.vault.locked
        ):
            remaining = self._idle_timer.remaining_seconds()
            self._countdown_label.config(
                text=f"auto-lock in {format_idle_countdown(remaining)}"
            )
        else:
            self._countdown_label.config(text="")

    def _load_entries(self) -> None:
        if self.vault is None or self.vault.locked:
            self.entries = []
            return
        data = self.vault.entries()
        self.entries = sorted(data.get("entries", []), key=entry_sort_key)
        self.selected_index = None
        self._dirty = False

    def _filter_entries(self) -> None:
        if self.entries_tree is None:
            return
        search = (self.search_var.get() if self.search_var else "").lower()
        expiring_only = bool(self.expiring_only_var.get()) if self.expiring_only_var else False

        # Preserve selection before clearing.
        previous_selection = self.entries_tree.selection()
        previous_iid = previous_selection[0] if previous_selection else None

        for item in self.entries_tree.get_children():
            self.entries_tree.delete(item)

        visible_index = 0
        for index, entry in enumerate(self.entries):
            status, _ = classify_expiry(entry.get("expiry"))
            if expiring_only and status not in ("warn", "urgent", "expired"):
                continue
            text = entry.get("site", "")
            if search and search not in text.lower():
                continue

            tags_list = ", ".join(entry.get("tags", []))
            expiry_text = expiry_label(status, None, entry.get("expiry")) if status != "none" else "—"
            row_tags = (status, "even" if visible_index % 2 == 0 else "odd")
            self.entries_tree.insert(
                "",
                "end",
                iid=str(index),
                values=(text, entry.get("user", ""), tags_list, expiry_text),
                tags=row_tags,
            )
            visible_index += 1

        # Restore selection if still present.
        if previous_iid is not None and self.entries_tree.exists(previous_iid):
            self.entries_tree.selection_set(previous_iid)
            self.entries_tree.see(previous_iid)

        self._on_entry_select()

    def _on_entry_select(self, _event: Any = None) -> None:
        if self.detail_text is None:
            return
        selection = self.entries_tree.selection()
        self.selected_index = int(selection[0]) if selection else None

        self.detail_text.config(state="normal")
        self.detail_text.delete("1.0", "end")

        if self.selected_index is not None:
            entry = self.entries[self.selected_index]
            status, days = classify_expiry(entry.get("expiry"))
            lines = [
                f"Site:     {entry.get('site', '')}",
                f"Username: {entry.get('user', '')}",
                f"URI:      {entry.get('uri', '')}" if entry.get("uri") else None,
                f"Notes:    {entry.get('notes', '')}" if entry.get("notes") else None,
                f"Tags:     {', '.join(entry.get('tags', []))}" if entry.get("tags") else None,
                f"Expiry:   {expiry_label(status, days, entry.get('expiry'))}",
                "",
                f"Password: {self._password_display()}",
            ]
            for line in lines:
                if line is not None:
                    self.detail_text.insert("end", line + "\n")
        else:
            self.detail_text.insert("end", "Select an entry to view details.")

        self.detail_text.config(state="disabled")
        self._reveal_shown = False
        if getattr(self, "reveal_btn", None):
            self.reveal_btn.config(text="Reveal")
        self._update_status_bar()

    def _password_display(self) -> str:
        return "[hidden]" if not self._reveal_shown else self._selected_password()

    def _selected_password(self) -> str:
        if self.selected_index is None:
            return ""
        return str(self.entries[self.selected_index].get("password", ""))

    def _toggle_reveal(self) -> None:
        if self.selected_index is None:
            return
        self._reveal_shown = not self._reveal_shown
        if self.reveal_btn:
            self.reveal_btn.config(text="Hide" if self._reveal_shown else "Reveal")
        self._on_entry_select()

    def _copy_selected_password(self) -> None:
        password = self._selected_password()
        if not password:
            return
        # If password is currently revealed, re-hide it after copying so it does
        # not sit visible on screen during the clipboard countdown.
        if self._reveal_shown:
            self._reveal_shown = False
            if self.reveal_btn:
                self.reveal_btn.config(text="Reveal")
            self._on_entry_select()
        self._copy_password(password)

    def _add_entry(self) -> None:
        self._open_entry_form()

    def _edit_entry(self) -> None:
        if self.selected_index is None:
            return
        self._open_entry_form(self.entries[self.selected_index], self.selected_index)

    def _delete_entry(self) -> None:
        if self.selected_index is None:
            return
        from tkinter import messagebox

        entry = self.entries[self.selected_index]
        if messagebox.askyesno(
            "Delete entry",
            f"Delete entry for '{entry.get('site', '')}'?",
        ):
            del self.entries[self.selected_index]
            self._dirty = True
            self._save_entries()
            self._filter_entries()

    def _import_entries(self) -> None:
        """Open a CSV file picker, preview the import, and apply on confirm."""
        from tkinter import filedialog, messagebox, ttk

        if self.vault is None or self.vault.locked:
            return

        chosen = filedialog.askopenfilename(
            title="Import CSV entries",
            filetypes=[("CSV files", "*.csv"), ("All files", "*.*")],
        )
        if not chosen:
            return

        csv_path = Path(chosen)
        try:
            result = csv_import.classify_against_vault(
                csv_path, self.entries, overwrite=False
            )
        except Exception as exc:
            logger.error("CSV classification failed: %s", type(exc).__name__)
            messagebox.showerror("Import failed", f"Could not read CSV: {csv_path.name}")
            return

        if result.header_error is not None:
            messagebox.showerror("Import failed", result.header_error)
            return

        if result.summary.total == 0:
            messagebox.showinfo("Import", "No rows found in CSV.")
            return

        self._show_import_preview(csv_path, result)

    def _show_import_preview(
        self,
        csv_path: Path,
        result: csv_import.ImportResult,
    ) -> None:
        """Show a non-secret dry-run preview dialog with Confirm/Cancel."""
        from tkinter import messagebox, ttk

        top = tk.Toplevel(self.root)
        top.title("Import preview")
        top.transient(self.root)
        top.grab_set()
        top.minsize(640, 320)
        ui_style.configure_style(top)
        ui_style.set_window_colors(top)

        current_result = [result]

        summary_var = tk.StringVar()

        def refresh_summary() -> None:
            s = current_result[0].summary
            summary_var.set(
                f"File: {csv_path.name} — {s.total} rows, "
                f"{s.imported} to import, "
                f"{s.skipped} skipped, "
                f"{s.overwritten} overwritten"
            )

        ttk.Label(top, textvariable=summary_var).pack(pady=(10, 5), padx=10)
        refresh_summary()

        tree_frame = ttk.Frame(top)
        tree_frame.pack(fill="both", expand=True, padx=10, pady=5)

        columns = ("row", "site", "user", "expiry", "decision", "reason")
        tree = ttk.Treeview(tree_frame, columns=columns, show="headings")
        tree.heading("row", text="Row")
        tree.heading("site", text="Site")
        tree.heading("user", text="Username")
        tree.heading("expiry", text="Expiry")
        tree.heading("decision", text="Decision")
        tree.heading("reason", text="Reason")
        tree.column("row", width=50, anchor="center")
        tree.column("site", width=150)
        tree.column("user", width=120)
        tree.column("expiry", width=80, anchor="center")
        tree.column("decision", width=80, anchor="center")
        tree.column("reason", width=120)

        scrollbar = ttk.Scrollbar(tree_frame, orient="vertical", command=tree.yview)
        tree.configure(yscrollcommand=scrollbar.set)
        tree.pack(side="left", fill="both", expand=True)
        scrollbar.pack(side="right", fill="y")

        def populate_tree() -> None:
            for item in tree.get_children():
                tree.delete(item)
            for preview in csv_import.preview_rows(current_result[0].rows):
                tree.insert(
                    "",
                    "end",
                    values=(
                        preview.row_number,
                        preview.site,
                        preview.user,
                        preview.expiry_status,
                        preview.decision,
                        preview.reason or "",
                    ),
                )

        populate_tree()

        overwrite_var = tk.BooleanVar(value=False)

        def on_toggle_overwrite() -> None:
            try:
                current_result[0] = csv_import.classify_against_vault(
                    csv_path,
                    self.entries,
                    overwrite=overwrite_var.get(),
                )
            except Exception as exc:
                logger.error("CSV reclassification failed: %s", type(exc).__name__)
                return
            refresh_summary()
            populate_tree()

        ttk.Checkbutton(
            top,
            text="Replace existing duplicates",
            variable=overwrite_var,
            command=on_toggle_overwrite,
        ).pack(anchor="w", padx=10, pady=(0, 5))

        def on_confirm() -> None:
            try:
                written = csv_import.apply_import(self.vault, current_result[0].rows)
            except Exception as exc:
                logger.error("CSV import apply failed: %s", type(exc).__name__)
                messagebox.showerror("Import failed", "Could not apply import.")
                return
            finally:
                _safe_destroy(top)
            self._load_entries()
            self._filter_entries()
            self._set_status(f"Imported {written} entries from {csv_path.name}")

        def on_cancel() -> None:
            _safe_destroy(top)

        btn_row = ttk.Frame(top)
        btn_row.pack(fill="x", padx=10, pady=(0, 10))
        ttk.Button(btn_row, text="Confirm import", command=on_confirm).pack(
            side="right", padx=2
        )
        ttk.Button(btn_row, text="Cancel", command=on_cancel).pack(side="right", padx=2)

    def _save_entries(self) -> None:
        if self.vault is None or self.vault.locked:
            return
        data = {"entries": self.entries}
        self.vault.set_entries(data)
        self.vault.save()
        self._dirty = False
        self._update_status_bar()

    # ------------------------------------------------------------------
    # Strength meter widget
    # ------------------------------------------------------------------

    def _add_strength_meter(
        self,
        parent: Any,
        textvariable: tk.StringVar,
        label_text: str = "Strength",
    ) -> Any:
        """Add a progress bar + label that tracks the strength of a StringVar."""
        from tkinter import ttk

        frame = ttk.Frame(parent)
        frame.pack(fill="x", pady=(ui_style.PADDING_SMALL, 0))

        ttk.Label(frame, text=label_text, width=12).pack(side="left")
        bar = ttk.Progressbar(frame, maximum=100, mode="determinate", length=120)
        bar.pack(side="left", fill="x", expand=True, padx=5)
        label = ttk.Label(frame, text="", width=14)
        label.pack(side="left")

        def _update(*_args: Any) -> None:
            level, score, display = classify_password_strength(textvariable.get())
            bar.config(value=score)
            label.config(text=display)
            if level == "weak":
                label.config(foreground=ui_style.RED)
            elif level == "fair":
                label.config(foreground=ui_style.AMBER)
            else:
                label.config(foreground=ui_style.GREEN)

        textvariable.trace_add("write", _update)
        _update()
        return frame

    # ------------------------------------------------------------------
    # Entry form dialog
    # ------------------------------------------------------------------

    def _open_entry_form(
        self,
        entry: dict[str, Any] | None = None,
        edit_index: int | None = None,
    ) -> None:
        from tkinter import ttk

        top = tk.Toplevel(self.root)
        top.title("Edit entry" if entry else "Add entry")
        top.transient(self.root)
        top.grab_set()
        top.minsize(480, 320)
        ui_style.configure_style(top)
        ui_style.set_window_colors(top)

        fields: dict[str, tk.StringVar] = {}
        labels = [
            ("site", "Site"),
            ("user", "Username"),
            ("uri", "URI"),
            ("notes", "Notes"),
        ]
        for key, label in labels:
            row = ttk.Frame(top)
            row.pack(fill="x", padx=ui_style.PADDING_MEDIUM, pady=2)
            ttk.Label(row, text=label, width=12).pack(side="left")
            var = tk.StringVar(value=str(entry.get(key, "")) if entry else "")
            fields[key] = var
            ttk.Entry(row, textvariable=var).pack(side="left", fill="x", expand=True)

        # Password row with masked entry and generator.
        pass_row = ttk.Frame(top)
        pass_row.pack(fill="x", padx=ui_style.PADDING_MEDIUM, pady=2)
        ttk.Label(pass_row, text="Password", width=12).pack(side="left")
        pass_var = tk.StringVar(value=entry.get("password", "") if entry else "")
        fields["password"] = pass_var
        pass_entry = ttk.Entry(pass_row, textvariable=pass_var, show="*")
        pass_entry.pack(side="left", fill="x", expand=True, padx=2)

        self._add_strength_meter(top, pass_var, label_text="Strength")

        gen_frame = ttk.LabelFrame(top, text="Password generator", padding="5")
        gen_frame.pack(fill="x", padx=ui_style.PADDING_MEDIUM, pady=5)
        len_var = tk.IntVar(value=_DEFAULT_PASSWORD_LENGTH)
        dig_var = tk.BooleanVar(value=True)
        sym_var = tk.BooleanVar(value=True)
        ttk.Label(gen_frame, text="Length:").pack(side="left")
        ttk.Spinbox(gen_frame, from_=_MIN_PASSWORD_LENGTH, to=_MAX_PASSWORD_LENGTH, textvariable=len_var, width=5).pack(
            side="left", padx=2
        )
        ttk.Checkbutton(gen_frame, text="Digits", variable=dig_var).pack(side="left", padx=2)
        ttk.Checkbutton(gen_frame, text="Symbols", variable=sym_var).pack(side="left", padx=2)
        ttk.Button(
            gen_frame,
            text="Generate",
            command=lambda: pass_var.set(
                generate_password(
                    length=len_var.get(),
                    include_digits=dig_var.get(),
                    include_symbols=sym_var.get(),
                )
            ),
        ).pack(side="left", padx=5)

        # Tags and expiry.
        tags_row = ttk.Frame(top)
        tags_row.pack(fill="x", padx=ui_style.PADDING_MEDIUM, pady=2)
        ttk.Label(tags_row, text="Tags", width=12).pack(side="left")
        tags_var = tk.StringVar(
            value=", ".join(entry.get("tags", [])) if entry else ""
        )
        ttk.Entry(tags_row, textvariable=tags_var).pack(side="left", fill="x", expand=True)
        fields["tags"] = tags_var

        expiry_row = ttk.Frame(top)
        expiry_row.pack(fill="x", padx=ui_style.PADDING_MEDIUM, pady=2)
        ttk.Label(expiry_row, text="Expiry", width=12).pack(side="left")
        expiry_var = tk.StringVar(value=entry.get("expiry", "") if entry else "")
        fields["expiry"] = expiry_var
        ttk.Entry(expiry_row, textvariable=expiry_var).pack(side="left", fill="x", expand=True)
        ttk.Label(expiry_row, text="YYYY-MM-DD").pack(side="left", padx=5)

        def on_save() -> None:
            site = fields["site"].get().strip()
            if not site:
                from tkinter import messagebox

                messagebox.showerror("Missing site", "Site is required.")
                return
            expiry = fields["expiry"].get().strip() or None
            if expiry:
                try:
                    datetime.date.fromisoformat(expiry)
                except ValueError:
                    from tkinter import messagebox

                    messagebox.showerror("Invalid expiry", "Expiry must be YYYY-MM-DD.")
                    return

            new_entry: dict[str, Any] = {
                "site": site,
                "user": fields["user"].get().strip(),
                "password": fields["password"].get(),
            }
            uri = fields["uri"].get().strip()
            notes = fields["notes"].get().strip()
            if uri:
                new_entry["uri"] = uri
            if notes:
                new_entry["notes"] = notes
            parsed_tags = parse_tags(tags_var.get())
            if parsed_tags:
                new_entry["tags"] = parsed_tags
            if expiry:
                new_entry["expiry"] = expiry

            if edit_index is not None:
                self.entries[edit_index] = new_entry
            else:
                self.entries.append(new_entry)
            self.entries.sort(key=entry_sort_key)
            self._dirty = True
            self._save_entries()
            self._filter_entries()
            _safe_destroy(top)

        def on_cancel() -> None:
            _safe_destroy(top)

        btn_row = ttk.Frame(top)
        btn_row.pack(fill="x", padx=ui_style.PADDING_MEDIUM, pady=10)
        ttk.Button(btn_row, text="Save", command=on_save, style="Accent.TButton").pack(side="right", padx=2)
        ttk.Button(btn_row, text="Cancel", command=on_cancel).pack(side="right", padx=2)

        top.bind("<Return>", lambda _e: on_save())
        top.bind("<Escape>", lambda _e: on_cancel())

    # ------------------------------------------------------------------
    # Settings dialog
    # ------------------------------------------------------------------

    def _show_settings(self) -> None:
        from tkinter import ttk

        top = tk.Toplevel(self.root)
        top.title("Preferences")
        top.transient(self.root)
        top.grab_set()
        top.minsize(360, 160)
        ui_style.configure_style(top)
        ui_style.set_window_colors(top)

        idle_var = tk.IntVar(value=self.settings.auto_lock_minutes)
        mini_var = tk.BooleanVar(value=self.settings.lock_on_minimize)
        clip_var = tk.IntVar(value=self.settings.clipboard_clear_seconds)

        row1 = ttk.Frame(top)
        row1.pack(fill="x", padx=ui_style.PADDING_MEDIUM, pady=5)
        ttk.Label(row1, text="Auto-lock idle minutes:").pack(side="left")
        ttk.Spinbox(row1, from_=1, to=120, textvariable=idle_var, width=5).pack(side="left", padx=5)

        row2 = ttk.Frame(top)
        row2.pack(fill="x", padx=ui_style.PADDING_MEDIUM, pady=5)
        ttk.Checkbutton(row2, text="Lock on minimize", variable=mini_var).pack(side="left")

        row3 = ttk.Frame(top)
        row3.pack(fill="x", padx=ui_style.PADDING_MEDIUM, pady=5)
        ttk.Label(row3, text="Clipboard clear seconds:").pack(side="left")
        ttk.Spinbox(row3, from_=0, to=300, textvariable=clip_var, width=5).pack(side="left", padx=5)

        def on_save() -> None:
            try:
                self.settings.auto_lock_minutes = idle_var.get()
                self.settings.clipboard_clear_seconds = clip_var.get()
            except ValueError as exc:
                from tkinter import messagebox

                messagebox.showerror("Invalid setting", str(exc))
                return
            self.settings.lock_on_minimize = mini_var.get()
            if self._idle_timer is not None:
                self._idle_timer.idle_seconds = self.settings.idle_seconds()
            _safe_destroy(top)

        btn_row = ttk.Frame(top)
        btn_row.pack(fill="x", padx=ui_style.PADDING_MEDIUM, pady=10)
        ttk.Button(btn_row, text="Save", command=on_save, style="Accent.TButton").pack(side="right", padx=2)
        ttk.Button(btn_row, text="Cancel", command=lambda: _safe_destroy(top)).pack(
            side="right", padx=2
        )

    # ------------------------------------------------------------------
    # Help / shortcuts dialog
    # ------------------------------------------------------------------

    def _show_shortcuts(self) -> None:
        from tkinter import ttk

        top = tk.Toplevel(self.root)
        top.title("Keyboard shortcuts")
        top.transient(self.root)
        top.grab_set()
        top.minsize(360, 240)
        ui_style.configure_style(top)
        ui_style.set_window_colors(top)

        container = ttk.Frame(top, padding=str(ui_style.PADDING_MEDIUM))
        container.pack(fill="both", expand=True)

        ttk.Label(container, text="Keyboard shortcuts", style="Title.TLabel").pack(anchor="w")
        ttk.Label(
            container,
            text="Ctrl+N   New entry",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=2)
        ttk.Label(
            container,
            text="Ctrl+F   Focus search",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=2)
        ttk.Label(
            container,
            text="Ctrl+L   Lock vault now",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=2)
        ttk.Label(
            container,
            text="Ctrl+Q   Quit (lock first)",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=2)
        ttk.Label(
            container,
            text="Ctrl+C   Copy selected password",
            style="Muted.TLabel",
        ).pack(anchor="w", pady=2)

        ttk.Button(
            container,
            text="Close",
            command=lambda: _safe_destroy(top),
        ).pack(anchor="e", pady=(ui_style.PADDING_MEDIUM, 0))

    # ------------------------------------------------------------------
    # Change passphrase
    # ------------------------------------------------------------------

    def _change_passphrase(self) -> None:
        from tkinter import ttk, messagebox

        top = tk.Toplevel(self.root)
        top.title("Change master passphrase")
        top.transient(self.root)
        top.grab_set()
        top.minsize(400, 200)
        ui_style.configure_style(top)
        ui_style.set_window_colors(top)

        ttk.Label(top, text="Old passphrase:").grid(row=0, column=0, padx=5, pady=5, sticky="e")
        old_var = tk.StringVar()
        old_entry = ttk.Entry(top, textvariable=old_var, show="*")
        old_entry.grid(row=0, column=1, padx=5, pady=5, sticky="we")

        ttk.Label(top, text="New passphrase:").grid(row=1, column=0, padx=5, pady=5, sticky="e")
        new_var = tk.StringVar()
        new_entry = ttk.Entry(top, textvariable=new_var, show="*")
        new_entry.grid(row=1, column=1, padx=5, pady=5, sticky="we")

        ttk.Label(top, text="Repeat new passphrase:").grid(
            row=2, column=0, padx=5, pady=5, sticky="e"
        )
        new2_var = tk.StringVar()
        ttk.Entry(top, textvariable=new2_var, show="*").grid(
            row=2, column=1, padx=5, pady=5, sticky="we"
        )

        self._add_strength_meter(top, new_var, label_text="Strength")

        status_var = tk.StringVar()
        status_lbl = ttk.Label(top, textvariable=status_var, foreground=ui_style.RED)
        status_lbl.grid(row=4, column=0, columnspan=2, pady=5)

        def do_change() -> None:
            old = old_var.get()
            new = new_var.get()
            new2 = new2_var.get()
            if new != new2:
                status_var.set("New passphrases do not match.")
                return
            if not old or not new:
                status_var.set("Both passphrases are required.")
                return
            if self.vault is None or self.vault.locked:
                status_var.set("Vault is not unlocked.")
                return
            path = self.vault.path
            # Lock the current session first so the core can acquire the file
            # lock during the change (MB-2: route through vault.change_passphrase).
            self.lock_vault()
            try:
                vault.change_passphrase(
                    path,
                    old.encode("utf-8"),
                    new.encode("utf-8"),
                )
            except VaultError as exc:
                status_var.set(str(exc))
                return
            finally:
                local_old = bytearray(old.encode("utf-8"))
                local_new = bytearray(new.encode("utf-8"))
                local_new2 = bytearray(new2.encode("utf-8"))
                keys.zeroize(local_old)
                keys.zeroize(local_new)
                keys.zeroize(local_new2)
                del old, new, new2, local_old, local_new, local_new2

            messagebox.showinfo("Passphrase changed", "Master passphrase updated. Please unlock with the new passphrase.")
            _safe_destroy(top)

        ttk.Button(top, text="Change", command=do_change, style="Accent.TButton").grid(
            row=5, column=1, padx=5, pady=10, sticky="e"
        )

    # ------------------------------------------------------------------
    # Lock / close
    # ------------------------------------------------------------------

    def lock_vault(self) -> None:
        """Lock the vault, clear sensitive UI state, and return to unlock."""
        self._cancel_clipboard_countdown()
        self._clear_clipboard_now()
        self._zeroize_secret()
        self._reveal_shown = False
        self.entries = []
        self.selected_index = None
        self._dirty = False
        if self.vault is not None and not self.vault.locked:
            self.vault.lock()
        self.vault = None
        if self.main_frame is not None:
            self.main_frame.destroy()
            self.main_frame = None
        # Destroy any open dialog windows (e.g. mid-edit) before returning to
        # the unlock screen.
        try:
            for child in self.root.winfo_children():
                if isinstance(child, tk.Toplevel):
                    _safe_destroy(child)
        except Exception:
            pass
        self._build_unlock_frame()
        self._idle_timer.reset() if self._idle_timer else None

    def on_close(self) -> None:
        self._cancel_clipboard_countdown()
        self._clear_clipboard_now()
        self._zeroize_secret()
        if self.vault is not None and not self.vault.locked:
            if self._dirty:
                from tkinter import messagebox

                if messagebox.askyesno("Save changes?", "Save changes before exit?"):
                    self._save_entries()
            self.vault.lock()
        self.vault = None
        self.root.destroy()

    def _set_status(self, message: str) -> None:
        # Never log secret values; status messages only contain public metadata.
        if self.status_var is not None:
            self.status_var.set(message)


def main(argv: list[str] | None = None) -> int:
    import argparse

    # Harden the process before any vault operation (MB-1).
    harden.apply()

    parser = argparse.ArgumentParser(
        prog="coldguard-ui",
        description="Coldguard — local-first password vault desktop UI.",
    )
    parser.add_argument("--vault", help="Path to an existing vault file to open.")
    parser.add_argument(
        "--no-assets",
        action="store_true",
        help="Do not load bundled icons (text-only fallback).",
    )
    ns = parser.parse_args(argv)

    root = tk.Tk()
    app = ColdguardApp(root, vault_path=ns.vault, no_assets=ns.no_assets)
    root.mainloop()
    return 0


if __name__ == "__main__":
    sys.exit(main())
