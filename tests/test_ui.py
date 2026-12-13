"""Headless-safe tests for Coldguard milestone 3 UI logic.

These tests exercise the parts of :mod:`coldguard.ui` that do not require a
running Tk event loop or a display.  Window-creation paths are not imported or
instantiated here so the suite passes in CI environments without X11.
"""

from __future__ import annotations

import string
from datetime import date, timedelta

import pytest

from coldguard import harden, keys
from coldguard.ui import (
    IdleTimer,
    Settings,
    _MAX_PASSWORD_LENGTH,
    _MIN_PASSWORD_LENGTH,
    classify_expiry,
    classify_password_strength,
    expiry_label,
    format_idle_countdown,
    generate_password,
    parse_tags,
    SHORTCUTS,
)

# Headless CSV import helpers are used by the UI import dialog; they are tested
# here without instantiating any Tk widgets.
from coldguard import csv_import


# ---------------------------------------------------------------------------
# Password generator
# ---------------------------------------------------------------------------


def test_generate_password_length_and_charset():
    pw = generate_password(length=32, include_digits=True, include_symbols=True)
    assert len(pw) == 32
    assert any(c in string.ascii_uppercase for c in pw)
    assert any(c in string.ascii_lowercase for c in pw)
    assert any(c in string.digits for c in pw)
    assert any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?" for c in pw)


def test_generate_password_excludes_digits():
    pw = generate_password(length=24, include_digits=False, include_symbols=True)
    assert len(pw) == 24
    assert not any(c in string.digits for c in pw)


def test_generate_password_excludes_symbols():
    pw = generate_password(length=24, include_digits=True, include_symbols=False)
    assert len(pw) == 24
    assert not any(c in "!@#$%^&*()-_=+[]{}|;:,.<>?" for c in pw)


def test_generate_password_bounds():
    with pytest.raises(ValueError):
        generate_password(length=_MIN_PASSWORD_LENGTH - 1)
    with pytest.raises(ValueError):
        generate_password(length=_MAX_PASSWORD_LENGTH + 1)


def test_generate_password_required_sets_too_long():
    with pytest.raises(ValueError):
        generate_password(length=3, include_digits=True, include_symbols=True)


# ---------------------------------------------------------------------------
# Entry helpers
# ---------------------------------------------------------------------------


def test_parse_tags():
    assert parse_tags("dev, pat, token") == ["dev", "pat", "token"]
    assert parse_tags("  ") == []
    assert parse_tags(None) == []


def test_classify_expiry():
    from datetime import date, timedelta

    today = date.today().isoformat()
    assert classify_expiry(None) == ("none", None)
    assert classify_expiry("") == ("none", None)
    assert classify_expiry("not-a-date") == ("invalid", None)

    expired = (date.today() - timedelta(days=5)).isoformat()
    assert classify_expiry(expired)[0] == "expired"

    urgent = (date.today() + timedelta(days=3)).isoformat()
    assert classify_expiry(urgent)[0] == "urgent"

    warn = (date.today() + timedelta(days=14)).isoformat()
    assert classify_expiry(warn)[0] == "warn"

    ok = (date.today() + timedelta(days=90)).isoformat()
    assert classify_expiry(ok)[0] == "ok"


def test_expiry_label():
    assert expiry_label("none", None, None) == "No expiry"
    assert expiry_label("invalid", None, "bad") == "Invalid expiry: bad"
    assert expiry_label("expired", -5, "2024-01-01") == "EXPIRED 5 days ago (2024-01-01)"
    assert expiry_label("urgent", 3, "2024-12-31") == "Expires in 3 days (2024-12-31)"
    assert expiry_label("warn", 14, "2024-12-31") == "Expires in 14 days (2024-12-31)"


# ---------------------------------------------------------------------------
# Settings
# ---------------------------------------------------------------------------


def test_settings_defaults():
    s = Settings()
    assert s.auto_lock_minutes == 5
    assert s.lock_on_minimize is False
    assert s.clipboard_clear_seconds == 30


def test_settings_idle_minutes_minimum():
    """MB-1: auto-lock idle minutes must be at least 1."""
    s = Settings()
    with pytest.raises(ValueError):
        s.auto_lock_minutes = 0
    with pytest.raises(ValueError):
        Settings(auto_lock_minutes=0)
    s.auto_lock_minutes = 1
    assert s.idle_seconds() == 60


def test_settings_clipboard_seconds_nonnegative():
    s = Settings()
    with pytest.raises(ValueError):
        s.clipboard_clear_seconds = -1


# ---------------------------------------------------------------------------
# Idle timer
# ---------------------------------------------------------------------------


def test_idle_timer_fake_clock_fires_once():
    """MB-1: idle timer must fire when idle threshold is reached."""
    clock = [0.0]
    fired = []

    def fake_clock():
        return clock[0]

    def on_idle():
        fired.append(clock[0])

    timer = IdleTimer(idle_seconds=5, on_idle=on_idle, clock=fake_clock)
    timer.bump()
    assert not timer.check()
    clock[0] = 4.9
    assert not timer.check()
    clock[0] = 5.0
    assert timer.check()
    assert fired == [5.0]
    # After firing it is disarmed until bumped again.
    clock[0] = 10.0
    assert not timer.check()


def test_idle_timer_bump_resets():
    clock = [0.0]
    fired = []

    timer = IdleTimer(
        idle_seconds=5,
        on_idle=lambda: fired.append(clock[0]),
        clock=lambda: clock[0],
    )
    timer.bump()
    clock[0] = 4.0
    timer.bump()
    clock[0] = 5.0
    assert not timer.check()
    clock[0] = 9.0
    assert timer.check()
    assert fired == [9.0]


def test_idle_timer_zeroizes_secret_on_fire():
    """MB-1: the lock callback can zeroize a secret when idle fires."""
    secret = bytearray(b"clipboard-password")
    clock = [0.0]

    def on_idle():
        keys.zeroize(secret)

    timer = IdleTimer(
        idle_seconds=1,
        on_idle=on_idle,
        clock=lambda: clock[0],
    )
    timer.bump()
    clock[0] = 1.0
    timer.check()
    assert all(b == 0 for b in secret)


# ---------------------------------------------------------------------------
# Process hardening
# ---------------------------------------------------------------------------


def test_ui_main_calls_harden_apply(monkeypatch):
    """M3.1: ui.main() must harden the process before starting Tk."""
    import coldguard.ui as ui_module

    applied = []
    original_apply = harden.apply

    def spy_apply():
        applied.append(True)
        return original_apply()

    monkeypatch.setattr(ui_module.harden, "apply", spy_apply)

    # --help exits via argparse before any Tk widgets are created, so this
    # test stays headless-safe while still exercising the entry path.
    with pytest.raises(SystemExit):
        ui_module.main(["--help"])

    assert applied, "ui.main() did not call harden.apply()"


def test_harden_apply_disables_core_dumps_and_dumpable():
    """M3.1: harden.apply() disables core dumps and marks the process non-dumpable."""
    state = harden.apply()
    assert state["dumpable"] == 0
    assert state["rlimit_core"] == (0, 0)
    assert state["hardened_env"] == "1"


# ---------------------------------------------------------------------------
# CSV import preview (headless, no Tk)
# ---------------------------------------------------------------------------


def test_ui_import_preview_excludes_password_and_includes_status():
    """M4: the UI import preview table must never include a password column."""
    rows = [
        csv_import.ClassifiedRow(
            row_number=1,
            site="Example",
            user="alice",
            password="super-secret-must-not-leak",
            expiry=(date.today() + timedelta(days=400)).isoformat(),
            decision=csv_import.ImportReason.IMPORT,
            reason=csv_import.ImportReason.IMPORT,
        ),
        csv_import.ClassifiedRow(
            row_number=2,
            site="Bad",
            user="bob",
            password="another-secret",
            decision=csv_import.ImportReason.SKIP_BLANK_PASSWORD,
            reason=csv_import.ImportReason.SKIP_BLANK_PASSWORD,
        ),
    ]
    previews = csv_import.preview_rows(rows)
    assert len(previews) == 2

    secret = "super-secret-must-not-leak"
    preview_text = "\n".join(str(p) for p in previews)
    assert secret not in preview_text
    assert "another-secret" not in preview_text

    assert previews[0].site == "Example"
    assert previews[0].user == "alice"
    assert previews[0].expiry_status == "ok"
    assert previews[0].decision == csv_import.ImportReason.IMPORT
    assert previews[1].reason == csv_import.ImportReason.SKIP_BLANK_PASSWORD


# ---------------------------------------------------------------------------
# Password strength meter
# ---------------------------------------------------------------------------


def test_classify_password_strength_weak():
    """Very short or single-class passwords are weak."""
    assert classify_password_strength("")[0] == "weak"
    assert classify_password_strength("abc")[0] == "weak"
    assert classify_password_strength("abcdefgh")[0] == "weak"  # length 8, single class
    assert classify_password_strength("password123")[0] == "weak"  # common


def test_classify_password_strength_fair():
    """Mixed case without full diversity, or moderate length, is fair."""
    assert classify_password_strength("Ab1!")[0] == "weak"  # too short
    level, score, label = classify_password_strength("Abcdef1!")
    assert level == "fair"
    assert 0 <= score <= 100
    assert "Fair" in label


def test_classify_password_strength_strong():
    """Long, mixed-case, digit + symbol passwords are strong."""
    level, score, label = classify_password_strength("Correct-Horse-Battery-Staple!42")
    assert level == "strong"
    assert score >= 80
    assert label == "Strong"


# ---------------------------------------------------------------------------
# Idle countdown formatting
# ---------------------------------------------------------------------------


def test_format_idle_countdown():
    assert format_idle_countdown(0) == "0s"
    assert format_idle_countdown(45) == "45s"
    assert format_idle_countdown(60) == "1m 00s"
    assert format_idle_countdown(252) == "4m 12s"
    assert format_idle_countdown(-10) == "0s"


# ---------------------------------------------------------------------------
# Keyboard shortcut bindings map
# ---------------------------------------------------------------------------


def test_shortcuts_map():
    """The documented shortcuts are exposed as a stable logic-level map."""
    assert SHORTCUTS["new_entry"] == "<Control-n>"
    assert SHORTCUTS["focus_search"] == "<Control-f>"
    assert SHORTCUTS["lock_now"] == "<Control-l>"
    assert SHORTCUTS["quit"] == "<Control-q>"
    assert SHORTCUTS["copy_password"] == "<Control-c>"


# ---------------------------------------------------------------------------
# Idle timer remaining seconds helper
# ---------------------------------------------------------------------------


def test_idle_timer_remaining_seconds():
    clock = [0.0]
    timer = IdleTimer(
        idle_seconds=10,
        on_idle=lambda: None,
        clock=lambda: clock[0],
    )
    timer.bump()
    clock[0] = 3.0
    assert timer.remaining_seconds() == 7
    clock[0] = 10.0
    assert timer.remaining_seconds() == 0
