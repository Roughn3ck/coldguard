"""Coldguard Tkinter UI theme — Catppuccin-inspired dark palette.

This module contains only style configuration helpers.  It does not depend on a
running display and never handles secrets.
"""

from __future__ import annotations

import tkinter as tk
from typing import Any

# ---------------------------------------------------------------------------
# Catppuccin Mocha-ish palette used consistently across the desktop UI.
# ---------------------------------------------------------------------------

BASE = "#1e1e2e"       # window / frame background
SURFACE = "#313244"    # cards, entry fields, treeview rows
OVERLAY = "#45475a"    # hover / pressed states
TEXT = "#cdd6f4"       # primary foreground
SUBTEXT = "#a6adc8"    # secondary / muted text
ACCENT = "#89b4fa"     # primary accent (blue)
LAVENDER = "#b4befe"
GREEN = "#a6e3a1"
AMBER = "#f9e2af"      # warning / warn expiry
ORANGE = "#fab387"     # urgent expiry
RED = "#f38ba8"        # expired / error
PURPLE = "#cba6f7"

BUTTON_BG = "#45475a"
BUTTON_FG = TEXT
BUTTON_ACTIVE = "#585b70"

ENTRY_BG = SURFACE
ENTRY_FG = TEXT
ENTRY_SELECT_BG = ACCENT
ENTRY_SELECT_FG = BASE

TREEVIEW_BG = SURFACE
TREEVIEW_FG = TEXT
TREEVIEW_HEADER_BG = OVERLAY
TREEVIEW_HEADER_FG = TEXT
TREEVIEW_SELECT_BG = ACCENT
TREEVIEW_SELECT_FG = BASE

ROW_EVEN = SURFACE
ROW_ODD = "#2c2c3d"

FONT_DEFAULT = ("TkDefaultFont",)
FONT_HEADER = ("TkDefaultFont", 11, "bold")
FONT_TITLE = ("TkDefaultFont", 18, "bold")

PADDING_SMALL = 4
PADDING_MEDIUM = 8
PADDING_LARGE = 12

# ---------------------------------------------------------------------------
# Helpers
# ---------------------------------------------------------------------------


def _style_name(widget: Any) -> str:
    """Return the ttk style name currently applied to a widget."""
    return widget.cget("style") or widget.winfo_class()


def configure_style(root: tk.Tk | tk.Toplevel | None = None) -> tk.ttk.Style:
    """Apply the Coldguard dark theme to the global ttk Style object.

    The optional ``root`` argument keeps the style scoped to a particular
    window when testing with multiple roots; if omitted the default style
    object is returned without modification.
    """
    style = tk.ttk.Style(root)

    style.theme_use("clam")

    # Core widgets.
    style.configure(
        ".",
        background=BASE,
        foreground=TEXT,
        fieldbackground=ENTRY_BG,
        font=FONT_DEFAULT,
        padding=PADDING_MEDIUM,
    )

    style.configure(
        "TFrame",
        background=BASE,
        padding=0,
    )
    style.configure(
        "Card.TFrame",
        background=SURFACE,
        relief="flat",
        padding=PADDING_MEDIUM,
    )

    style.configure(
        "TLabel",
        background=BASE,
        foreground=TEXT,
        font=FONT_DEFAULT,
        padding=PADDING_SMALL,
    )
    style.configure(
        "Muted.TLabel",
        foreground=SUBTEXT,
        font=("TkDefaultFont", 9),
    )
    style.configure(
        "Title.TLabel",
        font=FONT_TITLE,
        foreground=ACCENT,
        padding=PADDING_MEDIUM,
    )
    style.configure(
        "Status.TLabel",
        foreground=SUBTEXT,
        font=("TkDefaultFont", 9),
        padding=2,
    )

    style.configure(
        "TButton",
        background=BUTTON_BG,
        foreground=BUTTON_FG,
        bordercolor=OVERLAY,
        darkcolor=OVERLAY,
        lightcolor=OVERLAY,
        relief="flat",
        focusthickness=0,
        focuscolor=ACCENT,
        padding=(PADDING_MEDIUM, PADDING_SMALL),
    )
    style.map(
        "TButton",
        background=[("active", BUTTON_ACTIVE), ("pressed", ACCENT), ("disabled", SURFACE)],
        foreground=[("pressed", BASE), ("disabled", SUBTEXT)],
    )
    style.configure(
        "Accent.TButton",
        background=ACCENT,
        foreground=BASE,
    )
    style.map(
        "Accent.TButton",
        background=[("active", LAVENDER), ("pressed", ACCENT)],
        foreground=[("active", BASE)],
    )

    style.configure(
        "TEntry",
        fieldbackground=ENTRY_BG,
        foreground=ENTRY_FG,
        insertcolor=TEXT,
        bordercolor=OVERLAY,
        lightcolor=OVERLAY,
        darkcolor=OVERLAY,
        relief="flat",
        padding=PADDING_MEDIUM,
    )
    style.map(
        "TEntry",
        selectbackground=[("focus", ENTRY_SELECT_BG)],
        selectforeground=[("focus", ENTRY_SELECT_FG)],
        bordercolor=[("focus", ACCENT)],
        lightcolor=[("focus", ACCENT)],
        darkcolor=[("focus", ACCENT)],
    )

    style.configure(
        "TSpinbox",
        fieldbackground=ENTRY_BG,
        foreground=ENTRY_FG,
        bordercolor=OVERLAY,
        relief="flat",
        arrowcolor=TEXT,
        padding=PADDING_SMALL,
    )
    style.map(
        "TSpinbox",
        arrowcolor=[("active", ACCENT)],
        bordercolor=[("focus", ACCENT)],
    )

    style.configure(
        "TCheckbutton",
        background=BASE,
        foreground=TEXT,
        indicatorcolor=SURFACE,
        indicatorbackground=SURFACE,
        bordercolor=OVERLAY,
        focuscolor=ACCENT,
        padding=PADDING_SMALL,
    )
    style.map(
        "TCheckbutton",
        indicatorcolor=[("selected", ACCENT), ("active", OVERLAY)],
        indicatorbackground=[("selected", ACCENT)],
    )

    style.configure(
        "TMenubutton",
        background=BUTTON_BG,
        foreground=BUTTON_FG,
        bordercolor=OVERLAY,
        relief="flat",
        padding=(PADDING_MEDIUM, PADDING_SMALL),
    )
    style.map(
        "TMenubutton",
        background=[("active", BUTTON_ACTIVE)],
    )

    style.configure(
        "TMenu",
        background=SURFACE,
        foreground=TEXT,
        borderwidth=0,
    )
    style.map(
        "TMenu",
        background=[("active", ACCENT)],
        foreground=[("active", BASE)],
    )

    style.configure(
        "TScrollbar",
        background=SURFACE,
        troughcolor=BASE,
        bordercolor=BASE,
        arrowcolor=TEXT,
        relief="flat",
    )
    style.map(
        "TScrollbar",
        background=[("active", OVERLAY), ("pressed", ACCENT)],
        arrowcolor=[("active", ACCENT)],
    )

    style.configure(
        "Horizontal.TProgressbar",
        background=ACCENT,
        troughcolor=SURFACE,
        bordercolor=OVERLAY,
        lightcolor=ACCENT,
        darkcolor=ACCENT,
        relief="flat",
        thickness=12,
    )

    style.configure(
        "Treeview",
        background=TREEVIEW_BG,
        foreground=TREEVIEW_FG,
        fieldbackground=TREEVIEW_BG,
        rowheight=28,
        font=FONT_DEFAULT,
        bordercolor=OVERLAY,
        relief="flat",
    )
    style.map(
        "Treeview",
        background=[("selected", TREEVIEW_SELECT_BG)],
        foreground=[("selected", TREEVIEW_SELECT_FG)],
    )
    style.configure(
        "Treeview.Heading",
        background=TREEVIEW_HEADER_BG,
        foreground=TREEVIEW_HEADER_FG,
        relief="flat",
        font=FONT_HEADER,
        padding=PADDING_SMALL,
    )
    style.map(
        "Treeview.Heading",
        background=[("active", OVERLAY)],
    )

    style.configure(
        "TLabelframe",
        background=BASE,
        bordercolor=OVERLAY,
        relief="flat",
        padding=PADDING_MEDIUM,
    )
    style.configure(
        "TLabelframe.Label",
        background=BASE,
        foreground=ACCENT,
        font=FONT_HEADER,
    )

    return style


def set_window_colors(widget: tk.Widget) -> None:
    """Set the background of a widget and its non-ttk children to BASE.

    Use this on roots/frames that hold plain tk widgets so everything blends
    with the dark theme.
    """
    try:
        widget.configure(background=BASE)
    except tk.TclError:
        pass
    try:
        for child in widget.winfo_children():
            set_window_colors(child)
    except tk.TclError:
        pass
