"""Coldguard UI assets — tiny flat PNG icons + app icon.

Assets are loaded from the package directory by default.  If ``--no-assets``
is used or a file is missing, the UI falls back to text-only buttons.  No
asset is ever fetched over the network.
"""

from __future__ import annotations

import logging
import tkinter as tk
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

_ASSET_NAMES = (
    "add",
    "coldguard",
    "copy",
    "delete",
    "edit",
    "lock",
    "search",
    "unlock",
    "warning",
)


def asset_dir() -> Path:
    """Return the directory containing the bundled PNG files."""
    return Path(__file__).resolve().parent


def load_icons(no_assets: bool = False, root: Any = None) -> dict[str, tk.PhotoImage]:
    """Load PNG icons as ``tk.PhotoImage`` objects.

    The returned dictionary maps the base asset name (e.g. ``"lock"``) to a
    ``PhotoImage``.  Missing or unloadable icons are silently skipped unless
    ``no_assets`` is true, in which case an empty dictionary is returned.
    """
    icons: dict[str, tk.PhotoImage] = {}
    if no_assets:
        return icons

    base = asset_dir()
    for name in _ASSET_NAMES:
        path = base / f"{name}.png"
        try:
            if not path.exists():
                continue
            icons[name] = tk.PhotoImage(file=str(path), master=root)
        except Exception as exc:
            logger.debug("Failed to load icon %s: %s", name, exc)
    return icons
