"""Tiny demonstration of the Coldguard crypto core.

Creates a temporary vault, adds one dummy entry, locks, unlocks, and
verifies.  No secrets are printed.

Run with: ``python -m src.coldguard.demo`` from the repository root.
"""

from __future__ import annotations

import os
import tempfile

from . import vault


def main() -> int:
    with tempfile.TemporaryDirectory() as d:
        path = os.path.join(d, "vault.dat")
        passphrase = b"demo-master-passphrase"

        v = vault.create_vault(path, passphrase)
        print("created vault at", path)

        entries = v.entries()
        entries["entries"].append(
            {
                "site": "demo.example.com",
                "username": "demo-user",
                "password": "DEMO-PASSWORD-VALUE",
                "notes": "dummy entry for milestone 1 demo",
            }
        )
        v.set_entries(entries)
        v.save()
        print("saved 1 dummy entry")

        v.lock()
        print("vault locked")

        v2 = vault.unlock(path, passphrase)
        count = len(v2.entries()["entries"])
        print(f"unlocked; entry count = {count}")
        assert count == 1
        v2.lock()
        print("vault locked again; demo complete")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
