"""Reproduce the S-54 catalog change with the resident client's own menu."""
import sys
from pathlib import Path
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parent / "client"))
import sprawl_resident_menu as menu


def visible():
    state = dict(has_identity=True, connected=True, in_room=True, pending=0)
    return {entry["tool"] for entry in menu.compose_menu(state)["advanced"]}


if __name__ == "__main__":
    tool = "cyberspace.edit_parcel"
    # Reconstruct the missing entry in memory. No profile or service needed.
    with patch.object(menu, "CATALOG", tuple(row for row in menu.CATALOG if row[0] != tool)):
        before = visible()
    after = visible()
    print("S-54   Resize a parcel for the 20 m speech test")
    print("Before    ", tool in before)
    print("Current   ", tool in after)
    if after - before != {tool} or before - after:
        raise SystemExit("Unexpected menu difference")
    print("PASS      Only the missing parcel tool was added.")
