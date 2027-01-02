"""The shape of one VAULT4 entry and of the entry list."""
import os
import re
import time

from ..vault import VaultError

MAX_INT = 2**53 - 1  # the largest integer a browser reads exactly
TEXT_FIELDS = ("site", "username", "password")
FIELDS = {"id", "updated", *TEXT_FIELDS}


def _text(value):
    if not isinstance(value, str) or not value:
        return False
    try:
        value.encode("utf-8")
    except UnicodeEncodeError:  # a lone surrogate
        return False
    return True


def check_entry(entry):
    if (not isinstance(entry, dict) or set(entry) != FIELDS
            or not all(_text(entry[name]) for name in TEXT_FIELDS)
            or not isinstance(entry["id"], str) or not re.fullmatch("[0-9a-f]{32}", entry["id"])
            or type(entry["updated"]) is not int or not 0 <= entry["updated"] <= MAX_INT):
        raise VaultError("Invalid entry. Check the site, username and password.")
    return entry


def check_entries(entries):
    """Reject the whole list rather than drop anything from it."""
    if not isinstance(entries, list):
        raise VaultError("Invalid vault.")
    checked = [check_entry(e) for e in entries]
    if len({e["id"] for e in checked}) != len(checked):
        raise VaultError("Invalid vault.")
    return checked


def new_entry(site, username, password, *, now=None, rng=os.urandom):
    return check_entry({"id": rng(16).hex(), "site": site, "username": username, "password": password,
                        "updated": int(time.time()) if now is None else now})
