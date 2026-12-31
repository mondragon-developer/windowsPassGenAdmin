"""Recoverable multi-file passphrase changes, under the profile lock.

Only encrypted vault bytes are staged: VAULT4, or VAULT3 when 1.2.2 left a
change unfinished. The durable manifest is published
after verifying every input and output and before changing the first vault.
"""
import hashlib
import json
import re

from . import vault
from .vault import VaultError
from .vault4 import PREFIX


def digest(data):
    if data is None:
        raise VaultError("Missing vault or rotation file. Restore the matching backup.")
    return hashlib.sha256(data).hexdigest()


def _stage(directory, checksum):
    if not isinstance(checksum, str) or not re.fullmatch("[0-9a-f]{64}", checksum):
        raise VaultError("Invalid rotation manifest.")
    return directory / (".securepass-rotation-" + checksum)


def prepare(directory, outputs):
    records = []
    try:
        for path, original, encoded in outputs:
            checksum = digest(encoded)
            stage = _stage(directory, checksum)
            records.append([path, original, checksum])
            vault.atomic_write(stage, encoded)
            if digest(vault.contents(stage)) != checksum:
                raise VaultError("Could not verify staged vault.")
    except Exception:
        cleanup(directory, records)
        raise
    return records


def manifest(raw, paths):
    try:
        records = json.loads(raw)
        if (not isinstance(records, list) or len(records) != len(paths) or len(paths) < 2
                or any(not isinstance(row, list) or len(row) != 3 or row[0] != path
                       for row, path in zip(records, paths))):
            raise ValueError
        return records
    except (ValueError, RecursionError):
        raise VaultError("Invalid rotation manifest. Restore the matching backup.") from None


def apply(directory, records):
    # Recovery is idempotent. Never replace an unrelated or missing file.
    remaining = []
    for path, old, new in records:
        stage = _stage(directory, new)
        actual = digest(vault.contents(path))
        if actual == new:
            continue
        if actual != old:
            raise VaultError("Vault changed during rotation. Restore the matching backup.")
        data = vault.contents(stage)
        if digest(data) != new or not data.startswith((PREFIX, vault.PREFIX)):
            raise VaultError("Invalid staged vault. Restore the matching backup.")
        remaining.append((path, old, new, stage))
    for path, old, new, stage in remaining:
        data = vault.contents(stage)
        if digest(data) != new or digest(vault.contents(path)) != old:
            raise VaultError("Vault changed during rotation. Check your backup.")
        vault.atomic_write(path, data)
    if any(digest(vault.contents(path)) != new for path, _, new in records):
        raise VaultError("Incomplete rotation. Check your backup.")


def cleanup(directory, records):
    for _, _, checksum in records:
        try:
            _stage(directory, checksum).unlink(missing_ok=True)
        except OSError:
            # A cleanup error must not roll back a committed verifier.
            pass
