"""VAULT4 files as a session uses them: the only place where the app touches one."""
from dataclasses import dataclass

from . import vault
from .vault import VaultError
from .vault4 import codec, entries, layout


class Locked(VaultError):
    """The held key is no longer accepted for the file."""


@dataclass(repr=False)  # no generated repr: it would print the key
class Held:
    master_key: bytes
    header: layout.Header  # of the file last accepted, so reading and writing move it forward


def _stored(path):
    data = vault.contents(path)
    if data is None:
        raise VaultError("Vault file missing. Restore it before continuing.")
    if not data.startswith(layout.PREFIX):
        raise VaultError("Older vault format. Upgrade or re-encrypt this file first.")
    return data


def unlock(path, passphrase):
    opened = codec.open_with_passphrase(_stored(path), passphrase)
    return Held(opened.master_key, opened.header), opened.entries


def _accept(path, held):
    """The file opened with the held key, if that key may still replace it."""
    data = _stored(path)
    try:
        opened = codec.open_with_key(data, held.master_key)
    except VaultError:
        opened = None
    if opened is None or not codec.may_replace(opened, held.header):
        raise Locked("Session locked. Unlock again.")
    held.header = opened.header
    return opened


def read(path, held):
    return _accept(path, held).entries


def update(path, held, change):
    opened = _accept(path, held)
    data = codec.save(opened, change(opened.entries))
    vault.atomic_write(path, data)
    held.header = codec.open_with_key(data, held.master_key).header


def _fields(records):
    return [[record[name] for name in entries.TEXT_FIELDS] for record in records]


def fresh(records, passphrase):
    """A new vault holding `records`, opened with the passphrase before it is handed out."""
    data = codec.create([entries.new_entry(*values) for values in _fields(records)], passphrase)
    if _fields(codec.open_with_passphrase(data, passphrase).entries) != _fields(records):
        raise VaultError("Could not verify conversion.")
    return data


def count(data, passphrase, *, legacy=False):
    if data.startswith(layout.PREFIX):
        return len(codec.open_with_passphrase(data, passphrase).entries)
    return len(vault.decode(data, passphrase, migrate=legacy))


def successor(data, current, new, *, rotate=False, legacy=False):
    """The entry count and the bytes a file becomes under a new passphrase."""
    if data.startswith(layout.PREFIX):
        opened = codec.open_with_passphrase(data, current)
        rewrite = codec.rotate if rotate else codec.change_passphrase
        return len(opened.entries), rewrite(opened, new)
    records = vault.decode(data, current, migrate=legacy)
    return len(records), fresh(records, new)
