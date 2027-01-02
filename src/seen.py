"""The newest file of each vault that this computer has accepted, kept outside the vault files.

A vault file says nothing about the files that came after it, so an older copy opens with the
passphrase like any other. What tells the two apart is kept here: for each vault, the identifier
of the key, the epoch and the revision of the newest file that was opened or written on this
computer. It holds no key and nothing of what a vault holds. The record stands beside the
settings, and is read and written under their lock.

It is the memory of one computer and no more. Another computer has its own. Whoever can write both
a vault and this record can put both back together. A record that is gone starts again with the
first file it is shown, and one that cannot be read starts again only when it is told to.
"""
from dataclasses import asdict, dataclass
import json
from pathlib import Path

from . import vault
from .vault import VaultError

NAME = "seen.json"


class Unreadable(VaultError):
    """The record is there and cannot be read: it is not what this module writes, or the system does not hand it over."""


@dataclass(frozen=True)
class Mark:
    """What `layout.not_older` compares in two headers: which vault, which key, and how far along."""
    vault_id: str
    key_id: str
    epoch: int
    revision: int

    @classmethod
    def of(cls, header):
        return cls(header.vault_id, header.key_id, header.epoch, header.revision)


def _mark(vault_id, fields):
    """One entry of the record, or Unreadable when it is not an entry."""
    if not (type(vault_id) is str and type(fields) is dict and sorted(fields) == ["epoch", "key_id", "revision"]
            and type(fields["key_id"]) is str
            and all(type(fields[name]) is int and fields[name] >= 1 for name in ("epoch", "revision"))):
        raise Unreadable("The record of the vaults this computer has opened cannot be read.")
    return Mark(vault_id, **fields)


class Memory:
    """The record in one file. Every method reads the file again: other processes write it too."""

    def __init__(self, path):
        self.path = Path(path)

    def _marks(self):
        try:
            data = vault.contents(self.path)
            value = {} if data is None else json.loads(data)
        except (OSError, VaultError, ValueError, RecursionError):
            value = None
        if type(value) is not dict:
            raise Unreadable("The record of the vaults this computer has opened cannot be read.")
        return {vault_id: _mark(vault_id, fields) for vault_id, fields in value.items()}

    def newest(self, vault_id):
        """The mark of the newest file accepted for this vault, or None when none was."""
        return self._marks().get(vault_id)

    def record(self, header, *, anew=False):
        """Take the file with this header for the newest of its vault, whatever the record said before.

        A record that cannot be read raises `Unreadable` and is left as it is: writing it again would
        drop what it holds of every other vault. With `anew` it is begun again with this one vault.
        That is for the person's yes to a file the record could not speak for, and for nothing else.
        """
        try:
            marks = self._marks()
        except Unreadable:
            if not anew:
                raise
            marks = {}
        mark = Mark.of(header)
        if marks.get(mark.vault_id) != mark:
            marks[mark.vault_id] = mark
            kept = {each.vault_id: {name: value for name, value in asdict(each).items() if name != "vault_id"}
                    for each in marks.values()}
            vault.atomic_write(self.path, json.dumps(kept, sort_keys=True).encode())
