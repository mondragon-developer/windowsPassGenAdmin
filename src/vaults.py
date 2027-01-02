"""VAULT4 files as a session uses them: the only place where the app touches one."""
from dataclasses import dataclass

from . import seen, vault
from .vault import VaultError
from .vault4 import codec, entries, layout


class Locked(VaultError):
    """The held key is no longer accepted for the file."""


class NotNewest(VaultError):
    """The file cannot be taken for the newest of its vault on this computer.

    `why` says it to the person in full sentences. The message adds what to do where nothing asks
    them: the place that lets them look at the file and decide is Open File. Where several files
    were looked at, `path` is the one it is about, and the message begins with it.
    """

    def __init__(self, why, path=None):
        about = f"{path}: " if path else ""
        super().__init__(f"{about}{why} Open it with Open File to review it first.")
        self.why = why
        self.path = path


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


UNREADABLE = ("This computer's record of the vaults it has opened cannot be read, so it cannot tell whether "
              "this file is the newest one.")


def _behind(header, memory):
    """Why the file with this header cannot be taken for the newest of its vault, or None when it can."""
    try:
        mark = memory.newest(header.vault_id)
    except seen.Unreadable:
        return UNREADABLE
    if mark is None or layout.not_older(header, mark):
        return None
    if (header.key_id, header.epoch) == (mark.key_id, mark.epoch):
        return (f"This file is save {header.revision} of the vault. The last one this computer opened was save "
                f"{mark.revision}. Anything saved after save {header.revision} is not in this file.")
    return ("This file comes from before the key of the vault was last replaced, or from another copy of the "
            "vault. Anything saved since then is not in this file.")


def _follow(header, memory):
    """Move the record on to a file that was just accepted or written, if it can be written.

    A record that stays behind takes nothing from the person: it only tells less, and the next
    file accepted moves it again. So a save that is in the file is never reported as failed for it.
    """
    try:
        memory.record(header)
    except (OSError, VaultError):
        pass


def opens(path, passphrase):
    """Raise unless the passphrase opens the file. Nothing is compared and nothing is remembered."""
    codec.open_with_passphrase(_stored(path), passphrase)


def confirm(path, passphrase, memory):
    """Raise unless the passphrase opens the file and the file is not an older copy. Nothing is remembered.

    This is for the passphrase asked again inside a session, and for the file a change of path points
    to. It hands out no key and takes no file for the newest.
    """
    why = _behind(codec.open_with_passphrase(_stored(path), passphrase).header, memory)
    if why:
        raise NotNewest(why)


def unlock(path, passphrase, memory, *, accept_older=None):
    """The key and the entries of a file that the passphrase opens.

    A file that is older than the newest one this computer has accepted for the vault is refused
    with `NotNewest`. `accept_older` is the person's yes: the reason they were given, handed back.
    With it the file is taken, and from then on it is the newest. A yes to another reason is not a
    yes to this file: it is refused again, with the reason it has now.
    """
    opened = codec.open_with_passphrase(_stored(path), passphrase)
    why = _behind(opened.header, memory)
    if not why:
        _follow(opened.header, memory)
    elif why == accept_older:
        # This has to be kept: without it every read that follows is refused. A record that could not
        # be read is begun again here, on the person's yes, and nowhere else.
        try:
            memory.record(opened.header, anew=why is UNREADABLE)
        except seen.Unreadable:
            raise  # withheld since it was compared: it says so itself, and is not begun again
        except (OSError, VaultError):
            # Name the file that stands in the way: the person can do something about that one.
            raise VaultError("This computer's record of the vaults it has opened cannot be written, so this copy "
                             f"is not taken. Check {memory.path}.") from None
    else:
        raise NotNewest(why)
    return Held(opened.master_key, opened.header), opened.entries


def _accept(path, held, memory):
    """The file opened with the held key, if that key may still replace it and the file is not an older copy."""
    data = _stored(path)
    try:
        opened = codec.open_with_key(data, held.master_key)
    except VaultError:
        opened = None
    if opened is None or not codec.may_replace(opened, held.header) or _behind(opened.header, memory):
        raise Locked("Session locked. Unlock again.")
    held.header = opened.header
    _follow(opened.header, memory)
    return opened


def read(path, held, memory):
    return _accept(path, held, memory).entries


def update(path, held, change, memory):
    opened = _accept(path, held, memory)
    data = codec.save(opened, change(opened.entries))
    vault.atomic_write(path, data)
    held.header = codec.open_with_key(data, held.master_key).header
    _follow(held.header, memory)


def _fields(records):
    return [[record[name] for name in entries.TEXT_FIELDS] for record in records]


def fresh(records, passphrase):
    """A new vault holding `records`, opened with the passphrase before it is handed out."""
    data = codec.create([entries.new_entry(*values) for values in _fields(records)], passphrase)
    if _fields(codec.open_with_passphrase(data, passphrase).entries) != _fields(records):
        raise VaultError("Could not verify conversion.")
    return data


class Review:
    """The vault files that one change is about to rewrite, opened with the passphrase they have now.

    An older copy among them is refused. One older copy is let through: the one whose vault has its
    newest file in the same review. A vault moved by copying leaves such a file registered, and
    nothing of that vault is missing from what the change rewrites.

    Whether a copy is let through is known only after the last file. So the review keeps the bytes
    each file becomes and hands them out in `settle`, which is also what refuses: nobody can write
    a file of a review that was not settled.

    The review remembers nothing. When the change is in the files, `written` moves the record on to
    what the newest file of each vault became. The copy that was let through has been rewritten as
    well, and from then on only the record tells the two apart.
    """

    def __init__(self, memory):
        self._memory = memory
        self._older = {}  # vault id -> (path, why) of the first older copy met
        self._newest = {}  # vault id -> the header of the newest file met
        self._becomes = {}  # vault id -> the header of what that file is rewritten into
        self._rewritten = []  # the bytes each file becomes, in the order the files were given

    def _opened(self, path, data, passphrase):
        """The file opened, and whether it is the newest of its vault met so far."""
        opened = codec.open_with_passphrase(data, passphrase)
        header = opened.header
        why = _behind(header, self._memory)
        if why:
            self._older.setdefault(header.vault_id, (path, why))
            return opened, False
        kept = self._newest.get(header.vault_id)
        newest = kept is None or (layout.not_older(header, kept) and not layout.not_older(kept, header))
        if newest:
            self._newest[header.vault_id] = header
        return opened, newest

    def count(self, path, data, passphrase, *, legacy=False):
        """How many entries the file holds."""
        if data.startswith(layout.PREFIX):
            return len(self._opened(path, data, passphrase)[0].entries)
        return len(vault.decode(data, passphrase, migrate=legacy))

    def successor(self, path, data, current, new, *, rotate=False, legacy=False):
        """How many entries the file holds. What it becomes under the new passphrase is kept for `settle`."""
        if data.startswith(layout.PREFIX):
            opened, newest = self._opened(path, data, current)
            rewrite = codec.rotate if rotate else codec.change_passphrase
            encoded = rewrite(opened, new)
            if newest:
                # Opened with its new passphrase first, like every header the record is given.
                self._becomes[opened.header.vault_id] = codec.open_with_passphrase(encoded, new).header
            count = len(opened.entries)
        else:
            records = vault.decode(data, current, migrate=legacy)
            count, encoded = len(records), fresh(records, new)
        self._rewritten.append(encoded)
        return count

    def settle(self):
        """The bytes each file becomes, in the order the files were given. Call it after the last file.

        Raises `NotNewest` for an older copy whose vault has no newest file in this review, and then
        hands out nothing. A review that only counted has nothing to hand out.
        """
        for vault_id, (path, why) in self._older.items():
            if vault_id not in self._newest:
                raise NotNewest(why, path)
        return list(self._rewritten)

    def written(self):
        """Move the record on to what the newest file of each vault became.

        Call it once the change is in the files, and not before: the record may stay behind a file
        and may never run ahead of one. Like every move of the record after a write, it does not
        fail when the record cannot be written.
        """
        for header in self._becomes.values():
            _follow(header, self._memory)
