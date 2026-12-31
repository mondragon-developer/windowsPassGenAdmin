"""The VAULT4 vault operations: create, open, save, change the passphrase and rotate."""
from dataclasses import astuple, dataclass, replace
import json
import os

from ..vault import VaultError
from . import entries, keys, layout
from .keys import KdfParams


class PassphraseRefused(VaultError):
    """The slot did not open, as opposed to content that is damaged."""


@dataclass(frozen=True, repr=False)  # no generated repr: it would print the master key
class Opened:
    master_key: bytes
    header: layout.Header
    entries: list[dict]
    by_passphrase: bool = False  # only then was the slot opened, which proves the key id and the epoch


def _serialize(entry_list):
    return json.dumps({"entries": entry_list}, ensure_ascii=False, sort_keys=True,
                      separators=(",", ":")).encode("utf-8")


def _parse(plaintext):
    """The entries of a payload, or None unless it is exactly what a writer produces.

    One spelling only: this refuses repeated keys, whitespace, key order, 1.0 for 1 and escapes.
    """
    try:
        payload = json.loads(plaintext.decode("utf-8"))
        if isinstance(payload, dict) and set(payload) == {"entries"}:
            checked = entries.check_entries(payload["entries"])
            if _serialize(checked) == plaintext:
                return checked
    except (ValueError, RecursionError):  # VaultError is a ValueError too
        pass
    return None


def _open(parts, header, master_key):
    key = keys.content_key(master_key, parts.content_salt)
    checked = _parse(keys.unseal(key, parts.nonce, parts.ciphertext, parts.aad))
    # Raised here, not in a handler: the parser's error holds the plaintext and would stay on __context__.
    if checked is None:
        raise VaultError("Invalid vault.")
    return Opened(master_key, header, checked)


def _open_slot(header, slot_key):
    slot = header.slot
    return keys.unwrap(slot_key, slot.wrapped, slot.nonce,
                       keys.slot_aad(header.vault_id, header.key_id, header.epoch))


def _slot(passphrase, master_key, vault_id, key_id, epoch, params, rng):
    """A new slot and the key that opens it, which the writer needs to read it back."""
    salt = rng(keys.SALT_BYTES)
    nonce = rng(keys.NONCE_BYTES)
    slot_key = keys.stretch(passphrase, salt, params)
    wrapped = keys.wrap(slot_key, master_key, nonce, keys.slot_aad(vault_id, key_id, epoch))
    return layout.Slot(params, salt, nonce, wrapped), slot_key


def _reads_back(data, master_key, header, entry_list, slot_key):
    try:
        parts = layout.unpack(data)
        stored = layout.decode_header(parts.header)
        if slot_key is not None and _open_slot(stored, slot_key) != master_key:
            return False
        return stored == header and _open(parts, stored, master_key).entries == entry_list
    except VaultError:
        return False


def _file(master_key, header, entry_list, rng, slot_key=None):
    """The bytes of a file, read back first; `slot_key` is given when the slot is new."""
    checked = entries.check_entries(entry_list)
    raw = layout.encode_header(header)
    payload = _serialize(checked)
    size = len(layout.aad(raw)) + keys.CONTENT_SALT_BYTES + keys.NONCE_BYTES + len(payload) + layout.TAG_BYTES
    if size > layout.MAX_BYTES:
        raise VaultError("Vault size limit reached.")
    salt = rng(keys.CONTENT_SALT_BYTES)
    nonce = rng(keys.NONCE_BYTES)
    sealed = keys.seal(keys.content_key(master_key, salt), nonce, payload, layout.aad(raw))
    data = layout.pack(layout.Parts(raw, salt, nonce, sealed))
    if not _reads_back(data, master_key, header, checked, slot_key):
        raise VaultError("Could not verify the written vault.")
    return data


def _kept(params):
    """The vault's own key settings, each raised to the default when it is lower."""
    return KdfParams(*map(max, astuple(params), astuple(KdfParams())))


def create(entry_list, passphrase, *, params=KdfParams(), rng=os.urandom):
    vault_id = rng(keys.ID_BYTES).hex()
    key_id = rng(keys.ID_BYTES).hex()
    master_key = rng(keys.KEY_BYTES)
    slot, slot_key = _slot(passphrase, master_key, vault_id, key_id, 1, params, rng)
    header = layout.Header(vault_id, key_id, epoch=1, revision=1, slot=slot)
    return _file(master_key, header, entry_list, rng, slot_key)


def peek(data):
    """The header, not authenticated: nothing in it can be trusted until the file is opened."""
    return layout.decode_header(layout.unpack(data).header)


def open_with_passphrase(data, passphrase):
    parts = layout.unpack(data)
    header = layout.decode_header(parts.header)
    slot_key = keys.stretch(passphrase, header.slot.salt, header.slot.params)
    try:
        master_key = _open_slot(header, slot_key)
    except VaultError:
        master_key = None
    # Raised outside the handler, so the slot's own error is not kept on this one.
    if master_key is None:
        raise PassphraseRefused("Cannot authenticate the entire vault. Check the passphrase and backup.") from None
    return replace(_open(parts, header, master_key), by_passphrase=True)


def open_with_key(data, master_key):
    """Open a file with a master key that is already held.

    The slot is not checked: the key id, epoch and slot of the file this returns are
    whatever the holder of that key wrote. `may_replace` takes that into account.
    """
    if type(master_key) is not bytes or len(master_key) != keys.KEY_BYTES:
        raise VaultError("Unsupported key settings.")
    parts = layout.unpack(data)
    return _open(parts, layout.decode_header(parts.header), master_key)


def may_replace(opened, trusted):
    """Whether an opened file may take the place of the one whose header a device trusts.

    `trusted` must come from a file that was opened, never from `peek`. A file opened with
    a held key may differ only in its revision, which may not be lower; when this refuses
    one, drop the key, open the file with the passphrase and ask again.
    """
    if opened.by_passphrase:
        return layout.not_older(opened.header, trusted)
    header = opened.header
    return header.revision >= trusted.revision and replace(header, revision=trusted.revision) == trusted


def save(opened, entry_list, *, rng=os.urandom):
    """The bytes of the next revision, holding `entry_list`.

    `opened` still describes the previous file: open the returned bytes before the next write.
    """
    header = replace(opened.header, revision=opened.header.revision + 1)
    return _file(opened.master_key, header, entry_list, rng)


def change_passphrase(opened, passphrase, *, params=None, rng=os.urandom):
    """The bytes of the next revision, opened by `passphrase` instead of the previous one.

    This does not retire the master key: whoever knew the old passphrase and kept an older
    copy of the file can still read what is written later. Only `rotate` shuts them out.
    Without `params` the key settings are kept, or raised to the default when lower.

    `opened` still describes the previous file: open the returned bytes before the next write.
    """
    old = opened.header
    params = _kept(old.slot.params) if params is None else params
    slot, slot_key = _slot(passphrase, opened.master_key, old.vault_id, old.key_id, old.epoch, params, rng)
    header = replace(old, revision=old.revision + 1, slot=slot)
    return _file(opened.master_key, header, opened.entries, rng, slot_key)


def rotate(opened, passphrase, *, params=None, rng=os.urandom):
    """The bytes of the first revision of a new epoch, under a new master key.

    A file sealed with the retired key can still be opened with its passphrase; it is
    `may_replace` that refuses it. Without `params` the key settings are kept, or raised
    to the default when lower.

    `opened` still describes the previous file: open the returned bytes before the next write.
    """
    old = opened.header
    params = _kept(old.slot.params) if params is None else params
    key_id = rng(keys.ID_BYTES).hex()
    master_key = rng(keys.KEY_BYTES)
    epoch = old.epoch + 1
    slot, slot_key = _slot(passphrase, master_key, old.vault_id, key_id, epoch, params, rng)
    header = replace(old, key_id=key_id, epoch=epoch, revision=1, slot=slot)
    return _file(master_key, header, opened.entries, rng, slot_key)
