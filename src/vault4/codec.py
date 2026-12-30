"""The VAULT4 vault operations: create, open, save, change the passphrase and rotate."""
from dataclasses import dataclass, replace
import json
import os

from ..vault import VaultError
from . import entries, keys, layout
from .keys import KdfParams

CONTENT = b"content"


@dataclass(frozen=True, repr=False)  # no generated repr: it would print the master key
class Opened:
    master_key: bytes
    header: layout.Header
    entries: list[dict]


def _slot(passphrase, master_key, vault_id, key_id, params, rng):
    salt = rng(keys.SALT_BYTES)
    nonce = rng(keys.NONCE_BYTES)
    slot_key = keys.stretch(passphrase, salt, params)
    wrapped = keys.wrap(slot_key, master_key, nonce, keys.slot_aad(vault_id, key_id))
    return layout.Slot(params, salt, nonce, wrapped)


def _file(master_key, header, entry_list, rng):
    checked = entries.check_entries(entry_list)
    raw = layout.encode_header(header)
    payload = json.dumps({"entries": checked}, ensure_ascii=False, sort_keys=True,
                         separators=(",", ":")).encode("utf-8")
    size = len(layout.aad(raw)) + layout.CONTENT_SALT_BYTES + keys.NONCE_BYTES + len(payload) + layout.TAG_BYTES
    if size > layout.MAX_BYTES:
        raise VaultError("Vault size limit reached.")
    salt = rng(layout.CONTENT_SALT_BYTES)
    nonce = rng(keys.NONCE_BYTES)
    sealed = keys.seal(keys.derive(master_key, CONTENT, salt), nonce, payload, layout.aad(raw))
    return layout.pack(layout.Parts(raw, salt, nonce, sealed))


def _unique(pairs):
    """Refuse a repeated key: a JSON parser would otherwise drop all but the last."""
    value = dict(pairs)
    if len(value) != len(pairs):
        raise ValueError
    return value


def _open(parts, header, master_key):
    key = keys.derive(master_key, CONTENT, parts.content_salt)
    plaintext = keys.unseal(key, parts.nonce, parts.ciphertext, parts.aad)
    try:
        payload = json.loads(plaintext.decode("utf-8"), object_pairs_hook=_unique)
    except (ValueError, RecursionError):
        raise VaultError("Invalid vault.") from None
    if not isinstance(payload, dict) or set(payload) != {"entries"}:
        raise VaultError("Invalid vault.")
    return Opened(master_key, header, entries.check_entries(payload["entries"]))


def create(entry_list, passphrase, *, params=KdfParams(), rng=os.urandom):
    vault_id = rng(keys.ID_BYTES).hex()
    key_id = rng(keys.ID_BYTES).hex()
    master_key = rng(keys.KEY_BYTES)
    slot = _slot(passphrase, master_key, vault_id, key_id, params, rng)
    return _file(master_key, layout.Header(vault_id, key_id, 1, slot), entry_list, rng)


def peek(data):
    """The header, not authenticated: only for comparing ids and revisions."""
    return layout.decode_header(layout.unpack(data).header)


def open_with_passphrase(data, passphrase):
    parts = layout.unpack(data)
    header = layout.decode_header(parts.header)
    slot = header.slot
    slot_key = keys.stretch(passphrase, slot.salt, slot.params)
    master_key = keys.unwrap(slot_key, slot.wrapped, slot.nonce, keys.slot_aad(header.vault_id, header.key_id))
    return _open(parts, header, master_key)


def open_with_key(data, master_key):
    if type(master_key) is not bytes or len(master_key) != keys.KEY_BYTES:
        raise VaultError("Unsupported key settings.")
    parts = layout.unpack(data)
    return _open(parts, layout.decode_header(parts.header), master_key)


def save(opened, entry_list, *, rng=os.urandom):
    header = replace(opened.header, revision=opened.header.revision + 1)
    return _file(opened.master_key, header, entry_list, rng)


def change_passphrase(opened, passphrase, *, params=KdfParams(), rng=os.urandom):
    old = opened.header
    slot = _slot(passphrase, opened.master_key, old.vault_id, old.key_id, params, rng)
    header = replace(old, revision=old.revision + 1, slot=slot)
    return _file(opened.master_key, header, opened.entries, rng)


def rotate(opened, passphrase, *, params=KdfParams(), rng=os.urandom):
    old = opened.header
    key_id = rng(keys.ID_BYTES).hex()
    master_key = rng(keys.KEY_BYTES)
    slot = _slot(passphrase, master_key, old.vault_id, key_id, params, rng)
    header = replace(old, key_id=key_id, revision=old.revision + 1, slot=slot)
    return _file(master_key, header, opened.entries, rng)
