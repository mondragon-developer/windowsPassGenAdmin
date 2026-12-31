"""VAULT4 bytes on disk: the framing of a file and its canonical JSON header."""
import base64
from dataclasses import dataclass
import json
import re

from ..vault import VaultError
from .entries import MAX_INT
from .keys import CONTENT_SALT_BYTES, NONCE_BYTES, SALT_BYTES, WRAPPED_BYTES, KdfParams

PREFIX = b"[VAULT4]"
MAX_BYTES = 16 * 1024 * 1024
MAX_HEADER = 4096
TAG_BYTES = 16
LENGTH_BYTES = 4
START = len(PREFIX) + LENGTH_BYTES  # where the header begins
HEADER_KEYS = {"v", "vault_id", "key_id", "epoch", "revision", "slot"}
SLOT_KEYS = {"kdf", "m", "t", "p", "salt", "nonce", "wrapped"}


@dataclass(frozen=True)
class Slot:
    params: KdfParams
    salt: bytes
    nonce: bytes
    wrapped: bytes


@dataclass(frozen=True)
class Header:
    vault_id: str
    key_id: str
    epoch: int
    revision: int
    slot: Slot


def _serialize(header):
    slot, params = header.slot, header.slot.params
    encoded = {name: base64.b64encode(getattr(slot, name)).decode("ascii") for name in ("salt", "nonce", "wrapped")}
    settings = {"kdf": "argon2id", "m": params.memory_kib, "t": params.iterations, "p": params.lanes}
    value = {"v": 4, "vault_id": header.vault_id, "key_id": header.key_id, "epoch": header.epoch,
             "revision": header.revision, "slot": {**settings, **encoded}}
    return json.dumps(value, sort_keys=True, separators=(",", ":")).encode("ascii")


def _bytes(text, size):
    value = base64.b64decode(text, validate=True)
    if len(value) != size:
        raise VaultError("Invalid vault.")
    return value


def _parse(raw):
    if type(raw) is not bytes:
        raise VaultError("Invalid vault.")
    value = json.loads(raw)
    slot = value["slot"]
    version = value["v"]
    ids = (value["vault_id"], value["key_id"])
    counters = (value["epoch"], value["revision"])
    settings = (slot["m"], slot["t"], slot["p"])
    if (set(value) != HEADER_KEYS or set(slot) != SLOT_KEYS or slot["kdf"] != "argon2id"
            or type(version) is not int or version != 4
            or not all(type(c) is int and 1 <= c <= MAX_INT for c in counters)
            or not all(type(s) is int and 0 <= s <= MAX_INT for s in settings)
            or not all(isinstance(i, str) and re.fullmatch("[0-9a-f]{32}", i) for i in ids)):
        raise VaultError("Invalid vault.")
    salt, nonce = _bytes(slot["salt"], SALT_BYTES), _bytes(slot["nonce"], NONCE_BYTES)
    wrapped = _bytes(slot["wrapped"], WRAPPED_BYTES)
    header = Header(*ids, *counters, Slot(KdfParams(*settings), salt, nonce, wrapped))
    # One spelling only: this refuses whitespace, key order, repeated keys, 1.0 for 1, escapes and UTF-16.
    if _serialize(header) != raw:
        raise VaultError("Invalid vault.")
    header.slot.params.check()  # after the spelling, so every implementation gives a header the same refusal
    return header


def decode_header(raw):
    try:
        return _parse(raw)
    except VaultError:  # a ValueError too, so keep its message
        raise
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise VaultError("Invalid vault.") from None


def encode_header(header):
    """Return only bytes that decode_header reads back as the same header."""
    try:
        raw = _serialize(header)
    except (ValueError, TypeError, KeyError, AttributeError, RecursionError):
        raise VaultError("Invalid vault.") from None
    if decode_header(raw) != header:
        raise VaultError("Invalid vault.")
    return raw


def not_older(candidate, trusted):
    """Whether a file opened with the passphrase may take the place of the one a device trusts.

    For a file opened with a held key this is not enough: `codec.may_replace` applies the
    right rule to either. Both headers must come from files that were opened, never from
    `peek`. A rotation starts a new epoch, so a file sealed with a retired key stays older
    at any revision.
    """
    if candidate.vault_id != trusted.vault_id:
        return False
    if candidate.key_id == trusted.key_id:
        return candidate.epoch == trusted.epoch and candidate.revision >= trusted.revision
    return candidate.epoch > trusted.epoch


def aad(header):
    """The content's associated data: the file's first bytes, exactly as stored."""
    return PREFIX + len(header).to_bytes(LENGTH_BYTES, "big") + header


@dataclass(frozen=True)
class Parts:
    header: bytes
    content_salt: bytes
    nonce: bytes
    ciphertext: bytes

    @property
    def aad(self):
        return aad(self.header)


def _check(parts):
    fields = (parts.header, parts.content_salt, parts.nonce, parts.ciphertext)
    if (not all(type(f) is bytes for f in fields)
            or not 1 <= len(parts.header) <= MAX_HEADER
            or len(parts.content_salt) != CONTENT_SALT_BYTES
            or len(parts.nonce) != NONCE_BYTES
            or len(parts.ciphertext) < TAG_BYTES
            or START + sum(map(len, fields)) > MAX_BYTES):
        raise VaultError("Invalid vault.")
    return parts


def pack(parts):
    _check(parts)
    return parts.aad + parts.content_salt + parts.nonce + parts.ciphertext


def unpack(data):
    if type(data) is not bytes or len(data) > MAX_BYTES or not data.startswith(PREFIX):
        raise VaultError("Invalid vault.")
    size = int.from_bytes(data[len(PREFIX):START], "big")
    salt_at = START + size
    nonce_at = salt_at + CONTENT_SALT_BYTES
    text_at = nonce_at + NONCE_BYTES
    # A short file gives short slices, which _check refuses.
    return _check(Parts(data[START:salt_at], data[salt_at:nonce_at], data[nonce_at:text_at], data[text_at:]))
