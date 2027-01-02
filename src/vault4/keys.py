"""Every cryptographic primitive of the VAULT4 format."""
from dataclasses import dataclass
import re
import unicodedata

from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.argon2 import Argon2id
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from ..vault import VaultError

KEY_BYTES = 32
NONCE_BYTES = 12
SALT_BYTES = 16
ID_BYTES = 16
CONTENT_SALT_BYTES = 32
WRAPPED_BYTES = KEY_BYTES + 16  # the master key and its GCM tag
LABEL = b"securepass/v4/"


def _require(value, size):
    if type(value) is not bytes or len(value) != size:
        raise VaultError("Unsupported key settings.")


@dataclass(frozen=True)
class KdfParams:
    memory_kib: int = 65_536
    iterations: int = 3
    lanes: int = 1

    def check(self):
        """Bounds apply to values read from a file, so run this before deriving."""
        if (not all(type(v) is int for v in (self.memory_kib, self.iterations, self.lanes))
                or not 19_456 <= self.memory_kib <= 262_144
                or not 2 <= self.iterations <= 8 or self.lanes != 1):
            raise VaultError("Unsupported key settings.")
        return self


def normalize(passphrase):
    """NFKC, so composed and decomposed typing of one passphrase give the same bytes."""
    if isinstance(passphrase, str) and passphrase:
        try:
            return unicodedata.normalize("NFKC", passphrase).encode("utf-8")
        except UnicodeEncodeError:
            pass
    raise VaultError("Passphrase required.")


def stretch(passphrase, salt, params):
    params.check()
    _require(salt, SALT_BYTES)
    secret = normalize(passphrase)
    try:
        return Argon2id(salt=salt, length=KEY_BYTES, iterations=params.iterations, lanes=params.lanes,
                        memory_cost=params.memory_kib).derive(secret)
    except MemoryError:  # settings within range can still ask for more than this device has
        raise VaultError("Unsupported key settings.") from None


def derive(master_key, label, salt=b""):
    _require(master_key, KEY_BYTES)
    return HKDF(algorithm=hashes.SHA256(), length=KEY_BYTES, salt=salt,
                info=LABEL + label).derive(master_key)


def content_key(master_key, content_salt):
    _require(content_salt, CONTENT_SALT_BYTES)
    return derive(master_key, b"content", content_salt)


def seal(key, nonce, plaintext, aad):
    _require(key, KEY_BYTES)
    _require(nonce, NONCE_BYTES)
    return AESGCM(key).encrypt(nonce, plaintext, aad)


def unseal(key, nonce, sealed, aad):
    _require(key, KEY_BYTES)
    _require(nonce, NONCE_BYTES)
    try:
        return AESGCM(key).decrypt(nonce, sealed, aad)
    except InvalidTag:
        raise VaultError("Cannot authenticate the entire vault. Check the passphrase and backup.") from None


def wrap(slot_key, master_key, nonce, aad):
    _require(master_key, KEY_BYTES)
    return seal(slot_key, nonce, master_key, aad)


def unwrap(slot_key, wrapped, nonce, aad):
    # One size only: a longer blob could be crafted to open under many keys, this one under a handful at most.
    if type(wrapped) is not bytes or len(wrapped) != WRAPPED_BYTES:
        raise VaultError("Invalid vault.")
    return unseal(slot_key, nonce, wrapped, aad)


def server_auth(master_key):
    return derive(master_key, b"server-auth")


def slot_aad(vault_id, key_id, epoch):
    ids = (vault_id, key_id)
    # fromhex alone would also accept upper case and spaces between bytes.
    if (not all(isinstance(i, str) and re.fullmatch(f"[0-9a-f]{{{2 * ID_BYTES}}}", i) for i in ids)
            or type(epoch) is not int or not 1 <= epoch < 2**64):
        raise VaultError("Invalid vault.")
    return LABEL + b"slot" + b"".join(bytes.fromhex(i) for i in ids) + epoch.to_bytes(8, "big")
