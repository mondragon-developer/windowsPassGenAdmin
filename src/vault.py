"""Local vault format and strict import of older SecurePass records."""
import base64
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

from cryptography.fernet import Fernet, InvalidToken

ITERATIONS = 600_000
OLD_ITERATIONS = 200_000
MAX_BYTES = 16 * 1024 * 1024
FIELDS = {"site", "username", "password"}
PREFIX = b"[VAULT3]"


class VaultError(ValueError):
    """Safe to display without disclosing file contents."""


def atomic_write(path, data):
    """Only publish a complete, flushed file. mkstemp uses private permissions."""
    path = Path(path)
    path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".securepass-")
    try:
        with os.fdopen(fd, "wb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        if Path(tmp).read_bytes() != data:
            raise VaultError("Could not verify the written file.")
        os.replace(tmp, path)
        if os.name == "posix":
            directory = os.open(path.parent, os.O_RDONLY)
            try:
                os.fsync(directory)
            finally:
                os.close(directory)
    finally:
        Path(tmp).unlink(missing_ok=True)


def contents(path):
    path = Path(path)
    if path.is_symlink() or (path.exists() and not path.is_file()):
        raise VaultError("Select a regular vault file.")
    try:
        with path.open("rb") as stream:
            data = stream.read(MAX_BYTES + 1)
    except FileNotFoundError:
        return None
    if not data or len(data) > MAX_BYTES:
        raise VaultError("Empty or oversized file. Restore a verified backup.")
    return data


def derive(secret, salt, count):
    if len(salt) != 16 or not OLD_ITERATIONS <= count <= 2_000_000:
        raise VaultError("Unsupported key settings.")
    return hashlib.pbkdf2_hmac("sha256", secret.encode(), salt, count)


def _fernet(secret, salt, count):
    return Fernet(base64.urlsafe_b64encode(derive(secret, salt, count)))


def check_entry(entry):
    if (not isinstance(entry, dict) or set(entry) != FIELDS
            or not all(isinstance(v, str) and v for v in entry.values())):
        raise VaultError("Invalid entry. Check the site, username and password.")
    return entry


def encode(entries, secret):
    """Authenticate the complete ordered list. Use a fresh wrapped key per write."""
    if not secret:
        raise VaultError("Passphrase required.")
    salt = os.urandom(16)
    key = Fernet.generate_key()
    wrapped = _fernet(secret, salt, ITERATIONS).encrypt(key)
    payload = json.dumps([check_entry(e) for e in entries]).encode()
    data = PREFIX + b"$".join((base64.b64encode(salt), wrapped, Fernet(key).encrypt(payload)))
    if len(data) > MAX_BYTES:
        raise VaultError("Vault size limit reached.")
    return data


def _old_record(line):
    if line.startswith("{"):
        return check_entry(json.loads(line))
    match = re.fullmatch(r"SITE NAME: ([^,]+), USER NAME: ([^,]+), PASSWORD: (.+)", line, re.I)
    if not match:
        raise VaultError("Unrecognized record. No entries were replaced.")
    return check_entry(dict(zip(("site", "username", "password"), match.groups())))


def _legacy_decode(data, secret, migrate):
    """Only explicitly confirmed upgrades may consume unauthenticated legacy data."""
    def old_xor(raw):
        key = hashlib.sha256(secret.encode() + b"PasswordGeneratorSalt2024").digest()
        return bytes(b ^ key[i % len(key)] for i, b in enumerate(raw)).decode()

    try:
        text = data.decode()
    except UnicodeDecodeError:
        if not migrate:
            raise VaultError("Legacy file requires migration.") from None
        text = old_xor(data)

    lines = [line for line in text.split("\n") if line.strip()]
    headers = [line.rstrip("\r")[6:] for line in lines if line.startswith("[SALT]")]
    cipher = None
    if headers:
        header, = headers
        count, sep, salt = header.partition("$")
        cipher = _fernet(secret, base64.b64decode(salt if sep else header, validate=True),
                         int(count) if sep else OLD_ITERATIONS)
    entries = []
    for line in lines:
        line = line.rstrip("\r")
        if line.startswith("[SALT]"):
            continue
        if line.startswith("[ENC2]") and cipher:
            line = cipher.decrypt(line[6:].encode()).decode()
        elif not migrate:
            raise VaultError("Legacy or plaintext entry. Upgrade the active vault first.")
        elif line.startswith("[ENCRYPTED]"):
            line = old_xor(base64.b64decode(line[11:], validate=True))
        entries.append(_old_record(line))
    if not entries:
        raise VaultError("No readable entries. File unchanged.")
    return entries


def decode(data, secret, *, migrate=False):
    if not secret:
        raise VaultError("Passphrase required.")
    try:
        if not data.startswith(PREFIX):
            return _legacy_decode(data, secret, migrate)
        salt, wrapped, payload = data[len(PREFIX):].split(b"$")
        cipher = _fernet(secret, base64.b64decode(salt, validate=True), ITERATIONS)
        entries = json.loads(Fernet(cipher.decrypt(wrapped)).decrypt(payload))
        if not isinstance(entries, list):
            raise VaultError("Invalid vault.")
        return [check_entry(e) for e in entries]
    except VaultError:
        raise
    except (InvalidToken, ValueError, TypeError, RecursionError):
        raise VaultError("Cannot authenticate the entire vault. Check the passphrase and backup.") from None
