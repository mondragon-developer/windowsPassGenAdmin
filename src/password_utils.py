"""SecurePass operations shared by the desktop, web and console interfaces."""
import base64
from contextlib import contextmanager
import hashlib
import hmac
import json
import os
from pathlib import Path
import secrets
import string
import sys
import time

from filelock import FileLock, Timeout

from . import rotation, seen, vault, vault4, vaults
from .vault import VaultError

HOME = Path.home().resolve()
DATA_DIR = Path(os.environ.get("LOCALAPPDATA") or HOME) / "SecurePass"
ENV_FILE_PATH = DATA_DIR / ".env"
# Honor existing source installations, but keep new profiles outside the checkout.
_source_config = Path(__file__).resolve().parents[1] / ".env"
if not getattr(sys, "frozen", False) and _source_config.exists():
    ENV_FILE_PATH = _source_config
DEFAULT_PASSWORD_FILE = str(DATA_DIR / "passwords.vault")
PIN_VERIFIER_KEY = "APP_PIN_HASH"
LEGACY_PIN_KEY = "APP_PIN"
FORMAT_KEY = "VAULT_FORMAT"
PENDING_FORMAT_KEY = "PENDING_FORMAT"
FORMAT = "4"
MIN_LENGTH = 15
MAX_LENGTH = 256
_lock = FileLock(str(ENV_FILE_PATH) + ".lock", timeout=5)


@contextmanager
def transaction():
    """One reentrant lock across web requests, CLI processes and migrations."""
    ENV_FILE_PATH.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    try:
        with _lock:
            yield
    except Timeout:
        raise VaultError("Vault busy. Try again.") from None


def _memory():
    """What this computer remembers of its vaults: a file beside the settings, under the same lock."""
    return seen.Memory(ENV_FILE_PATH.parent / seen.NAME)


def _write_env_file(values):
    if any(any(c in k + v for c in "\r\n\0") for k, v in values.items()):
        raise VaultError("Invalid configuration.")
    vault.atomic_write(ENV_FILE_PATH, "".join(f"{k}={v}\n" for k, v in values.items()).encode())


def _read_env_file():
    if ENV_FILE_PATH.is_symlink():
        raise VaultError("Invalid configuration file.")
    if not ENV_FILE_PATH.exists():
        return {}
    try:
        text = ENV_FILE_PATH.read_text(encoding="utf-8-sig")  # an editor may add a byte-order mark
    except UnicodeDecodeError:
        raise VaultError("Invalid configuration. Check your backup.") from None
    values = {}
    for line in text.splitlines():
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        key, separator, value = line.partition("=")
        if not separator or key.strip() in values:
            raise VaultError("Invalid configuration. Check your backup.")
        values[key.strip()] = value.strip()
    if any(values.get(name, FORMAT) != FORMAT for name in (FORMAT_KEY, PENDING_FORMAT_KEY)):
        raise VaultError("This profile was written by a newer SecurePass. Update the app.")
    # A change of one vault commits at its atomic replacement, a change of several
    # when the manifest is published. After a crash, match the exact old/new bytes
    # before the settings follow.
    pending = PENDING_FORMAT_KEY in values or "PENDING_HASH" in values
    if "ROTATION" in values:
        if not pending and not _is_current(values):
            raise VaultError("Incomplete rotation. Restore the matching backup.")
        records = rotation.manifest(values["ROTATION"], _managed(values))
        _finish_rotation(values, records)
    elif pending:
        if not {"PASSWORD_FILE_PATH", "NEW_DIGEST", "OLD_DIGEST"} <= values.keys():
            raise VaultError("Incomplete upgrade information. Restore the matching backup.")
        data = vault.contents(values["PASSWORD_FILE_PATH"])
        digest = hashlib.sha256(data or b"").hexdigest()
        if digest == values["NEW_DIGEST"]:
            _make_official(values)
        elif digest != values["OLD_DIGEST"]:
            raise VaultError("Interrupted upgrade. Restore the matching backup.")
        else:
            if data is None:
                values.pop("PASSWORD_FILE_PATH", None)
            _drop_journal(values)
        _write_env_file(values)
    return values


def _is_current(values):
    return FORMAT_KEY in values


def _predates_1_2_1(values):
    """Whether an older profile holds a plain PIN or a verifier from before 1.2.1."""
    return (LEGACY_PIN_KEY in values
            or not values.get(PIN_VERIFIER_KEY, "").startswith(f"pbkdf2_sha256${vault.ITERATIONS}$"))


def _drop_journal(values):
    for name in (PENDING_FORMAT_KEY, "PENDING_HASH", "OLD_DIGEST", "NEW_DIGEST", "ROTATION"):
        values.pop(name, None)


def _make_official(values):
    """Settle the settings once every vault holds its new contents."""
    if "PENDING_HASH" in values:  # left by 1.2.2: the profile stays an older one
        values[PIN_VERIFIER_KEY] = values["PENDING_HASH"]
    if PENDING_FORMAT_KEY in values:
        values[FORMAT_KEY] = FORMAT
        for name in (PIN_VERIFIER_KEY, LEGACY_PIN_KEY):
            values.pop(name, None)
    values["VAULT_REQUIRED"] = "1"
    _drop_journal(values)


def _active(values):
    if values.get("PASSWORD_FILE_PATH"):
        path = Path(values["PASSWORD_FILE_PATH"]).absolute()
        if values.get("VAULT_REQUIRED") == "1" and not path.is_file():
            raise VaultError("The active vault is missing. Restore it before continuing.")
        return str(path)
    if PIN_VERIFIER_KEY in values or LEGACY_PIN_KEY in values:
        # 1.2 used Windows-style backslashes even on Unix.
        old_dir = Path(os.path.expanduser(r"~\Documents"))
        old = old_dir / "passwords.txt" if old_dir.is_dir() else Path(os.path.expanduser(r"~\passwords.txt"))
        if not old.is_file():
            raise VaultError("Original vault not found. Restore it or restart from its original folder.")
        return str(old.absolute())
    return DEFAULT_PASSWORD_FILE


def _managed(values):
    active = _active(values)
    try:
        others = json.loads(values.get("OTHER_VAULTS", "[]"))
    except (ValueError, RecursionError):
        raise VaultError("Invalid vault list. Restore your settings.") from None
    if not isinstance(others, list):
        raise VaultError("Invalid vault list.")
    if others and validate_path(active).get("path") != active:
        raise VaultError("Invalid active vault path. Check your settings.")
    paths = [active]
    for path in others:
        result = validate_path(path)
        if not result["valid"] or result["path"] != path:
            raise VaultError("Invalid managed vault path. Restore your settings.")
        paths.append(path)
    if len(set(map(Path, paths))) != len(paths):
        raise VaultError("Duplicate vault path. Check your settings.")
    return paths


def _finish_rotation(values, records, written=None):
    directory = ENV_FILE_PATH.parent
    rotation.apply(directory, records)
    if written:
        # Every vault is in place. The record follows now, whatever becomes of the settings below.
        written()
    _make_official(values)
    _write_env_file(values)
    rotation.cleanup(directory, records)


def get_password_file_path():
    with transaction():
        return _active(_read_env_file())


def validate_path(path):
    """Only local vault files in the user's home can be chosen via the UI."""
    if (not isinstance(path, str) or not path.strip() or len(path) > 1024
            or any(ord(c) < 32 or c in "\u0085\u2028\u2029" for c in path)
            or path.strip().startswith(("//", "\\\\"))):
        return {"valid": False, "error": "Invalid local path."}
    target = Path(path.strip())
    if not target.is_absolute() or ".." in target.parts or ":" in str(target)[len(target.anchor):]:
        return {"valid": False, "error": "Choose an absolute path inside your home folder."}
    if target.is_dir():
        target /= "passwords.vault"
    if (not target.resolve().is_relative_to(HOME) or target.is_symlink()
            or target.suffix.lower() not in (".txt", ".enc", ".vault")
            or (target.exists() and not target.is_file())):
        return {"valid": False, "error": "Choose a local .vault, .txt or .enc file inside your home."}
    target = target.resolve()
    missing = [str(p) for p in reversed(target.parents) if not p.exists()]
    return dict(valid=True, path=str(target), exists=target.exists(), filename=target.name,
                dirs_to_create=missing, parent_exists=not missing, error=None)


def set_password_file_path(path, persist=True, create_dirs=False, *, pin=None, previous=None):
    with transaction():
        result = validate_path(path)
        if not result["valid"]:
            raise VaultError(result["error"])
        target = result["path"]
        if persist:
            if requires_upgrade(pin) or not verify_pin(pin):
                raise VaultError("Unlock with your current passphrase first.")
            if result["dirs_to_create"] and not create_dirs:
                raise VaultError("Confirm folder creation first.")
            values = _read_env_file()
            managed = _managed(values)
            others = [p for p in managed if Path(p) != Path(target)]
            for other in others:
                if validate_path(other).get("path") != other:
                    raise VaultError("Move the managed vault inside your home before switching.")
                if Path(target).exists() and Path(other).exists() and Path(target).samefile(other):
                    raise VaultError("This vault is already managed under a different path.")
            data = vault.contents(target)
            if previous is not None:
                if (not isinstance(previous, str) or not previous or len(previous) > 4096
                        or data is None or Path(target) in map(Path, managed)):
                    raise VaultError("Select an existing, separate vault file and enter its previous phrase.")
                review = vaults.Review(_memory())
                review.successor(target, data, previous, pin)
                [encoded] = review.settle()
                if vault.contents(target) != data:
                    raise VaultError("Vault changed. Try again.")
                vault.atomic_write(target, encoded)
            elif data is not None:
                # Compared here and taken in by the unlock that follows the change: the record does
                # not move before the settings are written.
                vaults.confirm(target, pin, _memory())
            elif len(others) < len(managed):
                raise VaultError("Managed vault missing. Restore the original file.")
            else:
                vault.atomic_write(target, vaults.fresh([], pin))
            values["OTHER_VAULTS"] = json.dumps(others)
            values["PASSWORD_FILE_PATH"] = target
            values["VAULT_REQUIRED"] = "1"
            _write_env_file(values)
        return target


def generate_password(length=20, uppercase=True, lowercase=True, numbers=True, symbols=True):
    options = (uppercase, lowercase, numbers, symbols)
    if type(length) is not int or not 8 <= length <= 128:
        raise VaultError("Length must be between 8 and 128.")
    if not all(isinstance(flag, bool) for flag in options) or not any(options):
        raise VaultError("Select at least one character type.")
    alphabets = (string.ascii_uppercase, string.ascii_lowercase, string.digits, string.punctuation)
    groups = [g for g, enabled in zip(alphabets, options) if enabled]
    alphabet = "".join(groups)
    result = [secrets.choice(group) for group in groups]
    result.extend(secrets.choice(alphabet) for _ in range(length - len(groups)))
    secrets.SystemRandom().shuffle(result)
    return "".join(result)


def strong_passphrase(pin):
    return (isinstance(pin, str) and MIN_LENGTH <= len(pin.strip()) <= len(pin) <= MAX_LENGTH
            and len(set(pin.strip())) > 1 and pin.isprintable())


def same_passphrase(first, second):
    """Whether two typings are one passphrase to a vault. False when either is no passphrase at all."""
    try:
        return vault4.keys.normalize(first) == vault4.keys.normalize(second)
    except VaultError:
        return False


def _require_strong(pin):
    if not strong_passphrase(pin):
        raise VaultError("Use a unique passphrase of 15–256 printable characters, not a repeated character.")


def _build_verifier(pin, iterations=vault.ITERATIONS):
    salt = os.urandom(16)
    digest = vault.derive(pin, salt, iterations)
    return "$".join(("pbkdf2_sha256", str(iterations), base64.b64encode(salt).decode(),
                     base64.b64encode(digest).decode()))


def has_pin():
    with transaction():
        values = _read_env_file()
        return any(name in values for name in (FORMAT_KEY, PIN_VERIFIER_KEY, LEGACY_PIN_KEY))


def _usable(pin):
    return isinstance(pin, str) and 0 < len(pin) <= 4096


def open_file(path, pin, *, accept_older=None):
    """The key of any vault file, or None when the passphrase is refused.

    An older copy of a vault this computer has opened raises `vaults.NotNewest`. `accept_older` is the
    person's yes to it: the reason that exception gave, handed back.
    """
    with transaction():
        _read_env_file()  # refuse a newer profile and finish an interrupted change first
        if not _usable(pin):
            return None
        try:
            held, _ = vaults.unlock(path, pin, _memory(), accept_older=accept_older)
        except vault4.PassphraseRefused:
            return None
        return held


def unlock(pin, *, accept_older=None):
    """The key of the active vault. An older profile never unlocks, it can only be upgraded."""
    with transaction():
        values = _read_env_file()
        return open_file(_active(values), pin, accept_older=accept_older) if _is_current(values) else None


def verify_pin(entered_pin):
    if not _usable(entered_pin):
        return False
    with transaction():
        values = _read_env_file()
        if _is_current(values):
            try:
                vaults.confirm(_active(values), entered_pin, _memory())
            except vault4.PassphraseRefused:
                return False
            except vaults.NotNewest:
                # Inside a session the active file has become an older copy: the session ends, and
                # the next unlock tells the person and asks.
                raise vaults.Locked("Session locked. Unlock again.") from None
            return True
        if PIN_VERIFIER_KEY not in values:
            return hmac.compare_digest(entered_pin.encode(), values.get(LEGACY_PIN_KEY, "").encode())
        try:
            scheme, count, salt, digest = values[PIN_VERIFIER_KEY].split("$")
            if scheme != "pbkdf2_sha256":
                return False
            actual = vault.derive(entered_pin, base64.b64decode(salt, validate=True), int(count))
            return hmac.compare_digest(actual, base64.b64decode(digest, validate=True))
        except (ValueError, TypeError):
            return False


def requires_upgrade(pin):
    with transaction():
        return not _is_current(_read_env_file()) or not strong_passphrase(pin)


def profile_id():
    """Invalidate stale sessions after a path, format or verifier change in any process."""
    with transaction():
        values = _read_env_file()
        return (values.get(FORMAT_KEY, values.get(PIN_VERIFIER_KEY)), _active(values))


def set_pin(pin, persist=True):
    _require_strong(pin)
    with transaction():
        if has_pin():
            raise VaultError("Already configured. Use Change Passphrase.")
        if persist:
            values = _read_env_file()
            path = _active(values)
            data = vault.contents(path)
            if data is None or data.startswith(vault4.PREFIX):
                if data is None:
                    vault.atomic_write(path, vaults.fresh([], pin))
                else:
                    vaults.opens(path, pin)
                values[FORMAT_KEY] = FORMAT
            else:
                # An older vault makes an older profile, so the next unlock offers the upgrade.
                vault.decode(data, pin)
                values[PIN_VERIFIER_KEY] = _build_verifier(pin)
            values["PASSWORD_FILE_PATH"] = path
            values["VAULT_REQUIRED"] = "1"
            _write_env_file(values)
    return True


def _review(values, current, action):
    """Run `action` on every registered vault.

    Returns the review, its (path, revision, count) rows and, when the action rewrites, the bytes
    each file becomes, in the order of the rows. Nothing is written. An older copy among the vaults
    is refused, unless the newest file of the same vault is among them too.
    """
    is_current = _is_current(values)
    if not is_current and not verify_pin(current):
        raise VaultError("Incorrect current passphrase.")
    paths = _managed(values)
    # Records without authentication are only read when upgrading a profile from before 1.2.1 with a
    # single file. Later versions read their files strictly, and so does their upgrade.
    legacy = not is_current and len(paths) == 1 and _predates_1_2_1(values)
    review = vaults.Review(_memory())
    reviewed = []
    for path in paths:
        data = vault.contents(path)
        if data is None:
            raise VaultError(f"Registered vault missing: {path}. Restore it, or remove its path from "
                             "OTHER_VAULTS in the settings file, and try again.")
        if any(Path(path).samefile(other) for other, _, _ in reviewed):
            raise VaultError("Two vault paths refer to the same file.")
        if is_current and not data.startswith(vault4.PREFIX):
            raise VaultError("Older vault format. Upgrade or re-encrypt this file first.")
        try:
            result = action(review, path, data, legacy)
        except vault4.PassphraseRefused:
            raise VaultError("Incorrect current passphrase.") from None
        reviewed.append((path, rotation.digest(data), result))
    try:
        rewritten = review.settle()
    except vaults.NotNewest as older:
        if is_current:
            raise
        # A profile that is not upgraded gets no session, so Open File is no way for it. Name one that is,
        # and have the files that are there kept first: the vault can hold more than any backup does.
        raise VaultError(f"{older.path}: {older.why} First keep a copy of this vault file and of the settings "
                         "somewhere else. Then put back the settings and the vault from the same backup, the "
                         "most recent one you have, and try again.") from None
    return review, reviewed, rewritten


def change_plan(current):
    with transaction():
        _, reviewed, _ = _review(_read_env_file(), current, lambda review, path, data, legacy: review.count(
            path, data, current, legacy=legacy))
        return [dict(path=path, count=count, revision=revision) for path, revision, count in reviewed]


def change_pin(current, new, *, expected=None, rotate=False):
    """Verify the full set before replacing any vault. Never create a migration source.

    With `rotate` every vault also gets a new key.
    """
    _require_strong(new)
    with transaction():
        values = _read_env_file()
        review, reviewed, rewritten = _review(values, current, lambda review, path, data, legacy: review.successor(
            path, data, current, new, rotate=rotate, legacy=legacy))
        rows = [dict(path=path, count=count, revision=revision) for path, revision, count in reviewed]
        if expected is not None and expected != rows:
            raise VaultError("Vault list or contents changed. Review the files again.")
        outputs = [(path, revision, encoded) for (path, revision, _), encoded in zip(reviewed, rewritten, strict=True)]
        path, old_digest, encoded = outputs[0]
        upgrade = not _is_current(values)
        if upgrade:
            values["PASSWORD_FILE_PATH"] = path
            values[PENDING_FORMAT_KEY] = FORMAT
            if LEGACY_PIN_KEY in values:
                # If replacement fails the previous profile must still request migration.
                values[PIN_VERIFIER_KEY] = _build_verifier(current, vault.OLD_ITERATIONS)
                del values[LEGACY_PIN_KEY]
        if len(outputs) > 1:
            original_config = ENV_FILE_PATH.read_bytes()
            records = rotation.prepare(ENV_FILE_PATH.parent, outputs)
            values["ROTATION"] = json.dumps(records)
            try:
                _write_env_file(values)
            except (OSError, VaultError):
                # Directory sync may fail after os.replace already published
                # the journal. Only discard stages if it definitely did not.
                if ENV_FILE_PATH.read_bytes() == original_config:
                    rotation.cleanup(ENV_FILE_PATH.parent, records)
                raise
            _finish_rotation(values, records, review.written)
            return
        if rotation.digest(vault.contents(path)) != old_digest:
            raise VaultError("Vault changed. Review it again.")
        if upgrade:
            values.update(OLD_DIGEST=old_digest, NEW_DIGEST=rotation.digest(encoded))
            _write_env_file(values)
        vault.atomic_write(path, encoded)
        review.written()  # the vault is in place: the record follows, whatever becomes of the settings below
        if upgrade:
            _make_official(values)
            _write_env_file(values)


def _require_key(held):
    if not isinstance(held, vaults.Held):
        raise VaultError("Unlock the vault first.")


def read_passwords(file_path, held):
    _require_key(held)
    with transaction():
        _read_env_file()
        return [json.dumps({name: entry[name] for name in vault4.entries.TEXT_FIELDS}, ensure_ascii=False)
                for entry in vaults.read(file_path, held, _memory())]


def save_password(site, username, password, file_path, held=None):
    _require_key(held)
    with transaction():
        _read_env_file()
        vaults.update(file_path, held, lambda entries: [*entries, vault4.new_entry(site, username, password)],
                      _memory())
    return True


def update_password(file_path, index, site, username, password, held):
    if type(index) is not int:
        raise VaultError("Entry index required.")
    _require_key(held)

    def edit(entries):
        if not 0 <= index < len(entries):
            raise VaultError("Entry not found.")
        old = entries[index]
        entry = dict(old, site=site, username=username, updated=int(time.time()),
                     password=old["password"] if password is None else password)
        return [*entries[:index], entry, *entries[index + 1:]]

    with transaction():
        _read_env_file()
        vaults.update(file_path, held, edit, _memory())
    return True


def create_and_save_password(site, username, length=20, file_path=None, held=None):
    with transaction():
        password = generate_password(length)
        save_password(site, username, password, file_path or get_password_file_path(), held)
        return password
