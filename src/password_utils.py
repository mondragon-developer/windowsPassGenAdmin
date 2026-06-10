import random
import string
import os
import sys
import re
import base64
import hashlib
import hmac
import json

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Try to load environment variables from a .env file if python-dotenv is available.
try:
    from dotenv import load_dotenv
    load_dotenv()
except Exception:
    load_dotenv = None

# Define paths relative to the project root (parent of src/)
# When running as compiled EXE, use AppData folder for .env (proper Windows location)
# When running as script, use the project folder
if getattr(sys, 'frozen', False):
    # Running as compiled EXE - use AppData/Local/SecurePass for config
    _app_data = os.path.join(os.environ.get('LOCALAPPDATA', os.path.expanduser('~')), 'SecurePass')
    if not os.path.exists(_app_data):
        os.makedirs(_app_data, exist_ok=True)
    PROJECT_ROOT = _app_data
else:
    # Running as script - use parent of src/
    PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# Default to user's Documents folder for better permissions
def _get_default_password_file():
    """Get the default password file path in Documents folder."""
    # Try to get Documents folder
    docs_folder = os.path.expanduser("~\\Documents")
    if os.path.exists(docs_folder):
        return os.path.join(docs_folder, "passwords.txt")
    # Fallback to user home
    return os.path.expanduser("~\\passwords.txt")

DEFAULT_PASSWORD_FILE = _get_default_password_file()
ENV_FILE_PATH = os.path.join(PROJECT_ROOT, ".env")

# ============== ENCRYPTION FUNCTIONS ==============

# Line prefixes used in the password file.
SALT_PREFIX = "[SALT]"           # header carrying the per-file KDF salt + iterations
ENC_PREFIX = "[ENC2]"            # current authenticated (Fernet) entry
LEGACY_ENC_PREFIX = "[ENCRYPTED]"  # old XOR entry, read-only for migration

# PBKDF2 work factor for new files. High enough to slow brute-force of a short
# secret while staying responsive for a handful of entries on a typical machine.
# Existing files keep whatever count is recorded in their [SALT] header, so this
# can be raised later without locking anyone out of older data.
KDF_ITERATIONS = 200_000

def _derive_fernet_key(secret, salt, iterations):
    """Derive a 32-byte Fernet key from the secret, per-file salt and iterations.

    PBKDF2-HMAC-SHA256 makes each guess expensive, so a stolen file can no
    longer be brute-forced instantly the way the old single-SHA256 key could.
    """
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=iterations,
    )
    return base64.urlsafe_b64encode(kdf.derive(secret.encode("utf-8")))

def _encrypt_entry(plaintext, secret, salt, iterations):
    """Encrypt one entry with Fernet (AES-128-CBC + HMAC) under the derived key."""
    token = Fernet(_derive_fernet_key(secret, salt, iterations)).encrypt(plaintext.encode("utf-8"))
    return token.decode("utf-8")

def _decrypt_entry(token, secret, salt, iterations):
    """Decrypt a Fernet token. Raises InvalidToken on a wrong key or tampering."""
    plaintext = Fernet(_derive_fernet_key(secret, salt, iterations)).decrypt(token.encode("utf-8"))
    return plaintext.decode("utf-8")

# ---- Legacy XOR scheme (read-only, kept so old files still open) ----

def _derive_key(pin):
    """Legacy: derive the old XOR key from the PIN using a single SHA-256."""
    salt = b"PasswordGeneratorSalt2024"
    return hashlib.sha256(pin.encode() + salt).digest()

def _xor_encrypt_decrypt(data, key):
    """Legacy: symmetric XOR over a repeating key."""
    result = bytearray()
    for i, byte in enumerate(data):
        result.append(byte ^ key[i % len(key)])
    return bytes(result)

def decrypt_data(encrypted_text, pin):
    """Legacy: decrypt an old [ENCRYPTED] base64 XOR entry."""
    if not pin:
        raise ValueError("PIN required for decryption")
    key = _derive_key(pin)
    encrypted_bytes = base64.b64decode(encrypted_text.encode('utf-8'))
    decrypted = _xor_encrypt_decrypt(encrypted_bytes, key)
    return decrypted.decode('utf-8')

# ============== ENV FILE FUNCTIONS ==============

def _read_env_file(path=ENV_FILE_PATH):
    if not os.path.exists(path):
        return {}
    result = {}
    try:
        with open(path, "r", encoding="utf-8") as f:
            for line in f:
                line = line.strip()
                if not line or line.startswith("#") or "=" not in line:
                    continue
                k, v = line.split("=", 1)
                result[k.strip()] = v.strip()
    except Exception:
        return {}
    return result

def _write_env_file(vars_dict, path=ENV_FILE_PATH):
    # Write a simple .env file (overwrites existing file).
    lines = []
    for k, v in vars_dict.items():
        lines.append(f"{k}={v}")
    with open(path, "w", encoding="utf-8") as f:
        f.write("\n".join(lines) + ("\n" if lines else ""))

# ============== PATH FUNCTIONS ==============

def get_password_file_path():
    """Return the effective password file path."""
    # ALWAYS read fresh from .env file first (don't use cached os.getenv)
    # This ensures path changes take effect immediately without server restart
    env_vars = _read_env_file()
    if "PASSWORD_FILE_PATH" in env_vars and env_vars["PASSWORD_FILE_PATH"]:
        return env_vars["PASSWORD_FILE_PATH"]
    # Fallback to default
    return DEFAULT_PASSWORD_FILE

def validate_path(path):
    """
    Validate a path and return info about what needs to be created.
    Returns dict with:
      - valid: bool
      - path: normalized absolute path
      - exists: bool (does the full path exist)
      - parent_exists: bool (does the parent directory exist)
      - dirs_to_create: list of directories that would need to be created
      - filename: the filename part
      - error: error message if invalid
    """
    if not path:
        return {'valid': False, 'error': 'Path cannot be empty'}

    # Normalize path
    path = os.path.abspath(path.strip())

    # Check if it looks like a file path (has extension or doesn't end with separator)
    dirname = os.path.dirname(path)
    filename = os.path.basename(path)

    # If no filename or it's a directory, add default filename
    if not filename or os.path.isdir(path):
        path = os.path.join(path, "passwords.txt")
        dirname = os.path.dirname(path)
        filename = os.path.basename(path)

    # Check what directories need to be created
    dirs_to_create = []
    check_dir = dirname
    while check_dir and not os.path.exists(check_dir):
        dirs_to_create.insert(0, check_dir)
        parent = os.path.dirname(check_dir)
        if parent == check_dir:  # Reached root
            break
        check_dir = parent

    # Check if root/parent exists
    if dirs_to_create:
        root_parent = os.path.dirname(dirs_to_create[0])
        if not os.path.exists(root_parent):
            return {
                'valid': False,
                'error': f'Base path does not exist: {root_parent}'
            }

    return {
        'valid': True,
        'path': path,
        'exists': os.path.exists(path),
        'parent_exists': os.path.exists(dirname),
        'dirs_to_create': dirs_to_create,
        'filename': filename,
        'error': None
    }

def set_password_file_path(path, persist=True, create_dirs=False):
    """
    Set the active password file path.
    If create_dirs is True, creates any missing directories.
    Returns the final path used.
    """
    validation = validate_path(path)
    if not validation['valid']:
        raise ValueError(validation['error'])

    final_path = validation['path']

    # Create directories if requested
    if create_dirs and validation['dirs_to_create']:
        for dir_path in validation['dirs_to_create']:
            os.makedirs(dir_path, exist_ok=True)

    if persist:
        env_vars = _read_env_file()
        env_vars["PASSWORD_FILE_PATH"] = final_path
        try:
            _write_env_file(env_vars)
        except Exception as e:
            raise ValueError(f"Failed to save path: {str(e)}")

    return final_path

# ============== PASSWORD FUNCTIONS ==============

def generate_password(length=20, uppercase=True, lowercase=True, numbers=True, symbols=True):
    """Generate a random password with configurable character sets."""
    characters = ''

    if uppercase:
        characters += string.ascii_uppercase  # A-Z
    if lowercase:
        characters += string.ascii_lowercase  # a-z
    if numbers:
        characters += string.digits           # 0-9
    if symbols:
        characters += string.punctuation      # !@#$%^&*()_+-=[]{}|;:',.<>?/`~

    if not characters:
        raise ValueError("At least one character type must be selected")

    # Ensure at least one of each selected type (if length allows)
    password = []
    if uppercase and len(password) < length:
        password.append(random.choice(string.ascii_uppercase))
    if lowercase and len(password) < length:
        password.append(random.choice(string.ascii_lowercase))
    if numbers and len(password) < length:
        password.append(random.choice(string.digits))
    if symbols and len(password) < length:
        password.append(random.choice(string.punctuation))

    # Fill remaining length
    remaining = length - len(password)
    if remaining > 0:
        password.extend(random.choice(characters) for _ in range(remaining))

    # Shuffle to avoid predictable pattern
    random.shuffle(password)

    return ''.join(password)

def _format_salt_header(salt, iterations):
    """Build the [SALT] header line: prefix + iterations + '$' + base64 salt."""
    return f"{SALT_PREFIX}{iterations}${base64.b64encode(salt).decode('utf-8')}"

def _read_file_salt(file_path):
    """Return (salt, iterations) from the [SALT] header, or None if absent.

    Headers written before the iteration count was recorded carry only the
    base64 salt, so those fall back to the current default iteration count.
    """
    if not os.path.exists(file_path):
        return None
    try:
        with open(file_path, "r", encoding="utf-8") as file:
            for line in file:
                line = line.strip()
                if line.startswith(SALT_PREFIX):
                    payload = line[len(SALT_PREFIX):]
                    if "$" in payload:
                        iters_str, b64_salt = payload.split("$", 1)
                        return base64.b64decode(b64_salt), int(iters_str)
                    return base64.b64decode(payload), KDF_ITERATIONS
    except (OSError, UnicodeDecodeError, ValueError):
        return None
    return None

def save_password(site, username, password, file_path, pin=None):
    """
    Save password to file. If PIN is provided, encrypts the entry.
    """
    # Ensure target directory exists
    dirpath = os.path.dirname(file_path)
    if dirpath and not os.path.exists(dirpath):
        os.makedirs(dirpath, exist_ok=True)

    # Store one JSON object per line. JSON escapes commas, colons and quotes
    # itself, so a site/username/password containing any of them no longer
    # collides with the field delimiters the way the old "SITE NAME: ..." text
    # format did. ensure_ascii=False keeps non-ASCII characters readable.
    entry = json.dumps(
        {"site": site, "username": username, "password": password},
        ensure_ascii=False,
    )

    if pin:
        # All entries in a file share one derived key, so reuse the file's salt
        # and iteration count. The first encrypted write to a file mints a fresh
        # random salt and records it (with the iterations) in a [SALT] header.
        info = _read_file_salt(file_path)
        with open(file_path, 'a', encoding='utf-8') as file:
            if info is None:
                salt, iterations = os.urandom(16), KDF_ITERATIONS
                file.write(_format_salt_header(salt, iterations) + "\n")
            else:
                salt, iterations = info
            file.write(f"{ENC_PREFIX}{_encrypt_entry(entry, pin, salt, iterations)}\n")
    else:
        with open(file_path, 'a', encoding='utf-8') as file:
            file.write(f"{entry}\n")

    return True

def read_passwords(file_path, pin=None):
    """
    Read passwords from file. If PIN provided, decrypts encrypted entries.
    Returns list of password entries.
    Supports both new format ([ENCRYPTED] prefix with base64) and legacy binary .enc files.
    """
    if not os.path.exists(file_path):
        return []

    entries = []

    # Check if this is a legacy binary encrypted file (.enc extension with raw bytes)
    is_legacy_binary = False
    try:
        with open(file_path, 'r', encoding='utf-8') as file:
            content = file.read()
    except UnicodeDecodeError:
        # File contains binary data - likely legacy encrypted format
        is_legacy_binary = True
        content = None

    if is_legacy_binary:
        # Handle legacy binary encrypted files
        if not pin:
            return ["[Legacy encrypted file - PIN required]"]
        try:
            with open(file_path, 'rb') as file:
                encrypted_bytes = file.read()
            # Try to decrypt as raw XOR-encrypted data
            key = _derive_key(pin)
            decrypted_bytes = _xor_encrypt_decrypt(encrypted_bytes, key)
            try:
                decrypted_text = decrypted_bytes.decode('utf-8')
            except UnicodeDecodeError:
                # Try other encodings
                try:
                    decrypted_text = decrypted_bytes.decode('latin-1')
                except (UnicodeDecodeError, ValueError):
                    return ["[Unable to decrypt legacy file - wrong PIN or incompatible format]"]

            # Parse the decrypted content (may be multiple lines)
            for line in decrypted_text.split('\n'):
                line = line.strip()
                if line:
                    entries.append(line)

            if not entries:
                return ["[Unable to decrypt legacy file - wrong PIN?]"]
            return entries
        except Exception as e:
            return [f"[Error reading legacy file: {str(e)}]"]

    # Per-file salt + iterations for the authenticated format; absent in
    # legacy-only files.
    info = _read_file_salt(file_path)
    salt, iterations = info if info else (None, None)

    for line in content.split('\n'):
        line = line.strip()
        if not line or line.startswith(SALT_PREFIX):
            continue  # blank line or the salt header, not an entry

        if line.startswith(ENC_PREFIX):
            # Current authenticated format.
            if not pin:
                entries.append("[Encrypted entry - PIN required]")
            elif salt is None:
                entries.append("[Unable to decrypt - missing salt header]")
            else:
                try:
                    entries.append(_decrypt_entry(line[len(ENC_PREFIX):], pin, salt, iterations))
                except (InvalidToken, ValueError):
                    entries.append("[Unable to decrypt - wrong PIN?]")
        elif line.startswith(LEGACY_ENC_PREFIX):
            # Old XOR entries, decrypted for backward compatibility.
            if pin:
                try:
                    entries.append(decrypt_data(line[len(LEGACY_ENC_PREFIX):], pin))
                except Exception:
                    entries.append("[Unable to decrypt - wrong PIN?]")
            else:
                entries.append("[Encrypted entry - PIN required]")
        else:
            entries.append(line)

    return entries

def _parse_entry(text):
    """Turn a decrypted entry line into a {site, username, password} dict.

    Understands the current JSON format and the legacy "SITE NAME: ..." text
    format. Returns None for blank lines and bracketed status messages, which
    are not real entries.
    """
    text = text.strip()
    if not text or (text.startswith('[') and text.endswith(']')):
        return None

    if text.startswith('{'):
        try:
            obj = json.loads(text)
            if all(k in obj for k in ('site', 'username', 'password')):
                return {
                    'site': str(obj['site']),
                    'username': str(obj['username']),
                    'password': str(obj['password']),
                }
        except (ValueError, TypeError):
            pass  # not valid JSON, try the legacy parser

    site = re.search(r'SITE NAME:\s*([^,]+)', text, re.I)
    user = re.search(r'USER NAME:\s*([^,]+)', text, re.I)
    pwd = re.search(r'PASSWORD:\s*(.+)$', text, re.I)
    if site and user and pwd:
        return {
            'site': site.group(1).strip(),
            'username': user.group(1).strip(),
            'password': pwd.group(1).strip(),
        }
    return None

def _rewrite_encrypted(file_path, parsed_entries, pin):
    """Rewrite the whole file as encrypted entries under a fresh salt.

    Used by edits: the file is replaced atomically so a crash mid-write cannot
    truncate it. Every entry comes back out in the current authenticated format.
    """
    salt, iterations = os.urandom(16), KDF_ITERATIONS
    lines = [_format_salt_header(salt, iterations)]
    for item in parsed_entries:
        entry = json.dumps(
            {"site": item['site'], "username": item['username'], "password": item['password']},
            ensure_ascii=False,
        )
        lines.append(f"{ENC_PREFIX}{_encrypt_entry(entry, pin, salt, iterations)}")

    tmp_path = file_path + '.tmp'
    with open(tmp_path, 'w', encoding='utf-8') as file:
        file.write("\n".join(lines) + "\n")
    os.replace(tmp_path, file_path)

def update_password(file_path, index, site, username, password, pin):
    """Replace the entry at the given display index, then rewrite the file.

    Requires a PIN (the encryption key). Refuses to proceed if any existing
    entry can't be read, so an edit never silently drops unreadable lines.
    """
    if not pin:
        raise ValueError("PIN required to edit entries")
    if not site or not username or not password:
        raise ValueError("site, username, and password are required")

    decrypted = read_passwords(file_path, pin)
    parsed = [_parse_entry(line) for line in decrypted]

    if index < 0 or index >= len(parsed):
        raise ValueError("Entry not found")
    if any(item is None for item in parsed):
        raise ValueError("Cannot edit: some entries could not be read with this PIN")

    parsed[index] = {'site': site, 'username': username, 'password': password}
    _rewrite_encrypted(file_path, parsed, pin)
    return True

def create_and_save_password(site, username, length=20, file_path=None, pin=None):
    """Create and save a password for a site.

    The PIN is the encryption key and is never persisted in the clear, so it
    must be passed in by the caller. With pin=None the entry is saved unencrypted.
    """
    if file_path is None:
        file_path = get_password_file_path()

    password = generate_password(length)
    save_password(site, username, password, file_path, pin)
    return password

# ============== PIN FUNCTIONS ==============
#
# The PIN doubles as the encryption key, so it is never written to disk in the
# clear. Only a one-way verifier (PBKDF2 hash + random salt) is stored, enough
# to confirm a PIN on later launches. The plaintext PIN lives only in process
# memory for the duration of a verified session.

PIN_VERIFIER_KEY = "APP_PIN_HASH"
LEGACY_PIN_KEY = "APP_PIN"  # old plaintext storage, upgraded on first verify

def _hash_pin(pin, salt, iterations=KDF_ITERATIONS):
    """Return the PBKDF2-HMAC-SHA256 digest of a PIN under the given salt."""
    return hashlib.pbkdf2_hmac("sha256", pin.encode("utf-8"), salt, iterations)

def _build_verifier(pin):
    """Build a self-describing verifier string: scheme$iterations$salt$hash."""
    salt = os.urandom(16)
    digest = _hash_pin(pin, salt)
    return "pbkdf2_sha256${}${}${}".format(
        KDF_ITERATIONS,
        base64.b64encode(salt).decode("utf-8"),
        base64.b64encode(digest).decode("utf-8"),
    )

def has_pin():
    """True when a PIN has been set (new verifier or legacy plaintext)."""
    env_vars = _read_env_file()
    return bool(env_vars.get(PIN_VERIFIER_KEY) or env_vars.get(LEGACY_PIN_KEY))

def is_legacy_pin():
    """True when only the old plaintext PIN is stored and needs upgrading."""
    env_vars = _read_env_file()
    return not env_vars.get(PIN_VERIFIER_KEY) and bool(env_vars.get(LEGACY_PIN_KEY))

def set_pin(pin, persist=True):
    """Set and optionally persist the PIN verifier to the .env file.

    A PIN or passphrase of at least 4 characters is accepted. Existing 4-digit
    PINs still pass, while longer secrets give a much larger keyspace for the
    KDF to work from. Only the verifier hash is stored, never the PIN itself.
    """
    if not pin or len(pin) < 4:
        raise ValueError("PIN must be at least 4 characters")

    if persist:
        env_vars = _read_env_file()
        env_vars[PIN_VERIFIER_KEY] = _build_verifier(pin)
        env_vars.pop(LEGACY_PIN_KEY, None)  # drop any old plaintext PIN
        _write_env_file(env_vars)

        # Confirm the verifier round-trips before reporting success
        if not verify_pin(pin):
            raise ValueError(f"Failed to save PIN. Check write permissions for: {ENV_FILE_PATH}")
    return True

def verify_pin(entered_pin):
    """Verify an entered PIN against the stored verifier (constant-time).

    Falls back to the legacy plaintext PIN for files written before the verifier
    format existed; callers upgrade those by re-saving on first successful login.
    """
    if not entered_pin:
        return False

    env_vars = _read_env_file()
    verifier = env_vars.get(PIN_VERIFIER_KEY)
    if verifier:
        try:
            scheme, iterations, b64_salt, b64_hash = verifier.split("$")
            if scheme != "pbkdf2_sha256":
                return False
            salt = base64.b64decode(b64_salt)
            expected = base64.b64decode(b64_hash)
            actual = _hash_pin(entered_pin, salt, int(iterations))
        except (ValueError, TypeError):
            return False
        return hmac.compare_digest(actual, expected)

    legacy = env_vars.get(LEGACY_PIN_KEY)
    if legacy is not None:
        return hmac.compare_digest(entered_pin, legacy)
    return False

# Backwards-compatible constant export
PASSWORD_FILE_PATH = get_password_file_path()
