import random
import string
import os
import sys
import base64
import hashlib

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

def _derive_key(pin):
    """Derive a key from the 4-digit PIN using SHA-256."""
    # Use PIN + salt to create a key
    salt = b"PasswordGeneratorSalt2024"
    key = hashlib.sha256(pin.encode() + salt).digest()
    return key

def _xor_encrypt_decrypt(data, key):
    """Simple XOR encryption/decryption (symmetric)."""
    result = bytearray()
    for i, byte in enumerate(data):
        result.append(byte ^ key[i % len(key)])
    return bytes(result)

def encrypt_data(plaintext, pin):
    """Encrypt plaintext using PIN-derived key."""
    if not pin:
        raise ValueError("PIN required for encryption")
    key = _derive_key(pin)
    encrypted = _xor_encrypt_decrypt(plaintext.encode('utf-8'), key)
    return base64.b64encode(encrypted).decode('utf-8')

def decrypt_data(encrypted_text, pin):
    """Decrypt data using PIN-derived key."""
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

def save_password(site, username, password, file_path, pin=None):
    """
    Save password to file. If PIN is provided, encrypts the entry.
    """
    # Ensure target directory exists
    dirpath = os.path.dirname(file_path)
    if dirpath and not os.path.exists(dirpath):
        os.makedirs(dirpath, exist_ok=True)

    entry = f"SITE NAME: {site}, USER NAME: {username}, PASSWORD: {password}"

    if pin:
        # Encrypt the entry
        encrypted_entry = encrypt_data(entry, pin)
        line = f"[ENCRYPTED]{encrypted_entry}\n"
    else:
        line = f"{entry}\n"

    with open(file_path, 'a', encoding='utf-8') as file:
        file.write(line)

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
                except:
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

    # Handle new format (text file with [ENCRYPTED] prefix)
    for line in content.split('\n'):
        line = line.strip()
        if not line:
            continue

        if line.startswith("[ENCRYPTED]"):
            if pin:
                try:
                    encrypted_data = line[11:]  # Remove [ENCRYPTED] prefix
                    decrypted = decrypt_data(encrypted_data, pin)
                    entries.append(decrypted)
                except Exception:
                    entries.append("[Unable to decrypt - wrong PIN?]")
            else:
                entries.append("[Encrypted entry - PIN required]")
        else:
            entries.append(line)

    return entries

def create_and_save_password(site, username, length=20, file_path=None, pin=None):
    """Create and save a password for a site."""
    if file_path is None:
        file_path = get_password_file_path()
    if pin is None:
        pin = get_pin()

    password = generate_password(length)
    save_password(site, username, password, file_path, pin)
    return password

# ============== PIN FUNCTIONS ==============

def get_pin():
    """Get the stored PIN from .env file."""
    env_vars = _read_env_file()
    return env_vars.get("APP_PIN", None)

def set_pin(pin, persist=True):
    """Set and optionally persist the PIN to .env file."""
    if not pin or len(pin) != 4 or not pin.isdigit():
        raise ValueError("PIN must be exactly 4 digits")

    if persist:
        env_vars = _read_env_file()
        env_vars["APP_PIN"] = pin
        _write_env_file(env_vars)

        # Verify the PIN was actually saved
        saved_pin = get_pin()
        if saved_pin != pin:
            raise ValueError(f"Failed to save PIN. Check write permissions for: {ENV_FILE_PATH}")
    return True

def verify_pin(entered_pin):
    """Verify if entered PIN matches stored PIN."""
    stored_pin = get_pin()
    if stored_pin is None:
        return False
    return entered_pin == stored_pin

# Backwards-compatible constant export
PASSWORD_FILE_PATH = get_password_file_path()
