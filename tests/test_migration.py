"""SecurePass 1.2.0 migration and restart tests in disposable OS profiles."""
import base64
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

from cryptography.fernet import Fernet


ROOT = Path(__file__).resolve().parents[1]
OLD = "5814"
NEW = "synthetic meadow pelican café"
RECORDS = [
    dict(site="correo.example.invalid", username="prueba@example.invalid", password='  áβ,"& test!  '),
    dict(site="banco.example.invalid", username="usuario ficticio", password="Falso-2026-☀"),
    dict(site="archivo.example.invalid", username="prueba, dos", password="demo:/#= con espacios"),
]
INTERRUPTED = 73
FINAL = "synthetic sunset quartz amber"


def profile_env(home):
    env = dict(os.environ, HOME=str(home), USERPROFILE=str(home), PYTHONUTF8="1")
    if os.name == "nt":
        env["LOCALAPPDATA"] = str(home / "AppData" / "Local")
    else:
        env.pop("LOCALAPPDATA", None)
    return env


def settings(home):
    base = home / "AppData" / "Local" if os.name == "nt" else home
    return base / "SecurePass" / ".env"


def old_default(home):
    # 1.2.0 used a literal backslash in expanduser even on macOS.
    return home / "Documents" / "passwords.txt" if os.name == "nt" else home / r"~\passwords.txt"


def legacy_profile(home, *, custom=False):
    """Write the old wire format independently of the current storage code."""
    config = settings(home)
    path = home / "Mis datos" / "bóveda 1.txt" if custom else old_default(home)
    config.parent.mkdir(parents=True)
    path.parent.mkdir(parents=True, exist_ok=True)

    def kdf(salt):
        return hashlib.pbkdf2_hmac("sha256", OLD.encode(), salt, 200_000)

    salt = os.urandom(16)
    verifier = "$".join(("pbkdf2_sha256", "200000", base64.b64encode(salt).decode(),
                         base64.b64encode(kdf(salt)).decode()))
    text = f"APP_PIN_HASH={verifier}\n"
    if custom:
        text += f"PASSWORD_FILE_PATH={path}\n"
    config.write_text(text, encoding="utf-8")

    salt = os.urandom(16)
    cipher = Fernet(base64.urlsafe_b64encode(kdf(salt)))
    lines = ["[SALT]200000$" + base64.b64encode(salt).decode()]
    for item in RECORDS[:2]:
        raw = json.dumps(item, ensure_ascii=False).encode()
        lines.append("[ENC2]" + cipher.encrypt(raw).decode())
    # 1.2.0's console wrote JSON directly alongside records saved by the GUI.
    lines.append(json.dumps(RECORDS[2], ensure_ascii=False))
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def check_profile(home, path):
    data = path.read_bytes()
    if not data.startswith(b"[VAULT3]"):
        raise AssertionError("Missing vault format marker")
    for raw in (settings(home).read_bytes(), data):
        if any(value.encode() in raw for value in (NEW, "example.invalid", "APP_PIN=", "PENDING_HASH=")):
            raise AssertionError("Unexpected cleartext or unfinished migration")


def restore_to(source_home, source_path, dest_home):
    """Simulate restoring a matched backup to a different user directory."""
    dest_path = dest_home / "Restauración" / "copia.vault"
    dest_config = settings(dest_home)
    dest_config.parent.mkdir(parents=True)
    dest_path.parent.mkdir(parents=True)
    shutil.copyfile(source_path, dest_path)
    lines = settings(source_home).read_text(encoding="utf-8").splitlines()
    if f"PASSWORD_FILE_PATH={source_path}" not in lines:
        raise AssertionError("Backup references an unexpected path")
    lines = [f"PASSWORD_FILE_PATH={dest_path}" if line.startswith("PASSWORD_FILE_PATH=")
             else line for line in lines]
    dest_config.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return dest_path


def child(action, path):
    # Only the copied source tree is on the import path. No local profile is read.
    home = Path.cwd()
    sys.path.insert(0, str(home))
    from src import password_utils as store, vault
    check = unittest.TestCase()
    check.assertEqual(store.ENV_FILE_PATH, settings(home))
    if action == "wrong_folder":
        other = home / "another-directory"
        other.mkdir()
        os.chdir(other)
        if os.name == "nt":
            # Windows resolves the default independently of the launch folder.
            check.assertEqual(store.change_plan(OLD)[0]["count"], len(RECORDS))
            path.rename(other / "missing.txt")
        with check.assertRaises(vault.VaultError):
            store.change_plan(OLD)
        with check.assertRaises(vault.VaultError):
            store.change_pin(OLD, NEW)
        check.assertFalse(Path(store.DEFAULT_PASSWORD_FILE).exists())
        if os.name == "nt":
            (other / "missing.txt").rename(path)
        return
    if action == "rotate":
        store.change_pin(OLD, NEW)
        other = home / "other.vault"
        store.set_password_file_path(str(other), pin=NEW)
        store.save_password(**RECORDS[0], file_path=other, pin=NEW)
        write = vault.atomic_write

        def stop_between(target, data):
            write(target, data)
            if Path(target) == other:
                os._exit(INTERRUPTED)

        with patch.object(vault, "atomic_write", side_effect=stop_between):
            store.change_pin(NEW, FINAL)
        raise AssertionError("Missing first replacement")
    if action == "recover_rotation":
        check.assertTrue(store.verify_pin(FINAL))
        check.assertFalse(store.verify_pin(NEW))
        for file, expected in [(path, RECORDS), (home / "other.vault", RECORDS[:1])]:
            check.assertEqual(vault.decode(file.read_bytes(), FINAL), expected)
            with check.assertRaises(vault.VaultError):
                vault.decode(file.read_bytes(), NEW)
        check.assertNotIn(b"ROTATION=", settings(home).read_bytes())
        return
    if action in ("before", "after"):
        write = vault.atomic_write

        def interrupt(target, data):
            if Path(target) == path and action == "before":
                os._exit(INTERRUPTED)
            write(target, data)
            if Path(target) == path and action == "after":
                os._exit(INTERRUPTED)

        with patch.object(vault, "atomic_write", side_effect=interrupt):
            store.change_pin(OLD, NEW)
        raise AssertionError("Did not reach the planned interruption")

    if action == "reject":
        with check.assertRaises(vault.VaultError):
            store.change_pin(OLD, NEW)
        return
    if action == "migrate":
        check.assertTrue(store.verify_pin(OLD))
        check.assertTrue(store.requires_upgrade(OLD))
        check.assertFalse(store.verify_pin(NEW))
        store.change_pin(OLD, NEW)

    check.assertTrue(store.verify_pin(NEW))
    check.assertFalse(store.verify_pin(OLD))
    check.assertFalse(store.requires_upgrade(NEW))
    check.assertEqual(Path(store.get_password_file_path()), path)
    check.assertEqual([json.loads(line) for line in store.read_passwords(path, NEW)], RECORDS)
    with check.assertRaises(vault.VaultError):
        store.read_passwords(path, OLD)
    check_profile(home, path)


class Migration(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve() / "perfil de prueba"

    def run_child(self, action, path, home=None, expected=0):
        home = home or self.home
        if not (home / "src").exists():
            (home / "src").mkdir()
            for module in (ROOT / "src").glob("*.py"):
                shutil.copyfile(module, home / "src" / module.name)
        result = subprocess.run([sys.executable, "-I", str(Path(__file__).resolve()), action, str(path)],
                                cwd=home, env=profile_env(home), timeout=60)
        self.assertEqual(result.returncode, expected, action)

    def test_default_location_restart_and_relocated_backup(self):
        path = legacy_profile(self.home)
        self.run_child("migrate", path)
        self.run_child("reopen", path)
        backup = path.read_bytes(), settings(self.home).read_bytes()
        dest = self.home.parent / "nuevo perfil"
        restored = restore_to(self.home, path, dest)
        self.run_child("reopen", restored, dest)
        self.assertEqual(backup, (path.read_bytes(), settings(self.home).read_bytes()))

    def test_implicit_origin_missing_never_creates_empty_vault(self):
        path = legacy_profile(self.home)
        before = path.read_bytes(), settings(self.home).read_bytes()
        self.run_child("wrong_folder", path)
        self.assertEqual(before, (path.read_bytes(), settings(self.home).read_bytes()))
        self.run_child("migrate", path)

    def test_exit_between_vaults_then_finish_and_reopen(self):
        path = legacy_profile(self.home, custom=True)
        self.run_child("rotate", path, expected=INTERRUPTED)
        self.assertIn(b"ROTATION=", settings(self.home).read_bytes())
        self.run_child("recover_rotation", path)
        self.run_child("recover_rotation", path)

    def test_exit_before_replace_then_retry(self):
        path = legacy_profile(self.home, custom=True)
        before = path.read_bytes()
        self.run_child("before", path, expected=INTERRUPTED)
        self.assertEqual(before, path.read_bytes())
        self.assertIn(b"PENDING_HASH=", settings(self.home).read_bytes())
        self.run_child("migrate", path)
        self.run_child("reopen", path)

    def test_exit_after_replace_then_reopen(self):
        path = legacy_profile(self.home, custom=True)
        self.run_child("after", path, expected=INTERRUPTED)
        self.assertIn(b"PENDING_HASH=", settings(self.home).read_bytes())
        self.run_child("reopen", path)
        self.run_child("reopen", path)

    def test_corrupt_record_preserves_previous_profile(self):
        path = legacy_profile(self.home, custom=True)
        good = path.read_bytes()
        broken = good + b"[ENC2]invalid\n"
        path.write_bytes(broken)
        original = settings(self.home).read_bytes()
        self.run_child("reject", path)
        self.assertEqual(path.read_bytes(), broken)
        self.assertEqual(settings(self.home).read_bytes(), original)
        path.write_bytes(good)
        self.run_child("migrate", path)


if __name__ == "__main__":
    if len(sys.argv) == 3 and sys.argv[1] in (
            "migrate", "reject", "before", "after", "reopen", "wrong_folder", "rotate", "recover_rotation"):
        child(sys.argv[1], Path(sys.argv[2]))
    else:
        unittest.main()
