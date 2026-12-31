"""SecurePass 1.2.0 and 1.2.2 migration and restart tests in disposable OS profiles."""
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


def vault3_profile(home, *, second=False):
    """Write a 1.2.2 profile independently of the current storage code: a verifier and VAULT3 files."""
    config = settings(home)
    path = home / "Mis datos" / "bóveda 3.vault"
    other = home / "Mis datos" / "segunda.vault"
    config.parent.mkdir(parents=True)
    path.parent.mkdir(parents=True, exist_ok=True)

    def kdf(salt):
        return hashlib.pbkdf2_hmac("sha256", NEW.encode(), salt, 600_000)

    def write(target, records):
        salt = os.urandom(16)
        key = Fernet.generate_key()
        wrapped = Fernet(base64.urlsafe_b64encode(kdf(salt))).encrypt(key)
        payload = Fernet(key).encrypt(json.dumps(records).encode())
        target.write_bytes(b"[VAULT3]" + b"$".join((base64.b64encode(salt), wrapped, payload)))

    salt = os.urandom(16)
    verifier = "$".join(("pbkdf2_sha256", "600000", base64.b64encode(salt).decode(),
                         base64.b64encode(kdf(salt)).decode()))
    lines = [f"APP_PIN_HASH={verifier}", f"PASSWORD_FILE_PATH={path}", "VAULT_REQUIRED=1"]
    write(path, RECORDS)
    if second:
        write(other, RECORDS[:1])
        lines.append("OTHER_VAULTS=" + json.dumps([str(other)]))
    config.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return path


def check_profile(home, path):
    data = path.read_bytes()
    config = settings(home).read_bytes()
    if not data.startswith(b"[VAULT4]") or b"VAULT_FORMAT=4" not in config:
        raise AssertionError("Missing vault format marker")
    if any(value in config for value in (b"APP_PIN", b"PENDING_", b"ROTATION=", b"_DIGEST=")):
        raise AssertionError("Unfinished migration or a verifier left behind")
    for raw in (config, data):
        if any(value.encode() in raw for value in (NEW, FINAL, "example.invalid")):
            raise AssertionError("Unexpected cleartext")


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

    def read(file, secret):
        return [json.loads(line) for line in store.read_passwords(file, store.open_file(file, secret))]

    def exit_after(target):
        write = vault.atomic_write

        def stop(written, data):
            write(written, data)
            if Path(written) == target:
                os._exit(INTERRUPTED)

        return patch.object(vault, "atomic_write", side_effect=stop)

    if action in ("upgrade3", "exit3", "finished3"):
        other = path.parent / "segunda.vault"
        files = [(path, RECORDS)] + ([(other, RECORDS[:1])] if other.exists() else [])
        if action != "finished3":
            check.assertTrue(store.verify_pin(NEW))
            check.assertTrue(store.requires_upgrade(NEW))
            check.assertIsNone(store.unlock(NEW))
            check.assertEqual([(row["path"], row["count"]) for row in store.change_plan(NEW)],
                              [(str(file), len(records)) for file, records in files])
            if action == "exit3":
                with exit_after(path):
                    store.change_pin(NEW, FINAL)
                raise AssertionError("Did not reach the planned interruption")
            store.change_pin(NEW, FINAL)
        check.assertTrue(store.verify_pin(FINAL))
        check.assertFalse(store.verify_pin(NEW))
        check.assertFalse(store.requires_upgrade(FINAL))
        for file, records in files:
            check.assertEqual(read(file, FINAL), records)
            check.assertIsNone(store.open_file(file, NEW))
            check_profile(home, file)
        check.assertFalse(list(settings(home).parent.glob(".securepass-rotation-*")))
        return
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
        store.save_password(**RECORDS[0], file_path=other, held=store.unlock(NEW))
        with exit_after(other):
            store.change_pin(NEW, FINAL, rotate=True)
        raise AssertionError("Missing first replacement")
    if action == "recover_rotation":
        check.assertTrue(store.verify_pin(FINAL))
        check.assertFalse(store.verify_pin(NEW))
        for file, expected in [(path, RECORDS), (home / "other.vault", RECORDS[:1])]:
            check.assertEqual(read(file, FINAL), expected)
            check.assertIsNone(store.open_file(file, NEW))
            check_profile(home, file)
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
    check.assertEqual(read(path, NEW), RECORDS)
    check.assertIsNone(store.unlock(OLD))
    check_profile(home, path)


class Migration(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.home = Path(temp.name).resolve() / "perfil de prueba"

    def run_child(self, action, path, home=None, expected=0):
        home = home or self.home
        if not (home / "src").exists():
            shutil.copytree(ROOT / "src", home / "src", ignore=shutil.ignore_patterns("__pycache__"))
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
        self.assertIn(b"PENDING_FORMAT=4", settings(self.home).read_bytes())
        self.run_child("migrate", path)
        self.run_child("reopen", path)

    def test_exit_after_replace_then_reopen(self):
        path = legacy_profile(self.home, custom=True)
        self.run_child("after", path, expected=INTERRUPTED)
        self.assertIn(b"PENDING_FORMAT=4", settings(self.home).read_bytes())
        self.run_child("reopen", path)
        self.run_child("reopen", path)

    def test_a_1_2_2_profile_upgrades_and_reopens_after_a_restore(self):
        path = vault3_profile(self.home)
        self.run_child("upgrade3", path)
        self.run_child("finished3", path)
        dest = self.home.parent / "perfil restaurado"
        self.run_child("finished3", restore_to(self.home, path, dest), dest)

    def test_a_1_2_2_profile_exit_after_replace_then_reopen(self):
        path = vault3_profile(self.home)
        self.run_child("exit3", path, expected=INTERRUPTED)
        config = settings(self.home).read_bytes()
        self.assertIn(b"PENDING_FORMAT=4", config)
        self.assertIn(b"APP_PIN_HASH=", config)
        self.assertTrue(path.read_bytes().startswith(b"[VAULT4]"))
        self.run_child("finished3", path)
        self.run_child("finished3", path)

    def test_two_1_2_2_vaults_exit_between_them_then_finish(self):
        path = vault3_profile(self.home, second=True)
        self.run_child("exit3", path, expected=INTERRUPTED)
        config = settings(self.home).read_bytes()
        self.assertIn(b"ROTATION=", config)
        self.assertIn(b"PENDING_FORMAT=4", config)
        self.assertTrue(path.read_bytes().startswith(b"[VAULT4]"))
        self.assertTrue((path.parent / "segunda.vault").read_bytes().startswith(b"[VAULT3]"))
        self.run_child("finished3", path)
        self.run_child("finished3", path)

    def test_two_1_2_2_vaults_upgrade_together(self):
        path = vault3_profile(self.home, second=True)
        self.run_child("upgrade3", path)
        self.run_child("finished3", path)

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
            "migrate", "reject", "before", "after", "reopen", "wrong_folder", "rotate", "recover_rotation",
            "upgrade3", "exit3", "finished3"):
        child(sys.argv[1], Path(sys.argv[2]))
    else:
        unittest.main()
