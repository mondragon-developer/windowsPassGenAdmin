"""Regression tests using only a temporary, synthetic profile."""
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import stat
import string
import tempfile
import unittest
from unittest.mock import patch

from cryptography.fernet import Fernet
from filelock import FileLock

import app
from src import cli, password_utils as store, sessions, vault, web_app as web


MASTER = "pelican lantern canyon frost"
NEXT = "cobalt meadow pebble evening"
ITEM = dict(site="example.invalid", username="demo", password='  á<&"₿, test  ')
HOST = "127.0.0.1:5000"


class Profile(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name).resolve()
        self.config = self.home / ".env"
        self.path = self.home / "active.vault"
        for name, value in dict(HOME=self.home, ENV_FILE_PATH=self.config,
                                _lock=FileLock(str(self.home / ".lock"), timeout=5),
                                DEFAULT_PASSWORD_FILE=str(self.path)).items():
            replacement = patch.object(store, name, value)
            replacement.start()
            self.addCleanup(replacement.stop)

    def old_profile(self, pin):
        store._write_env_file(dict(APP_PIN=pin, PASSWORD_FILE_PATH=str(self.path)))

    def old_file(self, pin, *, header=True):
        salt = os.urandom(16)
        key = hashlib.pbkdf2_hmac("sha256", pin.encode(), salt, 200_000)
        token = Fernet(base64.urlsafe_b64encode(key)).encrypt(json.dumps(ITEM).encode())
        self.path.write_bytes(b"[SALT]" + (b"200000$" if header else b"") +
                              base64.b64encode(salt) + b"\n[ENC2]" + token + b"\n")

    def entries(self, secret=MASTER):
        return [json.loads(s) for s in store.read_passwords(self.path, secret)]


class Storage(Profile):
    def test_generator(self):
        for size in (8, 20, 128):
            password = store.generate_password(size)
            self.assertEqual(len(password), size)
            for alphabet in (string.ascii_uppercase, string.ascii_lowercase, string.digits, string.punctuation):
                self.assertTrue(set(password).intersection(alphabet))
        self.assertTrue(store.generate_password(16, False, False, True, False).isdigit())
        for bad in (True, 7, 129, "20", None):
            with self.assertRaises(ValueError):
                store.generate_password(bad)
        with self.assertRaises(ValueError):
            store.generate_password(20, False, False, False, False)

    def test_no_plaintext_fallback(self):
        for pin in (None, "", "1234", " " * 15, "x" * 20, "y" * 257, 1):
            with self.assertRaises(ValueError):
                store.set_pin(pin)
            with self.assertRaises(ValueError):
                store.save_password(**ITEM, file_path=self.path, pin=pin)
            with self.assertRaises(ValueError):
                store.create_and_save_password("demo", "test", file_path=self.path, pin=pin)
        self.assertFalse(self.path.exists())
        self.assertFalse(self.config.exists())

    def test_cli_both_launchers(self):
        for launcher in (app.run_cli, cli.main):
            answers = ["1", "example.invalid", "demo", "24", "y", "4"]
            with patch.object(cli, "getpass", return_value=MASTER), patch("builtins.input", side_effect=answers), \
                    patch("builtins.print"):
                self.assertEqual(launcher(), 0)
        self.assertEqual(len(self.entries()), 2)
        for entry in self.entries():
            self.assertEqual(len(entry["password"]), 24)
            self.assertNotIn(entry["password"].encode(), self.path.read_bytes())
        self.assertNotIn(MASTER.encode(), self.config.read_bytes())
        if os.name == "posix":
            for path in (self.config, self.path):
                self.assertEqual(path.stat().st_mode & 0o077, 0)

    def test_cli_expired_prompt(self):
        store.set_pin(MASTER)
        with patch.object(cli, "getpass", return_value=MASTER), patch("builtins.input", return_value="1"), \
                patch.object(cli, "monotonic", side_effect=[0, 31]), patch("builtins.print"):
            self.assertEqual(cli.main(), 1)
        self.assertEqual(self.entries(), [])

    def test_wrong_secret_and_incomplete_file_do_not_modify(self):
        store.save_password(**ITEM, file_path=self.path, pin=MASTER)
        original = self.path.read_bytes()
        for data, secret in [(original, NEXT), (original[:-6], MASTER), (b"", MASTER),
                             (b"unknown", MASTER), (json.dumps(ITEM).encode(), MASTER)]:
            self.path.write_bytes(data)
            with self.assertRaises(ValueError):
                store.save_password(**ITEM, file_path=self.path, pin=secret)
            with self.assertRaises(ValueError):
                store.update_password(self.path, 0, **ITEM, pin=secret)
            self.assertEqual(data, self.path.read_bytes())

    def test_parallel_writes_preserve_records(self):
        def save(i):
            store.save_password(str(i), "test", "sample", self.path, MASTER)
        with ThreadPoolExecutor(3) as executor:
            list(executor.map(save, range(3)))
        self.assertCountEqual([e["site"] for e in self.entries()], ["0", "1", "2"])

    def test_old_fernet_and_mixed_cli_migration(self):
        self.old_profile("1234")
        self.old_file("1234", header=False)
        self.assertEqual(self.entries("1234"), [ITEM])
        with self.path.open("ab") as f:
            f.write(json.dumps(ITEM).encode() + b"\n")
        with self.assertRaises(ValueError):
            self.entries("1234")
        store.change_pin("1234", MASTER)
        self.assertTrue(store.verify_pin(MASTER))
        self.assertFalse(store.verify_pin("1234"))
        self.assertEqual(self.entries(), [ITEM, ITEM])
        self.assertNotIn(b"APP_PIN=", self.config.read_bytes())
        self.assertNotIn(b"example.invalid", self.path.read_bytes())

    def test_existing_hashed_profile_and_restore(self):
        self.old_file(MASTER)
        store._write_env_file(dict(APP_PIN_HASH=store._build_verifier(MASTER, 200_000),
                                   PASSWORD_FILE_PATH=str(self.path)))
        self.assertTrue(store.requires_upgrade(MASTER))
        store.change_pin(MASTER, NEXT)
        self.assertFalse(store.requires_upgrade(NEXT))
        backup = self.path.read_bytes()
        self.path.unlink()
        with self.assertRaises(store.VaultError):
            store.change_pin(NEXT, MASTER)
        with self.assertRaises(store.VaultError):
            store.get_password_file_path()
        self.path.write_bytes(backup)
        self.assertEqual(self.entries(NEXT), [ITEM])

    def test_legacy_text_requires_conversion(self):
        self.old_profile("1234")
        self.path.write_text("SITE NAME: example.invalid, USER NAME: demo, PASSWORD: sample, test!\n")
        store.change_pin("1234", MASTER)
        self.assertEqual(self.entries()[0]["password"], "sample, test!")
        self.assertNotIn(b"sample", self.path.read_bytes())

    def test_unreadable_entry_blocks_migration(self):
        self.old_profile("1234")
        self.old_file("1234")
        with self.path.open("ab") as f:
            f.write(b"[ENC2]broken\n")
        original = self.path.read_bytes()
        with self.assertRaises(ValueError):
            store.change_pin("1234", MASTER)
        self.assertTrue(store.verify_pin("1234"))
        self.assertEqual(self.path.read_bytes(), original)

    def test_recover_before_and_after_vault_replacement(self):
        store.set_pin(MASTER)
        store.save_password(**ITEM, file_path=self.path, pin=MASTER)
        for stop, expected in ((2, MASTER), (3, NEXT)):
            real_write = vault.atomic_write
            count = 0

            def fail(path, data):
                nonlocal count
                count += 1
                if count == stop:
                    raise OSError("interrupted")
                real_write(path, data)

            with patch.object(vault, "atomic_write", side_effect=fail), self.assertRaises(OSError):
                store.change_pin(MASTER, NEXT)
            self.assertTrue(store.verify_pin(expected))
            self.assertEqual(self.entries(expected), [ITEM])
            self.assertNotIn(b"PENDING_HASH", self.config.read_bytes())

    def two_vaults(self):
        store.set_pin(MASTER)
        store.save_password(**ITEM, file_path=self.path, pin=MASTER)
        second = self.home / "secondary.vault"
        store.set_password_file_path(str(second), pin=MASTER)
        store.save_password(**dict(ITEM, site="second.invalid"), file_path=second, pin=MASTER)
        return second

    def test_rotate_all_working_vaults_and_leave_backups_alone(self):
        second = self.two_vaults()
        backup = self.home / "backup.vault"
        backup.write_bytes(self.path.read_bytes())
        plan = store.change_plan(MASTER)
        self.assertEqual([(row["path"], row["count"]) for row in plan],
                         [(str(second), 1), (str(self.path), 1)])
        store.change_pin(MASTER, NEXT, expected=plan)
        self.assertEqual(vault.decode(backup.read_bytes(), MASTER), [ITEM])
        for path in (second, self.path):
            store.set_password_file_path(str(path), pin=NEXT)
            with self.assertRaises(vault.VaultError):
                store.read_passwords(path, MASTER)
        self.assertEqual(self.entries(NEXT), [ITEM])
        self.assertEqual(vault.decode(second.read_bytes(), NEXT), [dict(ITEM, site="second.invalid")])
        self.assertNotIn(b"ROTATION=", self.config.read_bytes())

    def test_missing_or_changed_secondary_aborts_before_first_write(self):
        second = self.two_vaults()
        plan = store.change_plan(MASTER)
        original = (second.read_bytes(), self.config.read_bytes())
        good = self.path.read_bytes()
        for invalid in (None, b"broken", vault.encode([dict(ITEM, site="changed")], MASTER)):
            if invalid is None:
                self.path.unlink()
                with self.assertRaises(vault.VaultError):
                    store.set_password_file_path(str(self.path), pin=MASTER)
            else:
                self.path.write_bytes(invalid)
            with self.assertRaises(vault.VaultError):
                store.change_pin(MASTER, NEXT, expected=plan)
            self.assertEqual(original, (second.read_bytes(), self.config.read_bytes()))
            self.assertEqual(vault.contents(self.path), invalid)
            self.assertFalse(list(self.home.glob(".securepass-rotation-*")))
        self.path.write_bytes(good)
        self.assertTrue(store.verify_pin(MASTER))

    def test_manifest_failure_keeps_stages_only_if_published(self):
        second = self.two_vaults()
        original = self.config.read_bytes(), self.path.read_bytes(), second.read_bytes()
        write = store._write_env_file

        def fail_after(values):
            write(values)
            raise OSError("simulated sync failure")

        with patch.object(store, "_write_env_file", side_effect=OSError), self.assertRaises(OSError):
            store.change_pin(MASTER, NEXT)
        self.assertEqual(original, (self.config.read_bytes(), self.path.read_bytes(), second.read_bytes()))
        self.assertFalse(list(self.home.glob(".securepass-rotation-*")))
        with patch.object(store, "_write_env_file", side_effect=fail_after), self.assertRaises(OSError):
            store.change_pin(MASTER, NEXT)
        self.assertEqual(len(list(self.home.glob(".securepass-rotation-*"))), 2)
        self.assertTrue(store.verify_pin(NEXT))
        self.assertEqual(self.entries(NEXT), [ITEM])
        self.assertEqual(vault.decode(second.read_bytes(), NEXT)[0]["site"], "second.invalid")
        self.assertFalse(list(self.home.glob(".securepass-rotation-*")))

    def test_interrupted_rotation_refuses_unexpected_contents(self):
        second = self.two_vaults()
        original = self.path.read_bytes()
        write = vault.atomic_write

        def fail(path, data):
            if Path(path) == self.path:
                raise OSError("simulated failure on second replacement")
            write(path, data)

        with patch.object(vault, "atomic_write", side_effect=fail), self.assertRaises(OSError):
            store.change_pin(MASTER, NEXT)
        self.assertIn(b"ROTATION=", self.config.read_bytes())
        for path in self.home.glob(".securepass-rotation-*"):
            self.assertTrue(path.read_bytes().startswith(vault.PREFIX))
        self.assertEqual(vault.decode(second.read_bytes(), NEXT)[0]["site"], "second.invalid")
        self.path.write_bytes(b"unexpected")
        with self.assertRaises(vault.VaultError):
            store.verify_pin(NEXT)
        self.assertEqual(self.path.read_bytes(), b"unexpected")
        self.path.write_bytes(original)
        self.assertTrue(store.verify_pin(NEXT))
        self.assertEqual(self.entries(NEXT), [ITEM])
        self.assertFalse(list(self.home.glob(".securepass-rotation-*")))

    def test_failed_replace_cleans_temporary_file(self):
        store.save_password(**ITEM, file_path=self.path, pin=MASTER)
        with patch("os.replace", side_effect=OSError), self.assertRaises(OSError):
            store.update_password(self.path, 0, "new", "name", "new password", MASTER)
        self.assertEqual(self.entries(), [ITEM])
        self.assertFalse(list(self.home.glob(".securepass-*")))

    def test_a_written_file_is_read_back_before_it_replaces_the_old_one(self):
        vault.atomic_write(self.path, b"first")
        sync = os.fsync

        def damage(fd):
            sync(fd)
            if stat.S_ISREG(os.fstat(fd).st_mode):
                os.lseek(fd, 0, os.SEEK_SET)
                os.write(fd, b"S")

        with patch.object(os, "fsync", side_effect=damage), \
                self.assertRaisesRegex(vault.VaultError, "Could not verify the written file"):
            vault.atomic_write(self.path, b"second")
        self.assertEqual(self.path.read_bytes(), b"first")
        self.assertFalse(list(self.home.glob(".securepass-*")))
        vault.atomic_write(self.path, b"second")
        self.assertEqual(self.path.read_bytes(), b"second")


class Web(Profile):
    def setUp(self):
        super().setUp()
        replacement = patch.object(web, "sessions", sessions.SessionStore())
        replacement.start()
        self.addCleanup(replacement.stop)
        self.client = web.app.test_client()

    def call(self, path, body=None, token="", **extra):
        headers = {"Host": HOST, "X-SecurePass": "1", "X-Session": token, **extra}
        return self.client.open("/api/" + path, method="POST" if body is not None else "GET",
                                headers=headers, json=body)

    def setup_vault(self):
        response = self.call("pin/set", {"pin": MASTER}, **{"X-Setup": web.setup_token})
        self.assertEqual(response.status_code, 200)
        return response.json["token"]

    def test_local_request_boundary(self):
        self.assertEqual(self.client.get("/api/pin/status", headers={"Host": HOST}).status_code, 403)
        for bad in ({"Host": "example.invalid"}, {"Origin": "https://example.invalid"},
                    {"Sec-Fetch-Site": "cross-site"}):
            self.assertEqual(self.call("pin/status", **bad).status_code, 403)
        response = self.call("version")
        self.assertEqual(response.status_code, 200)
        self.assertIn("no-store", response.headers["Cache-Control"])
        self.assertIn("frame-ancestors 'none'", response.headers["Content-Security-Policy"])
        self.assertEqual(self.call("pin/verify", ["invalid"]).status_code, 400)
        self.assertEqual(self.call("pin/verify", {"pin": "a" * 65536}).status_code, 413)
        for path, data in [("check-update", None), ("download-update", {}), ("run-updater", {})]:
            self.assertIn(self.call(path, data).status_code, (404, 405))

    def test_setup_once_no_reset(self):
        self.assertEqual(self.call("pin/set", {"pin": MASTER}).status_code, 403)
        self.assertEqual(self.call("pin/set", {"pin": "1234"}, **{"X-Setup": web.setup_token}).status_code, 400)
        self.setup_vault()
        self.assertEqual(self.call("pin/set", {"pin": NEXT}, **{"X-Setup": web.setup_token}).status_code, 409)
        self.assertTrue(store.verify_pin(MASTER))

    def test_unlocked_tab_does_not_unlock_another(self):
        first = self.setup_vault()
        second = self.call("pin/verify", {"pin": MASTER}).json["token"]
        self.assertNotEqual(first, second)
        for path, data in (("save", ITEM), ("generate", {}), ("passwords", None), ("path", None),
                           ("path", {}), ("path/validate", {}), ("path/browse", {}),
                           ("file/browse", {}), ("file/read", {}), ("passwords/update", {})):
            self.assertEqual(self.call(path, data).status_code, 401, path)
        self.assertEqual(self.call("pin/confirm", {"pin": MASTER}, first).status_code, 200)
        self.assertEqual(self.call("passwords", token=second).status_code, 403)
        self.call("pin/lock", {}, second)
        self.assertEqual(self.call("generate", {}, second).status_code, 401)
        self.assertEqual(self.call("passwords", token=first).status_code, 200)

    def test_authenticated_edit_and_passphrase_change(self):
        first = self.setup_vault()
        self.assertEqual(self.call("save", ITEM, first).status_code, 200)
        self.assertEqual(self.entries(), [ITEM])
        self.call("pin/confirm", {"pin": MASTER}, first)
        self.assertEqual(self.call("file/read", {"path": str(self.config)}, first).status_code, 403)
        self.assertEqual(self.call("passwords", token=first).status_code, 200)
        edit = dict(ITEM, index=0, password="changed")
        self.assertEqual(self.call("passwords/update", edit, first).status_code, 403)
        self.call("pin/confirm", {"pin": MASTER, "edit": True}, first)
        self.assertEqual(self.call("passwords/update", edit, first).status_code, 200)
        self.assertEqual(self.call("passwords/update", edit, first).status_code, 403)
        second = self.call("pin/verify", {"pin": MASTER}).json["token"]
        self.assertEqual(self.call("pin/change", dict(current="wrong", pin=NEXT), first).status_code, 403)
        plan = self.call("pin/plan", dict(current=MASTER), first).json["vaults"]
        self.assertEqual(self.call("pin/change", dict(current=MASTER, pin=NEXT, vaults=plan), first).status_code, 200)
        for token in (first, second):
            self.assertEqual(self.call("save", ITEM, token).status_code, 401)
        self.assertFalse(store.verify_pin(MASTER))
        with self.assertRaises(store.VaultError):
            self.entries()
        self.assertEqual(self.entries(NEXT)[0]["password"], "changed")

    def test_old_pin_only_allows_upgrade(self):
        self.old_profile("1234")
        self.old_file("1234")
        r = self.call("pin/verify", dict(pin="1234"))
        self.assertTrue(r.json["upgrade"])
        self.assertNotIn("token", r.json)
        change = dict(current="1234", pin=MASTER)
        self.assertEqual(self.call("pin/change", change).status_code, 403)
        self.assertEqual(self.call("pin/change", dict(change, upgrade=True)).status_code, 400)
        plan = self.call("pin/plan", dict(current="1234", upgrade=True)).json["vaults"]
        self.assertEqual(self.call("pin/change", dict(change, upgrade=True, vaults=plan)).status_code, 200)
        self.assertEqual(self.entries(), [ITEM])

    def test_path_scope(self):
        token = self.setup_vault()
        self.call("pin/confirm", {"pin": MASTER}, token)
        for path in (str(self.home.parent / "outside.vault"), str(self.config), "relative.txt",
                     str(self.path) + "\nNEW=1", str(self.home / "program.py")):
            self.assertEqual(self.call("path", {"path": path}, token).status_code, 400)
        target = self.home / "private" / "other.vault"
        payload = dict(path=str(target), create_dirs=True)
        self.assertEqual(self.call("path", payload, token).status_code, 200)
        self.assertEqual(self.call("save", ITEM, token).status_code, 200)
        self.assertEqual(vault.decode(target.read_bytes(), MASTER), [ITEM])

    def test_do_not_overwrite_another_edit(self):
        token = self.setup_vault()
        self.call("save", ITEM, token)
        self.call("pin/confirm", dict(pin=MASTER, edit=True), token)
        self.call("passwords", token=token)
        store.update_password(self.path, 0, "new", "demo", "different", MASTER)
        edit = dict(ITEM, index=0)
        self.assertEqual(self.call("passwords/update", edit, token).status_code, 409)
        self.assertEqual(self.entries()[0]["password"], "different")

    def test_hide_requires_fresh_confirmation(self):
        token = self.setup_vault()
        self.call("pin/confirm", dict(pin=MASTER), token)
        self.assertEqual(self.call("passwords", token=token).status_code, 200)
        self.call("pin/hide", {}, token)
        self.assertEqual(self.call("passwords", token=token).status_code, 403)

    def test_profile_change_outside_browser_invalidates_session(self):
        token = self.setup_vault()
        store.change_pin(MASTER, NEXT)
        self.assertEqual(self.call("save", ITEM, token).status_code, 401)
        self.assertEqual(self.entries(NEXT), [])

    def test_idle_and_absolute_expiry(self):
        with patch.object(sessions, "monotonic", return_value=100) as now:
            token = self.setup_vault()
            now.return_value += 30
            self.assertEqual(self.call("activity", {}, token).status_code, 401)
            token = self.call("pin/verify", {"pin": MASTER}).json["token"]
            for _ in range(44):
                now.return_value += 20
                self.assertEqual(self.call("activity", {}, token).status_code, 200)
            now.return_value += 20
            self.assertEqual(self.call("activity", {}, token).status_code, 401)

    def test_throttle_is_shared_across_tabs_and_endpoints(self):
        token = self.setup_vault()
        with patch.object(sessions, "monotonic", return_value=10) as now:
            for _ in range(5):
                self.assertEqual(self.call("pin/verify", dict(pin="incorrect")).status_code, 403)
            self.assertEqual(self.call("pin/confirm", dict(pin=MASTER), token).status_code, 429)
            now.return_value += 61
            self.assertEqual(self.call("pin/verify", dict(pin=MASTER)).status_code, 200)


    def test_reconnect_detached_vault_with_previous_phrase(self):
        token = self.setup_vault()
        self.call("pin/confirm", {"pin": MASTER}, token)
        other = self.home / "detached.vault"
        original = vault.encode([ITEM], NEXT)
        other.write_bytes(original)
        args = dict(path=str(other), previous=NEXT)
        self.assertEqual(self.call("path", args, token).status_code, 403)
        self.assertEqual(self.call("path", dict(args, previous="wrong", current=MASTER), token).status_code, 400)
        self.assertEqual(other.read_bytes(), original)
        self.assertEqual(self.call("path", dict(args, current=MASTER), token).status_code, 200)
        self.assertEqual(vault.decode(other.read_bytes(), MASTER), [ITEM])
        self.assertEqual(len(store.change_plan(MASTER)), 2)

    def test_site_edit_preserves_exact_password_and_requires_a_choice(self):
        token = self.setup_vault()
        secret = "  å\r\nb\rc\n漢字  "
        self.assertEqual(self.call("save", dict(ITEM, password=secret), token).status_code, 200)
        self.call("pin/confirm", dict(pin=MASTER), token)
        self.call("passwords", token=token)
        edit = dict(site="updated.invalid", username="demo", index=0)
        for fields, code in [({}, 400), (dict(password="wrong", keep_password=True), 400),
                             (dict(keep_password=True), 200)]:
            self.call("pin/confirm", dict(pin=MASTER, edit=True), token)
            self.assertEqual(self.call("passwords/update", dict(edit, **fields), token).status_code, code)
        self.assertEqual(self.entries(), [dict(ITEM, site=edit["site"], password=secret)])

    def test_session_status_does_not_renew_or_restore_access(self):
        with patch.object(sessions, "monotonic", return_value=100) as now:
            token = self.setup_vault()
            for tick in (101, 115, 129):
                now.return_value = tick
                self.assertEqual(self.call("session", token=token).status_code, 200)
            now.return_value = 130
            self.assertEqual(self.call("session", token=token).status_code, 401)
            self.assertEqual(self.call("activity", {}, token).status_code, 401)
