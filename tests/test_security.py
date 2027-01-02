"""Regression tests using only a temporary, synthetic profile."""
import base64
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import os
from pathlib import Path
import re
import stat
import string
import tempfile
import unicodedata
import unittest
from unittest.mock import patch

from cryptography.fernet import Fernet
from filelock import FileLock

import app
from src import cli, password_utils as store, sessions, vault, vault4, vaults, web_app as web


MASTER = "pelican lantern canyon frost"
NEXT = "cobalt meadow pebble evening"
ITEM = dict(site="example.invalid", username="demo", password='  á<&"₿, test  ')
OTHER = dict(ITEM, site="second.invalid")
HOST = "127.0.0.1:5000"
OLDER = ("This file is save 1 of the vault. The last one this computer opened was save 2. "
         "Anything saved after save 1 is not in this file.")
ASKED = dict(ok=False, older=OLDER, error=OLDER + " Open it with Open File to review it first.")


def vault3(records, secret):
    """A 1.2.2 file, written here without the app's own writer."""
    salt = os.urandom(16)
    key = Fernet.generate_key()
    wrapping = base64.urlsafe_b64encode(hashlib.pbkdf2_hmac("sha256", secret.encode(), salt, 600_000))
    return b"[VAULT3]" + b"$".join((base64.b64encode(salt), Fernet(wrapping).encrypt(key),
                                     Fernet(key).encrypt(json.dumps(records).encode())))


def verifier(secret, count=600_000):
    salt = os.urandom(16)
    digest = hashlib.pbkdf2_hmac("sha256", secret.encode(), salt, count)
    return "$".join(("pbkdf2_sha256", str(count), base64.b64encode(salt).decode(), base64.b64encode(digest).decode()))


class Profile(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.home = Path(directory.name).resolve()
        self.config = self.home / ".env"
        self.path = self.home / "active.vault"
        self.second = self.home / "secondary.vault"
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

    def vault3_profile(self, records=(ITEM,), second=None, secret=MASTER):
        """A 1.2.2 profile: a verifier in the settings and VAULT3 files under one phrase."""
        self.path.write_bytes(vault3(list(records), secret))
        values = dict(APP_PIN_HASH=verifier(secret), PASSWORD_FILE_PATH=str(self.path), VAULT_REQUIRED="1")
        if second is not None:
            self.second.write_bytes(vault3(list(second), secret))
            values.update(PASSWORD_FILE_PATH=str(self.second), OTHER_VAULTS=json.dumps([str(self.path)]))
        store._write_env_file(values)

    def put_back(self, path=None, secret=MASTER):
        """Save once more into a vault, then put the file from before in its place. Returns that older file."""
        path = Path(path or self.path)
        older = path.read_bytes()
        store.save_password("later.invalid", "demo", "sample", str(path), store.open_file(str(path), secret))
        path.write_bytes(older)
        return older

    def entries(self, secret=MASTER, path=None):
        path = path or self.path
        return [json.loads(s) for s in store.read_passwords(path, store.open_file(path, secret))]

    def opened(self, secret=MASTER, path=None):
        return vault4.open_with_passphrase(Path(path or self.path).read_bytes(), secret)

    def assert_current(self, *paths):
        config = self.config.read_bytes()
        self.assertIn(b"VAULT_FORMAT=4\n", config)
        for stale in (b"APP_PIN", b"PENDING_", b"ROTATION=", b"_DIGEST="):
            self.assertNotIn(stale, config)
        for path in paths or (self.path,):
            self.assertTrue(Path(path).read_bytes().startswith(b"[VAULT4]"))
        self.assertFalse(list(self.home.glob(".securepass-*")))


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
        # Only a key that opened the vault writes to it. A passphrase in its place is refused.
        for held in (None, "", MASTER, 1, object()):
            with self.assertRaises(ValueError):
                store.save_password(**ITEM, file_path=self.path, held=held)
            with self.assertRaises(ValueError):
                store.create_and_save_password("demo", "test", file_path=self.path, held=held)
            with self.assertRaises(ValueError):
                store.read_passwords(self.path, held)
        self.assertFalse(self.path.exists())
        self.assertFalse(self.config.exists())

    def test_a_new_profile_has_no_verifier_and_unlocks_by_the_slot(self):
        store.set_pin(MASTER)
        lines = self.config.read_text(encoding="utf-8").splitlines()
        self.assertCountEqual(lines, ["VAULT_FORMAT=4", f"PASSWORD_FILE_PATH={self.path}", "VAULT_REQUIRED=1"])
        self.assert_current()
        self.assertTrue(store.has_pin())
        self.assertEqual(store.profile_id(), ("4", str(self.path)))
        held = store.unlock(MASTER)
        self.assertIsInstance(held, vaults.Held)
        self.assertEqual(held.header, self.opened().header)
        self.assertEqual(self.opened().header.slot.params, vault4.KdfParams())
        self.assertIsNone(store.unlock(NEXT))
        self.assertTrue(store.verify_pin(MASTER))
        self.assertFalse(store.verify_pin(NEXT))
        self.assertFalse(store.requires_upgrade(MASTER))
        self.assertTrue(store.requires_upgrade("1234"))
        with self.assertRaisesRegex(store.VaultError, "Already configured"):
            store.set_pin(NEXT)
        # What cannot be a passphrase is refused before any key is derived.
        with patch.object(vaults, "unlock", side_effect=AssertionError):
            for bad in (None, "", 1, b"bytes", "x" * 4097):
                self.assertIsNone(store.unlock(bad))
                self.assertFalse(store.verify_pin(bad))

    def test_a_profile_from_a_newer_app_is_refused_untouched(self):
        store.set_pin(MASTER)
        for line in ("VAULT_FORMAT=5", "VAULT_FORMAT=4\nPENDING_FORMAT=5"):
            self.config.write_text(f"{line}\nPASSWORD_FILE_PATH={self.path}\nVAULT_REQUIRED=1\n", encoding="utf-8")
            before = self.config.read_bytes(), self.path.read_bytes()
            for use in (store.has_pin, store.profile_id, store.get_password_file_path, lambda: store.unlock(MASTER),
                        lambda: store.verify_pin(MASTER), lambda: store.set_pin(MASTER),
                        lambda: store.change_pin(MASTER, NEXT)):
                with self.assertRaisesRegex(store.VaultError, "newer SecurePass"):
                    use()
            self.assertEqual(before, (self.config.read_bytes(), self.path.read_bytes()))

    def test_setup_adopts_a_vault_found_without_its_settings(self):
        self.path.write_bytes(vaults.fresh([ITEM], MASTER))
        with self.assertRaisesRegex(store.VaultError, "Cannot authenticate"):
            store.set_pin(NEXT)
        self.assertFalse(self.config.exists())
        store.set_pin(MASTER)
        self.assert_current()
        self.assertEqual(self.entries(), [ITEM])
        # An older vault becomes an older profile, which can only be upgraded.
        self.config.unlink()
        self.path.write_bytes(vault3([ITEM, OTHER], MASTER))
        with self.assertRaises(store.VaultError):
            store.set_pin(NEXT)
        self.assertFalse(self.config.exists())
        store.set_pin(MASTER)
        self.assertNotIn(b"VAULT_FORMAT", self.config.read_bytes())
        self.assertTrue(store.verify_pin(MASTER))
        self.assertTrue(store.requires_upgrade(MASTER))
        self.assertIsNone(store.unlock(MASTER))
        store.change_pin(MASTER, NEXT)
        self.assert_current()
        self.assertEqual(self.entries(NEXT), [ITEM, OTHER])

    def test_new_passphrases_follow_the_rule(self):
        # The rule refuses code points this Unicode version has not assigned. A newer Python
        # would accept some of them, so the rule would need a table of Unicode 14 instead.
        self.assertEqual(unicodedata.unidata_version, "14.0.0")
        store.set_pin(MASTER)
        for bad in ("unassigned \u0378 code point here", "newer emoji \U0001FAE8 in the phrase",
                    "lone surrogate \ud800 in the phrase", "tab\tinside the passphrase", "short", "z" * 15):
            self.assertFalse(store.strong_passphrase(bad), ascii(bad))
            with self.assertRaisesRegex(store.VaultError, "Use a unique passphrase"):
                store.change_pin(MASTER, bad)
        self.assertTrue(store.verify_pin(MASTER))
        spanish = "contraseña larga con eñe y más"
        store.change_pin(MASTER, spanish)
        # Composed and decomposed typing of one passphrase open the same vault.
        self.assertIsNotNone(store.unlock(unicodedata.normalize("NFD", spanish)))
        self.assertIsNone(store.unlock(MASTER))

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
        self.assert_current()
        if os.name == "posix":
            for path in (self.config, self.path):
                self.assertEqual(path.stat().st_mode & 0o077, 0)

    def test_an_older_copy_is_handed_out_only_when_the_person_takes_it(self):
        store.set_pin(MASTER)
        older = self.put_back()
        before = self.config.read_bytes(), (self.home / "seen.json").read_bytes()
        for use in (lambda: store.unlock(MASTER), lambda: store.open_file(str(self.path), MASTER),
                    lambda: store.change_plan(MASTER), lambda: store.change_pin(MASTER, NEXT),
                    lambda: store.change_pin(MASTER, NEXT, rotate=True)):
            with self.assertRaises(vaults.NotNewest) as refused:
                use()
            self.assertEqual(refused.exception.why, OLDER)
        # A passphrase asked for inside a session is not the place to decide: the session ends there.
        with self.assertRaisesRegex(vaults.Locked, "Session locked"):
            store.verify_pin(MASTER)
        with self.assertRaisesRegex(vaults.Locked, "Session locked"):
            store.set_password_file_path(str(self.second), pin=MASTER)
        # Who does not have the passphrase is told nothing about the file.
        self.assertIsNone(store.unlock(NEXT, accept_older=OLDER))
        self.assertFalse(store.verify_pin(NEXT))
        self.assertEqual((self.path.read_bytes(), self.config.read_bytes(), (self.home / "seen.json").read_bytes(),
                          self.second.exists()), (older, *before, False))
        with self.assertRaises(vaults.NotNewest):  # a yes is the reason that was given, and nothing else
            store.unlock(MASTER, accept_older=True)
        self.assertIsNotNone(store.unlock(MASTER, accept_older=OLDER))
        self.assertTrue(store.verify_pin(MASTER))
        self.assertEqual(self.entries(), [ITEM] * 0)

    def test_an_upgrade_beside_an_older_copy_names_a_way_that_such_a_profile_has(self):
        store.set_pin(MASTER)
        older = self.put_back()
        # Settings from before the upgrade come back beside the newer-format vault, which is an older copy.
        store._write_env_file({store.PIN_VERIFIER_KEY: store._build_verifier(MASTER),
                               "PASSWORD_FILE_PATH": str(self.path), "VAULT_REQUIRED": "1"})
        self.assertTrue(store.requires_upgrade(MASTER))
        self.assertIsNone(store.unlock(MASTER))  # no session, so Open File is out of reach
        for use in (lambda: store.change_plan(MASTER), lambda: store.change_pin(MASTER, NEXT)):
            with self.assertRaises(store.VaultError) as refused:
                use()
            self.assertEqual(str(refused.exception), f"{self.path}: {OLDER} First keep a copy of this vault file "
                             "and of the settings somewhere else. Then put back the settings and the vault from the "
                             "same backup, the most recent one you have, and try again.")
        self.assertEqual(self.path.read_bytes(), older)

    def test_a_change_of_path_that_fails_leaves_the_record_where_it_was(self):
        store.set_pin(MASTER)
        self.assertIsNotNone(store.unlock(MASTER))
        newer = self.home / "newer.vault"  # a copy of the vault that went on, which this computer has not opened
        newer.write_bytes(vault4.codec.save(self.opened(), [vault4.new_entry(**ITEM)]))
        record = (self.home / "seen.json").read_bytes()
        with patch.object(store, "_write_env_file", side_effect=OSError("no space left")), self.assertRaises(OSError):
            store.set_password_file_path(str(newer), pin=MASTER)
        # The settings still name the first file. Had the record moved, that file would be an older copy now.
        self.assertEqual((self.home / "seen.json").read_bytes(), record)
        self.assertIsNotNone(store.unlock(MASTER))
        store.set_password_file_path(str(newer), pin=MASTER)
        self.assertEqual(self.entries(path=newer), [ITEM])

    def test_taking_in_a_file_under_its_previous_phrase_leaves_the_record_where_it_was(self):
        store.set_pin(MASTER)
        self.assertIsNotNone(store.unlock(MASTER))
        detached = self.home / "detached.vault"
        detached.write_bytes(vaults.fresh([OTHER], NEXT))
        record = (self.home / "seen.json").read_bytes()
        store.set_password_file_path(str(detached), pin=MASTER, previous=NEXT)
        # The file is rewritten under the current passphrase and registered. Opening it is what takes it in.
        self.assertEqual((self.home / "seen.json").read_bytes(), record)
        self.assertEqual(self.entries(path=detached), [OTHER])
        self.assertNotEqual((self.home / "seen.json").read_bytes(), record)

    def test_a_yes_in_open_file_is_for_the_vault_and_not_for_one_file_of_it(self):
        # What the README says of a copy of the vault in use that is looked at through Open File.
        store.set_pin(MASTER)
        held = store.unlock(MASTER)
        backup = self.home / "backup.vault"
        backup.write_bytes(self.path.read_bytes())  # save 1
        saves = []
        for site in ("one.invalid", "two.invalid", "three.invalid"):
            store.save_password(site, "demo", "sample", str(self.path), held)
            saves.append(self.path.read_bytes())  # saves 2, 3 and 4
        with self.assertRaises(vaults.NotNewest) as refused:
            store.open_file(str(backup), MASTER)
        yes = refused.exception.why
        looked = store.open_file(str(backup), MASTER, accept_older=yes)
        self.assertEqual(store.read_passwords(str(backup), looked), [])
        # Once the vault in use is read or saved again, the copy that was looked at is an older copy once more.
        self.assertEqual(len(store.read_passwords(str(self.path), held)), 3)
        with self.assertRaisesRegex(vaults.Locked, "Session locked"):
            store.read_passwords(str(backup), looked)
        with self.assertRaises(vaults.NotNewest):  # and opening it asks again
            store.open_file(str(backup), MASTER)
        # Until then the record stands at the copy: an older copy of the vault in use passes when it is not older.
        self.assertIsNotNone(store.open_file(str(backup), MASTER, accept_older=yes))
        self.path.write_bytes(saves[0])  # save 2 of 4
        self.assertIsNotNone(store.unlock(MASTER))
        self.assertEqual([entry["site"] for entry in self.entries()], ["one.invalid"])

    def test_two_files_of_one_vault_that_each_got_a_new_key(self):
        # What the README says of them: each is an older copy of the other for this computer, and the way
        # from one to the other goes through the place of the vault, not through Change Path.
        store.set_pin(MASTER)
        self.assertIsNotNone(store.unlock(MASTER))
        moved = self.home / "moved.vault"
        moved.write_bytes(self.path.read_bytes())
        store.set_password_file_path(str(moved), pin=MASTER)
        store.save_password(**ITEM, file_path=str(moved), held=store.unlock(MASTER))
        store.change_pin(MASTER, NEXT, rotate=True)
        self.assertEqual(self.entries(NEXT, moved), [ITEM])
        with self.assertRaises(vaults.NotNewest) as refused:
            store.set_password_file_path(str(self.path), pin=NEXT)
        # A yes in Open File does not open that way. The file in use is the older one from then on, and the
        # passphrase that Change Path asks for ends the session.
        self.assertIsNotNone(store.open_file(str(self.path), NEXT, accept_older=refused.exception.why))
        with self.assertRaisesRegex(vaults.Locked, "Session locked"):
            store.set_password_file_path(str(self.path), pin=NEXT)
        self.assertEqual(Path(store.get_password_file_path()), moved)
        with self.assertRaises(vaults.NotNewest) as asked:  # said of the file that went on
            store.unlock(NEXT)
        self.assertIsNotNone(store.unlock(NEXT, accept_older=asked.exception.why))
        # In the place of the vault, the other file is unlocked like any copy that is put there.
        moved.write_bytes(self.path.read_bytes())
        with self.assertRaises(vaults.NotNewest) as asked:
            store.unlock(NEXT)
        self.assertIsNotNone(store.unlock(NEXT, accept_older=asked.exception.why))
        self.assertEqual(self.entries(NEXT, moved), [])

    def test_a_change_whose_settings_cannot_be_written_has_moved_the_record_all_the_same(self):
        # Three registered files: the first, its copy that went on, and a third vault that is the active one.
        store.set_pin(MASTER)
        self.assertIsNotNone(store.unlock(MASTER))
        moved = self.home / "moved.vault"
        moved.write_bytes(self.path.read_bytes())
        store.set_password_file_path(str(moved), pin=MASTER)
        store.save_password(**ITEM, file_path=str(moved), held=store.unlock(MASTER))
        store.set_password_file_path(str(self.second), pin=MASTER)
        self.assertIsNotNone(store.unlock(MASTER))
        write, calls = store._write_env_file, []

        def second_fails(values):
            calls.append(values)
            if len(calls) == 2:  # the first call keeps the journal, the second comes after every vault is written
                raise OSError("no space left")
            write(values)

        with patch.object(store, "_write_env_file", side_effect=second_fails), self.assertRaises(OSError):
            store.change_pin(MASTER, NEXT, rotate=True)
        # The next call finishes the change from its journal. The record had followed the files already.
        self.assertIsNotNone(store.unlock(NEXT))
        self.assert_current(self.second, moved, self.path)
        with self.assertRaises(vaults.NotNewest):
            store.open_file(str(self.path), NEXT)
        self.assertEqual(self.entries(NEXT, moved), [ITEM])

    def test_what_the_record_cannot_tell(self):
        store.set_pin(MASTER)
        self.assertIsNotNone(store.unlock(MASTER))
        record = self.home / "seen.json"
        earlier = record.read_bytes()
        self.put_back()
        with self.assertRaises(vaults.NotNewest):
            store.unlock(MASTER)
        record.write_bytes(earlier)  # whoever can write both the vault and the record can put both back
        self.assertIsNotNone(store.unlock(MASTER))
        self.put_back()
        record.unlink()  # a computer without the record takes the first file it is shown
        self.assertIsNotNone(store.unlock(MASTER))
        self.assertEqual(self.entries(), [])
        # And a file written on another computer from an older copy passes when its number is not lower.
        copy = self.opened()
        store.save_password("here.invalid", "demo", "sample", str(self.path), store.unlock(MASTER))
        self.path.write_bytes(vault4.codec.save(copy, [vault4.new_entry("elsewhere.invalid", "demo", "sample")]))
        self.assertEqual([entry["site"] for entry in self.entries()], ["elsewhere.invalid"])
        # So does a copy that got a new key on another computer, whatever its number: the record counts how
        # often the key was replaced, and does not know where that happened.
        older = self.opened()
        for site in ("one.invalid", "two.invalid"):
            store.save_password(site, "demo", "sample", str(self.path), store.unlock(MASTER))
        here = self.path.read_bytes()  # save 4 under the first key, the newest file there is
        self.path.write_bytes(vault4.codec.rotate(older, MASTER))  # the second key, save 1, made from save 2
        self.assertEqual([entry["site"] for entry in self.entries()], ["elsewhere.invalid"])
        self.path.write_bytes(here)  # and from then on the complete file is the one from before that key
        with self.assertRaises(vaults.NotNewest) as refused:
            store.unlock(MASTER)
        self.assertIn("comes from before the key of the vault was last replaced", refused.exception.why)

    def test_the_console_asks_before_it_opens_an_older_copy(self):
        store.set_pin(MASTER)
        older = self.put_back()
        # One answer and no more: a console that went on to its menu would ask again, and the test stops there.
        with patch.object(cli, "getpass", return_value=MASTER), patch("builtins.input", side_effect=["y"]) as asked, \
                patch("builtins.print") as printed:
            self.assertEqual(cli.main(), 1)
        self.assertEqual([str(call.args[0]) for call in printed.call_args_list][-2:], [OLDER, "Not opened."])
        self.assertEqual(asked.call_args.args, ('Type "use this copy" to open it anyway, or press Enter to leave it: ',))
        with patch.object(cli, "getpass", return_value=MASTER), \
                patch("builtins.input", side_effect=[" Use This Copy ", "4"]), patch("builtins.print"):
            self.assertEqual(cli.main(), 0)
        self.assertEqual(self.path.read_bytes(), older)
        self.assertIsNotNone(store.unlock(MASTER))  # it is the newest now

    def test_the_console_asks_again_when_the_file_has_another_reason_by_then(self):
        store.set_pin(MASTER)
        held = store.unlock(MASTER)
        saves = [self.path.read_bytes()]
        for site in ("one.invalid", "two.invalid"):
            store.save_password(site, "demo", "sample", str(self.path), held)
            saves.append(self.path.read_bytes())
        self.path.write_bytes(saves[1])  # save 2 is put back, and this computer has opened save 3
        asked = []

        def answer(question):
            asked.append(question)
            if len(asked) == 1:
                self.path.write_bytes(saves[0])  # while the question stands, save 1 takes its place
            return "use this copy" if len(asked) < 3 else "4"

        with patch.object(cli, "getpass", return_value=MASTER), patch("builtins.input", side_effect=answer), \
                patch("builtins.print") as printed:
            self.assertEqual(cli.main(), 0)
        def behind(save):
            return (f"This file is save {save} of the vault. The last one this computer opened was save 3. "
                    f"Anything saved after save {save} is not in this file.")

        said = [str(call.args[0]) for call in printed.call_args_list]
        self.assertEqual([line for line in said if line.startswith("This file is save")], [behind(2), behind(1)])
        self.assertEqual((len(asked), self.path.read_bytes(), self.entries()), (3, saves[0], []))

    def test_cli_expired_prompt(self):
        store.set_pin(MASTER)
        with patch.object(cli, "getpass", return_value=MASTER), patch("builtins.input", return_value="1"), \
                patch.object(cli, "monotonic", side_effect=[0, 31]), patch("builtins.print"):
            self.assertEqual(cli.main(), 1)
        self.assertEqual(self.entries(), [])

    def test_cli_upgrades_an_older_profile_then_follows_a_new_path(self):
        self.vault3_profile()
        other = self.home / "console.vault"
        # Wrong phrase first, then the upgrade (old phrase, new phrase twice), then the phrase for the path change.
        phrases = ["incorrect phrase of the day", MASTER, NEXT, NEXT, NEXT]
        answers = ["y", "3", str(other), "1", "example.invalid", "demo", "24", "y", "2", "4"]
        with patch.object(cli, "getpass", side_effect=phrases), patch("builtins.input", side_effect=answers), \
                patch("builtins.print") as printed:
            self.assertEqual(cli.main(), 0)
        self.assert_current(self.path, other)
        self.assertEqual(self.entries(NEXT), [ITEM])
        self.assertEqual([e["site"] for e in self.entries(NEXT, other)], ["example.invalid"])
        self.assertEqual(Path(store.get_password_file_path()), other)
        shown = " ".join(str(part) for call in printed.call_args_list for part in call.args)
        for secret in (MASTER, NEXT):
            self.assertNotIn(secret, shown)
        # Declining the upgrade changes nothing.
        self.config.unlink()
        self.vault3_profile()
        before = self.config.read_bytes(), self.path.read_bytes()
        with patch.object(cli, "getpass", return_value=MASTER), patch("builtins.input", return_value="n"), \
                patch("builtins.print"):
            self.assertEqual(cli.main(), 0)
        self.assertEqual(before, (self.config.read_bytes(), self.path.read_bytes()))

    def test_cli_save_stops_when_the_vault_changed_under_it(self):
        store.set_pin(MASTER)

        def answer(question):
            if question.startswith("Save"):
                store.change_pin(MASTER, NEXT)  # another process changes the passphrase before the save
                return "y"
            return {"Choos": "1", "Site:": "example.invalid", "Usern": "demo", "Lengt": ""}[question[:5]]

        with patch.object(cli, "getpass", return_value=MASTER), patch("builtins.input", side_effect=answer), \
                patch("builtins.print") as printed:
            self.assertEqual(cli.main(), 1)
        self.assertIn("Session locked", str(printed.call_args_list[-1]))
        self.assertEqual(self.entries(NEXT), [])

    def test_a_wrong_passphrase_and_a_damaged_file_do_not_modify(self):
        store.set_pin(MASTER)
        held = store.unlock(MASTER)
        store.save_password(**ITEM, file_path=self.path, held=held)
        original = self.path.read_bytes()
        self.assertIsNone(store.open_file(self.path, NEXT))
        for data in (original[:-6], b"", b"unknown", json.dumps(ITEM).encode(), vault3([ITEM], MASTER),
                     vaults.fresh([ITEM], MASTER)):
            self.path.write_bytes(data)
            with self.assertRaises(ValueError):
                store.save_password(**ITEM, file_path=self.path, held=held)
            with self.assertRaises(ValueError):
                store.update_password(self.path, 0, **ITEM, held=held)
            with self.assertRaises(ValueError):
                store.read_passwords(self.path, held)
            self.assertEqual(data, self.path.read_bytes())
        for data in (original[:-6], b"", b"unknown", vault3([ITEM], MASTER)):
            self.path.write_bytes(data)
            with self.assertRaises(ValueError):  # the passphrase is not what is wrong, so this is not a refusal
                store.unlock(MASTER)

    def test_parallel_writes_preserve_records(self):
        store.set_pin(MASTER)
        held = store.unlock(MASTER)

        def save(i):
            store.save_password(str(i), "test", "sample", self.path, held)
        with ThreadPoolExecutor(3) as executor:
            list(executor.map(save, range(3)))
        self.assertCountEqual([e["site"] for e in self.entries()], ["0", "1", "2"])
        self.assertEqual(self.opened().header.revision, 4)

    def test_entries_keep_their_identity_when_edited(self):
        store.set_pin(MASTER)
        held = store.unlock(MASTER)
        store.save_password(**ITEM, file_path=self.path, held=held)
        store.save_password(**OTHER, file_path=self.path, held=held)
        first, second = self.opened().entries
        with patch.object(store.time, "time", return_value=first["updated"] + 90):
            store.update_password(self.path, 0, "changed.invalid", "demo", None, held)
        edited, untouched = self.opened().entries
        self.assertEqual(edited, dict(first, site="changed.invalid", updated=first["updated"] + 90))
        self.assertEqual(untouched, second)
        self.assertEqual(self.entries(), [dict(ITEM, site="changed.invalid"), OTHER])
        before = self.path.read_bytes()
        for index, message in ((2, "Entry not found"), (-1, "Entry not found"), ("0", "Entry index required"),
                               (True, "Entry index required"), (None, "Entry index required")):
            with self.assertRaisesRegex(store.VaultError, message):
                store.update_password(self.path, index, **ITEM, held=held)
        for fields in (dict(ITEM, site=""), dict(ITEM, password=""), dict(ITEM, username=None)):
            with self.assertRaisesRegex(store.VaultError, "Invalid entry"):
                store.save_password(**fields, file_path=self.path, held=held)
        with self.assertRaisesRegex(store.VaultError, "Invalid entry"):
            store.update_password(self.path, 0, "", "demo", None, held)
        self.assertEqual(before, self.path.read_bytes())

    def test_open_file_gives_a_key_for_any_vault_the_passphrase_opens(self):
        store.set_pin(MASTER)
        other = self.home / "detached.vault"
        other.write_bytes(vaults.fresh([ITEM], NEXT))
        self.assertIsNone(store.open_file(other, MASTER))
        held = store.open_file(other, NEXT)
        store.update_password(other, 0, "changed.invalid", "demo", None, held)
        self.assertEqual(self.entries(NEXT, other), [dict(ITEM, site="changed.invalid")])
        with self.assertRaises(vaults.Locked):  # a key opens its own vault only
            store.read_passwords(self.path, held)
        with self.assertRaisesRegex(store.VaultError, "Vault file missing"):
            store.open_file(self.home / "absent.vault", NEXT)

    def test_old_fernet_and_mixed_cli_migration(self):
        self.old_profile("1234")
        self.old_file("1234", header=False)
        self.assertIsNone(store.unlock("1234"))
        self.assertEqual(store.change_plan("1234")[0]["count"], 1)
        with self.path.open("ab") as f:
            f.write(json.dumps(ITEM).encode() + b"\n")
        store.change_pin("1234", MASTER)
        self.assertTrue(store.verify_pin(MASTER))
        self.assertFalse(store.verify_pin("1234"))
        self.assertEqual(self.entries(), [ITEM, ITEM])
        self.assertNotIn(b"example.invalid", self.path.read_bytes())
        self.assert_current()

    def test_existing_hashed_profile_and_restore(self):
        self.old_file(MASTER)
        store._write_env_file(dict(APP_PIN_HASH=verifier(MASTER, 200_000), PASSWORD_FILE_PATH=str(self.path)))
        self.assertTrue(store.requires_upgrade(MASTER))
        store.change_pin(MASTER, NEXT)
        self.assertFalse(store.requires_upgrade(NEXT))
        self.assert_current()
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
        self.assert_current()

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

    def test_a_vault3_profile_upgrades_with_its_entries_in_order(self):
        for records in ([ITEM, OTHER, ITEM], []):
            self.vault3_profile(records)
            self.assertTrue(store.has_pin())
            self.assertTrue(store.verify_pin(MASTER))
            self.assertTrue(store.requires_upgrade(MASTER))
            self.assertIsNone(store.unlock(MASTER))
            plan = store.change_plan(MASTER)
            self.assertEqual([(row["path"], row["count"]) for row in plan], [(str(self.path), len(records))])
            with self.assertRaisesRegex(store.VaultError, "Incorrect current passphrase"):
                store.change_pin(NEXT, MASTER, expected=plan)
            store.change_pin(MASTER, MASTER, expected=plan)  # the passphrase may stay: the format is what changes
            self.assert_current()
            self.assertFalse(store.requires_upgrade(MASTER))
            self.assertEqual(self.entries(), records)
            self.assertEqual(len({entry["id"] for entry in self.opened().entries}), len(records))
            self.config.unlink()

    def test_text_that_the_new_format_cannot_hold_blocks_the_upgrade(self):
        self.vault3_profile([ITEM, dict(ITEM, password="\ud800")])
        before = self.config.read_bytes(), self.path.read_bytes()
        with self.assertRaisesRegex(store.VaultError, "Invalid entry") as refusal:
            store.change_pin(MASTER, NEXT)
        self.assertNotIn(ITEM["password"], str(refusal.exception))
        self.assertEqual(before, (self.config.read_bytes(), self.path.read_bytes()))
        self.assertTrue(store.verify_pin(MASTER))

    def test_two_vault3_files_upgrade_together_each_with_its_own_key(self):
        self.vault3_profile([ITEM], second=[OTHER, ITEM])
        plan = store.change_plan(MASTER)
        self.assertEqual([(row["path"], row["count"]) for row in plan], [(str(self.second), 2), (str(self.path), 1)])
        store.change_pin(MASTER, NEXT, expected=plan)
        self.assert_current(self.path, self.second)
        self.assertEqual((self.entries(NEXT), self.entries(NEXT, self.second)), ([ITEM], [OTHER, ITEM]))
        first, second = self.opened(NEXT), self.opened(NEXT, self.second)
        self.assertNotEqual(first.master_key, second.master_key)
        self.assertNotEqual(first.header.vault_id, second.header.vault_id)
        self.assertEqual(Path(store.get_password_file_path()), self.second)
        self.assertEqual(len(store.change_plan(NEXT)), 2)

    def test_records_without_authentication_are_never_upgraded_among_other_vaults(self):
        self.vault3_profile([ITEM], second=[OTHER])
        self.path.write_bytes(json.dumps(ITEM).encode() + b"\n")
        before = self.config.read_bytes(), self.path.read_bytes(), self.second.read_bytes()
        for use in (lambda: store.change_plan(MASTER), lambda: store.change_pin(MASTER, NEXT)):
            with self.assertRaisesRegex(store.VaultError, "Legacy"):
                use()
        self.assertEqual(before, (self.config.read_bytes(), self.path.read_bytes(), self.second.read_bytes()))
        self.assertFalse(list(self.home.glob(".securepass-*")))

    def test_a_profile_from_1_2_1_on_never_upgrades_records_without_authentication(self):
        # 1.2.2 read the file of such a profile strictly, and so does its upgrade: someone who can write
        # the file, and does not know the passphrase, must not get their records adopted.
        self.vault3_profile([ITEM])
        self.path.write_bytes(json.dumps(OTHER).encode() + b"\n")
        before = self.config.read_bytes(), self.path.read_bytes()
        for use in (lambda: store.change_plan(MASTER), lambda: store.change_pin(MASTER, NEXT)):
            with self.assertRaisesRegex(store.VaultError, "Legacy"):
                use()
        self.assertEqual(before, (self.config.read_bytes(), self.path.read_bytes()))
        self.assertFalse(list(self.home.glob(".securepass-*")))

    def test_a_profile_from_before_1_2_1_upgrades_records_without_authentication(self):
        # A plain PIN, or a verifier of that time, is what 1.2.2 itself upgraded from.
        for settings in (dict(APP_PIN="1234"), dict(APP_PIN_HASH=verifier("1234", 200_000))):
            store._write_env_file(dict(settings, PASSWORD_FILE_PATH=str(self.path)))
            self.path.write_bytes(json.dumps(ITEM).encode() + b"\n")
            self.assertEqual(store.change_plan("1234")[0]["count"], 1)
            store.change_pin("1234", MASTER)
            self.assert_current()
            self.assertEqual(self.entries(), [ITEM])
            self.config.unlink()

    def test_settings_edited_by_hand_keep_their_first_key(self):
        # A refusal may ask for an edit of this file, and an editor may put a byte-order mark in front.
        self.vault3_profile([ITEM])
        lines = self.config.read_bytes().splitlines(keepends=True)
        marked = sorted(lines, key=lambda line: not line.startswith(b"APP_PIN_HASH="))
        self.config.write_bytes(b"\xef\xbb\xbf" + b"".join(marked))
        self.assertTrue(store.has_pin())
        store.change_pin(MASTER, NEXT)
        self.assert_current()
        self.assertEqual(self.entries(NEXT), [ITEM])
        # Saved in an encoding the app does not read, the file is refused as a whole.
        self.config.write_bytes(b"".join(lines).decode().encode("utf-16"))
        with self.assertRaisesRegex(store.VaultError, "Invalid configuration"):
            store.has_pin()

    def test_a_current_profile_never_converts_a_file_of_another_format(self):
        store.set_pin(MASTER)
        store.save_password(**ITEM, file_path=self.path, held=store.unlock(MASTER))
        config = self.config.read_bytes()
        # Plain records and older vaults, whatever is given as the current passphrase: only an older
        # profile is upgraded, because only there has a verifier accepted the passphrase first.
        for data in (json.dumps(ITEM).encode() + b"\n", vault3([ITEM], MASTER), vault3([ITEM], NEXT)):
            self.path.write_bytes(data)
            for current in (MASTER, NEXT):
                for use in (lambda: store.change_plan(current), lambda: store.change_pin(current, NEXT),
                            lambda: store.change_pin(current, MASTER, rotate=True)):
                    with self.assertRaisesRegex(store.VaultError, "Older vault format"):
                        use()
            self.assertEqual((data, config), (self.path.read_bytes(), self.config.read_bytes()))
        self.assertFalse(list(self.home.glob(".securepass-*")))

    def test_an_older_profile_whose_file_is_already_converted_becomes_current(self):
        # A vault of the current format beside settings that still hold a verifier, as after a
        # restore of files that do not match. Both the verifier and the slot check the passphrase.
        self.path.write_bytes(vaults.fresh([ITEM], MASTER))
        before = self.opened()
        store._write_env_file(dict(APP_PIN_HASH=verifier(MASTER), PASSWORD_FILE_PATH=str(self.path),
                                   VAULT_REQUIRED="1"))
        self.assertTrue(store.requires_upgrade(MASTER))
        self.assertIsNone(store.unlock(MASTER))
        self.assertEqual(store.change_plan(MASTER)[0]["count"], 1)
        store.change_pin(MASTER, MASTER)
        self.assert_current()
        after = self.opened()
        self.assertEqual((after.entries, after.master_key, after.header.vault_id),
                         (before.entries, before.master_key, before.header.vault_id))
        # When the verifier and the vault disagree about the passphrase, nothing is written.
        self.path.write_bytes(vaults.fresh([ITEM], NEXT))
        store._write_env_file(dict(APP_PIN_HASH=verifier(MASTER), PASSWORD_FILE_PATH=str(self.path),
                                   VAULT_REQUIRED="1"))
        unchanged = self.config.read_bytes(), self.path.read_bytes()
        for current in (MASTER, NEXT):
            with self.assertRaisesRegex(store.VaultError, "Incorrect current passphrase"):
                store.change_pin(current, MASTER)
        self.assertEqual(unchanged, (self.config.read_bytes(), self.path.read_bytes()))

    def test_a_registered_vault_that_is_gone_stops_the_upgrade_and_is_named(self):
        self.vault3_profile([ITEM], second=[OTHER])
        self.path.unlink()
        before = self.config.read_bytes(), self.second.read_bytes()
        self.assertTrue(store.verify_pin(MASTER))
        self.assertIsNone(store.unlock(MASTER))
        named = "Registered vault missing: " + re.escape(str(self.path)) + ".*OTHER_VAULTS"
        for use in (lambda: store.change_plan(MASTER), lambda: store.change_pin(MASTER, NEXT)):
            with self.assertRaisesRegex(store.VaultError, named):
                use()
        self.assertEqual(before, (self.config.read_bytes(), self.second.read_bytes()))
        self.assertFalse(list(self.home.glob(".securepass-*")))
        # The way out that the message gives: take the path out of the settings, then upgrade the rest.
        store._write_env_file(dict(store._read_env_file(), OTHER_VAULTS="[]"))
        store.change_pin(MASTER, NEXT)
        self.assert_current(self.second)
        self.assertEqual(self.entries(NEXT, self.second), [OTHER])

    def test_entry_operations_respect_the_state_of_the_profile(self):
        second = self.two_vaults()
        key = store.open_file(self.path, MASTER)
        uses = (lambda: store.read_passwords(self.path, key),
                lambda: store.save_password(**OTHER, file_path=self.path, held=key),
                lambda: store.update_password(self.path, 0, **OTHER, held=key),
                lambda: store.open_file(self.path, MASTER))
        # A profile written by a newer app is refused by these too, and nothing is written.
        config, vault_bytes = self.config.read_bytes(), self.path.read_bytes()
        self.config.write_bytes(config.replace(b"VAULT_FORMAT=4", b"VAULT_FORMAT=5"))
        for use in uses:
            with self.assertRaisesRegex(store.VaultError, "newer SecurePass"):
                use()
        self.assertEqual(vault_bytes, self.path.read_bytes())
        self.config.write_bytes(config)
        # A change that stopped half way is finished before anything else touches a vault.
        write = vault.atomic_write

        def fail(path, data):
            if Path(path) == self.path:
                raise OSError("simulated failure on the second replacement")
            write(path, data)

        with patch.object(vault, "atomic_write", side_effect=fail), self.assertRaises(OSError):
            store.change_pin(MASTER, NEXT)
        self.assertIn(b"ROTATION=", self.config.read_bytes())
        for use in uses[:3]:
            with self.assertRaises(vaults.Locked):  # the key was held for the file as it was before
                use()
        self.assertIsNone(store.open_file(self.path, MASTER))
        self.assert_current(self.path, second)
        self.assertEqual((self.entries(NEXT), self.entries(NEXT, second)), ([ITEM], [OTHER]))

    def test_an_upgrade_recovers_before_and_after_the_vault_replacement(self):
        self.vault3_profile()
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
            self.assertIn(b"PENDING_FORMAT=4", self.config.read_bytes())
            self.assertIn(b"APP_PIN_HASH=", self.config.read_bytes())
            self.assertTrue(store.verify_pin(expected))
            self.assertEqual(store.change_plan(expected)[0]["count"], 1)
            for stale in (b"PENDING_", b"_DIGEST="):
                self.assertNotIn(stale, self.config.read_bytes())
            self.assertEqual(store.requires_upgrade(expected), expected == MASTER)
        self.assert_current()
        self.assertEqual(self.entries(NEXT), [ITEM])

    def test_an_interrupted_upgrade_refuses_a_file_it_does_not_know(self):
        self.vault3_profile()
        original = self.path.read_bytes()
        write = vault.atomic_write

        def fail(path, data):
            if Path(path) == self.path:
                raise OSError("interrupted")
            write(path, data)

        with patch.object(vault, "atomic_write", side_effect=fail), self.assertRaises(OSError):
            store.change_pin(MASTER, NEXT)
        self.path.write_bytes(b"unexpected")
        config = self.config.read_bytes()
        with self.assertRaisesRegex(store.VaultError, "Interrupted upgrade"):
            store.verify_pin(MASTER)
        self.assertEqual((self.path.read_bytes(), self.config.read_bytes()), (b"unexpected", config))
        self.path.write_bytes(original)
        self.assertTrue(store.verify_pin(MASTER))
        self.assertNotIn(b"PENDING_", self.config.read_bytes())
        self.assertTrue(store.requires_upgrade(MASTER))

    def test_an_interrupted_upgrade_of_two_vaults_finishes_on_the_next_start(self):
        self.vault3_profile([ITEM], second=[OTHER])
        original = self.path.read_bytes()
        write = vault.atomic_write

        def fail(path, data):
            if Path(path) == self.path:
                raise OSError("simulated failure on the second replacement")
            write(path, data)

        with patch.object(vault, "atomic_write", side_effect=fail), self.assertRaises(OSError):
            store.change_pin(MASTER, NEXT)
        config = self.config.read_bytes()
        for expected in (b"ROTATION=", b"PENDING_FORMAT=4", b"APP_PIN_HASH="):
            self.assertIn(expected, config)
        self.assertNotIn(b"VAULT_FORMAT", config)
        stages = list(self.home.glob(".securepass-rotation-*"))
        self.assertEqual(len(stages), 2)
        for stage in stages:
            self.assertTrue(stage.read_bytes().startswith(b"[VAULT4]"))
        self.assertEqual((self.path.read_bytes(), self.opened(NEXT, self.second).entries[0]["site"]),
                         (original, "second.invalid"))
        # A file that is neither the old one nor the staged one stops the recovery, and is left alone.
        self.path.write_bytes(b"unexpected")
        with self.assertRaises(vault.VaultError):
            store.verify_pin(NEXT)
        self.assertEqual(self.path.read_bytes(), b"unexpected")
        self.path.write_bytes(original)
        self.assertTrue(store.verify_pin(NEXT))
        self.assert_current(self.path, self.second)
        self.assertEqual((self.entries(NEXT), self.entries(NEXT, self.second)), ([ITEM], [OTHER]))

    def test_a_change_left_unfinished_by_1_2_2_is_finished_and_then_upgraded(self):
        # One vault: 1.2.2 wrote the journal and replaced the vault, then stopped before the settings.
        self.vault3_profile(secret=NEXT)
        digest = hashlib.sha256(self.path.read_bytes()).hexdigest()
        store._write_env_file(dict(APP_PIN_HASH=verifier(MASTER), PASSWORD_FILE_PATH=str(self.path),
                                   VAULT_REQUIRED="1", PENDING_HASH=verifier(NEXT),
                                   OLD_DIGEST="0" * 64, NEW_DIGEST=digest))
        self.assertTrue(store.verify_pin(NEXT))
        self.assertFalse(store.verify_pin(MASTER))
        self.assertNotIn(b"PENDING_", self.config.read_bytes())
        self.assertTrue(store.requires_upgrade(NEXT))
        store.change_pin(NEXT, MASTER)
        self.assert_current()
        self.assertEqual(self.entries(), [ITEM])
        # Two vaults: 1.2.2 published its manifest with VAULT3 stages and replaced neither file.
        self.config.unlink()
        self.vault3_profile([ITEM], second=[OTHER])
        staged = [(str(self.second), vault3([OTHER], NEXT)), (str(self.path), vault3([ITEM], NEXT))]
        records = []
        for path, data in staged:
            checksum = hashlib.sha256(data).hexdigest()
            (self.home / (".securepass-rotation-" + checksum)).write_bytes(data)
            records.append([path, hashlib.sha256(Path(path).read_bytes()).hexdigest(), checksum])
        values = store._read_env_file()
        store._write_env_file(dict(values, PENDING_HASH=verifier(NEXT), ROTATION=json.dumps(records)))
        self.assertTrue(store.verify_pin(NEXT))
        self.assertEqual([self.path.read_bytes(), self.second.read_bytes()], [staged[1][1], staged[0][1]])
        self.assertFalse(list(self.home.glob(".securepass-rotation-*")))
        store.change_pin(NEXT, MASTER)
        self.assert_current(self.path, self.second)
        self.assertEqual((self.entries(), self.entries(MASTER, self.second)), ([ITEM], [OTHER]))

    def two_vaults(self):
        store.set_pin(MASTER)
        store.save_password(**ITEM, file_path=self.path, held=store.unlock(MASTER))
        store.set_password_file_path(str(self.second), pin=MASTER)
        store.save_password(**OTHER, file_path=self.second, held=store.unlock(MASTER))
        return self.second

    def test_change_all_working_vaults_and_leave_backups_alone(self):
        second = self.two_vaults()
        backup = self.home / "backup.vault"
        backup.write_bytes(self.path.read_bytes())
        keys = {path: self.opened(MASTER, path).master_key for path in (second, self.path)}
        plan = store.change_plan(MASTER)
        self.assertEqual([(row["path"], row["count"]) for row in plan],
                         [(str(second), 1), (str(self.path), 1)])
        config = self.config.read_bytes()
        store.change_pin(MASTER, NEXT, expected=plan)
        self.assertEqual(config, self.config.read_bytes())  # nothing in the settings depends on the passphrase
        # The backup is left alone: it still opens with the old passphrase. It is an older copy from now
        # on, and the app says so to who opens it here: the change itself moved the record.
        self.assertEqual([{name: entry[name] for name in ITEM} for entry in self.opened(MASTER, backup).entries], [ITEM])
        with self.assertRaises(vaults.NotNewest) as refused:
            store.open_file(str(backup), MASTER)
        self.assertEqual(refused.exception.why, "This file is save 2 of the vault. The last one this computer opened "
                         "was save 3. Anything saved after save 2 is not in this file.")
        for path in (second, self.path):
            self.assertIsNone(store.open_file(path, MASTER))
            after = self.opened(NEXT, path)
            self.assertEqual((after.master_key, after.header.epoch, after.header.revision), (keys[path], 1, 3))
        self.assertEqual((self.entries(NEXT), self.entries(NEXT, second)), ([ITEM], [OTHER]))
        self.assert_current(self.path, second)
        # With rotate every vault gets a new key, so a copy kept under the old one opens nothing written later.
        store.change_pin(NEXT, MASTER, rotate=True)
        for path in (second, self.path):
            after = self.opened(MASTER, path)
            self.assertNotEqual(after.master_key, keys[path])
            self.assertEqual((after.header.epoch, after.header.revision), (2, 1))
        self.assertEqual((self.entries(), self.entries(MASTER, second)), ([ITEM], [OTHER]))
        self.assert_current(self.path, second)

    def test_a_vault4_passphrase_change_is_one_replacement(self):
        store.set_pin(MASTER)
        store.save_password(**ITEM, file_path=self.path, held=store.unlock(MASTER))
        config, original = self.config.read_bytes(), self.path.read_bytes()
        with patch.object(vault, "atomic_write", side_effect=OSError("interrupted")) as write, \
                self.assertRaises(OSError):
            store.change_pin(MASTER, NEXT)
        self.assertEqual([call.args[0] for call in write.call_args_list], [str(self.path)])
        self.assertEqual((config, original), (self.config.read_bytes(), self.path.read_bytes()))
        self.assertTrue(store.verify_pin(MASTER))
        store.change_pin(MASTER, NEXT, rotate=True)
        self.assertEqual(config, self.config.read_bytes())
        # The change itself moved the record, before anything opened the new file: the file from before
        # it is an older copy from now on.
        kept = self.home / "kept.vault"
        kept.write_bytes(original)
        with self.assertRaises(vaults.NotNewest):
            store.open_file(str(kept), MASTER)
        self.assertEqual(self.entries(NEXT), [ITEM])

    def test_missing_or_changed_secondary_aborts_before_first_write(self):
        second = self.two_vaults()
        plan = store.change_plan(MASTER)
        original = (second.read_bytes(), self.config.read_bytes())
        good = self.path.read_bytes()
        changed = vaults.fresh([dict(ITEM, site="changed")], MASTER)
        for invalid in (None, b"broken", changed, vaults.fresh([ITEM], NEXT), vault3([ITEM], MASTER)):
            if invalid is None:
                self.path.unlink()
                with self.assertRaises(vault.VaultError):
                    store.set_password_file_path(str(self.path), pin=MASTER)
            else:
                self.path.write_bytes(invalid)
            with self.assertRaises(vault.VaultError):
                store.change_pin(MASTER, NEXT, expected=plan)
            if invalid != changed:  # refused for what the file is, not only because it differs from the review
                with self.assertRaises(vault.VaultError):
                    store.change_pin(MASTER, NEXT)
                with self.assertRaises(vault.VaultError):
                    store.change_plan(MASTER)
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
        self.assertEqual(self.entries(NEXT, second)[0]["site"], "second.invalid")
        self.assert_current(self.path, second)

    def test_interrupted_rotation_refuses_unexpected_contents(self):
        second = self.two_vaults()
        original = self.path.read_bytes()
        record = (self.home / "seen.json").read_bytes()
        write = vault.atomic_write

        def fail(path, data):
            if Path(path) == self.path:
                raise OSError("simulated failure on second replacement")
            write(path, data)

        with patch.object(vault, "atomic_write", side_effect=fail), self.assertRaises(OSError):
            store.change_pin(MASTER, NEXT, rotate=True)
        # One vault is in place and the other is not. The record waits for both: it never runs ahead of a file.
        self.assertEqual((self.home / "seen.json").read_bytes(), record)
        self.assertIn(b"ROTATION=", self.config.read_bytes())
        self.assertNotIn(b"PENDING_", self.config.read_bytes())
        for path in self.home.glob(".securepass-rotation-*"):
            self.assertTrue(path.read_bytes().startswith(b"[VAULT4]"))
        self.assertEqual(self.opened(NEXT, second).entries[0]["site"], "second.invalid")
        self.path.write_bytes(b"unexpected")
        with self.assertRaises(vault.VaultError):
            store.verify_pin(NEXT)
        self.assertEqual(self.path.read_bytes(), b"unexpected")
        self.path.write_bytes(original)
        self.assertTrue(store.verify_pin(NEXT))
        self.assertEqual(self.entries(NEXT), [ITEM])
        self.assertEqual({self.opened(NEXT, path).header.epoch for path in (self.path, second)}, {2})
        self.assert_current(self.path, second)

    def test_a_manifest_needs_its_reason(self):
        self.vault3_profile([ITEM], second=[OTHER])
        values = store._read_env_file()
        before = self.path.read_bytes(), self.second.read_bytes()
        store._write_env_file(dict(values, ROTATION=json.dumps([[str(self.second), "0" * 64, "1" * 64],
                                                                [str(self.path), "0" * 64, "1" * 64]])))
        with self.assertRaisesRegex(store.VaultError, "Incomplete rotation"):
            store.has_pin()
        self.assertEqual(before, (self.path.read_bytes(), self.second.read_bytes()))

    def test_an_earlier_build_cannot_misread_a_new_vault(self):
        # 1.2.2 has no code for this format. Its reader, which is still here, must refuse the file whole.
        data = vaults.fresh([ITEM], MASTER)
        for migrate in (False, True):
            with self.assertRaises(vault.VaultError):
                vault.decode(data, MASTER, migrate=migrate)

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

    def test_failed_replace_cleans_temporary_file(self):
        store.set_pin(MASTER)
        held = store.unlock(MASTER)
        store.save_password(**ITEM, file_path=self.path, held=held)
        with patch("os.replace", side_effect=OSError), self.assertRaises(OSError):
            store.update_password(self.path, 0, "new", "name", "new password", held)
        self.assertEqual(self.entries(), [ITEM])
        self.assertEqual(held.header, self.opened().header)
        self.assertFalse(list(self.home.glob(".securepass-*")))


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
        self.assertFalse(web.app.debug)  # the debugger would show local variables, keys and passphrases included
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

    def test_setup_with_an_older_vault_only_offers_the_upgrade(self):
        self.path.write_bytes(vault3([ITEM], MASTER))
        response = self.call("pin/set", {"pin": MASTER}, **{"X-Setup": web.setup_token})
        self.assertEqual((response.status_code, response.json), (403, dict(ok=False, upgrade=True)))
        self.assertTrue(self.call("pin/verify", dict(pin=MASTER)).json["upgrade"])
        change = dict(current=MASTER, pin=NEXT, upgrade=True)
        plan = self.call("pin/plan", change).json["vaults"]
        self.assertEqual(self.call("pin/change", dict(change, vaults=plan)).status_code, 200)
        token = self.call("pin/verify", dict(pin=NEXT)).json["token"]
        self.call("pin/confirm", dict(pin=NEXT), token)
        self.assertEqual([json.loads(e) for e in self.call("passwords", token=token).json["entries"]], [ITEM])
        self.assert_current()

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
        change = dict(current=MASTER, pin=NEXT, vaults=plan)
        # Whether someone else may know the passphrase decides what is replaced, so it has to be answered.
        for answer in ({}, dict(suspected="no"), dict(suspected=None), dict(suspected=0)):
            self.assertEqual(self.call("pin/change", dict(change, **answer), first).status_code, 400)
        self.assertTrue(store.verify_pin(MASTER))
        before = self.opened()
        self.assertEqual(self.call("pin/change", dict(change, suspected=False), first).status_code, 200)
        for token in (first, second):
            self.assertEqual(self.call("save", ITEM, token).status_code, 401)
        self.assertFalse(store.verify_pin(MASTER))
        with self.assertRaises(store.VaultError):
            self.entries()
        self.assertEqual(self.entries(NEXT)[0]["password"], "changed")
        after = self.opened(NEXT)
        self.assertEqual((after.master_key, after.header.key_id, after.header.epoch),
                         (before.master_key, before.header.key_id, 1))

    def test_a_suspected_passphrase_replaces_the_key_of_every_vault(self):
        token = self.setup_vault()
        self.call("save", ITEM, token)
        self.call("pin/confirm", {"pin": MASTER}, token)
        self.assertEqual(self.call("path", dict(path=str(self.second), current=MASTER), token).status_code, 200)
        self.call("save", OTHER, token)
        before = {path: self.opened(MASTER, path) for path in (self.path, self.second)}
        change = dict(current=MASTER, pin=NEXT)
        plan = self.call("pin/plan", change, token).json["vaults"]
        self.assertEqual(self.call("pin/change", dict(change, vaults=plan, suspected=True), token).status_code, 200)
        for path, old in before.items():
            new = self.opened(NEXT, path)
            self.assertEqual((new.entries, new.header.vault_id, new.header.epoch), (old.entries, old.header.vault_id, 2))
            self.assertNotEqual(new.master_key, old.master_key)
            self.assertNotEqual(new.header.key_id, old.header.key_id)
        self.assertEqual(self.call("save", ITEM, token).status_code, 401)
        self.assert_current(self.path, self.second)

    def test_a_suspected_passphrase_cannot_be_kept(self):
        token = self.setup_vault()
        change = dict(current=MASTER, vaults=self.call("pin/plan", dict(current=MASTER), token).json["vaults"])
        before = self.path.read_bytes()
        # A new key protects nothing while the passphrase that may be known still opens the vault.
        # Another typing of the same passphrase is the same passphrase to the vault.
        for kept in (MASTER, MASTER.replace("p", "\uff50", 1)):
            response = self.call("pin/change", dict(change, pin=kept, suspected=True), token)
            self.assertEqual((response.status_code, response.json["error"]),
                             (400, "Choose a new passphrase. The current one may be known."))
        response = self.call("pin/change", dict(change, pin=None, suspected=True), token)
        self.assertEqual(response.status_code, 400)
        self.assertIn("Use a unique passphrase", response.json["error"])
        self.assertEqual(self.path.read_bytes(), before)
        self.assertEqual(self.call("generate", {}, token).status_code, 200)
        # Without suspicion nothing is being retired, so the passphrase may stay.
        self.assertEqual(self.call("pin/change", dict(change, pin=MASTER, suspected=False), token).status_code, 200)
        self.assertTrue(store.verify_pin(MASTER))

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
            self.assertEqual(self.call("path", {"path": path, "current": MASTER}, token).status_code, 400)
        target = self.home / "private" / "other.vault"
        payload = dict(path=str(target), create_dirs=True, current=MASTER)
        self.assertEqual(self.call("path", payload, token).status_code, 200)
        self.assertEqual(self.call("save", ITEM, token).status_code, 200)
        self.assertEqual(self.entries(MASTER, target), [ITEM])
        self.assert_current(self.path, target)

    def test_a_session_holds_keys_and_never_the_passphrase(self):
        first = self.setup_vault()
        second = self.call("pin/verify", {"pin": MASTER}).json["token"]
        self.call("pin/confirm", {"pin": MASTER, "edit": True}, first)
        opened = [web.sessions.access(token, store.profile_id()) for token in (first, second)]
        for session in opened:
            self.assertFalse(hasattr(session, "secret"))
            self.assertEqual(list(session.held), [str(self.path)])
            key = session.held[str(self.path)]
            self.assertIsInstance(key, vaults.Held)
            self.assertEqual(key.master_key, self.opened().master_key)
            for text in (repr(session), repr(key), repr(vars(session))):
                self.assertNotIn(MASTER, text)
                self.assertNotIn(key.master_key.hex(), text)
                self.assertNotIn(str(key.master_key), text)
        # Each tab follows the file on its own.
        self.assertIsNot(opened[0].held[str(self.path)], opened[1].held[str(self.path)])
        self.assertEqual(self.call("save", ITEM, first).status_code, 200)
        self.assertEqual(self.call("save", OTHER, second).status_code, 200)
        self.assertEqual(self.entries(), [ITEM, OTHER])

    def test_an_older_copy_put_back_locks_the_session_and_opens_only_when_the_person_takes_it(self):
        token = self.setup_vault()
        older = self.path.read_bytes()
        self.assertEqual(self.call("save", ITEM, token).status_code, 200)
        self.path.write_bytes(older)
        response = self.call("save", OTHER, token)
        self.assertEqual((response.status_code, response.json["error"]), (401, "Session locked. Unlock again."))
        self.assertEqual(self.path.read_bytes(), older)
        self.assertEqual(self.call("generate", {}, token).status_code, 401)  # the session is gone, not refused once
        # The passphrase alone no longer brings the older copy in. The person is told why, as often as they
        # ask, and being told is not a failed attempt. The yes is that reason, sent back: nothing else is one.
        for yes in [None] * sessions.MAX_FAILURES + [True, "yes", 1, [OLDER], dict(why=OLDER), OLDER.upper()]:
            response = self.call("pin/verify", dict(pin=MASTER) if yes is None else dict(pin=MASTER, accept_older=yes))
            self.assertEqual((response.status_code, response.json), (409, ASKED))
        # Who does not have the passphrase is told nothing about the file.
        response = self.call("pin/verify", dict(pin=NEXT, accept_older=OLDER))
        self.assertEqual((response.status_code, response.json), (403, dict(ok=False, error="Incorrect passphrase.")))
        self.assertEqual(self.path.read_bytes(), older)
        token = self.call("pin/verify", dict(pin=MASTER, accept_older=OLDER)).json["token"]
        self.assertEqual(self.call("save", OTHER, token).status_code, 200)
        self.assertEqual(self.entries(), [OTHER])
        self.assertEqual(self.call("pin/verify", dict(pin=MASTER)).status_code, 200)  # the newest now: nothing is asked

    def test_a_passphrase_asked_inside_a_session_does_not_bring_an_older_copy_in(self):
        tokens = [self.setup_vault()] + [self.call("pin/verify", dict(pin=MASTER)).json["token"] for _ in range(3)]
        self.call("pin/confirm", dict(pin=MASTER), tokens[3])  # the path is changed from a session that shows it
        older = self.put_back()
        config = self.config.read_bytes()
        requests = [("pin/confirm", dict(pin=MASTER)), ("pin/plan", dict(current=MASTER)),
                    ("pin/change", dict(current=MASTER, pin=NEXT, vaults=[], suspected=False)),
                    ("path", dict(path=str(self.second), current=MASTER))]
        for token, (route, body) in zip(tokens, requests):
            with self.subTest(route):
                response = self.call(route, body, token)
                self.assertEqual((response.status_code, response.json["error"]), (401, "Session locked. Unlock again."))
                self.assertEqual(self.call("generate", {}, token).status_code, 401)
        self.assertEqual((self.path.read_bytes(), self.config.read_bytes(), self.second.exists()), (older, config, False))

    def test_what_one_tab_saved_is_not_lost_to_an_older_copy_under_another(self):
        first = self.setup_vault()
        second = self.call("pin/verify", dict(pin=MASTER)).json["token"]
        older = self.path.read_bytes()
        self.assertEqual(self.call("save", ITEM, first).status_code, 200)
        self.path.write_bytes(older)
        # The second tab read exactly this file, and still may not write over what the first one saved.
        self.assertEqual(self.call("save", OTHER, second).status_code, 401)
        self.assertEqual(self.path.read_bytes(), older)

    def test_another_file_that_is_an_older_copy_opens_only_when_the_person_takes_it(self):
        token = self.setup_vault()
        self.call("pin/confirm", dict(pin=MASTER), token)
        other = self.home / "detached.vault"
        other.write_bytes(vaults.fresh([OTHER], NEXT))
        older = self.put_back(other, NEXT)
        web.sessions.access(token, store.profile_id()).selected_file = str(other)
        read = dict(path=str(other), pin=NEXT)
        response = self.call("file/read", read, token)
        self.assertEqual((response.status_code, response.json), (409, ASKED))
        self.assertEqual(self.call("generate", {}, token).status_code, 200)  # the session goes on
        self.assertEqual(self.call("file/read", dict(read, pin=MASTER, accept_older=OLDER), token).status_code, 403)
        self.assertEqual(self.call("file/read", dict(read, accept_older=True), token).json, ASKED)
        response = self.call("file/read", dict(read, accept_older=OLDER), token)
        self.assertEqual((response.status_code, [json.loads(e) for e in response.json["entries"]]), (200, [OTHER]))
        self.assertEqual(other.read_bytes(), older)
        self.assertEqual(self.call("file/read", read, token).status_code, 200)  # the newest now: nothing is asked

    def test_a_change_of_passphrase_or_of_path_refuses_an_older_copy_and_says_where_to_look(self):
        token = self.setup_vault()
        self.call("pin/confirm", dict(pin=MASTER), token)
        self.assertEqual(self.call("path", dict(path=str(self.second), current=MASTER), token).status_code, 200)
        older = self.put_back()  # the first vault, still managed, goes back to an older copy
        before = self.config.read_bytes(), self.second.read_bytes()
        change = dict(current=MASTER, pin=NEXT, suspected=False)
        named = f"{self.path}: {ASKED['error']}"  # a review of several files says which one it is about
        for route, body, said in (("pin/plan", change, named), ("pin/change", dict(change, vaults=[]), named),
                                  ("path", dict(path=str(self.path), current=MASTER), ASKED["error"])):
            with self.subTest(route):
                response = self.call(route, body, token)
                self.assertEqual((response.status_code, response.json), (400, dict(ok=False, error=said)))
        self.assertEqual((self.config.read_bytes(), self.second.read_bytes(), self.path.read_bytes()), (*before, older))
        self.assertEqual(self.call("generate", {}, token).status_code, 200)  # the session goes on
        # Open File is where the person looks at the file and decides. After that the change goes through.
        web.sessions.access(token, store.profile_id()).selected_file = str(self.path)
        taken = dict(path=str(self.path), pin=MASTER, accept_older=OLDER)
        self.assertEqual(self.call("file/read", taken, token).status_code, 200)
        plan = self.call("pin/plan", change, token).json["vaults"]
        self.assertEqual(self.call("pin/change", dict(change, vaults=plan), token).status_code, 200)
        self.assertEqual(self.entries(NEXT), [])

    def test_a_copy_of_the_vault_left_registered_does_not_stop_a_change_of_passphrase(self):
        token = self.setup_vault()
        self.call("pin/confirm", dict(pin=MASTER), token)
        moved = self.home / "moved.vault"
        moved.write_bytes(self.path.read_bytes())  # the vault is moved by copying it: the first file stays registered
        self.assertEqual(self.call("path", dict(path=str(moved), current=MASTER), token).status_code, 200)
        self.assertEqual(self.call("save", ITEM, token).status_code, 200)  # the copy goes on, the first file stays behind
        phrases = [MASTER, NEXT, "walnut harbor violet ladder", "copper island meadow thread"]
        for current, new in zip(phrases, phrases[1:]):
            # A new key each time: after the first change the two files no longer share one.
            change = dict(current=current, pin=new, suspected=True)
            plan = self.call("pin/plan", change, token)
            self.assertEqual((plan.status_code, [row["count"] for row in plan.json["vaults"]]), (200, [1, 0]))
            self.assertEqual(self.call("pin/change", dict(change, vaults=plan.json["vaults"]), token).status_code, 200)
            token = self.call("pin/verify", dict(pin=new)).json["token"]
        self.assertEqual((self.entries(new, moved), self.opened(new).entries), ([ITEM], []))
        with self.assertRaises(vaults.NotNewest):  # opened by itself, the file left behind is still what it is
            store.open_file(str(self.path), new)

    def left_behind(self, suspected):
        """A vault moved by copying and then left for a third one, and a change of passphrase over the three.

        Returns a session under the new passphrase and the copy that went on. The first file stays behind.
        """
        token = self.setup_vault()
        self.call("pin/confirm", dict(pin=MASTER), token)
        moved = self.home / "moved.vault"
        moved.write_bytes(self.path.read_bytes())
        self.assertEqual(self.call("path", dict(path=str(moved), current=MASTER), token).status_code, 200)
        self.assertEqual(self.call("save", ITEM, token).status_code, 200)
        self.assertEqual(self.call("path", dict(path=str(self.second), current=MASTER), token).status_code, 200)
        change = dict(current=MASTER, pin=NEXT, suspected=suspected)
        plan = self.call("pin/plan", change, token).json["vaults"]
        self.assertEqual([(Path(row["path"]).name, row["count"]) for row in plan],
                         [("secondary.vault", 0), ("moved.vault", 1), ("active.vault", 0)])
        self.assertEqual(self.call("pin/change", dict(change, vaults=plan), token).status_code, 200)
        token = self.call("pin/verify", dict(pin=NEXT)).json["token"]
        self.call("pin/confirm", dict(pin=NEXT), token)
        return token, moved

    def read(self, token, path):
        web.sessions.access(token, store.profile_id()).selected_file = str(path)
        return self.call("file/read", dict(path=str(path), pin=NEXT), token)

    def test_a_copy_left_registered_is_still_an_older_copy_after_a_change_of_passphrase(self):
        # Neither file of the vault is the active one, so no unlock moves its record: the change itself does.
        token, moved = self.left_behind(suspected=False)
        response = self.read(token, self.path)
        self.assertEqual((response.status_code, response.json["older"]),
                         (409, "This file is save 2 of the vault. The last one this computer opened was save 3. "
                               "Anything saved after save 2 is not in this file."))
        response = self.read(token, moved)
        self.assertEqual((response.status_code, [json.loads(e) for e in response.json["entries"]]), (200, [ITEM]))

    def test_with_a_new_key_the_complete_file_is_not_reported_as_the_old_one(self):
        token, moved = self.left_behind(suspected=True)
        response = self.read(token, self.path)
        self.assertEqual((response.status_code, response.json["older"]),
                         (409, "This file comes from before the key of the vault was last replaced, or from another "
                               "copy of the vault. Anything saved since then is not in this file."))
        response = self.read(token, moved)
        self.assertEqual((response.status_code, [json.loads(e) for e in response.json["entries"]]), (200, [ITEM]))

    def test_the_path_moves_to_an_older_copy_of_the_vault_once_the_person_has_looked_at_it(self):
        token = self.setup_vault()
        self.call("pin/confirm", dict(pin=MASTER), token)
        copy = self.home / "copy.vault"
        copy.write_bytes(self.path.read_bytes())  # save 1 of the vault, under another name
        self.assertEqual(self.call("save", ITEM, token).status_code, 200)  # the vault itself goes on to save 2
        move = dict(path=str(copy), current=MASTER)
        response = self.call("path", move, token)
        self.assertEqual((response.status_code, response.json), (400, dict(ok=False, error=ASKED["error"])))
        # Open File is where the person is told and decides. A passphrase asked again afterwards takes
        # nothing back: the copy stays the newest, and the path moves to it.
        web.sessions.access(token, store.profile_id()).selected_file = str(copy)
        read = dict(path=str(copy), pin=MASTER)
        self.assertEqual(self.call("file/read", read, token).json, ASKED)
        self.assertEqual(self.call("file/read", dict(read, accept_older=OLDER), token).status_code, 200)
        self.assertEqual(self.call("pin/confirm", dict(pin=MASTER), token).status_code, 200)
        response = self.call("path", move, token)
        self.assertEqual((response.status_code, response.json["path"]), (200, str(copy)))
        self.assertEqual(self.call("passwords", token=token).json["entries"], [])

    def test_adopting_an_older_copy_is_refused_and_is_not_a_failed_attempt(self):
        token = self.setup_vault()
        self.call("pin/confirm", dict(pin=MASTER), token)
        other = self.home / "adopted.vault"
        other.write_bytes(vaults.fresh([OTHER], NEXT))
        older = self.put_back(other, NEXT)
        for _ in range(sessions.MAX_FAILURES + 1):
            response = self.call("path", dict(path=str(other), current=MASTER, previous=NEXT), token)
            self.assertEqual((response.status_code, response.json),
                             (400, dict(ok=False, error=f"{other}: {ASKED['error']}")))
        self.assertEqual((other.read_bytes(), Path(self.call("path", token=token).json["path"])), (older, self.path))

    def test_setup_over_an_older_copy_asks_before_it_opens(self):
        self.path.write_bytes(vaults.fresh([ITEM], MASTER))
        older = self.put_back()
        response = self.call("pin/set", dict(pin=MASTER), **{"X-Setup": web.setup_token})
        self.assertEqual((response.status_code, response.json), (409, ASKED))
        self.assertTrue(self.call("pin/status").json["has_pin"])
        self.assertEqual(self.call("pin/verify", dict(pin=MASTER)).status_code, 409)
        token = self.call("pin/verify", dict(pin=MASTER, accept_older=OLDER)).json["token"]
        self.call("pin/confirm", dict(pin=MASTER), token)
        self.assertEqual([json.loads(e) for e in self.call("passwords", token=token).json["entries"]], [ITEM])
        self.assertEqual(self.path.read_bytes(), older)

    def test_a_path_change_needs_the_passphrase_and_moves_the_session(self):
        token = self.setup_vault()
        self.call("pin/confirm", {"pin": MASTER}, token)
        target = self.home / "other.vault"
        for body in (dict(path=str(target)), dict(path=str(target), current=NEXT)):
            self.assertEqual(self.call("path", body, token).status_code, 403)
        self.assertFalse(target.exists())
        self.assertEqual(Path(self.call("path", token=token).json["path"]), self.path)
        self.assertEqual(self.call("path", dict(path=str(target), current=MASTER), token).status_code, 200)
        session = web.sessions.access(token, store.profile_id())
        self.assertEqual(list(session.held), [str(target)])
        self.assertEqual(self.call("save", ITEM, token).status_code, 200)
        self.assertEqual((self.entries(), self.entries(MASTER, target)), ([], [ITEM]))
        self.assertEqual(self.call("passwords", token=token).json["count"], 1)
        # A file that was being viewed is forgotten with its key. An edit aimed at it is refused,
        # and the session, which now belongs to the new active vault, goes on.
        other = self.home / "detached.vault"
        other.write_bytes(vaults.fresh([OTHER], NEXT))
        session.selected_file = str(other)
        self.assertEqual(self.call("file/read", dict(path=str(other), pin=NEXT), token).status_code, 200)
        self.assertEqual(self.call("path", dict(path=str(self.path), current=MASTER), token).status_code, 200)
        self.assertEqual((list(session.held), session.selected_file, session.viewed), ([str(self.path)], None, None))
        self.call("pin/confirm", {"pin": MASTER, "edit": True}, token)
        edit = dict(OTHER, index=0, path=str(other))
        self.assertEqual(self.call("passwords/update", edit, token).status_code, 403)
        self.assertEqual(self.entries(NEXT, other), [OTHER])
        self.assertEqual(self.call("generate", {}, token).status_code, 200)

    def test_unlocking_derives_the_key_once(self):
        self.setup_vault()
        with patch.object(vault4.keys, "stretch", wraps=vault4.keys.stretch) as stretch:
            self.assertEqual(self.call("pin/verify", {"pin": MASTER}).status_code, 200)
            self.assertEqual(stretch.call_count, 1)
            self.assertEqual(self.call("pin/verify", {"pin": NEXT}).status_code, 403)
            self.assertEqual(stretch.call_count, 2)
            self.assertEqual(self.call("pin/verify", {"pin": "short"}).status_code, 403)
            self.assertEqual(stretch.call_count, 3)

    def test_open_file_asks_for_the_passphrase_of_that_file(self):
        token = self.setup_vault()
        self.call("save", ITEM, token)
        other = self.home / "detached.vault"
        other.write_bytes(vaults.fresh([OTHER], NEXT))
        self.call("pin/confirm", {"pin": MASTER}, token)
        session = web.sessions.access(token, store.profile_id())
        read = dict(path=str(other))
        self.assertEqual(self.call("file/read", dict(read, pin=NEXT), token).status_code, 403)  # not chosen yet
        session.selected_file = str(other)  # what the native file chooser records
        for body in (read, dict(read, pin=MASTER), dict(read, pin=7)):
            self.assertEqual(self.call("file/read", body, token).status_code, 403)
        self.assertEqual(list(session.held), [str(self.path)])
        response = self.call("file/read", dict(read, pin=NEXT), token)
        self.assertEqual((response.status_code, [json.loads(e) for e in response.json["entries"]]), (200, [OTHER]))
        # An edit goes to the viewed vault, with the key that opened it.
        self.call("pin/confirm", {"pin": MASTER, "edit": True}, token)
        edit = dict(OTHER, index=0, path=str(other), password="changed")
        self.assertEqual(self.call("passwords/update", edit, token).status_code, 200)
        self.assertEqual(self.entries(NEXT, other), [dict(OTHER, password="changed")])
        self.assertEqual(self.entries(), [ITEM])
        # Reading the file again, as the page does after an edit, takes no passphrase: the session holds its key.
        attempts = len(web.sessions._failures)
        response = self.call("file/read", read, token)
        self.assertEqual((response.status_code, [json.loads(e) for e in response.json["entries"]]),
                         (200, [dict(OTHER, password="changed")]))
        # Hiding forgets the viewed file and its key. The active vault stays unlocked.
        self.assertEqual(self.call("pin/hide", {}, token).status_code, 200)
        self.assertEqual(list(session.held), [str(self.path)])
        self.assertEqual(self.call("save", OTHER, token).status_code, 200)
        self.assertEqual(len(web.sessions._failures), attempts)
        # Without the key, reading it again needs the passphrase again.
        session.revealed, session.selected_file = True, str(other)
        self.assertEqual(self.call("file/read", read, token).status_code, 403)
        self.assertEqual(len(web.sessions._failures), attempts + 1)
        # A file in an older format is named as such, and counts as no attempt.
        other.write_bytes(vault3([OTHER], NEXT))
        response = self.call("file/read", dict(read, pin=NEXT), token)
        self.assertEqual(response.status_code, 400)
        self.assertIn("Older vault format", response.json["error"])
        self.assertEqual(len(web.sessions._failures), attempts + 1)

    def test_wrong_passphrases_for_a_file_or_a_path_count_as_attempts(self):
        token = self.setup_vault()
        self.call("pin/confirm", {"pin": MASTER}, token)
        other = self.home / "detached.vault"
        other.write_bytes(vaults.fresh([OTHER], NEXT))
        web.sessions.access(token, store.profile_id()).selected_file = str(other)
        with patch.object(sessions, "monotonic", return_value=10) as now:
            for _ in range(3):
                self.assertEqual(self.call("file/read", dict(path=str(other), pin=MASTER), token).status_code, 403)
            for _ in range(2):
                self.assertEqual(self.call("path", dict(path=str(self.second), current=NEXT), token).status_code, 403)
            for path, body in (("file/read", dict(path=str(other), pin=NEXT)),
                               ("path", dict(path=str(self.second), current=MASTER)),
                               ("pin/verify", dict(pin=MASTER))):
                self.assertEqual(self.call(path, body, token).status_code, 429)
            self.assertFalse(self.second.exists())
            now.return_value += 61
            self.assertEqual(self.call("pin/verify", dict(pin=MASTER)).status_code, 200)

    def test_do_not_overwrite_another_edit(self):
        token = self.setup_vault()
        self.call("save", ITEM, token)
        self.call("pin/confirm", dict(pin=MASTER, edit=True), token)
        self.call("passwords", token=token)
        store.update_password(self.path, 0, "new", "demo", "different", store.unlock(MASTER))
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
        self.assertEqual(self.entries(MASTER, other), [ITEM])
        self.assertEqual(len(store.change_plan(MASTER)), 2)
        # A vault of the current format that was left on another phrase is reconnected the same way.
        third = self.home / "third.vault"
        third.write_bytes(vaults.fresh([OTHER], NEXT))
        before = self.opened(NEXT, third)
        self.call("pin/confirm", {"pin": MASTER}, token)
        self.assertEqual(self.call("path", dict(path=str(third), current=MASTER), token).status_code, 400)
        self.assertEqual(Path(store.get_password_file_path()), other)
        args = dict(path=str(third), previous=NEXT, current=MASTER)
        self.assertEqual(self.call("path", args, token).status_code, 200)
        after = self.opened(MASTER, third)
        self.assertEqual((after.entries, after.master_key, after.header.vault_id),
                         (before.entries, before.master_key, before.header.vault_id))
        self.assertEqual(len(store.change_plan(MASTER)), 3)
        self.assert_current(self.path, other, third)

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
