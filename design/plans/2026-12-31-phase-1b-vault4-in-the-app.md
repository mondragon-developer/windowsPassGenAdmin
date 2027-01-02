# SecurePass on VAULT4 (phase 1B) Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Make the desktop app create, open, upgrade to and write `VAULT4` vaults, with sessions that hold the vault key instead of the passphrase.

**Architecture:** One new module, `src/vaults.py`, is the only place where the app touches a `VAULT4` file: it turns a passphrase into a held key, and lets a held key read and write the file only while `codec.may_replace` accepts it. `src/password_utils.py` stays the profile layer: it decides the format of the profile, runs upgrades and passphrase changes with the journal and the multi-file manifest that already exist, and hands held keys to the web and console layers. The `VAULT4` library of phase 1A (`src/vault4/`) is used as it is, plus one new exception class.

**Tech Stack:** Python 3.11, Flask, `cryptography` (already pinned), `unittest`, Playwright for the browser test (already pinned in `tests/browser.txt`).

**Spec:** `design/2026-12-30-sincronizacion-y-acceso-de-emergencia.md` (sections 5, 6 and 11; owner decisions in `design/2026-12-30-decisiones-fase-1a.md`, section 4). The exact file format is `design/vault4-format.md`.

## Global Constraints

- Python 3.11 only. No new dependency; no change to `requirements*.txt`.
- The app writes `VAULT4` only. `VAULT3` and older formats are read for one purpose, to upgrade them. Records that carry no authentication are read only in the confirmed upgrade of a profile with a single registered file.
- A profile in the current format has `VAULT_FORMAT=4` in its settings and **no passphrase verifier** (`APP_PIN_HASH`, `APP_PIN`). Opening the slot of the active vault is the only check of a passphrase.
- Every registered vault of a profile has the same format and the same passphrase. Each has its own vault id and master key.
- A session, in the web server or in the console, holds vault keys (`vaults.Held`) and **never a passphrase**. A passphrase lives only in the request, or the prompt, that carried it.
- A held key is accepted for a file only through `codec.may_replace` against the header that session last trusted. When that refuses, or the key does not open the file, the session is locked (`vaults.Locked`) and nothing is written.
- Nothing replaces a vault before the whole set has been read, converted and verified. A change of several vaults goes through the manifest of `src/rotation.py`; the upgrade of a single vault through the journal in the settings. After a stop at any point, the next start finishes the change or undoes it. Settings and files never disagree for good.
- Every file is written with `vault.atomic_write`, which reads the temporary file back before it replaces the old one.
- Failures raise `VaultError` (or a subclass) with a message that is safe to show. No key, passphrase or entry value appears in an exception message, a `repr` or a log line. No traceback with local variables is ever logged, and Flask debug mode stays off.
- Inside `src/vault4`, `keys.py` stays the only module that imports `cryptography`. `src/vaults.py` imports none of it.
- The rule for a new passphrase keeps its text: 15–256 printable characters, not a repeated character. `str.isprintable` on Python 3.11 (Unicode 14.0.0) is what refuses code points that are not assigned, which `design/vault4-format.md` section 9 asks for.
- The local web API keeps its shapes. A listing returns `site`, `username` and `password` only; entry ids and timestamps stay inside the file.
- The version string stays `1.2.2-dev`. Installers and workflows are not touched.
- Test data is fictitious: `example.invalid`, no personal names, domains, emails or account identifiers.
- Code comments and identifiers in English, matching the repository.
- Commit messages are a subject and, if useful, a short body. The owner asked that they carry no `Co-Authored-By:` line and no session link.

## Review Focus

What a person using the app is most likely to run into, and the test that pins it:

1. **Power loss or a crash during an upgrade.** One vault: between the vault replacement and the settings. Several vaults: between two of them. The next start must finish, and nothing may be half old and half new. Tests: `test_an_upgrade_recovers_before_and_after_the_vault_replacement`, `test_an_interrupted_upgrade_of_two_vaults_finishes_on_the_next_start` and the subprocess tests `test_a_1_2_2_profile_exit_after_replace_then_reopen`, `test_two_1_2_2_vaults_exit_between_them_then_finish` (Task 3).
2. **A 1.2.2 vault with no entries yet, or with text the new format cannot hold.** The empty one must upgrade; the old "source must not be empty" rule was only ever about pre-1.2.1 files. One with a lone surrogate in an entry must be refused whole, with nothing replaced. Tests: `test_a_vault3_profile_upgrades_with_its_entries_in_order`, `test_text_that_the_new_format_cannot_hold_blocks_the_upgrade` (Task 3).
3. **A second registered vault that is missing, on another passphrase or in another format.** The change must stop before the first write. Test: `test_missing_or_changed_secondary_aborts_before_first_write` (Task 3).
4. **A backup put back, or the passphrase changed elsewhere, while a tab is unlocked.** The tab must lock and overwrite nothing. Tests: `test_an_older_copy_put_back_locks_the_session`, `test_a_new_passphrase_or_a_new_key_locks_the_session` (Task 2), `test_an_older_copy_put_back_locks_the_session_until_the_passphrase_is_given` (Task 4).
5. **Profiles from another build.** A change that 1.2.2 left unfinished must be finished and then upgraded. A profile written by a newer app must be refused untouched. The reader of 1.2.2 must refuse a new vault whole. Tests: `test_a_change_left_unfinished_by_1_2_2_is_finished_and_then_upgraded`, `test_a_profile_from_a_newer_app_is_refused_untouched`, `test_an_earlier_build_cannot_misread_a_new_vault` (Task 3).

## What this plan leaves out

- **Remembering the newest file across restarts.** A device that refuses an older copy after a restart needs a record kept apart from the vault file. On one computer that record would sit next to the vault, under the same access, so it would protect nothing and would break the documented way of restoring a backup. It is built with synchronisation (phase 4), where it guards against the server. Until then an older valid copy still opens with the passphrase, as the README already says; only a running session refuses it.
- **A new emergency code after a key replacement.** There is no emergency code yet (phase 6).
- **Version number, installers, CI workflows.** They belong to the repository hardening and release phases.
- **Importing entries from another vault.** Not in the design for this phase.

## File Structure

| File | Change | Responsibility |
|---|---|---|
| `src/vault4/codec.py`, `src/vault4/__init__.py` | modify | `PassphraseRefused`: the slot did not open |
| `src/vault.py` | modify | `atomic_write` reads back what it wrote |
| `src/vaults.py` | create | `VAULT4` files as a session uses them: `Held`, `Locked`, `unlock`, `read`, `update`, `fresh`, `count`, `successor` |
| `src/password_utils.py` | modify | profile format, unlocking, key-based entry operations, upgrade and passphrase change with crash recovery |
| `src/rotation.py` | modify | accepts staged files of both formats |
| `src/sessions.py` | modify | a session holds keys |
| `src/web_app.py` | modify | sessions with keys; requests that open another vault carry the passphrase |
| `src/cli.py` | modify | the console holds a key |
| `src/__init__.py` | modify | exports `unlock` |
| `web/index.html`, `web/app.js` | modify | the suspicion question; passphrase fields for another vault |
| `tests/test_vaults.py` | create | tests of `src/vaults.py` |
| `tests/test_security.py`, `tests/test_migration.py`, `tests/test_vault4.py` | modify | follow the new format and interfaces |
| `tests/browser_smoke.py`, `tests/browser_native.py`, `tests/run_native.py` | modify | follow the interface |
| `README.md`, `design/vault4-format.md` | modify | describe what is built |

## Test files handed over

The tests of Tasks 2 to 5 are complete files in `design/plans/2026-12-31-phase-1b-tests/`. A task copies its files into `tests/` byte for byte and never edits them. They were run against a throwaway implementation of this whole plan when it was written: every one passes there, and 31 defects seeded one at a time were each caught by them. If an assertion looks impossible to satisfy or seems to contradict this plan, stop and report it instead of changing the test.

| Task | Handed-over file | Copy to |
|---|---|---|
| 2 | `task-2/test_vaults.py` | `tests/test_vaults.py` |
| 3 | `task-3/test_security.py`, `task-3/test_migration.py` | `tests/test_security.py`, `tests/test_migration.py` |
| 4 | `task-4/test_security.py` | `tests/test_security.py` |
| 5 | `task-5/browser_smoke.py`, `task-5/browser_native.py` | `tests/browser_smoke.py`, `tests/browser_native.py` |

Wherever a step says `python`, it is Python 3.11 with `requirements.txt` installed. The whole suite takes about three minutes: a new vault costs one Argon2id derivation at the real settings, and no test lowers them.

---

### Task 1: Two guarantees the app will rely on

**Files:**
- Modify: `src/vault4/codec.py`, `src/vault4/__init__.py`, `src/vault.py`, `design/vault4-format.md`
- Test: `tests/test_vault4.py`, `tests/test_security.py`

**Interfaces:**
- Produces: `codec.PassphraseRefused(VaultError)`, raised by `codec.open_with_passphrase` when the slot does not open, with the message it has today (`Cannot authenticate the entire vault. Check the passphrase and backup.`). Re-exported as `src.vault4.PassphraseRefused`. Every other refusal of `open_with_passphrase` keeps its class: a missing passphrase, a file refused before the slot, and content that does not open under the right passphrase are plain `VaultError`.
- Produces: `vault.atomic_write(path, data)` raises `VaultError("Could not verify the written file.")`, before replacing anything and leaving no temporary file, when the temporary file does not read back as `data`.

- [ ] **Step 1: Write the failing tests**

In `tests/test_vault4.py`, class `Codec`: add `"PassphraseRefused"` to the names checked in `test_public_names`, and add this test after `test_wrong_secret_and_tampering_fail_without_detail`:

```python
    def test_a_slot_that_does_not_open_has_its_own_refusal(self):
        self.assertTrue(issubclass(codec.PassphraseRefused, VaultError))
        with self.assertRaisesRegex(codec.PassphraseRefused, "Cannot authenticate"):
            codec.open_with_passphrase(self.data, NEXT)
        # A slot that was moved under another header is refused the same way, whatever the passphrase.
        moved = self.sealed(payload_of(self.items), epoch=2)
        self.assertEqual(codec.open_with_key(moved, self.opened.master_key).entries, self.items)
        with self.assertRaisesRegex(codec.PassphraseRefused, "Cannot authenticate"):
            codec.open_with_passphrase(moved, PHRASE)
        # Damaged content under the right passphrase is not a refusal of the passphrase.
        damaged = self.data[:-1] + bytes([self.data[-1] ^ 1])
        with self.assertRaisesRegex(VaultError, "Cannot authenticate") as caught:
            codec.open_with_passphrase(damaged, PHRASE)
        self.assertNotIsInstance(caught.exception, codec.PassphraseRefused)
        # Neither is a missing passphrase, nor a file that is refused before any key is derived.
        for use in (lambda: codec.open_with_passphrase(self.data, ""),
                    lambda: codec.open_with_passphrase(b"[VAULT4]garbage", PHRASE)):
            with self.assertRaises(VaultError) as caught:
                use()
            self.assertNotIsInstance(caught.exception, codec.PassphraseRefused)
```

In `tests/test_security.py`: add `import stat` to the imports, and add this test to class `Storage`:

```python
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
```

- [ ] **Step 2: Run them and see them fail**

Run: `python -m unittest tests.test_vault4.Codec tests.test_security.Storage.test_a_written_file_is_read_back_before_it_replaces_the_old_one -v`
Expected: `AttributeError` for `codec.PassphraseRefused`, and the read-back test fails because nothing is raised.

- [ ] **Step 3: Implement**

`PassphraseRefused` is defined in `codec.py` and raised only around the opening of the slot, with `from None`, so the slot's own error is not kept on the new one. `atomic_write` compares the bytes of the temporary file with `data` after the flush and before `os.replace`. The docstring of `src/vault4/__init__.py` no longer says that nothing uses the format.

- [ ] **Step 4: Say it in the format document**

In `design/vault4-format.md`, section 3, after the paragraph that begins "The Python implementation raises `VaultError`", add:

```markdown
For the last of these it raises the subclass `PassphraseRefused` when it is the slot
that does not open, so that an application can tell a passphrase that does not fit
from content that is damaged. The message is the same in both cases.
```

- [ ] **Step 5: Run the tests**

Run: `python -m unittest discover -s tests -v`
Expected: 85 tests, OK (42 in `test_vault4.py`, 31 in `test_security.py`).

- [ ] **Step 6: Commit**

```bash
git add src/vault4/codec.py src/vault4/__init__.py src/vault.py design/vault4-format.md tests/test_vault4.py tests/test_security.py
git commit -m "Tell a refused passphrase from damaged content, and read every written file back"
```

---

### Task 2: VAULT4 files as a session uses them

**Files:**
- Create: `src/vaults.py`
- Test: `tests/test_vaults.py` (handed over)
- Modify: `tests/run_native.py` (append `"src/vaults.py", "tests/test_vaults.py"` to `INPUTS`)

**Interfaces:**
- Consumes: `codec.open_with_passphrase`, `open_with_key`, `may_replace`, `save`, `create`, `change_passphrase`, `rotate`, `PassphraseRefused`; `entries.new_entry`, `entries.TEXT_FIELDS`; `layout.PREFIX`, `layout.Header`; `vault.contents`, `vault.atomic_write`, `vault.decode`, `VaultError`.
- Produces, all in `src/vaults.py`:
  - `class Locked(VaultError)`: the held key is no longer accepted for the file.
  - `@dataclass(repr=False) class Held` with `master_key: bytes` and `header: layout.Header`. It is mutable on purpose: reading and writing move `header` forward to the header of the file just accepted. No generated `repr`, because it would print the key.
  - `unlock(path, passphrase) -> tuple[Held, list[dict]]`: opens the file with its passphrase. Raises `VaultError("Vault file missing. Restore it before continuing.")` when there is no file, `VaultError("Older vault format. Upgrade or re-encrypt this file first.")` when the file does not start with the `VAULT4` prefix, and whatever `codec.open_with_passphrase` raises otherwise (`PassphraseRefused` for a passphrase that does not fit).
  - `read(path, held) -> list[dict]`: the entries of the file, as stored (with `id` and `updated`).
  - `update(path, held, change) -> None`: writes the next revision holding `change(entries)`, where `change` receives the current entries and returns the new list. If `change` raises, or returns something `codec.save` refuses, nothing is written and `held` is unchanged.
  - `fresh(records, passphrase) -> bytes`: a new vault for records with `site`, `username` and `password`, in order, each given a new id and the current time. Before returning, the bytes are opened with the passphrase and compared with the records; a difference raises `VaultError("Could not verify conversion.")`.
  - `count(data, passphrase, *, legacy=False) -> int`: how many entries the passphrase reads from the bytes of a file in any format the app can upgrade.
  - `successor(data, current, new, *, rotate=False, legacy=False) -> tuple[int, bytes]`: the entry count and the bytes a file becomes under a new passphrase. A `VAULT4` file keeps its vault id: `codec.change_passphrase`, or `codec.rotate` when `rotate` is set. Any other file is converted with `vault.decode(data, current, migrate=legacy)` and `fresh`; `rotate` means nothing for it.

**The rule of a held key** (`read` and `update` share it):

1. Read the file. Missing file and older format raise the same two `VaultError`s as `unlock`; they are not `Locked`.
2. Open it with `codec.open_with_key(data, held.master_key)`. Any `VaultError` from that, or `codec.may_replace(opened, held.header)` returning `False`, raises `Locked("Session locked. Unlock again.")`.
3. Only then set `held.header = opened.header`.

After `update` has written, `held.header` is the header of the bytes just written, taken by opening those bytes with the held key. A header is never taken from `peek`.

A test replaces `codec.create`, so `fresh` has to call it through the `codec` module.

- [ ] **Step 1: Put the test file in place and see it fail**

```bash
cp design/plans/2026-12-31-phase-1b-tests/task-2/test_vaults.py tests/test_vaults.py
python -m unittest tests.test_vaults -v
```
Expected: `ImportError` (no module `src.vaults`).

- [ ] **Step 2: Write `src/vaults.py`**

- [ ] **Step 3: Add the two files to `INPUTS` in `tests/run_native.py`**

- [ ] **Step 4: Run the tests**

Run: `python -m unittest tests.test_vaults -v`
Expected: 14 tests, OK.

Run: `python -m unittest discover -s tests -v`
Expected: 99 tests, OK.

- [ ] **Step 5: Commit**

```bash
git add src/vaults.py tests/test_vaults.py tests/run_native.py
git commit -m "Add the file layer of VAULT4: a held key reads and writes only what it may replace"
```

---

### Task 3: The profile and its files move to VAULT4

**Files:**
- Modify: `src/password_utils.py`, `src/rotation.py`, `src/cli.py`, `src/web_app.py`, `src/__init__.py`
- Test: `tests/test_security.py`, `tests/test_migration.py` (both handed over)

**Interfaces:**
- Consumes: everything Task 2 produces; `vault4.PREFIX`, `vault4.new_entry`, `vault4.PassphraseRefused`.
- Produces, in `src/password_utils.py` (imported everywhere as `store`):
  - `unlock(pin) -> vaults.Held | None`: the key of the active vault when the passphrase opens it. `None` when the passphrase is refused, and always `None` for a profile that is not in the current format: an older profile never unlocks, it can only be upgraded. Other `VaultError`s (damaged file, missing file) propagate.
  - `open_file(path, pin) -> vaults.Held | None`: the same for any vault file. `None` without deriving anything when `pin` is not a non-empty `str` of at most 4096 characters. `unlock` uses it.
  - `verify_pin(pin) -> bool`: current profile: `unlock(pin) is not None`. Older profile: the verifier or the plaintext PIN, as today.
  - `requires_upgrade(pin) -> bool`: `True` unless the profile is in the current format and `pin` passes `strong_passphrase`.
  - `has_pin() -> bool`: `True` when the settings hold `VAULT_FORMAT`, `APP_PIN_HASH` or `APP_PIN`.
  - `profile_id() -> tuple`: `(VAULT_FORMAT value, or the verifier of an older profile, active path)`.
  - `set_pin(pin, persist=True)`: first-run setup, see below.
  - `change_plan(current) -> list[dict]` and `change_pin(current, new, *, expected=None, rotate=False)`: see below. Rows are `dict(path=..., count=..., revision=<sha256 hex of the file>)`, as today.
  - `read_passwords(file_path, held) -> list[str]`, `save_password(site, username, password, file_path, held=None)`, `update_password(file_path, index, site, username, password, held)`, `create_and_save_password(site, username, length=20, file_path=None, held=None)`: the last parameter is now a `vaults.Held`. Anything else, a passphrase included, raises `VaultError("Unlock the vault first.")`.
  - `set_password_file_path(path, persist=True, create_dirs=False, *, pin=None, previous=None) -> str`: same signature; see below.
  - `src/__init__.py` also exports `unlock`.

**Settings keys**

| Key | Meaning |
|---|---|
| `VAULT_FORMAT=4` | every registered vault is a `VAULT4` file; the profile has no verifier |
| `PASSWORD_FILE_PATH`, `VAULT_REQUIRED`, `OTHER_VAULTS` | as today |
| `APP_PIN_HASH`, `APP_PIN` | older profiles only; removed when `VAULT_FORMAT` is set |
| `PENDING_FORMAT=4` | an upgrade is under way |
| `OLD_DIGEST`, `NEW_DIGEST` | journal of a change of one vault |
| `ROTATION` | manifest of a change of several vaults |
| `PENDING_HASH` | journal written by 1.2.2; only read, to finish what it started |

Any other value of `VAULT_FORMAT` or `PENDING_FORMAT` raises `VaultError("This profile was written by a newer SecurePass. Update the app.")` from every operation, before anything is read or written.

**What a passphrase change does** (`change_pin`). First every registered vault is read and its successor built with `vaults.successor(data, current, new, rotate=rotate, legacy=<a profile from before 1.2.1 with exactly one registered file; see "Amended after the final review">)`, and each row is compared with `expected` when given. Only then:

| Profile | Vaults | Commit |
|---|---|---|
| current | 1 | one `atomic_write` of the vault. The settings are not written: nothing in them depends on the passphrase. |
| current | 2 or more | `rotation.prepare`, settings with `ROTATION`, `rotation.apply`, settings without it, `rotation.cleanup` (the existing sequence, including the rule about discarding stages only when the manifest was not published). |
| older | 1 | settings with `PENDING_FORMAT`, `OLD_DIGEST`, `NEW_DIGEST`; replace the vault; settings with `VAULT_FORMAT=4`, without the journal keys and without any verifier. A plaintext `APP_PIN` is replaced in the journal by a verifier at `vault.OLD_ITERATIONS`, as today. |
| older | 2 or more | the manifest sequence, with `PENDING_FORMAT` written beside `ROTATION`. |

A passphrase that does not open a `VAULT4` file (`PassphraseRefused`) is reported as `VaultError("Incorrect current passphrase.")`. An older profile checks `current` against its verifier first, as today. The check "No records to migrate" is removed: files older than `VAULT3` already refuse an empty source in `vault.decode`, and an empty `VAULT3` vault must upgrade.

**Amended after the task review.** Three rules were wrong or missing in the first text of this task, and the handed-over tests now pin each:

- Only an older profile is ever upgraded. A current profile refuses a registered file that is not a `VAULT4` file, with the "Older vault format" message and whatever passphrase is given, in the plan and in the change. With `legacy` granted to any profile with one file, as first written, plain records put in the place of a current vault would have been converted without any check of a passphrase. An older profile whose file is already `VAULT4` is accepted: its verifier and the slot both check the passphrase.
- A registered vault whose file is missing stops the plan and the change with `VaultError(f"Registered vault missing: {path}. Restore it, or remove its path from OTHER_VAULTS in the settings file, and try again.")`. Before this phase such a profile could still be used day to day; now the upgrade comes first, so the refusal has to say which file and what to do. The web and the console reach it only after the passphrase was accepted.
- `open_file`, `read_passwords`, `save_password` and `update_password` read the settings first, inside the lock, like every other operation. A profile from a newer app is refused there too, and a change left unfinished is finished before a vault is touched.

**Recovery when the settings are read** (`_read_env_file`):

- `ROTATION` present: allowed only if the profile is current or `PENDING_FORMAT` or `PENDING_HASH` is present, else `VaultError("Incomplete rotation. Restore the matching backup.")`. Finish it as today, then make the change official.
- Otherwise `PENDING_FORMAT` or `PENDING_HASH` present: the single-vault journal, decided by the digest of the active file exactly as today: equal to `NEW_DIGEST` makes the change official, equal to `OLD_DIGEST` drops it, anything else raises `VaultError("Interrupted upgrade. Restore the matching backup.")`.
- "Make the change official" is one helper used by both and by `change_pin`: a `PENDING_HASH` becomes the verifier (a 1.2.2 change, which leaves a `VAULT3` profile that then needs the upgrade); a `PENDING_FORMAT` sets `VAULT_FORMAT=4` and removes `APP_PIN_HASH` and `APP_PIN`; `VAULT_REQUIRED=1` is set.

`rotation.apply` accepts a staged file that starts with either prefix, `[VAULT4]` or `[VAULT3]`: a change that 1.2.2 left unfinished staged `VAULT3` files.

**First-run setup** (`set_pin`), by what is at the active path:

- nothing: write `vaults.fresh([], pin)`; current profile.
- a `VAULT4` file: it must open with `pin` (`vaults.unlock`); current profile.
- any other file: it must decode with `vault.decode(data, pin)` (strict, as today), and the profile is written as an older one, with a verifier and no `VAULT_FORMAT`, so that the next unlock offers the upgrade.

**Registering and switching vaults** (`set_password_file_path` with `persist`). The checks before the file is touched stay as they are: a passphrase that needs the upgrade, or that `verify_pin` refuses, gets "Unlock with your current passphrase first." Then:

- `previous` given: the target must exist and not be registered, else `VaultError("Select an existing, separate vault file and enter its previous phrase.")`. Its successor is `vaults.successor(data, previous, pin)` (strict: no `legacy`), written after the same "Vault changed. Try again." comparison as today.
- target exists: it must open with `vaults.unlock(target, pin)`. A `VAULT3` file is therefore refused with the "Older vault format" message until it is re-encrypted through `previous`.
- target missing: as today, except that the new vault is `vaults.fresh([], pin)`.

**Entry operations.** `read_passwords` returns each entry as JSON of its three text fields only. Adding uses `vault4.new_entry`. Editing keeps the entry's `id`, keeps the password when `password` is `None`, and sets `updated` to `int(time.time())`; the module imports `time` so that tests can patch `store.time.time`. Both go through `vaults.update`, so a failed change writes nothing. The messages "Entry not found." and "Entry index required." stay.

**Console** (`src/cli.py`): `unlock()` returns the `Held` of the active vault. For a profile that needs the upgrade it runs the same confirmed sequence as today (plan, confirmation, new passphrase, `change_pin`) and then returns `store.unlock(new)`; the question reads "Re-encrypt the listed vaults including old records? (y/N) ". A save passes the held key; the separate "Profile changed" check is gone, because a key that no longer fits raises `Locked`. Changing the path asks for the passphrase again with `getpass("Master passphrase: ")`, since it is no longer kept, and then holds `store.unlock(secret)`.

**Web, for this task only.** Sessions still carry the passphrase until Task 4, so that this task can be reviewed on its own. `src/web_app.py` changes in three places:

```python
@app.errorhandler(vaults.Locked)
def locked(exc):
    sessions.revoke(g.token)
    return error("Session locked. Unlock again.", 401)


def held(path):
    """The key of a vault file. Until sessions keep keys themselves, the passphrase opens the file again."""
    key = store.open_file(path, g.session.secret)
    if key is None:
        raise vaults.Locked("Session locked. Unlock again.")
    return key
```

`save`, `listing` and `update` pass `held(path)` where they passed `g.session.secret`. `setup` answers `jsonify(ok=False, upgrade=True), 403` when `store.requires_upgrade(pin)` is true after `store.set_pin(pin)`, which happens when an older vault was found without its settings.

**Names the tests rely on.** They call `store._read_env_file()` and `store._write_env_file(values)`, and replace `store.time`, `store._write_env_file`, `vault.atomic_write`, `vaults.unlock`, `os.replace`, `cli.getpass` and `cli.monotonic`. Keep those names, and call `vault.atomic_write` and `vaults.unlock` through their modules, so that a replacement is seen.

- [ ] **Step 1: Put the test files in place and see them fail**

```bash
cp design/plans/2026-12-31-phase-1b-tests/task-3/test_security.py tests/test_security.py
cp design/plans/2026-12-31-phase-1b-tests/task-3/test_migration.py tests/test_migration.py
python -m unittest tests.test_security -v
```
Expected: errors and failures throughout (for example `TypeError` for the `held` argument, and files that still begin with `[VAULT3]`).

- [ ] **Step 2: Change `src/password_utils.py` and `src/rotation.py`**

- [ ] **Step 3: Change `src/cli.py`, `src/web_app.py` and `src/__init__.py`**

- [ ] **Step 4: Run the tests**

Run: `python -m unittest tests.test_security -v`
Expected: 54 tests, OK (39 in `Storage`, 15 in `Web`).

Run: `python -m unittest tests.test_migration -v`
Expected: 10 tests, OK.

Run: `python -m unittest discover -s tests -v`
Expected: 126 tests, OK.

- [ ] **Step 5: Commit**

```bash
git add src/password_utils.py src/rotation.py src/cli.py src/web_app.py src/__init__.py tests/test_security.py tests/test_migration.py
git commit -m "Move the profile to VAULT4: unlock by the slot, upgrade older vaults, change or replace keys"
```

---

### Task 4: Sessions hold keys

**Files:**
- Modify: `src/sessions.py`, `src/web_app.py`
- Test: `tests/test_security.py` (handed over)

**Interfaces:**
- Consumes: `store.unlock`, `store.open_file`, `store.verify_pin`, `store.requires_upgrade`, `store.change_pin(..., rotate=...)`, `vaults.Held`, `vaults.Locked`.
- Produces:
  - `sessions.Session.held: dict` replaces `Session.secret`: vault path (the `str` the store returns) to `vaults.Held`. `SessionStore.issue(held, profile)`.
  - `web_app.held(path)`: the session's key for that path, or `Locked` when the session has none.

**What each request needs**

| Request | Passphrase in the body | Behaviour |
|---|---|---|
| `POST /api/pin/set` | `pin` | after `store.set_pin`, the session gets `{active path: store.unlock(pin)}`; when that is `None` the answer is `ok=False, upgrade=True`, 403 |
| `POST /api/pin/verify` | `pin` | throttle first. If `store.requires_upgrade(pin)`: 403 "Incorrect passphrase." unless `store.verify_pin(pin)`, else `ok=False, upgrade=True`, 403. Otherwise one `store.unlock(pin)`: `None` is 403 and counts as a failed attempt, a key starts a session. The passphrase is derived once per request. |
| `POST /api/pin/confirm` | `pin` | as today (`authenticate`) |
| `POST /api/pin/plan`, `/api/pin/change` | `current`, `pin` | as today, and for a change that is not an upgrade the body must hold `suspected` as a JSON boolean, else 400 "Answer whether someone else may know your current passphrase."; the change runs with `rotate=suspected is True` |
| `POST /api/save`, `GET /api/passwords`, `POST /api/passwords/update` | none | use `held(path)` |
| `POST /api/path` | `current`, optional `previous` | always `authenticate(current)` first (403 and a counted attempt when wrong). After the switch the session holds exactly `{new active path: store.unlock(current)}`, and its `selected_file` and `viewed` are cleared with the keys, as `pin/hide` does |
| `POST /api/file/read` | `pin`, unless the session already holds that file's key | after `selected_file()`: when the body has no `pin` and the session holds a key for the path, the listing with that key and nothing else. Otherwise 429 when throttled; `store.open_file(path, pin)`; `None` is 403 "Incorrect passphrase." and a counted attempt; a key is added to the session under that path, then the listing |
| `POST /api/pin/hide` | none | also drops every held key except the active vault's |

`Locked` anywhere revokes the session and answers 401 "Session locked. Unlock again." (the handler of Task 3). The interim `held()` of Task 3 is replaced; nothing reads `g.session.secret` any more.

**Amended after the task review.** Two rows of the table changed, and the handed-over tests pin both:

- The page reads a viewed file again after an edit of one of its entries. With a passphrase required on every `file/read`, that refresh was refused and counted as a wrong attempt. A file this session has opened is read again with the key it holds; the passphrase is needed only where there is no key.
- A path change dropped the key of a viewed file and left `selected_file` and `viewed` pointing at it, so an edit aimed at the old view cost the whole session. It now clears them, and that edit gets a plain 403.

- [ ] **Step 1: Put the test file in place and see it fail**

```bash
cp design/plans/2026-12-31-phase-1b-tests/task-4/test_security.py tests/test_security.py
python -m unittest tests.test_security.Web -v
```
Expected: failures (for example a session that still has `secret`, and `pin/change` accepted without `suspected`).

- [ ] **Step 2: Change `src/sessions.py` and `src/web_app.py`**

- [ ] **Step 3: Run the tests**

Run: `python -m unittest tests.test_security -v`
Expected: 61 tests, OK (39 in `Storage`, 22 in `Web`).

Run: `python -m unittest discover -s tests -v`
Expected: 133 tests, OK.

Run: `grep -n "secret" src/sessions.py src/web_app.py`
Expected: only the two `import secrets` lines and their two uses (`secrets.token_urlsafe`).

- [ ] **Step 4: Commit**

```bash
git add src/sessions.py src/web_app.py tests/test_security.py
git commit -m "Keep vault keys in a session instead of the passphrase"
```

---

### Task 5: The web interface, its browser tests and the README

**Files:**
- Modify: `web/index.html`, `web/app.js`, `README.md`
- Test: `tests/browser_smoke.py`, `tests/browser_native.py` (both handed over)
- Delete: `design/plans/2026-12-31-phase-1b-tests/` (its files now live in `tests/`)

**Interfaces:**
- Consumes: the request table of Task 4.
- Produces, as element ids the browser tests rely on:
  - In the Change Passphrase dialog, after `#repeatPinInput`: `<fieldset id="suspectedChoice">` with the legend "Could someone else know your current passphrase?" and two radio inputs named `suspected`: `#suspectedNo` ("No. Change the passphrase only.") and `#suspectedYes` ("Yes, or I am not sure. Replace the vault key as well."). Neither is selected at first.
  - In the Save Location dialog, between the path section and the `#adoptVault` checkbox: `<input id="pathCurrent" type="password" class="pin-field" placeholder="Current master passphrase" autocomplete="current-password">`. `#adoptCurrent` is removed. The checkbox label becomes "Re-encrypt a separate vault that uses another phrase".
  - `app.js?v=12` in the script tag.

**Behaviour in `web/app.js`:**

- `showChange(upgrade)` hides `#suspectedChoice` for an upgrade. `changePin()` stops with "Answer whether someone else could know your current passphrase." in `#changePinError` when the dialog is not an upgrade and neither radio is selected, before it asks for the plan. The commit request carries `suspected` (true when `#suspectedYes` is selected) only when it is not an upgrade. Closing the dialog clears both radios; they are disabled while a commit is in flight, like the text fields are read-only. The upgrade text reads "Upgrade required. Back up settings and every listed vault first. This converts older records, including any plaintext. ".
- `changePath()` stops with "Enter your current passphrase" in `#changePathError` when `#pathCurrent` is empty, and otherwise always sends `current`; `previous` is sent only when `#adoptVault` is checked. `#pathCurrent` is cleared whenever the dialog closes.
- Open File: after the native chooser returns a path, the confirm dialog asks "Enter the passphrase of the selected vault file." and `file/read` is sent with `{path, pin}`. The list of a viewed file is read again after an edit of one of its entries: that request sends `{path}` alone and asks for nothing, because the session holds the file's key. For this the confirm dialog gets a second mode in which Confirm hands back what was typed instead of posting it to `pin/confirm`; an empty value shows "Enter the passphrase." and Cancel, or a lock, resolves to nothing and opens no file. The typed value is kept in no variable after the request is sent.
- Guide text of the Save Location dialog gains: "Opening or creating a vault needs your passphrase."
- When `pin/set` answers `upgrade` (an older vault was found without its settings), a profile exists from then on. The page leaves first-run mode before it shows the upgrade dialog: `firstRun` false, `#setupRepeat` hidden and emptied, the button reading "Unlock". Otherwise the unlock after the upgrade would be sent to `pin/set` and refused.

The handed-over browser test checks these through ids that already exist (`#changePinError`, `#changePathError`, `#openFileBtn`, `#confirmPinModal`, `#confirmPinInput`, `#confirmPinSubmit`, `#confirmPinError`, `.password-site`) and through the messages above. For Open File it supplies the answers of the native chooser and of the server itself, and checks that the page asks for the passphrase and sends it with the path.

**README.** Replace these parts, keeping everything else:

- "Use the vault", item 5, from "**Open File**" on: "Opening or creating another vault asks for your passphrase again: the app keeps the key of the open vault, not the passphrase. **Open File** requires the native file chooser and asks for the passphrase of the chosen file. An edit affects the viewed vault. New entries go to the active vault."
- "Storage, upgrades and recovery", first paragraph, the sentence about `.env`: "It holds `.env` (the vault format, the active path and the other registered vaults) and, by default, `passwords.vault`. A profile in the current format stores no verifier of the passphrase: opening the vault is the only check."
- Upgrade steps: step 1 gains "You may keep your phrase if it already meets the rule above. A profile from 1.2.2 converts every registered vault together, each into its own new vault. Only a profile older than 1.2.1 is limited to its active file. Every registered vault must be present: if one no longer exists, the upgrade stops and names it. Restore the file, or remove its path from the `OTHER_VAULTS` list in the settings, and start again." after "enter the new phrase twice."; step 3's "Older apps cannot read the new format." stays. Step 4 gains at its end: "A vault from before the upgrade opens only with the settings that were saved with it. Restore both, and the upgrade runs again."
- The section "Rotate a master passphrase" is renamed "Change the master passphrase". Step 2's sentence about 1.2.1 becomes: "To reconnect a separate working file that was left on another phrase, select **Re-encrypt a separate vault that uses another phrase**, provide its previous phrase and your current one." Step 3 becomes: "Select **Change Passphrase** and answer whether someone else could know your current passphrase. If you answer yes, every listed vault also gets a new key. A change of passphrase alone does not retire the key: someone who knew the old passphrase and kept an older copy of a file can still read what is written to it later. Then choose **Review vaults**. Verify every path and count. Stop if a file is unlisted, a backup is listed, or a count differs. Confirm only once the inventory matches. Missing, unreadable, duplicate or changed files stop the operation. Registered paths must stay available. Restore missing files from a verified matching backup before retrying."
- "Security boundaries", second and third bullets and the last one:
  - "Each `[VAULT4]` file holds a header, a slot and the encrypted entries. Argon2id (64 MiB, 3 passes) turns the passphrase into the key that opens the slot, the slot holds the random 256-bit vault key, and each save encrypts the entries with AES-256-GCM under a fresh key derived from the vault key. `design/vault4-format.md` describes the format exactly. The file limit is 16 MiB."
  - "Writes use a per-profile interprocess lock and a private temporary file in the destination directory, which is read back before it replaces the old file. An upgrade from an earlier format records its state in the settings, so the next launch can finish or undo it. The app does not yet remember the newest file it has seen: an older valid copy put in its place opens with the passphrase. A session that is already unlocked notices it and locks."
  - "The server holds the vault key in memory while unlocked, not the passphrase. Python cannot guarantee secure erasure. A compromised operating system, malicious browser extension or process with access to your account can expose secrets. Keep remote access disabled. No mobile sync or cloud backup is included."
- "Native migration and recovery", second paragraph: "synthetic 1.2.0 profiles" becomes "synthetic 1.2.0 and 1.2.2 profiles".
- Changelog, a new first entry: "### Unreleased" with "Move the vault to the `VAULT4` format: Argon2id and AES-256-GCM, a vault key that sessions hold instead of the passphrase, no stored verifier, every registered 1.2.2 vault upgraded together, and an optional key replacement when the passphrase changes."

**Amended after the task review.** Three points changed, and the browser test pins the first and the third:

- Open File, one more rule. The server points at a chosen file from the moment the native chooser returns it, before its passphrase is asked for. A different file that was in view can then no longer be edited, and the page went on showing it: an edit of it was answered with a bare "Forbidden". When the chooser returns a file other than the one in view, the page calls `hideSensitiveUI()` at once, before it asks for the passphrase, so the old file leaves the screen whether or not the new one opens. When the chooser returns the file that is already in view, nothing changes.
- README, upgrade step 1. The sentences kept from 1.2.2 said that only the active file is converted and that the source must not be empty. That is true only of a profile older than 1.2.1, and it contradicted the new text. The end of the step, from "The legacy profile must have" on, now reads: "A profile older than 1.2.1 must have a readable, nonempty source. If its implicit path is missing, restart from the original folder or restore the matched profile. Creating an empty vault requires a separate new profile. Its conversion can include old plaintext JSON, older text, legacy XOR records and Fernet records if every record parses with the same secret. Legacy plaintext and XOR records cannot prove their authenticity. Validate their contents separately."
- The browser test, amended by the plan's author, now also checks that the answer is sent as it was given (`suspected` false for "No", true for "Yes"), that closing the dialog clears the answer, that the page leaves first-run mode when setup is answered with `upgrade`, and the rule about Open File in both directions. The directory of handed-over copies had been removed by then, so the amended file was handed over outside the repository.

- [ ] **Step 1: Put the browser tests in place**

```bash
cp design/plans/2026-12-31-phase-1b-tests/task-5/browser_smoke.py tests/browser_smoke.py
cp design/plans/2026-12-31-phase-1b-tests/task-5/browser_native.py tests/browser_native.py
```

- [ ] **Step 2: See the browser test fail**

`tests/browser_smoke.py` needs the packages of `tests/browser.txt` and a `chromium` on `PATH` (see the README, "Browser and build checks"). Port 5000 must be free.

Run: `python tests/browser_smoke.py`
Expected: a timeout waiting for `#changePinError` to contain "Answer" (the question does not exist yet).

If no browser can be run in this environment, say so in the report and go on. Do not mark this step as passed.

- [ ] **Step 3: Change `web/index.html` and `web/app.js`**

- [ ] **Step 4: Run the browser test and the suite**

Run: `python tests/browser_smoke.py`
Expected: `Browser smoke passed.`

Run: `python -m unittest discover -s tests -v`
Expected: 133 tests, OK.

- [ ] **Step 5: Run the packaged check where it can run**

Run: `python tests/run_native.py --browser` (it builds a temporary executable; it needs PyPI and port 5000)
Expected: a final line that begins `PASS: source, interrupted migration, restore and packaged restart on`.

It is written for Windows and macOS. Report its result on this machine as it is, pass or fail, with the last lines of its output. The owner runs it on the two target systems by pushing a `test/securepass-migration-*` branch.

- [ ] **Step 6: Update the README and remove the handed-over tests**

```bash
git rm -r -q design/plans/2026-12-31-phase-1b-tests
```

- [ ] **Step 7: Commit**

```bash
git add web/index.html web/app.js tests/browser_smoke.py tests/browser_native.py README.md
git commit -m "Ask about suspicion and about the passphrase of another vault in the web interface"
```

---

## Amended after the final review

The review of the whole branch asked for three fixes, and the plan's author added two small ones from its list of minor findings. One agent made them in one commit. The tests were amended by the plan's author and handed over outside the repository.

1. **Records without authentication are read only for a profile from before 1.2.1.** The plan gave `legacy` to every older profile with one registered file. That includes every single-file profile of 1.2.1 and 1.2.2, whose file 1.2.2 itself read strictly: plain records put in the place of such a vault would have been adopted by the upgrade under the owner's passphrase. `legacy` now also needs what 1.2.2 itself took for a profile to upgrade: a plain PIN in the settings (`APP_PIN`), or a verifier that does not begin with `pbkdf2_sha256$600000$`. `_review` in `src/password_utils.py` decides it, and a helper names the condition.
2. **An edit belongs to the list it was opened from.** The page stays usable while the native file chooser is open, so an edit could be started on one list and saved after another file had been opened: it was written into that other file, at the same position. `hideSensitiveUI()` and `displayPasswords()` in `web/app.js` now begin with `closeEdit()`.
3. **A passphrase that may be known cannot be kept.** With the answer "Yes" and a new passphrase equal to the current one, the key was replaced and the old passphrase still opened the new file. `store.same_passphrase(first, second)` says whether two typings are one passphrase to a vault: it compares `vault4.keys.normalize` of both, and is false when either is no passphrase at all. `POST /api/pin/change` with `suspected` true then answers 400 "Choose a new passphrase. The current one may be known." before anything is changed, and the page shows the same message before it asks for the review. Without suspicion the passphrase may stay. README, "Change the master passphrase", step 3, gains after "every listed vault also gets a new key.": "In that case the new passphrase must differ from the current one."
4. **The settings file survives an edit by hand.** A refusal may now ask for one. `_read_env_file` reads the file as `utf-8-sig`, so a byte-order mark before the first key is ignored, and a file that is not UTF-8 raises `VaultError("Invalid configuration. Check your backup.")` instead of an unhandled decoding error.
5. **Texts that were no longer true.**
   - README, upgrade step 3: "follow the rotation procedure below" becomes "follow \"Change the master passphrase\" below".
   - README, "Security boundaries": "The shared writer refuses saves without a qualifying passphrase." becomes "The shared writer saves only with the key of a vault that was opened with its passphrase."
   - The upgrade dialog of the page ends with "You may keep your passphrase if it already has 15–256 characters." in place of "Use a unique new passphrase of 15–256 characters."; the dialog of an ordinary change keeps its text.
   - The comment above `requires_upgrade` in `change()` of `src/web_app.py` reads "An older profile, or a passphrase below today's rule, can only be upgraded."

Expected after these: `python -m unittest discover -s tests -v`: 137 tests, OK (42 in `Storage`, 23 in `Web`), and `python tests/browser_smoke.py`: `Browser smoke passed.`
