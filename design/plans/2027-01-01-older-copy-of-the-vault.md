# An Older Copy of the Vault Implementation Plan

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** A vault file that is older than the newest one this computer has opened or written is no longer opened with the passphrase alone: the app says why and asks, and a session that is open locks without reading or writing it. At the end of the plan, macOS leaves the pull-request runs of `Checks`.

**Architecture:** One new module keeps, beside the settings, a record of the newest file accepted for each vault. `src/vaults.py`, the module through which the app touches vault files, asks that record every time a file is opened, with the passphrase or with a key that a session holds, and it is the only place that does. Only an unlock, a read, a save and a change of passphrase that is written move the record. The profile hands the record in. The web layer and the console decide only what to tell the person.

**Tech Stack:** Python 3.11; Flask; the page's own JavaScript; `unittest`; Playwright for the browser check of the packaged application; GitHub Actions.

**Spec:** `design/2027-01-01-copia-mas-vieja-de-la-boveda.md`, the design the owner approved on 2027-01-01, with its last section: three changes that trying the design out brought after the approval. Section 6 of `design/2026-12-30-sincronizacion-y-acceso-de-emergencia.md` and `design/vault4-format.md` say what makes one file older than another.

## Where the code stands (at `b6237e3`)

| What | Found |
|---|---|
| What "older" means | `layout.not_older(candidate, trusted)`: the same vault; with the same key, the same epoch and a revision that is not lower; with another key, a higher epoch. `codec.may_replace` applies it to a file opened with the passphrase, and a stricter rule to one opened with a held key |
| Who opens a vault file | `src/vaults.py` alone: `unlock`, `_accept` (behind `read` and `update`), `count` and `successor`. Nothing else in `src/` calls the codec |
| What is remembered | `Held.header`, in one session of one tab. Nothing survives a lock, and no session knows what another one saved |
| What happens today | Unlocking opens whatever file is there. So do **Change Passphrase**, **Change Path** and **Open File**, which open the file with the passphrase that was typed. `tests/test_security.py` has a test that says so: `test_an_older_copy_put_back_locks_the_session_until_the_passphrase_is_given` |
| Where the settings live | `ENV_FILE_PATH.parent`, under the lock of `password_utils.transaction()`. The tests replace `ENV_FILE_PATH` with one in a temporary folder |
| The suite | 178 tests from the repository root; 137 in the copy that `tests/run_native.py` makes |
| Two files of one vault | **Change Path** to a copy of the vault registers both files, and nothing in the app takes a file off that list. After it the copy goes on and the first file stays behind: an older copy that is registered, by the app's own doing |
| A full prototype | Built and run before this plan was written, so that every file below has been run: the suite at 218 tests, the packaged application on Linux with the browser check, and 66 ways of weakening the new code, each caught by a test |

## Global Constraints

- The vault format and the settings file do not change. Nothing under `src/vault4/` is touched, and `src/rotation.py` is not touched.
- The application gets no new dependency.
- The comparison lives in `src/vaults.py` alone. No other module opens a VAULT4 file.
- The record moves only after a file was opened or written: by an unlock, a read, a save, and by a change of passphrase once all its files are written. A passphrase asked again inside a session, a change of path before its settings are written, and the review before a change compare and move nothing. Nothing writes the record in the middle of a change of several vaults, and nothing reads a header that was not opened.
- A record that cannot be written never turns a read or a save into a failed one: it stays behind and is tried again. One write has to succeed, the one that takes an older copy.
- The passphrase is checked before anything is said about the file. A refusal for an older copy is not a failed attempt.
- The yes to an older copy is the reason that was given, sent back unchanged in `accept_older`. Nothing else takes one, and a yes to one reason does not take a file that has another reason by then.
- The texts the app shows are in English and are given here exactly. Notes for the owner are in Spanish, under `design/`.
- Test data is fictitious: sites under `.invalid`, no personal names, domains, e-mails or account identifiers.
- No file and no commit message carries an e-mail address, an account identifier of a service, a personal domain or a token.
- Commit messages are a subject and, if useful, a short body. The owner asked that they carry no `Co-Authored-By:` line, no model name and no session link.
- A module or a test file that the packaged copy needs is added to `INPUTS` of `tests/run_native.py` in the task that creates it.
- A change to `.github/workflows/ci.yml` changes its digest in `tests/test_workflows.py` in the same commit.
- The version string stays `1.2.2-dev`.
- Only the working branch is pushed. Pull request 1 runs `Checks` on it.

## Review Focus

1. **A backup restored on purpose.** The person must get in: unlocking asks, and a plain yes opens the file and makes it the newest. A fix that locks its owner out is a failure of this plan (Task 2, and in a real browser in Task 3).
2. **A vault moved by copying.** Its first file stays registered and falls behind. Every later change of passphrase has to go through all the same, with or without a new key. After it the file left behind is still an older copy, and the complete file is not taken for one, also when neither of the two is the active vault (Task 2: `test_a_copy_of_the_vault_left_registered_does_not_stop_a_change_of_passphrase`, `test_a_copy_left_registered_is_still_an_older_copy_after_a_change_of_passphrase`, `test_with_a_new_key_the_complete_file_is_not_reported_as_the_old_one`).
3. **A record that is damaged, gone, or cannot be written.** Damaged, or withheld by the system, it is treated as "cannot tell": the same question, and a yes begins it again. Gone, the first file shown is taken. When it cannot be written, a save that is in the vault is not reported as failed (Tasks 1, 2 and 4).
4. **A power cut in the middle of a change.** The record may lag behind the file and may never run ahead of it. A save writes the file first and the record after it; a change of several vaults does not write the record at all, and the next unlock does (Task 2: `test_the_record_follows_the_file_and_never_runs_ahead`; the existing tests that stop a process on each side of a replacement run with the record in place).
5. **Two tabs.** What one saved is not written over from the other after an older copy comes back, although the other one holds exactly that file (Task 2).

## What this plan leaves out

- **Two computers that each save from the same copy.** Their files carry numbers that the record cannot tell apart. Only synchronisation, with a count kept in a second place, settles which one stands. The documents say so (Task 4).
- **Two files of one vault that each got a new key.** Each is an older copy of the other for this computer, and it takes one of them for the newest at a time. A change of passphrase goes through with both registered. Going from one to the other through **Change Path** is refused; the way is to put that file in the place of the vault and unlock, where the app asks. The design says so in its last section.
- **Telling the person that the record cannot be written.** The app goes on and the record stays behind. The security policy says so (Task 4).
- **Taking a file off the list of registered vaults.** The app has no way to do it, before this plan and after it.
- **A change of passphrase that is cut short between its vaults and the record.** The vaults are written and the record has not followed: the program was stopped at that moment, or the change was finished from its journal at the next start, which does not move the record. It stays behind until the files are opened again, and in that gap a copy that the change let through can pass for the newest.
- **A hint when the passphrase is right for the vault and the file is an older copy under an earlier passphrase.** The app answers that the passphrase is incorrect. Saying more would mean reading a header that was not opened, and telling it to someone who has not shown the passphrase. The README says what to try. It is the owner's to decide whether the app should say it.
- **A record kept somewhere a restore of the whole folder does not reach.** The record is beside the settings, in the folder that by default holds the vault. The documents say what that means.
- **Two older copies that share one reason.** The yes is tied to the reason, and the sentence for a copy from before a new key names no number.
- **Old settings put back beside a newer-format vault that is itself an older copy.** The upgrade is refused and points to **Open File**, which a profile that is not upgraded cannot reach. The way out is to put back the settings and the vault from the same backup, or to delete the record. Doing it properly needs a question in the upgrade dialog.
- **The console's question during a change of path.** It would be asked while the profile's lock is held. It can be reached only if the record becomes unreadable between the unlock of the console and the change.
- **Looking at a backup without taking it.** A yes in **Open File** makes that copy the newest for its vault, as a yes at unlock does. The next read of the active vault moves the record forward again. A mode that shows a file and remembers nothing would be a second rule; it is left for the day someone needs it.
- **A way in the console to take an older copy of another vault during a change of path.** The refusal points to **Open File** in the window.
- **What the decision log of phase 2 lists for the next phase:** a key planted at every path of the history, addresses inside commit messages, a test that every test file is in `INPUTS`, and the tests of the checks themselves on Windows and macOS.

## File Structure

| File | Responsibility |
|---|---|
| `src/seen.py` (new) | The record: for each vault, the key, the epoch and the revision of the newest file this computer has accepted. Reads and writes one small file |
| `src/vaults.py` | Asks the record whenever a file is opened, refuses an older copy, and moves the record after an unlock, a read or a save. `Review` holds the rule for the files of one change, and moves the record when that change is written |
| `src/password_utils.py` | Says where the record is, hands it to `vaults`, and passes on the person's yes |
| `src/web_app.py` | Answers a passphrase that opens an older copy with the reason, and hands on the yes that comes back in `accept_older` |
| `src/cli.py` | Asks in the console before an older copy is opened |
| `web/index.html`, `web/app.js` | The question in the page: why, **Do not open**, **Use this copy anyway** |
| `tests/test_seen.py` (new), `tests/test_vaults.py`, `tests/test_security.py`, `tests/browser_native.py` | The tests of each layer |
| `tests/run_native.py`, `.gitignore` | The new files in the packaged copy; the record of a source installation kept out of git |
| `README.md`, `SECURITY.md`, the design | What the record does, and what it cannot |
| `.github/workflows/ci.yml`, `tests/test_workflows.py`, the owner's list | macOS out of the pull-request runs (Task 5) |

How the files are given: a new file, or one rewritten in many places, is given whole. Any other change is a block that stands once in the file, and the block that takes its place. The replacements of a file are given in the order of the file, and each is made before the next one is looked for. The plan's author has run every one of them; a file that arrives different from what the plan gives is a reason to stop and ask.

---

### Task 1: A record of the newest file accepted for each vault

**Files:**
- Create: `src/seen.py`, `tests/test_seen.py`
- Modify: `tests/run_native.py`, `.gitignore`

**Interfaces:**
- Produces: `seen.NAME = "seen.json"`; `seen.Unreadable(VaultError)`; `seen.Mark(vault_id, key_id, epoch, revision)`, frozen, with `Mark.of(header)`; `seen.Memory(path)` with `newest(vault_id) -> Mark | None`, which raises `Unreadable` when the file is there and is not the record, or the system does not hand it over, and `record(header, *, anew=False) -> None`, which takes what it is told, writes only a change, and raises what the write raises. A record that cannot be read is left as it is and `record` raises `Unreadable`; with `anew=True` it is begun again with that one vault. A `Mark` has the four attributes that `layout.not_older` reads, so it can stand where that function takes a trusted header.

The record decides nothing. Whether a file may stand is decided in `src/vaults.py` (Task 2), before the record is told.

- [ ] **Step 1: Write the failing tests**

`tests/test_seen.py`, whole:

```python
"""The record of the newest file this computer has accepted for each vault. Synthetic data only."""
import json
import os
from pathlib import Path
import stat
import tempfile
import unittest
from unittest.mock import patch

from src import seen, vault
from src.vault import VaultError
from src.vault4 import codec, layout

FIRST = seen.Mark("a1" * 16, "b2" * 16, 1, 3)
SECOND = seen.Mark("c3" * 16, "d4" * 16, 2, 1)


class Record(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.memory = seen.Memory(Path(directory.name).resolve() / seen.NAME)

    def test_nothing_is_known_before_the_first_file(self):
        self.assertIsNone(self.memory.newest(FIRST.vault_id))
        self.assertFalse(self.memory.path.exists())

    def test_what_is_recorded_is_told_back_and_kept_in_a_private_file(self):
        self.memory.record(FIRST)
        self.memory.record(SECOND)
        self.assertEqual((self.memory.newest(FIRST.vault_id), self.memory.newest(SECOND.vault_id)), (FIRST, SECOND))
        self.assertEqual(seen.Memory(self.memory.path).newest(FIRST.vault_id), FIRST)
        self.assertEqual(json.loads(self.memory.path.read_bytes()), {
            FIRST.vault_id: dict(key_id=FIRST.key_id, epoch=1, revision=3),
            SECOND.vault_id: dict(key_id=SECOND.key_id, epoch=2, revision=1)})
        if os.name == "posix":
            self.assertEqual(stat.S_IMODE(self.memory.path.stat().st_mode), 0o600)

    def test_the_record_takes_what_it_is_told_and_writes_only_a_change(self):
        self.memory.record(FIRST)
        older = seen.Mark(FIRST.vault_id, FIRST.key_id, 1, 2)
        self.memory.record(older)  # whether a file may stand is decided before: the record only keeps it
        self.assertEqual(self.memory.newest(FIRST.vault_id), older)
        with patch.object(vault, "atomic_write", side_effect=AssertionError("written again")):
            self.memory.record(older)

    def test_a_header_is_recorded_by_the_four_things_that_are_compared(self):
        header = codec.open_with_passphrase(codec.create([], "pelican lantern canyon frost"),
                                            "pelican lantern canyon frost").header
        self.memory.record(header)
        mark = self.memory.newest(header.vault_id)
        self.assertEqual(mark, seen.Mark(header.vault_id, header.key_id, header.epoch, header.revision))
        self.assertTrue(layout.not_older(header, mark))
        self.assertFalse(layout.not_older(header, seen.Mark(mark.vault_id, mark.key_id, mark.epoch, mark.revision + 1)))

    def test_anything_else_in_its_place_cannot_be_read_and_is_begun_again(self):
        entry = dict(key_id=FIRST.key_id, epoch=1, revision=3)
        others = [b"", b"{", b"[]", b"null", b'"text"', b"\xff\xfe", json.dumps({FIRST.vault_id: []}).encode()]
        others += [json.dumps({FIRST.vault_id: changed}).encode() for changed in (
            {name: value for name, value in entry.items() if name != "revision"}, dict(entry, more=1),
            dict(entry, epoch=0), dict(entry, revision=-1), dict(entry, epoch=True), dict(entry, revision=1.0),
            dict(entry, key_id=5))]
        for other in others:
            with self.subTest(other):
                self.memory.path.write_bytes(other)
                with self.assertRaises(seen.Unreadable) as unreadable:
                    self.memory.newest(FIRST.vault_id)
                self.assertIsInstance(unreadable.exception, VaultError)
                with self.assertRaises(seen.Unreadable):  # it is not written over unless it is told to begin again
                    self.memory.record(SECOND)
                self.assertEqual(self.memory.path.read_bytes(), other)
                self.memory.record(SECOND, anew=True)
                self.assertEqual((self.memory.newest(FIRST.vault_id), self.memory.newest(SECOND.vault_id)), (None, SECOND))

    def test_a_record_the_system_does_not_hand_over_cannot_be_read_and_loses_nothing(self):
        self.memory.record(FIRST)
        with patch.object(vault, "contents", side_effect=PermissionError("denied")):
            with self.assertRaises(seen.Unreadable):
                self.memory.newest(FIRST.vault_id)
            with self.assertRaises(seen.Unreadable):  # withheld for a moment: what it holds of other vaults stays
                self.memory.record(SECOND)
        self.assertEqual((self.memory.newest(FIRST.vault_id), self.memory.newest(SECOND.vault_id)), (FIRST, None))

    def test_a_record_that_cannot_be_written_says_so_and_stays_as_it_was(self):
        self.memory.record(FIRST)
        kept = self.memory.path.read_bytes()
        for error in (OSError("no space left"), VaultError("Could not verify the written file.")):
            with patch.object(vault, "atomic_write", side_effect=error), self.assertRaises(type(error)):
                self.memory.record(SECOND)
            self.assertEqual(self.memory.path.read_bytes(), kept)

    def test_a_folder_or_a_link_in_its_place_cannot_be_read(self):
        self.memory.path.mkdir()
        with self.assertRaises(seen.Unreadable):
            self.memory.newest(FIRST.vault_id)
        self.memory.path.rmdir()
        target = self.memory.path.with_name("elsewhere.json")
        target.write_bytes(b"{}")
        try:
            self.memory.path.symlink_to(target)
        except OSError:
            self.skipTest("this system does not let the test make a link")
        with self.assertRaises(seen.Unreadable):
            self.memory.newest(FIRST.vault_id)


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run them to see them fail**

Run: `python -m unittest discover -s tests -p "test_seen.py" -v`
Expected: one error, `ImportError: cannot import name 'seen' from 'src'`.

- [ ] **Step 3: Write the module**

`src/seen.py`, whole:

```python
"""The newest file of each vault that this computer has accepted, kept outside the vault files.

A vault file says nothing about the files that came after it, so an older copy opens with the
passphrase like any other. What tells the two apart is kept here: for each vault, the key, the
epoch and the revision of the newest file that was opened or written on this computer. The record
stands beside the settings, and is read and written under their lock.

It is the memory of one computer and no more. Another computer has its own. Whoever can write both
a vault and this record can put both back together. A record that is gone starts again with the
first file it is shown, and one that cannot be read starts again only when it is told to.
"""
from dataclasses import asdict, dataclass
import json
from pathlib import Path

from . import vault
from .vault import VaultError

NAME = "seen.json"


class Unreadable(VaultError):
    """The record is there and cannot be read: it is not what this module writes, or the system does not hand it over."""


@dataclass(frozen=True)
class Mark:
    """What `layout.not_older` compares in two headers: which vault, which key, and how far along."""
    vault_id: str
    key_id: str
    epoch: int
    revision: int

    @classmethod
    def of(cls, header):
        return cls(header.vault_id, header.key_id, header.epoch, header.revision)


def _mark(vault_id, fields):
    """One entry of the record, or Unreadable when it is not an entry."""
    if not (type(vault_id) is str and type(fields) is dict and sorted(fields) == ["epoch", "key_id", "revision"]
            and type(fields["key_id"]) is str
            and all(type(fields[name]) is int and fields[name] >= 1 for name in ("epoch", "revision"))):
        raise Unreadable("The record of the vaults this computer has opened cannot be read.")
    return Mark(vault_id, **fields)


class Memory:
    """The record in one file. Every method reads the file again: other processes write it too."""

    def __init__(self, path):
        self.path = Path(path)

    def _marks(self):
        try:
            data = vault.contents(self.path)
            value = {} if data is None else json.loads(data)
        except (OSError, VaultError, ValueError, RecursionError):
            value = None
        if type(value) is not dict:
            raise Unreadable("The record of the vaults this computer has opened cannot be read.")
        return {vault_id: _mark(vault_id, fields) for vault_id, fields in value.items()}

    def newest(self, vault_id):
        """The mark of the newest file accepted for this vault, or None when none was."""
        return self._marks().get(vault_id)

    def record(self, header, *, anew=False):
        """Take the file with this header for the newest of its vault, whatever the record said before.

        A record that cannot be read raises `Unreadable` and is left as it is: writing it again would
        drop what it holds of every other vault. With `anew` it is begun again with this one vault.
        That is for the person's yes to a file the record could not speak for, and for nothing else.
        """
        try:
            marks = self._marks()
        except Unreadable:
            if not anew:
                raise
            marks = {}
        mark = Mark.of(header)
        if marks.get(mark.vault_id) != mark:
            marks[mark.vault_id] = mark
            kept = {each.vault_id: {name: value for name, value in asdict(each).items() if name != "vault_id"}
                    for each in marks.values()}
            vault.atomic_write(self.path, json.dumps(kept, sort_keys=True).encode())
```

- [ ] **Step 4: Put the two files in the packaged copy, and keep a source installation's record out of git**

In `tests/run_native.py`, one replacement.

Replace

```python
    "tests/vectors/vault4.json", "src/vaults.py", "tests/test_vaults.py",
```

with

```python
    "tests/vectors/vault4.json", "src/vaults.py", "tests/test_vaults.py", "src/seen.py", "tests/test_seen.py",
```

In `.gitignore`, one replacement.

Replace

```text
.env.lock
```

with

```text
.env.lock
seen.json
```

- [ ] **Step 5: Run the tests**

Run: `python -m unittest discover -s tests -p "test_seen.py" -v`
Expected: 8 tests, OK. On a system that does not let the test make a link, one is skipped.

Run: `python -W error -m unittest discover -s tests -v`
Expected: 186 tests, OK.

- [ ] **Step 6: Commit**

```bash
git add src/seen.py tests/test_seen.py tests/run_native.py .gitignore
git commit -m "Keep a record of the newest file this computer has accepted for each vault" -m "A vault file says nothing about the files that came after it. The record is what will tell an older copy from the current one: for each vault, the key, the epoch and the revision of the newest file that was opened or written here, in a small file beside the settings. Nothing asks it yet."
```

**Amended after the review of this task.** The first commit of the task, `5c0c99e`, was made from this plan as it stood then: 7 tests, 185 in the suite. Its review found two things. `record` began a record it could not read again by itself, so a read that fails for a moment, followed by a write that succeeds, dropped what the record holds of every other vault: an older copy of one of them would then be taken without a question. And no test showed that `record` raises when the write fails. Both files are given above as they stand after the change, and the numbers of Step 5 are the ones after it. The change is the second commit of the task:

- [ ] **Step 7: Begin a record that cannot be read again only when told to**

Put `src/seen.py` and `tests/test_seen.py` in place as Steps 1 and 3 give them, and run the two commands of Step 5.

```bash
git add src/seen.py tests/test_seen.py
git commit -m "Begin a record that cannot be read again only when told to" -m "A record that could not be read was begun again whenever a file was recorded. A read that fails for a moment would then drop what the record holds of every other vault, and an older copy of one of them would be taken without a question. Now such a record is left as it is, and it is begun again only when the caller says so: the next task does that on the person's yes and nowhere else. A test shows that a write that fails is reported and leaves the record as it was."
```

---

### Task 2: Every way of opening a vault file asks the record

**Files:**
- Modify: `src/vaults.py`, `src/password_utils.py`, `src/web_app.py`, `src/cli.py`, `tests/test_vaults.py`, `tests/test_security.py`

**Interfaces:**
- Consumes: `seen.Memory` with `newest(vault_id)` and `record(header, *, anew=False)`, `seen.Mark`, `seen.Unreadable`, `seen.NAME` (Task 1).
- Produces, in `src/vaults.py`: `NotNewest(why, path=None)`, a `VaultError` with the attribute `why`, the reason in full sentences, and a message that adds ` Open it with Open File to review it first.` and, with a path, begins with `<path>: `; `opens(path, passphrase)`; `confirm(path, passphrase, memory)`; `UNREADABLE`, the third reason below; `unlock(path, passphrase, memory, *, accept_older=None)`, where `accept_older` is the reason the person said yes to; `read(path, held, memory)`; `update(path, held, change, memory)`; and `Review(memory)` with `count(path, data, passphrase, *, legacy=False)`, `successor(path, data, current, new, *, rotate=False, legacy=False)`, `settle()` and `written()`. The functions `count` and `successor` of the module are gone: a review is how a file is counted or rewritten.
- Produces, in `src/password_utils.py`: `open_file(path, pin, *, accept_older=None)` and `unlock(pin, *, accept_older=None)`, which raise `vaults.NotNewest` and take its `why` back as the yes; `verify_pin`, which raises `vaults.Locked` in its place.
- Produces, in the web layer: the answer `409` with `{"ok": false, "error": <message>, "older": <why>}` from `/api/pin/set`, `/api/pin/verify` and `/api/file/read`, and the field `accept_older` in the body of the last two: the `older` text of that answer, sent back.

What each place does with a file that is older than the record, or when the record cannot be read:

| Where | What happens |
|---|---|
| `vaults.unlock` | Raises `NotNewest`, and writes nothing. With the reason handed back in `accept_older` it opens the file and makes it the newest; if that cannot be recorded, it raises and hands out nothing. A yes to another reason is refused with the reason the file has now. A record that could not be read is begun again on that yes, and nowhere else |
| `vaults.read`, `vaults.update` (a key held by a session) | Raise `Locked`, as for any file the session may no longer use |
| `vaults.confirm` (a passphrase asked again) | Raises `NotNewest`. It never moves the record |
| `vaults.Review` (the files of a change of passphrase, and a file that is adopted) | `settle()` raises `NotNewest` with the path of the file, unless the newest file of the same vault is in the same review. Reviewing moves nothing. `written()`, which `change_pin` calls after its last write, moves the record on to what the newest file of each vault became: the copy that was let through has been rewritten too, and only the record tells the two apart from then on |
| `vaults.opens` (first set-up checks that the passphrase opens a file that is already there) | Asks nothing and remembers nothing: the unlock that follows does |
| `password_utils.verify_pin` (a passphrase asked inside a session) | Raises `Locked`: the session ends, and the next unlock asks |
| `/api/pin/verify`, `/api/pin/set`, `/api/file/read` | Answer `409` with the reason. No attempt is counted |
| `/api/pin/confirm`, `/api/pin/plan`, `/api/pin/change`, `/api/path`, when the active vault is the older copy | `401`: the session is gone |
| `/api/pin/plan`, `/api/pin/change`, when another registered vault is the older copy and the newest file of that vault is not registered | `400` with the message, which names the file and says where to look. Nothing is written and no attempt is counted |
| `/api/path`, when the file it points to is the older copy | `400` with the message. Nothing is written, the record does not move and no attempt is counted. Once the person has taken the file in **Open File**, the same request goes through. A file that is not older is compared and not recorded: the unlock that follows the change records it, after the settings are written |
| The console | Prints the reason and asks for `use this copy` |

Where the record cannot be written, an unlock, a read and a save go on all the same and the record stays behind (`_follow`). The next file accepted tries again.

The three reasons, exactly:

- `This file is save {n} of the vault. The last one this computer opened was save {m}. Anything saved after save {n} is not in this file.` when the key and the epoch are the same.
- `This file comes from before the key of the vault was last replaced, or from another copy of the vault. Anything saved since then is not in this file.` otherwise.
- `This computer's record of the vaults it has opened cannot be read, so it cannot tell whether this file is the newest one.` when the record cannot be read.

- [ ] **Step 1: Write the failing tests of the module**

`tests/test_vaults.py`, whole:

```python
"""VAULT4 files as an unlocked session uses them. Synthetic data only."""
import base64
import hashlib
import json
import os
from pathlib import Path
import tempfile
import time
import unittest
from unittest.mock import patch

from cryptography.fernet import Fernet

from src import seen, vault, vault4, vaults
from src.vault import VaultError
from src.vault4 import codec, keys, layout

MASTER = "pelican lantern canyon frost"
NEXT = "cobalt meadow pebble evening"
ITEM = dict(site="example.invalid", username="demo", password='  á<&"₿, test  ')
OTHER = dict(site="second.invalid", username="demo two", password="sample")
OLDER = ("This file is save 1 of the vault. The last one this computer opened was save 2. "
         "Anything saved after save 1 is not in this file.")


def texts(entries):
    return [{name: entry[name] for name in ("site", "username", "password")} for entry in entries]


def vault3(records, secret):
    """A 1.2.2 file, written here without the app's own writer."""
    salt = os.urandom(16)
    key = Fernet.generate_key()
    wrapping = base64.urlsafe_b64encode(hashlib.pbkdf2_hmac("sha256", secret.encode(), salt, 600_000))
    return b"[VAULT3]" + b"$".join((base64.b64encode(salt), Fernet(wrapping).encrypt(key),
                                     Fernet(key).encrypt(json.dumps(records).encode())))


class Files(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name).resolve() / "active.vault"
        self.memory = seen.Memory(self.path.with_name(seen.NAME))
        vault.atomic_write(self.path, vaults.fresh([ITEM], MASTER))
        self.held, self.entries = vaults.unlock(self.path, MASTER, self.memory)

    def add(self, held=None):
        vaults.update(self.path, held or self.held, lambda entries: entries + [vault4.new_entry(**OTHER)], self.memory)

    def count(self, data, passphrase, **options):
        """What a review of this one file answers."""
        review = vaults.Review(self.memory)
        answer = review.count(self.path, data, passphrase, **options)
        review.settle()
        return answer

    def successor(self, data, current, new, **options):
        review = vaults.Review(self.memory)
        answer = review.successor(self.path, data, current, new, **options)
        review.settle()
        return answer

    def assert_locked(self, held):
        before = self.path.read_bytes(), held.header
        with self.assertRaisesRegex(vaults.Locked, "Session locked"):
            vaults.read(self.path, held, self.memory)
        with self.assertRaises(vaults.Locked):
            self.add(held)
        self.assertEqual(before, (self.path.read_bytes(), held.header))

    def test_a_fresh_vault_opens_with_its_passphrase_only(self):
        started = int(time.time())
        data = vaults.fresh([ITEM, OTHER], MASTER)
        self.assertTrue(data.startswith(b"[VAULT4]"))
        for secret in (ITEM["password"], "example.invalid", MASTER):
            self.assertNotIn(secret.encode(), data)
        opened = codec.open_with_passphrase(data, MASTER)
        self.assertEqual(texts(opened.entries), [ITEM, OTHER])
        self.assertEqual(len({entry["id"] for entry in opened.entries}), 2)
        for entry in opened.entries:
            self.assertRegex(entry["id"], "^[0-9a-f]{32}$")
            self.assertTrue(started <= entry["updated"] <= int(time.time()))
        self.assertEqual((opened.header.epoch, opened.header.revision), (1, 1))
        self.assertEqual(opened.header.slot.params, vault4.KdfParams())
        self.assertEqual(codec.open_with_passphrase(vaults.fresh([], MASTER), MASTER).entries, [])
        with self.assertRaises(codec.PassphraseRefused):
            codec.open_with_passphrase(data, NEXT)

    def test_fresh_refuses_records_it_cannot_store(self):
        for record in (dict(ITEM, password=""), dict(ITEM, site="\ud800"), dict(ITEM, username=7)):
            with self.assertRaisesRegex(VaultError, "Invalid entry"):
                vaults.fresh([ITEM, record], MASTER)
        for secret in ("", None):
            with self.assertRaisesRegex(VaultError, "Passphrase required"):
                vaults.fresh([ITEM], secret)

    def test_a_fresh_vault_is_read_back_with_the_passphrase_before_it_is_handed_out(self):
        wrong_records = vaults.fresh([OTHER], MASTER)
        wrong_passphrase = vaults.fresh([ITEM], NEXT)
        with patch.object(codec, "create", return_value=wrong_records), \
                self.assertRaisesRegex(VaultError, "Could not verify conversion"):
            vaults.fresh([ITEM], MASTER)
        with patch.object(codec, "create", return_value=wrong_passphrase), self.assertRaises(VaultError):
            vaults.fresh([ITEM], MASTER)

    def test_unlock_gives_the_key_and_the_header_and_hides_them(self):
        self.assertIsInstance(self.held, vaults.Held)
        self.assertEqual(len(self.held.master_key), 32)
        self.assertEqual(self.held.header, codec.open_with_passphrase(self.path.read_bytes(), MASTER).header)
        self.assertEqual(texts(self.entries), [ITEM])
        for text in (repr(self.held), str(self.held)):
            self.assertNotIn(self.held.master_key.hex(), text)
            self.assertNotIn(str(self.held.master_key), text)

    def test_unlock_says_what_is_wrong_with_a_file(self):
        with self.assertRaises(codec.PassphraseRefused):
            vaults.unlock(self.path, NEXT, self.memory)
        data = self.path.read_bytes()
        self.path.write_bytes(data[:-1] + bytes([data[-1] ^ 1]))
        with self.assertRaisesRegex(VaultError, "Cannot authenticate") as damaged:
            vaults.unlock(self.path, MASTER, self.memory)
        self.assertNotIsInstance(damaged.exception, codec.PassphraseRefused)
        self.path.write_bytes(vault3([ITEM], MASTER))
        with self.assertRaisesRegex(VaultError, "Older vault format"):
            vaults.unlock(self.path, MASTER, self.memory)
        self.path.unlink()
        with self.assertRaisesRegex(VaultError, "Vault file missing"):
            vaults.unlock(self.path, MASTER, self.memory)

    def test_read_and_update_follow_the_file(self):
        self.assertEqual(vaults.read(self.path, self.held, self.memory), self.entries)
        self.add()
        self.assertEqual(self.held.header.revision, 2)
        self.assertEqual(texts(vaults.read(self.path, self.held, self.memory)), [ITEM, OTHER])
        # Another session with the same key that saw only the first revision follows along.
        behind = vaults.Held(self.held.master_key, vaults.unlock(self.path, MASTER, self.memory)[0].header)
        self.add()
        self.assertEqual(texts(vaults.read(self.path, behind, self.memory)), [ITEM, OTHER, OTHER])
        self.assertEqual((behind.header, self.held.header.revision), (self.held.header, 3))
        opened = codec.open_with_passphrase(self.path.read_bytes(), MASTER)
        self.assertEqual((opened.header, opened.master_key), (self.held.header, self.held.master_key))
        self.assertEqual(opened.entries[0], self.entries[0])  # an entry that was not edited keeps id and time

    def test_a_change_that_fails_leaves_the_file_and_the_session_alone(self):
        before = self.path.read_bytes(), self.held.header

        def refuse(entries):
            raise VaultError("Entry not found.")

        for change, message in ((refuse, "Entry not found"),
                                (lambda entries: entries + [dict(ITEM)], "Invalid entry"),
                                (lambda entries: entries + entries, "Invalid vault"),
                                (lambda entries: "text", "Invalid vault")):
            with self.assertRaisesRegex(VaultError, message):
                vaults.update(self.path, self.held, change, self.memory)
            self.assertEqual(before, (self.path.read_bytes(), self.held.header))
        self.assertEqual(texts(vaults.read(self.path, self.held, self.memory)), [ITEM])

    def older_copy(self):
        """Put the first file back after a second save."""
        first = self.path.read_bytes()
        self.add()
        self.path.write_bytes(first)

    def test_an_older_copy_put_back_locks_the_session(self):
        self.older_copy()
        self.assert_locked(self.held)

    def test_an_older_copy_is_refused_at_unlock_until_the_person_takes_it(self):
        self.older_copy()
        record = self.memory.path.read_bytes()
        with self.assertRaises(vaults.NotNewest) as refused:
            vaults.unlock(self.path, MASTER, self.memory)
        self.assertEqual(refused.exception.why, OLDER)
        self.assertEqual(str(refused.exception), OLDER + " Open it with Open File to review it first.")
        self.assertNotIsInstance(refused.exception, (vaults.Locked, codec.PassphraseRefused))
        self.assertEqual(self.memory.path.read_bytes(), record)
        with self.assertRaises(codec.PassphraseRefused):  # who does not have the passphrase is told nothing else
            vaults.unlock(self.path, NEXT, self.memory, accept_older=OLDER)
        # The yes is the reason that was given, handed back. Anything else is not a yes to this file.
        for other in (True, 1, "yes", OLDER + " ", [OLDER], vaults.UNREADABLE):
            with self.assertRaises(vaults.NotNewest) as again:
                vaults.unlock(self.path, MASTER, self.memory, accept_older=other)
            self.assertEqual(again.exception.why, OLDER)
        self.assertEqual(self.memory.path.read_bytes(), record)
        held, entries = vaults.unlock(self.path, MASTER, self.memory, accept_older=OLDER)
        self.assertEqual((held.header.revision, texts(entries)), (1, [ITEM]))
        # From then on it is the newest: it opens without a question and the next save goes on from it.
        held = vaults.unlock(self.path, MASTER, self.memory)[0]
        self.add(held)
        self.assertEqual((held.header.revision, self.memory.newest(held.header.vault_id)), (2, seen.Mark.of(held.header)))

    def test_a_copy_from_before_a_new_key_is_refused_in_its_own_words(self):
        first = self.path.read_bytes()
        self.path.write_bytes(self.successor(first, MASTER, NEXT, rotate=True)[1])
        self.assertEqual(vaults.unlock(self.path, NEXT, self.memory)[0].header.epoch, 2)
        self.path.write_bytes(first)
        with self.assertRaises(vaults.NotNewest) as refused:
            vaults.unlock(self.path, MASTER, self.memory)
        self.assertEqual(refused.exception.why, "This file comes from before the key of the vault was last replaced, or "
                         "from another copy of the vault. Anything saved since then is not in this file.")
        self.assert_locked(self.held)  # the session that still holds the retired key, and exactly this file

    def test_what_another_session_saved_is_not_lost_to_an_older_copy(self):
        other = vaults.Held(self.held.master_key, self.held.header)  # a second session that read the first file
        self.older_copy()  # the first one saves, and the first file comes back
        self.assert_locked(other)  # the second holds exactly this file, and may still not use it

    def test_the_record_follows_the_file_and_never_runs_ahead(self):
        def mark():
            return self.memory.newest(self.held.header.vault_id)

        self.assertEqual(mark(), seen.Mark.of(self.held.header))
        self.add()
        self.assertEqual((mark().revision, mark()), (2, seen.Mark.of(self.held.header)))
        write = vault.atomic_write

        def without(failing):
            def fail(path, data):
                if Path(path) == failing:
                    raise OSError("no space left")
                write(path, data)
            return patch.object(vault, "atomic_write", side_effect=fail)

        with without(self.path), self.assertRaises(OSError):  # the file was not written: the record stays
            self.add()
        self.assertEqual((mark().revision, self.held.header.revision), (2, 2))
        for use in (self.add, lambda: vaults.read(self.path, self.held, self.memory),
                    lambda: vaults.unlock(self.path, MASTER, self.memory)):
            with without(self.memory.path):  # the record cannot be written: the save is not a failed one for it
                use()
            self.assertEqual((mark().revision, self.held.header.revision), (2, 3))
        withheld = patch.object(seen.Memory, "record", side_effect=seen.Unreadable("withheld for a moment"))
        with withheld:  # nor when the record cannot be read at that moment
            self.assertEqual(texts(vaults.read(self.path, self.held, self.memory)), [ITEM, OTHER, OTHER])
        self.assertEqual(mark().revision, 2)
        # The record is behind the file, never ahead of it, and the next file accepted moves it on.
        self.assertEqual(texts(vaults.read(self.path, self.held, self.memory)), [ITEM, OTHER, OTHER])
        self.assertEqual((mark().revision, mark()), (3, seen.Mark.of(self.held.header)))

    def test_an_older_copy_is_not_handed_out_when_taking_it_cannot_be_recorded(self):
        other = self.path.with_name("other.vault")
        vault.atomic_write(other, vaults.fresh([OTHER], MASTER))
        vaults.unlock(other, MASTER, self.memory)  # the record holds another vault too
        self.older_copy()
        record = self.memory.path.read_bytes()
        with patch.object(vault, "atomic_write", side_effect=OSError("no space left")), self.assertRaises(OSError):
            vaults.unlock(self.path, MASTER, self.memory, accept_older=OLDER)
        # The record could be read when the file was compared and is withheld when the yes is to be kept:
        # it is not begun again, which would drop the other vault from it.
        read = vault.contents
        reads = []

        def withheld(path):
            reads.append(Path(path))
            if reads.count(self.memory.path) == 2:
                raise PermissionError("held by another program")
            return read(path)

        with patch.object(vault, "contents", side_effect=withheld), self.assertRaises(seen.Unreadable):
            vaults.unlock(self.path, MASTER, self.memory, accept_older=OLDER)
        self.assertEqual((self.memory.path.read_bytes(), reads.count(self.memory.path)), (record, 2))
        self.assert_locked(self.held)

    def test_a_record_that_cannot_be_read_refuses_until_the_person_takes_the_file(self):
        for damage in (b"not the record", b"[]", b'{"a": 1}', b"\xff"):
            with self.subTest(damage):
                self.memory.path.write_bytes(damage)
                with self.assertRaises(vaults.NotNewest) as refused:
                    vaults.unlock(self.path, MASTER, self.memory)
                self.assertEqual(refused.exception.why, "This computer's record of the vaults it has opened cannot be "
                                 "read, so it cannot tell whether this file is the newest one.")
                self.assert_locked(self.held)
                with self.assertRaises(vaults.NotNewest):  # a yes to an older save is not a yes to this
                    vaults.unlock(self.path, MASTER, self.memory, accept_older=OLDER)
                self.assertEqual(self.memory.path.read_bytes(), damage)
                held = vaults.unlock(self.path, MASTER, self.memory, accept_older=refused.exception.why)[0]
                self.assertEqual(self.memory.newest(held.header.vault_id), seen.Mark.of(held.header))
                self.assertEqual(vaults.read(self.path, self.held, self.memory), self.entries)

    def test_a_review_refuses_an_older_copy_names_it_and_remembers_nothing(self):
        reviews = (lambda data: self.count(data, MASTER),
                   lambda data: self.successor(data, MASTER, NEXT),
                   lambda data: self.successor(data, MASTER, NEXT, rotate=True))
        # The newest file, and one that is newer than the record, are reviewed and the record stays where it was.
        newest = self.path.read_bytes()
        newer = codec.save(codec.open_with_passphrase(newest, MASTER), self.entries)
        record = self.memory.path.read_bytes()
        for review in reviews:
            for data in (newest, newer):
                review(data)
        self.assertEqual(self.memory.path.read_bytes(), record)
        self.older_copy()
        record = self.memory.path.read_bytes()
        for review in reviews:
            with self.assertRaises(vaults.NotNewest) as refused:
                review(self.path.read_bytes())
            self.assertEqual(str(refused.exception), f"{self.path}: {OLDER} Open it with Open File to review it first.")
            self.assertEqual(refused.exception.why, OLDER)
        self.assertEqual(self.memory.path.read_bytes(), record)

    def test_an_older_copy_passes_a_review_only_beside_the_newest_file_of_its_vault(self):
        stale = self.path.read_bytes()  # save 1, as a vault moved by copying leaves it behind
        self.add()
        newest = self.path.read_bytes()  # save 2, the newest this computer has accepted
        unknown = vaults.fresh([OTHER], MASTER)  # another vault, which the record does not know
        record = self.memory.path.read_bytes()

        def review(files, **options):
            review = vaults.Review(self.memory)
            answers = [review.successor(f"file {number}", data, MASTER, NEXT, **options)[0]
                       for number, data in enumerate(files, 1)]
            review.settle()
            return answers

        for rotate in (False, True):
            self.assertEqual(review([newest, stale], rotate=rotate), [2, 1])
            self.assertEqual(review([stale, unknown, newest], rotate=rotate), [1, 1, 2])
            # Alone, twice, or beside the newest file of another vault, the older copy is refused by name.
            for files, named in (([stale], "file 1"), ([stale, stale], "file 1"), ([unknown, stale], "file 2")):
                with self.assertRaises(vaults.NotNewest) as refused:
                    review(files, rotate=rotate)
                self.assertEqual(str(refused.exception), f"{named}: {OLDER} Open it with Open File to review it first.")
        self.assertEqual(self.memory.path.read_bytes(), record)

    def left_behind(self, rotate):
        """A vault moved by copying, then a change of passphrase over both files. Returns the file left behind."""
        left = self.path.with_name("left.vault")
        left.write_bytes(self.path.read_bytes())  # save 1 stays under another name
        self.add()  # and the vault itself goes on to save 2
        review = vaults.Review(self.memory)
        files = [(left, left.read_bytes()), (self.path, self.path.read_bytes())]
        rewritten = [review.successor(path, data, MASTER, NEXT, rotate=rotate)[1] for path, data in files]
        review.settle()
        record = self.memory.path.read_bytes()
        for (path, _), data in zip(files, rewritten):
            path.write_bytes(data)
        self.assertEqual(self.memory.path.read_bytes(), record)  # the review itself moved nothing
        review.written()
        return left

    def test_a_change_that_is_written_leaves_the_copy_that_was_let_through_an_older_copy(self):
        left = self.left_behind(rotate=False)
        with self.assertRaises(vaults.NotNewest) as refused:
            vaults.unlock(left, NEXT, self.memory)
        self.assertEqual(refused.exception.why, "This file is save 2 of the vault. The last one this computer opened "
                         "was save 3. Anything saved after save 2 is not in this file.")
        held, entries = vaults.unlock(self.path, NEXT, self.memory)
        self.assertEqual((texts(entries), self.memory.newest(held.header.vault_id)), ([ITEM, OTHER], seen.Mark.of(held.header)))

    def test_with_a_new_key_the_complete_file_is_not_taken_for_the_old_one(self):
        left = self.left_behind(rotate=True)
        with self.assertRaises(vaults.NotNewest) as refused:
            vaults.unlock(left, NEXT, self.memory)
        self.assertEqual(refused.exception.why, "This file comes from before the key of the vault was last replaced, or "
                         "from another copy of the vault. Anything saved since then is not in this file.")
        held, entries = vaults.unlock(self.path, NEXT, self.memory)
        self.assertEqual((texts(entries), held.header.epoch, self.memory.newest(held.header.vault_id)),
                         ([ITEM, OTHER], 2, seen.Mark.of(held.header)))

    def test_the_record_follows_the_newest_file_of_a_vault_whatever_the_order(self):
        first = self.path.read_bytes()
        self.add()
        second = self.path.read_bytes()
        # The newer file wins wherever it stands. Of two that are the same, the first one met does: with a
        # new key each becomes a copy of its own, and the first is the active vault when it is among them.
        cases = (([first, second], False, 1), ([second, first], False, 0), ([first, second], True, 1),
                 ([second, first], True, 0), ([second, second], True, 0))
        for number, (files, rotate, winner) in enumerate(cases):
            memory = seen.Memory(self.path.with_name(f"unknown-{number}.json"))  # a computer that knows no vault
            review = vaults.Review(memory)
            rewritten = [review.successor("a file", data, MASTER, NEXT, rotate=rotate)[1] for data in files]
            review.settle()
            self.assertFalse(memory.path.exists())
            review.written()
            became = codec.open_with_passphrase(rewritten[winner], NEXT).header
            self.assertEqual(memory.newest(became.vault_id), seen.Mark.of(became))

    def test_a_review_that_wrote_nothing_or_cannot_write_the_record_moves_nothing(self):
        record = self.memory.path.read_bytes()
        review = vaults.Review(self.memory)
        self.assertEqual(review.count(self.path, self.path.read_bytes(), MASTER), 1)
        review.settle()
        review.written()  # a plan counts and rewrites nothing: there is nothing to follow
        self.assertEqual(self.memory.path.read_bytes(), record)
        review = vaults.Review(self.memory)
        review.successor(self.path, self.path.read_bytes(), MASTER, NEXT)
        with patch.object(vault, "atomic_write", side_effect=OSError("no space left")):
            review.written()  # the files are written by then: the change is not a failed one for it
        self.assertEqual(self.memory.path.read_bytes(), record)

    def test_a_review_cannot_tell_without_the_record(self):
        self.memory.path.write_bytes(b"not the record")
        review = vaults.Review(self.memory)
        self.assertEqual([review.count(name, self.path.read_bytes(), MASTER) for name in ("first", "second")], [1, 1])
        with self.assertRaises(vaults.NotNewest) as refused:
            review.settle()
        self.assertEqual(str(refused.exception), "first: This computer's record of the vaults it has opened cannot be "
                         "read, so it cannot tell whether this file is the newest one. Open it with Open File to "
                         "review it first.")
        self.assertEqual(self.memory.path.read_bytes(), b"not the record")

    def test_a_passphrase_asked_again_compares_and_remembers_nothing(self):
        newest = self.path.read_bytes()
        record = self.memory.path.read_bytes()
        self.path.write_bytes(codec.save(codec.open_with_passphrase(newest, MASTER), self.entries))
        vaults.confirm(self.path, MASTER, self.memory)  # newer than the record: confirmed, and not taken in
        self.assertEqual(self.memory.path.read_bytes(), record)
        with self.assertRaises(codec.PassphraseRefused):
            vaults.confirm(self.path, NEXT, self.memory)
        self.path.write_bytes(newest)
        self.older_copy()
        record = self.memory.path.read_bytes()
        with self.assertRaises(codec.PassphraseRefused):  # who does not have the passphrase is told nothing else
            vaults.confirm(self.path, NEXT, self.memory)
        with self.assertRaises(vaults.NotNewest) as refused:
            vaults.confirm(self.path, MASTER, self.memory)
        self.assertEqual((refused.exception.why, self.memory.path.read_bytes()), (OLDER, record))
        self.path.unlink()
        with self.assertRaisesRegex(VaultError, "Vault file missing"):
            vaults.confirm(self.path, MASTER, self.memory)

    def test_opens_compares_nothing_and_remembers_nothing(self):
        self.older_copy()
        record = self.memory.path.read_bytes()
        vaults.opens(self.path, MASTER)
        with self.assertRaises(codec.PassphraseRefused):
            vaults.opens(self.path, NEXT)
        self.assertEqual(self.memory.path.read_bytes(), record)

    def test_each_vault_has_its_own_place_in_the_record(self):
        other = self.path.with_name("other.vault")
        vault.atomic_write(other, vaults.fresh([OTHER], MASTER))
        held = vaults.unlock(other, MASTER, self.memory)[0]
        self.older_copy()
        with self.assertRaises(vaults.NotNewest):
            vaults.unlock(self.path, MASTER, self.memory)
        self.assertEqual(texts(vaults.read(other, held, self.memory)), [OTHER])

    def test_a_new_passphrase_or_a_new_key_locks_the_session(self):
        opened = codec.open_with_passphrase(self.path.read_bytes(), MASTER)
        self.path.write_bytes(codec.change_passphrase(opened, NEXT))
        self.assert_locked(self.held)
        held = vaults.unlock(self.path, NEXT, self.memory)[0]
        self.assertEqual(held.master_key, self.held.master_key)
        self.path.write_bytes(codec.rotate(codec.open_with_passphrase(self.path.read_bytes(), NEXT), NEXT))
        self.assert_locked(held)
        self.assertNotEqual(vaults.unlock(self.path, NEXT, self.memory)[0].master_key, held.master_key)

    def test_a_header_rewritten_by_someone_who_holds_the_key_locks_the_session(self):
        parts = layout.unpack(self.path.read_bytes())
        payload = keys.unseal(keys.content_key(self.held.master_key, parts.content_salt), parts.nonce,
                              parts.ciphertext, parts.aad)
        for claim in (dict(epoch=2), dict(key_id="ef" * 16), dict(vault_id="ef" * 16)):
            header = json.dumps(dict(json.loads(parts.header), **claim), sort_keys=True,
                                separators=(",", ":")).encode("ascii")
            salt, nonce = os.urandom(32), os.urandom(12)
            sealed = keys.seal(keys.content_key(self.held.master_key, salt), nonce, payload, layout.aad(header))
            self.path.write_bytes(layout.pack(layout.Parts(header, salt, nonce, sealed)))
            self.assertEqual(codec.open_with_key(self.path.read_bytes(), self.held.master_key).entries, self.entries)
            self.assert_locked(self.held)

    def test_another_file_in_its_place_locks_or_is_reported(self):
        good = self.path.read_bytes()
        for other in (vaults.fresh([ITEM], MASTER), good[:-1] + bytes([good[-1] ^ 1]), b"[VAULT4]garbage"):
            self.path.write_bytes(other)
            self.assert_locked(self.held)
        self.path.write_bytes(vault3([ITEM], MASTER))
        for use in (lambda: vaults.read(self.path, self.held, self.memory), self.add):
            with self.assertRaisesRegex(VaultError, "Older vault format") as older:
                use()
            self.assertNotIsInstance(older.exception, vaults.Locked)
        self.path.unlink()
        with self.assertRaisesRegex(VaultError, "Vault file missing") as missing:
            vaults.read(self.path, self.held, self.memory)
        self.assertNotIsInstance(missing.exception, vaults.Locked)
        self.assertTrue(issubclass(vaults.Locked, VaultError))

    def test_a_vault4_file_keeps_its_identity_under_a_new_passphrase(self):
        data = self.path.read_bytes()
        self.assertEqual(self.count(data, MASTER), 1)
        count, changed = self.successor(data, MASTER, NEXT)
        after = codec.open_with_passphrase(changed, NEXT)
        old = self.held.header
        self.assertEqual((count, after.entries, after.master_key), (1, self.entries, self.held.master_key))
        self.assertEqual((after.header.vault_id, after.header.key_id, after.header.epoch, after.header.revision),
                         (old.vault_id, old.key_id, 1, 2))
        self.assertNotEqual(after.header.slot, old.slot)
        with self.assertRaises(codec.PassphraseRefused):
            codec.open_with_passphrase(changed, MASTER)
        # With rotate the key is replaced too, which is what shuts out the previous passphrase for good.
        count, rotated = self.successor(data, MASTER, NEXT, rotate=True)
        after = codec.open_with_passphrase(rotated, NEXT)
        self.assertEqual((count, after.entries), (1, self.entries))
        self.assertEqual((after.header.vault_id, after.header.epoch, after.header.revision), (old.vault_id, 2, 1))
        self.assertNotEqual(after.header.key_id, old.key_id)
        self.assertNotEqual(after.master_key, self.held.master_key)
        for use in (lambda: self.count(data, NEXT), lambda: self.successor(data, NEXT, MASTER)):
            with self.assertRaises(codec.PassphraseRefused):
                use()

    def test_an_older_file_becomes_a_new_vault(self):
        for records in ([ITEM, OTHER], []):
            data = vault3(records, MASTER)
            self.assertEqual(self.count(data, MASTER), len(records))
            count, converted = self.successor(data, MASTER, NEXT, rotate=True)
            opened = codec.open_with_passphrase(converted, NEXT)
            self.assertEqual((count, texts(opened.entries)), (len(records), records))
            self.assertEqual((opened.header.epoch, opened.header.revision), (1, 1))
            for use in (lambda: self.count(data, NEXT), lambda: self.successor(data, NEXT, MASTER)):
                with self.assertRaisesRegex(VaultError, "Cannot authenticate"):
                    use()
        with self.assertRaisesRegex(VaultError, "Invalid entry"):
            self.successor(vault3([dict(ITEM, password="\ud800")], MASTER), MASTER, NEXT)

    def test_records_without_authentication_need_the_confirmed_upgrade(self):
        plain = json.dumps(ITEM).encode() + b"\n"
        for use in (lambda **options: self.count(plain, MASTER, **options),
                    lambda **options: self.successor(plain, MASTER, NEXT, **options)):
            with self.assertRaisesRegex(VaultError, "Legacy"):
                use()
        self.assertEqual(self.count(plain, MASTER, legacy=True), 1)
        count, converted = self.successor(plain, MASTER, NEXT, legacy=True)
        self.assertEqual((count, texts(codec.open_with_passphrase(converted, NEXT).entries)), (1, [ITEM]))
        with self.assertRaisesRegex(VaultError, "No readable entries"):
            self.successor(b"\n", MASTER, NEXT, legacy=True)


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run them to see them fail**

Run: `python -m unittest discover -s tests -p "test_vaults.py" -v`
Expected: 30 errors, each `TypeError: unlock() takes 2 positional arguments but 3 were given`.

- [ ] **Step 3: Write the module**

`src/vaults.py`, whole:

```python
"""VAULT4 files as a session uses them: the only place where the app touches one."""
from dataclasses import dataclass

from . import seen, vault
from .vault import VaultError
from .vault4 import codec, entries, layout


class Locked(VaultError):
    """The held key is no longer accepted for the file."""


class NotNewest(VaultError):
    """The file cannot be taken for the newest of its vault on this computer.

    `why` says it to the person in full sentences. The message adds what to do where nothing asks
    them: the place that lets them look at the file and decide is Open File. Where several files
    were looked at, the message begins with the path of the one it is about.
    """

    def __init__(self, why, path=None):
        about = f"{path}: " if path else ""
        super().__init__(f"{about}{why} Open it with Open File to review it first.")
        self.why = why


@dataclass(repr=False)  # no generated repr: it would print the key
class Held:
    master_key: bytes
    header: layout.Header  # of the file last accepted, so reading and writing move it forward


def _stored(path):
    data = vault.contents(path)
    if data is None:
        raise VaultError("Vault file missing. Restore it before continuing.")
    if not data.startswith(layout.PREFIX):
        raise VaultError("Older vault format. Upgrade or re-encrypt this file first.")
    return data


UNREADABLE = ("This computer's record of the vaults it has opened cannot be read, so it cannot tell whether "
              "this file is the newest one.")


def _behind(header, memory):
    """Why the file with this header cannot be taken for the newest of its vault, or None when it can."""
    try:
        mark = memory.newest(header.vault_id)
    except seen.Unreadable:
        return UNREADABLE
    if mark is None or layout.not_older(header, mark):
        return None
    if (header.key_id, header.epoch) == (mark.key_id, mark.epoch):
        return (f"This file is save {header.revision} of the vault. The last one this computer opened was save "
                f"{mark.revision}. Anything saved after save {header.revision} is not in this file.")
    return ("This file comes from before the key of the vault was last replaced, or from another copy of the "
            "vault. Anything saved since then is not in this file.")


def _follow(header, memory):
    """Move the record on to a file that was just accepted or written, if it can be written.

    A record that stays behind takes nothing from the person: it only tells less, and the next
    file accepted moves it again. So a save that is in the file is never reported as failed for it.
    """
    try:
        memory.record(header)
    except (OSError, VaultError):
        pass


def opens(path, passphrase):
    """Raise unless the passphrase opens the file. Nothing is compared and nothing is remembered."""
    codec.open_with_passphrase(_stored(path), passphrase)


def confirm(path, passphrase, memory):
    """Raise unless the passphrase opens the file and the file is not an older copy. Nothing is remembered.

    This is for the passphrase asked again inside a session, and for the file a change of path points
    to. It hands out no key and takes no file for the newest.
    """
    why = _behind(codec.open_with_passphrase(_stored(path), passphrase).header, memory)
    if why:
        raise NotNewest(why)


def unlock(path, passphrase, memory, *, accept_older=None):
    """The key and the entries of a file that the passphrase opens.

    A file that is older than the newest one this computer has accepted for the vault is refused
    with `NotNewest`. `accept_older` is the person's yes: the reason they were given, handed back.
    With it the file is taken, and from then on it is the newest. A yes to another reason is not a
    yes to this file: it is refused again, with the reason it has now.
    """
    opened = codec.open_with_passphrase(_stored(path), passphrase)
    why = _behind(opened.header, memory)
    if not why:
        _follow(opened.header, memory)
    elif why == accept_older:
        # This has to be kept: without it every read that follows is refused. A record that could not
        # be read is begun again here, on the person's yes, and nowhere else.
        memory.record(opened.header, anew=why is UNREADABLE)
    else:
        raise NotNewest(why)
    return Held(opened.master_key, opened.header), opened.entries


def _accept(path, held, memory):
    """The file opened with the held key, if that key may still replace it and the file is not an older copy."""
    data = _stored(path)
    try:
        opened = codec.open_with_key(data, held.master_key)
    except VaultError:
        opened = None
    if opened is None or not codec.may_replace(opened, held.header) or _behind(opened.header, memory):
        raise Locked("Session locked. Unlock again.")
    held.header = opened.header
    _follow(opened.header, memory)
    return opened


def read(path, held, memory):
    return _accept(path, held, memory).entries


def update(path, held, change, memory):
    opened = _accept(path, held, memory)
    data = codec.save(opened, change(opened.entries))
    vault.atomic_write(path, data)
    held.header = codec.open_with_key(data, held.master_key).header
    _follow(held.header, memory)


def _fields(records):
    return [[record[name] for name in entries.TEXT_FIELDS] for record in records]


def fresh(records, passphrase):
    """A new vault holding `records`, opened with the passphrase before it is handed out."""
    data = codec.create([entries.new_entry(*values) for values in _fields(records)], passphrase)
    if _fields(codec.open_with_passphrase(data, passphrase).entries) != _fields(records):
        raise VaultError("Could not verify conversion.")
    return data


class Review:
    """The vault files that one change is about to rewrite, opened with the passphrase they have now.

    An older copy among them is refused. One older copy is let through: the one whose vault has its
    newest file in the same review. A vault moved by copying leaves such a file registered, and
    nothing of that vault is missing from what the change rewrites.

    The review remembers nothing. When the change is in the files, `written` moves the record on to
    what the newest file of each vault became. The copy that was let through has been rewritten as
    well, and from then on only the record tells the two apart.
    """

    def __init__(self, memory):
        self._memory = memory
        self._older = {}  # vault id -> (path, why) of the first older copy met
        self._newest = {}  # vault id -> the header of the newest file met
        self._becomes = {}  # vault id -> the header of what that file is rewritten into

    def _opened(self, path, data, passphrase):
        """The file opened, and whether it is the newest of its vault met so far."""
        opened = codec.open_with_passphrase(data, passphrase)
        header = opened.header
        why = _behind(header, self._memory)
        if why:
            self._older.setdefault(header.vault_id, (path, why))
            return opened, False
        kept = self._newest.get(header.vault_id)
        newest = kept is None or (layout.not_older(header, kept) and not layout.not_older(kept, header))
        if newest:
            self._newest[header.vault_id] = header
        return opened, newest

    def count(self, path, data, passphrase, *, legacy=False):
        """How many entries the file holds."""
        if data.startswith(layout.PREFIX):
            return len(self._opened(path, data, passphrase)[0].entries)
        return len(vault.decode(data, passphrase, migrate=legacy))

    def successor(self, path, data, current, new, *, rotate=False, legacy=False):
        """The entry count and the bytes the file becomes under a new passphrase."""
        if data.startswith(layout.PREFIX):
            opened, newest = self._opened(path, data, current)
            rewrite = codec.rotate if rotate else codec.change_passphrase
            encoded = rewrite(opened, new)
            if newest:
                # Opened with its new passphrase first, like every header the record is given.
                self._becomes[opened.header.vault_id] = codec.open_with_passphrase(encoded, new).header
            return len(opened.entries), encoded
        records = vault.decode(data, current, migrate=legacy)
        return len(records), fresh(records, new)

    def settle(self):
        """Raise `NotNewest` for an older copy whose vault has no newest file in this review.

        Call it after the last file and before anything is written.
        """
        for vault_id, (path, why) in self._older.items():
            if vault_id not in self._newest:
                raise NotNewest(why, path)

    def written(self):
        """Move the record on to what the newest file of each vault became.

        Call it once the change is in the files, and not before: the record may stay behind a file
        and may never run ahead of one. Like every move of the record after a write, it does not
        fail when the record cannot be written.
        """
        for header in self._becomes.values():
            _follow(header, self._memory)
```

- [ ] **Step 4: Run them**

Run: `python -m unittest discover -s tests -p "test_vaults.py" -v`
Expected: 30 tests, OK.

- [ ] **Step 5: Hand the record in from the profile**

In `src/password_utils.py`, twenty-four replacements.

Replace

```python
from . import rotation, vault, vault4, vaults
```

with

```python
from . import rotation, seen, vault, vault4, vaults
```

Replace

```python
        raise VaultError("Vault busy. Try again.") from None
```

with

```python
        raise VaultError("Vault busy. Try again.") from None


def _memory():
    """What this computer remembers of its vaults: a file beside the settings, under the same lock."""
    return seen.Memory(ENV_FILE_PATH.parent / seen.NAME)
```

Replace

```python
def _finish_rotation(values, records):
```

with

```python
def _finish_rotation(values, records, written=None):
```

Replace

```python
    rotation.apply(directory, records)
```

with

```python
    rotation.apply(directory, records)
    if written:
        # Every vault is in place. The record follows now, whatever becomes of the settings below.
        written()
```

Replace

```python
                _, encoded = vaults.successor(data, previous, pin)
```

with

```python
                review = vaults.Review(_memory())
                _, encoded = review.successor(target, data, previous, pin)
                review.settle()
```

Replace

```python
                vaults.unlock(target, pin)
```

with

```python
                # Compared here and taken in by the unlock that follows the change: the record does
                # not move before the settings are written.
                vaults.confirm(target, pin, _memory())
```

Replace

```python
def open_file(path, pin):
    """The key of any vault file, or None when the passphrase is refused."""
```

with

```python
def open_file(path, pin, *, accept_older=None):
    """The key of any vault file, or None when the passphrase is refused.

    An older copy of a vault this computer has opened raises `vaults.NotNewest`. `accept_older` is the
    person's yes to it: the reason that exception gave, handed back.
    """
```

Replace

```python
            held, _ = vaults.unlock(path, pin)
```

with

```python
            held, _ = vaults.unlock(path, pin, _memory(), accept_older=accept_older)
```

Replace

```python
def unlock(pin):
```

with

```python
def unlock(pin, *, accept_older=None):
```

Replace

```python
        return open_file(_active(values), pin) if _is_current(values) else None
```

with

```python
        return open_file(_active(values), pin, accept_older=accept_older) if _is_current(values) else None
```

Replace

```python
            return unlock(entered_pin) is not None
```

with

```python
            try:
                vaults.confirm(_active(values), entered_pin, _memory())
            except vault4.PassphraseRefused:
                return False
            except vaults.NotNewest:
                # Inside a session the active file has become an older copy: the session ends, and
                # the next unlock tells the person and asks.
                raise vaults.Locked("Session locked. Unlock again.") from None
            return True
```

Replace

```python
                    vaults.unlock(path, pin)
```

with

```python
                    vaults.opens(path, pin)
```

Replace

```python
    """Run `action` on every registered vault. Returns (path, revision, result) rows and writes nothing."""
```

with

```python
    """Run `action` on every registered vault. Returns the review and its (path, revision, result) rows.

    Nothing is written. An older copy among the vaults is refused, unless the newest file of the same
    vault is among them too.
    """
```

Replace

```python
    legacy = not is_current and len(paths) == 1 and _predates_1_2_1(values)
```

with

```python
    legacy = not is_current and len(paths) == 1 and _predates_1_2_1(values)
    review = vaults.Review(_memory())
```

Replace

```python
        if any(Path(path).samefile(seen) for seen, _, _ in reviewed):
```

with

```python
        if any(Path(path).samefile(other) for other, _, _ in reviewed):
```

Replace

```python
            result = action(data, legacy)
```

with

```python
            result = action(review, path, data, legacy)
```

Replace

```python
    return reviewed
```

with

```python
    review.settle()
    return review, reviewed
```

Replace

```python
        reviewed = _review(_read_env_file(), current,
                           lambda data, legacy: vaults.count(data, current, legacy=legacy))
```

with

```python
        _, reviewed = _review(_read_env_file(), current, lambda review, path, data, legacy: review.count(
            path, data, current, legacy=legacy))
```

Replace

```python
        reviewed = _review(values, current, lambda data, legacy: vaults.successor(
            data, current, new, rotate=rotate, legacy=legacy))
```

with

```python
        review, reviewed = _review(values, current, lambda review, path, data, legacy: review.successor(
            path, data, current, new, rotate=rotate, legacy=legacy))
```

Replace

```python
            _finish_rotation(values, records)
```

with

```python
            _finish_rotation(values, records, review.written)
```

Replace

```python
        vault.atomic_write(path, encoded)
```

with

```python
        vault.atomic_write(path, encoded)
        review.written()  # the vault is in place: the record follows, whatever becomes of the settings below
```

Replace

```python
                for entry in vaults.read(file_path, held)]
```

with

```python
                for entry in vaults.read(file_path, held, _memory())]
```

Replace

```python
        vaults.update(file_path, held, lambda entries: [*entries, vault4.new_entry(site, username, password)])
```

with

```python
        vaults.update(file_path, held, lambda entries: [*entries, vault4.new_entry(site, username, password)],
                      _memory())
```

Replace

```python
        vaults.update(file_path, held, edit)
```

with

```python
        vaults.update(file_path, held, edit, _memory())
```

- [ ] **Step 6: Answer in the web layer and in the console**

In `src/web_app.py`, five replacements.

Replace

```python
    return jsonify(ok=False, error=message), status
```

with

```python
    return jsonify(ok=False, error=message), status


def older(exc):
    """The answer to a passphrase that opens an older copy: why, for the page to ask whether to use it.

    The yes is that reason sent back in `accept_older`. It takes the file only while the reason still holds.
    """
    return jsonify(ok=False, error=str(exc), older=exc.why), 409
```

Replace

```python
        store.set_pin(pin)
        key = store.unlock(pin)
```

with

```python
        store.set_pin(pin)
        try:
            key = store.unlock(pin)
        except vaults.NotNewest as exc:
            return older(exc)
```

Replace

```python
        # Unlocking is the check, so the passphrase is derived only once.
        key = store.unlock(pin)
```

with

```python
        # Unlocking is the check, so the passphrase is derived only once.
        try:
            key = store.unlock(pin, accept_older=g.body.get("accept_older"))
        except vaults.NotNewest as exc:
            return older(exc)
```

Replace

```python
                                         pin=current, previous=previous)
```

with

```python
                                         pin=current, previous=previous)
        except vaults.NotNewest:
            raise  # the phrases were right: being told of an older copy is not a failed attempt
```

Replace

```python
    key = store.open_file(path, g.body.get("pin"))
```

with

```python
    try:
        key = store.open_file(path, g.body.get("pin"), accept_older=g.body.get("accept_older"))
    except vaults.NotNewest as exc:
        return older(exc)
```

In `src/cli.py`, six replacements.

Replace

```python
from src import password_utils as store
```

with

```python
from src import password_utils as store, vaults
```

Replace

```python
    return pin
```

with

```python
    return pin


def open_active(secret):
    """The key of the active vault. An older copy is opened only after the person was told and says so.

    The yes is for the reason that was printed. If the file has another by then, that one is printed
    and the question is asked again.
    """
    yes = None
    while True:
        try:
            return store.unlock(secret, accept_older=yes)
        except vaults.NotNewest as older:
            print(older.why)
            answer = input('Type "use this copy" to open it anyway, or press Enter to leave it: ')
            if answer.strip().lower() != "use this copy":
                raise store.VaultError("Not opened.") from None
            yes = older.why
```

Replace

```python
    return store.unlock(new)
```

with

```python
    return open_active(new)
```

Replace

```python
        return upgrade(secret) if store.requires_upgrade(secret) else store.unlock(secret)
```

with

```python
        return upgrade(secret) if store.requires_upgrade(secret) else open_active(secret)
```

Replace

```python
            held = store.unlock(secret)
```

with

```python
            held = open_active(secret)
```

Replace

```python
        return store.unlock(secret)
```

with

```python
        return open_active(secret)
```

- [ ] **Step 7: The tests of the profile, the web layer and the console**

One test of the web layer said that unlocking again brings the older copy in. It is replaced, and fourteen are added. Two earlier tests change: a backup from before a change of passphrase is now reported as an older copy when it is opened here.

In `tests/test_security.py`, eight replacements.

Replace

```python
HOST = "127.0.0.1:5000"
```

with

```python
HOST = "127.0.0.1:5000"
OLDER = ("This file is save 1 of the vault. The last one this computer opened was save 2. "
         "Anything saved after save 1 is not in this file.")
ASKED = dict(ok=False, older=OLDER, error=OLDER + " Open it with Open File to review it first.")
```

Replace

```python
        store._write_env_file(values)
```

with

```python
        store._write_env_file(values)

    def put_back(self, path=None, secret=MASTER):
        """Save once more into a vault, then put the file from before in its place. Returns that older file."""
        path = Path(path or self.path)
        older = path.read_bytes()
        store.save_password("later.invalid", "demo", "sample", str(path), store.open_file(str(path), secret))
        path.write_bytes(older)
        return older
```

Replace

```python
                self.assertEqual(path.stat().st_mode & 0o077, 0)
```

with

```python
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
```

Replace

```python
        self.assertEqual(self.entries(MASTER, backup), [ITEM])
```

with

```python
        # The backup is left alone: it still opens with the old passphrase. It is an older copy from now
        # on, and the app says so to who opens it here: the change itself moved the record.
        self.assertEqual([{name: entry[name] for name in ITEM} for entry in self.opened(MASTER, backup).entries], [ITEM])
        with self.assertRaises(vaults.NotNewest) as refused:
            store.open_file(str(backup), MASTER)
        self.assertEqual(refused.exception.why, "This file is save 2 of the vault. The last one this computer opened "
                         "was save 3. Anything saved after save 2 is not in this file.")
```

Replace

```python
        store.change_pin(MASTER, NEXT, rotate=True)
        self.assertEqual(config, self.config.read_bytes())
```

with

```python
        store.change_pin(MASTER, NEXT, rotate=True)
        self.assertEqual(config, self.config.read_bytes())
        # The change itself moved the record, before anything opened the new file: the file from before
        # it is an older copy from now on.
        kept = self.home / "kept.vault"
        kept.write_bytes(original)
        with self.assertRaises(vaults.NotNewest):
            store.open_file(str(kept), MASTER)
```

Replace

```python
    def test_an_older_copy_put_back_locks_the_session_until_the_passphrase_is_given(self):
```

with

```python
    def test_an_older_copy_put_back_locks_the_session_and_opens_only_when_the_person_takes_it(self):
```

Replace

```python
        self.assertEqual(self.call("generate", {}, token).status_code, 401)  # the session is gone, not refused once
        token = self.call("pin/verify", {"pin": MASTER}).json["token"]
```

with

```python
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
```

Replace

```python
        self.assertEqual(self.entries(), [OTHER])
```

with

```python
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
```

- [ ] **Step 8: Run the suite**

Run: `python -W error -m unittest discover -s tests -v`
Expected: 218 tests, OK.

- [ ] **Step 9: Commit**

```bash
git add src/vaults.py src/password_utils.py src/web_app.py src/cli.py tests/test_vaults.py tests/test_security.py
git commit -m "Ask the record wherever a vault file is opened, and take an older copy only on a plain yes" -m "Unlocking, Open File, a change of passphrase or of path and first set-up used to take whatever file was there, and a second tab could write over what the first one saved. Now the module that opens vault files asks the record each time. A file that is older is refused with the reason, a session that meets one locks, and the person's yes makes that copy the newest. A file left registered after its vault was moved by copying does not stop a change of passphrase, and a record that cannot be written does not fail a save. The page does not ask yet: it shows the refusal."
```

**Amended after the review of this task.** The first commit of the task, `61f3c1d`, was made from this plan as it stood then: 26 tests of the module, 209 in the suite. Its review found one thing that matters and four small ones, and all five are changed. The files above are given as they stand after the change, and so are the numbers.

- A copy that a change of passphrase lets through is rewritten together with the newest file of its vault, and the record stayed where it was. After the change it could no longer tell the two apart: the copy opened without a question, and with a new key the complete file was reported as the old one. "The next unlock moves the record" holds for the active vault only, and the reviewer reproduced it with three registered files where neither file of the vault is active. Now `Review.written()` moves the record once the change is in the files.
- The yes was the JSON value `true`, so it took whatever file was there when it arrived. Now it is the reason that was given, handed back.
- A change of path recorded the file it points to before the settings were written. Now it compares with `vaults.confirm`, and the unlock that follows records.
- Whether a record is begun again hung on comparing a sentence (`why == UNREADABLE`). Now it is the very object (`why is UNREADABLE`).
- In `_review` a loop variable named `seen` hid the module of that name. It is renamed.

The change is the second commit of the task:

- [ ] **Step 10: Move the record when a change is written, and tie the yes to its reason**

Put the six files in place as Steps 1, 3, 5, 6 and 7 give them, and run the commands of Steps 4 and 8.

```bash
git add src/vaults.py src/password_utils.py src/web_app.py src/cli.py tests/test_vaults.py tests/test_security.py
git commit -m "Move the record when a change of passphrase is written, and tie the yes to its reason" -m "A copy left registered after its vault was moved is let through a change of passphrase beside the newest file of its vault, and both are rewritten. The record stayed where it was, so after the change it could not tell the two apart: the copy opened without a question and, with a new key, the complete file was reported as the old one. Now the record follows the newest file of each vault to what it became, once the change is in the files. The yes to an older copy is the reason that was given, handed back, so it cannot take a file that changed while the question stood. And a change of path compares the file it points to and leaves the record alone until the settings are written."
```

**Amended once more, after the review of that change.** The review of the second commit confirmed its five points and left three small ones. Two are changed here, with a test that the review of Task 4 showed to be missing. The files above are given as they stand after this change too, and so are the numbers.

- The record followed a change of passphrase only after `_finish_rotation` had returned. If the settings could not be written inside it, after every vault was in place, the record stayed behind although nothing had stopped: the gap that `written()` was added to close. Now `_finish_rotation` calls it as soon as the vaults are written, and a change over one vault calls it right after that vault is written.
- The console did not ask again when the file had another reason by the time of the yes: the second refusal ended the program. Now `open_active` asks again, as the page does.
- `test_what_the_record_cannot_tell` now also goes through the limit that had no test: a copy that got a new key on another computer passes as the newer one, and the complete file is then the older one.

Left as it is, with its reason in the ledger of this plan's execution and in the decision log: two different older copies can share one reason (the sentence for a copy from before a new key names no number), so a yes to one takes the other if the file is swapped while the question stands. The explanation is still true of the file that is taken.

The change is the third commit of the task:

- [ ] **Step 11: Let the record follow as soon as the vaults are written, and ask again in the console**

Put `src/password_utils.py`, `src/cli.py` and `tests/test_security.py` in place as Steps 5, 6 and 7 give them, and run the command of Step 8.

```bash
git add src/password_utils.py src/cli.py tests/test_security.py
git commit -m "Let the record follow as soon as the vaults are written, and ask again in the console" -m "A change of passphrase moved the record only after the settings were written too. If that last write failed, every vault was in place and the record was not, and a copy the change had let through could pass for the newest. The record now follows as soon as the vaults are written. In the console, a file that has another reason by the time of the yes is asked about again. A test goes through the limit that had none: a copy that got a new key elsewhere passes as the newer one."
```

---

### Task 3: The question in the page

**Files:**
- Modify: `web/index.html`, `web/app.js`, `tests/browser_native.py`, `README.md`

**Interfaces:**
- Consumes: the `409` answer with `older`, and `accept_older`, which takes that text back as the yes (Task 2).
- Produces: the dialog `#olderModal` with `#olderText`, `#olderRefuse` (**Do not open**) and `#olderAccept` (**Use this copy anyway**); `askOlder(why)`, which resolves `true` only on a yes, and `false` on a no and when the page locks.

The page shows the reason that the server sends and adds no words of its own. The yes it sends is that reason. If the server answers with another one, because the file changed while the question stood, the page asks again. After a no, the unlock dialog says `Not opened.` and its field is empty; **Open File** says the same in the message line. The passphrase is held only while the question stands.

- [ ] **Step 1: The dialog**

In `web/index.html`, two replacements.

Replace

```html
        <p id="confirmPinError" class="error" style="display:none;"></p>
      </div>
    </div>
```

with

```html
        <p id="confirmPinError" class="error" style="display:none;"></p>
      </div>
    </div>

    <!-- A file that is older than the newest one this computer knows, or that it cannot compare: the person is
         told why, and decides. Last, so that it stands over the others. -->
    <div id="olderModal" class="modal">
      <div class="modal-content">
        <h2>⚠️ This file may be an older copy</h2>
        <p id="olderText"></p>
        <div class="path-buttons">
          <button id="olderRefuse" class="btn-primary">Do not open</button>
          <button id="olderAccept" class="btn-secondary">Use this copy anyway</button>
        </div>
      </div>
    </div>
```

Replace

```html
  <script src="app.js?v=12"></script>
```

with

```html
  <script src="app.js?v=13"></script>
```

- [ ] **Step 2: Ask when unlocking and when opening another file**

In `web/app.js`, eight replacements.

Replace

```javascript
let confirmPinResolver = null;      // resolves the pending confirm dialog
```

with

```javascript
let confirmPinResolver = null;      // resolves the pending confirm dialog
let olderResolver = null;           // resolves the pending question about an older copy
```

Replace

```javascript
    const data = await post(firstRun ? '/pin/set' : '/pin/verify', { pin: pinInput.value });
```

with

```javascript
    // The passphrase as it was typed. The field stays on screen behind the question and is not
    // read again.
    const pin = pinInput.value;
    let data = await post(firstRun ? '/pin/set' : '/pin/verify', { pin });
    if (data.older) {
      // The passphrase opens an older copy. The profile exists by now, even when setup is what
      // found the file, so the answer goes to the unlock route either way.
      if (firstRun) leaveFirstRun();
      // The yes is the reason that was shown, sent back. If the file has changed meanwhile, the
      // server answers with the reason it has now and the person is asked again.
      while (data.older) {
        data = await askOlder(data.older)
          ? await post('/pin/verify', { pin, accept_older: data.older })
          : { error: 'Not opened.' };
      }
      if (!data.ok) {
        pinInput.value = '';
        pinInput.focus();
      }
    }
```

Replace

```javascript
      if (firstRun) {
        leaveFirstRun();
        pinMessage.textContent = 'Enter your master passphrase or previous PIN.';
      }
```

with

```javascript
      if (firstRun) leaveFirstRun();
```

Replace

```javascript
function leaveFirstRun() {
  const repeat = document.getElementById('setupRepeat');
```

with

```javascript
function leaveFirstRun() {
  const repeat = document.getElementById('setupRepeat');
  // From here on the dialog unlocks a vault that exists: it stops telling the person to create one.
  if (firstRun) pinMessage.textContent = 'Enter your master passphrase or previous PIN.';
```

Replace

```javascript
    input.focus();
  });
```

with

```javascript
    input.focus();
  });
}

// Say why a file is not the newest one this computer knows, and ask whether to use it.
// Resolves true only when the person says so: false on "Do not open" and when the page locks.
function askOlder(why) {
  return new Promise((resolve) => {
    olderResolver = resolve;
    document.getElementById('olderText').textContent = why;
    document.getElementById('olderModal').classList.add('active');
    document.getElementById('olderRefuse').focus();
  });
}

function finishOlder(result) {
  document.getElementById('olderModal').classList.remove('active');
  document.getElementById('olderText').textContent = '';
  const resolve = olderResolver;
  olderResolver = null;
  if (resolve) resolve(result);
```

Replace

```javascript
  if (confirmPinResolver) finishConfirmPin(false);
```

with

```javascript
  if (confirmPinResolver) finishConfirmPin(false);
  if (olderResolver) finishOlder(false);
```

Replace

```javascript
  document.getElementById('confirmPinCancel').addEventListener('click', () => finishConfirmPin(false));
```

with

```javascript
  document.getElementById('confirmPinCancel').addEventListener('click', () => finishConfirmPin(false));
  document.getElementById('olderRefuse').addEventListener('click', () => finishOlder(false));
  document.getElementById('olderAccept').addEventListener('click', () => finishOlder(true));
```

Replace

```javascript
    // only inside this callback, which ends as soon as the request has left.
    const data = await requestFilePassphrase()
      .then(pin => pin && post('/file/read', { path: browseData.path, pin }));
```

with

```javascript
    // only inside this callback. It ends as soon as the request has left, or, when
    // the file is an older copy, as soon as the person has answered or the page locks.
    const data = await requestFilePassphrase().then(async pin => {
      if (!pin) return false;
      const read = { path: browseData.path, pin };
      let answer = await post('/file/read', read);
      // The yes is the reason that was shown, sent back: as at unlock, a file that has changed
      // meanwhile is asked about again.
      while (answer.older) {
        if (!(await askOlder(answer.older))) return pinVerified && { error: 'Not opened.' };
        answer = await post('/file/read', { ...read, accept_older: answer.older });
      }
      return answer;
    });
```

- [ ] **Step 3: The browser check of the packaged application**

In `tests/browser_native.py`, three replacements.

Replace

```python
    expect(page.locator(".password-value").last).to_be_visible()
```

with

```python
    expect(page.locator(".password-value").last).to_be_visible()


def older_copy(browser, path, phrase):
    """The page says why an older copy is not opened, and opens it only when the person says so."""
    tab = browser.new_page()
    unlock(tab, phrase)
    older = Path(path).read_bytes()
    tab.fill("#site", "later.invalid")
    tab.fill("#username", "test")
    tab.click("#pasteCustom")
    tab.fill("#generated", "saved after the copy")
    tab.click("#save")
    expect(tab.locator("#generated")).to_have_value("")
    Path(path).write_bytes(older)
    for button, shown in (("#olderRefuse", "Not opened."), ("#olderAccept", None)):
        tab.goto(URL)
        expect(tab.locator("#pinSubmit")).to_be_enabled()
        tab.fill("#pinInput", phrase)
        tab.click("#pinSubmit")
        expect(tab.locator("#olderModal")).to_be_visible()
        expect(tab.locator("#olderText")).to_contain_text("The last one this computer opened was save")
        assert tab.locator("main").get_attribute("inert") is not None  # nothing is unlocked while the question stands
        tab.click(button)
        expect(tab.locator("#olderModal")).to_be_hidden()
        if shown:
            expect(tab.locator("#pinModal")).to_be_visible()
            expect(tab.locator("#pinError")).to_have_text(shown)
            expect(tab.locator("#pinInput")).to_be_focused()
            assert tab.input_value("#pinInput") == ""
    expect(tab.locator("#pinModal")).to_be_hidden()
    reveal(tab, phrase)
    assert "later.invalid" not in tab.content()
    assert Path(path).read_bytes() == older
    tab.close()
```

Replace

```python
            exercise(browser, home, first)
        browser.close()
```

with

```python
            exercise(browser, home, first)
```

Replace

```python
    print("PASS: packaged UI migration, exact edit, two vaults, tab revocation and restart")
```

with

```python
            older_copy(browser, first, FINAL)
        browser.close()
    print("PASS: packaged UI migration, exact edit, two vaults, tab revocation, restart and an older copy")
```

In `README.md`, one replacement.

Replace

```text
It drives a packaged migration, a multiline edit, rotation of two working vaults, tab locking across two browser contexts and a restart.
```

with

```text
It drives a packaged migration, a multiline edit, rotation of two working vaults, tab locking across two browser contexts, a restart, and an older copy put back in place of the vault.
```

- [ ] **Step 4: Run the suite, and the packaged check where it can run**

Run: `python -W error -m unittest discover -s tests -v`
Expected: 218 tests, OK.

Run, where Chromium and the package index can be reached: `python tests/run_native.py --browser`
Expected: the copy's suite, 177 tests, OK; then `PASS: packaged UI migration, exact edit, two vaults, tab revocation, restart and an older copy` and `PASS: source, interrupted migration, restore and packaged restart on <system>`. On pull request 1 the job `Packaged app on windows-latest` prints the same, and so does `Packaged app on macos-latest` until Task 5.

- [ ] **Step 5: Commit**

```bash
git add web/index.html web/app.js tests/browser_native.py README.md
git commit -m "Ask in the page before an older copy is opened" -m "When the passphrase opens an older copy, the page shows the reason the server gives and two buttons, Do not open and Use this copy anyway. It asks when unlocking, at first set-up and in Open File. The browser check of the packaged application puts an older copy back and goes through both answers."
```

**Amended after the review of this task.** The first commit of the task, `7fa5f1c`, was made from this plan as it stood then. Its review found one thing that matters and two small ones in the page, and the three are changed. `web/app.js` and `tests/browser_native.py` are given above as they stand after the change.

- After a no at first set-up, the dialog went on telling the person to create a passphrase, above a button that unlocks: `leaveFirstRun` reset the button and the fields and not the words. Now leaving first run changes the words too, in that one function, and the upgrade branch no longer sets them itself.
- After a no, the focus was not given back to the passphrase field. Now it is.
- The yes read the passphrase field again, which stays on screen behind the question. Now the passphrase is taken once, before the question.

The review also notes what the browser check does not run: the question in Open File and at first set-up. The packaged check cannot drive the native file chooser, and its harness gives a test no first-run capability. The server side of both is tested in Task 2.

The change is the second commit of the task:

- [ ] **Step 6: Say the right words after a no at first set-up**

Put `web/app.js` and `tests/browser_native.py` in place as Steps 2 and 3 give them. Check the script (`node --check web/app.js`) and run the whole suite: 218 tests, OK. The packaged check with the browser is run on the commit as in Step 4.

```bash
git add web/app.js tests/browser_native.py
git commit -m "Say the right words after a no at first set-up, and give the field back" -m "When set-up finds a vault that is an older copy and the person says no, the dialog went on telling them to create a passphrase, above a button that unlocks. Leaving first run now changes the words as well, in one place. After a no the focus returns to the passphrase field, and the passphrase is taken once, before the question, so the field behind it is not read again."
```

**Amended once more, after the review of Task 4.** The dialog's title said "An older copy". The same dialog asks when the record cannot be read, about a file that may be the current one. `web/index.html` is given above with the title that is true in both cases.

- [ ] **Step 7: Give the dialog a title that is true when the record cannot be read**

Put `web/index.html` in place as Step 1 gives it.

```bash
git add web/index.html
git commit -m "Say in the dialog's title that the file may be an older copy" -m "The dialog also asks when this computer's record cannot be read, about a file that may well be the current one. Its title said it was an older copy."
```

---

### Task 4: What the documents say

**Files:**
- Modify: `README.md`, `SECURITY.md`, `design/2026-12-30-sincronizacion-y-acceso-de-emergencia.md`

Every sentence here has to be true of the application at this commit. Before committing, check each one against the code and against a test, and write down where it is confirmed. If one is not true, or cannot be confirmed, stop and report it: the text is the plan author's to correct.

**Amended before its commit.** The implementer did that check on the texts as this plan first gave them, and stopped without committing. Two sentences were only partly true: the policy said a change of passphrase "stops and names the file", which is not what happens when the vault in use is the older copy (the session locks); and it said a file from another computer passes "when its save number is not lower", which leaves out the key (a copy that got a new key elsewhere passes as the newer one). Three smaller points came with them: the one thing that does need the record written, a Spanish sentence that could be read as keeping a copy of the file, and "the program stops", which left out a write that fails. The texts below are the corrected ones.

| Sentence | Where it is held |
|---|---|
| The app compares each vault file it opens with the newest one this computer has opened or saved. Once the passphrase has opened an older copy, unlocking and Open File say why and ask | `tests/test_security.py`: `test_an_older_copy_put_back_locks_the_session_and_opens_only_when_the_person_takes_it`, `test_another_file_that_is_an_older_copy_opens_only_when_the_person_takes_it` |
| The question, and the refusal that names a file, come only after a passphrase has opened that file: a copy that needs another passphrase, such as one from before a change of passphrase, is answered there as a wrong passphrase. A session that is open needs no passphrase to notice, and locks | `src/vaults.py`, `unlock` and `Review._opened`: `codec.open_with_passphrase` comes before `_behind`; `_accept` opens with the key the session holds. The first test above: the passphrase that does not open the older copy is answered `403`, `Incorrect passphrase.`, with the yes in the request. The implementer of this task ran the other half: with a copy from before a change of passphrase put back, a save from an open session answers `401` and writes nothing |
| A session that is open locks without reading or writing it. That is also what a change of passphrase meets when the vault in use is the older copy | the same first test; `test_what_one_tab_saved_is_not_lost_to_an_older_copy_under_another`; `test_a_passphrase_asked_inside_a_session_does_not_bring_an_older_copy_in` |
| A change of passphrase that finds another registered file to be an older copy stops and names that file. A change of passphrase or of path refuses an older copy; where several files were looked at, the refusal says which one | `test_a_change_of_passphrase_or_of_path_refuses_an_older_copy_and_says_where_to_look` (the change of passphrase names the file, the change of path to a file that is there does not need to), `test_adopting_an_older_copy_is_refused_and_is_not_a_failed_attempt` |
| One kind of older copy does not stop a change of passphrase: a file left registered after its vault was moved by copying, when the newest file of that vault is registered too | `test_a_copy_of_the_vault_left_registered_does_not_stop_a_change_of_passphrase`; in `tests/test_vaults.py`, `test_an_older_copy_passes_a_review_only_beside_the_newest_file_of_its_vault` |
| The record is `seen.json`, in the folder of the settings, which by default holds the vault too. It holds identifiers and counts, no key | `src/password_utils.py`, `_memory` and `DEFAULT_PASSWORD_FILE`; `tests/test_seen.py`, `test_what_is_recorded_is_told_back_and_kept_in_a_private_file` |
| If the record cannot be written, the app goes on working and the record stays behind until it can. Taking an older copy is the one thing that needs it written | `tests/test_vaults.py`: `test_the_record_follows_the_file_and_never_runs_ahead`, `test_an_older_copy_is_not_handed_out_when_taking_it_cannot_be_recorded` |
| If the record cannot be read, the app asks about every file it opens, and a yes starts the record again with that one vault | `tests/test_vaults.py`: `test_a_record_that_cannot_be_read_refuses_until_the_person_takes_the_file`; `tests/test_seen.py`: `test_anything_else_in_its_place_cannot_be_read_and_is_begun_again` |
| Whatever puts back both the vault and the record leaves nothing to compare, a restore of the whole folder included; a computer without the record takes the first file; a file changed elsewhere from an older copy passes with the same key and a save number that is not lower, and also when its key was replaced more often than this computer knows of | `test_what_the_record_cannot_tell`, which goes through the four |
| A change of passphrase that is cut short after its files are written leaves the record behind | `src/password_utils.py`, `change_pin` and `_finish_rotation`: the record follows after the last vault is written; a stop before that leaves it where it was |
| After **Use this copy anyway** that copy is the newest | the first test above, its last line |
| In the console, type `use this copy` | `test_the_console_asks_before_it_opens_an_older_copy` |

- [ ] **Step 1: The README**

In `README.md`, four replacements.

Replace

```text
An edit affects the viewed vault. New entries go to the active vault.
```

with

```text
An edit affects the viewed vault. New entries go to the active vault.
6. The app compares each vault file it opens with the newest one this computer has opened or saved. If an older copy has taken its place, for example through a backup tool or a synced folder, the app says so and asks when you unlock it or open it with **Open File**, once the passphrase you type has opened it. Choose **Use this copy anyway** only if you put that copy there yourself, as when you restore a backup: what was saved after it is not in that file. In the console, type `use this copy`. A copy in the current format from before a change of passphrase opens only with the passphrase it had then: with your current one the app answers that the passphrase is incorrect. If the app says instead that its record cannot be read, it cannot tell whether the file is the newest. If you have no reason to think the file was replaced, choose **Use this copy anyway**: the record starts again. Then check that your latest entries are there.
```

Replace

```text
It holds `.env` (the vault format, the active path and the other registered vaults) and, by default, `passwords.vault`.
```

with

```text
It holds `.env` (the vault format, the active path and the other registered vaults) and, by default, `passwords.vault`. It also holds `seen.json`, the record of the newest file of each vault that this computer has opened or saved: see "Security boundaries" below. A backup may hold `seen.json` or not. Restored together with the vault, it raises no question. A vault restored without it is asked about when the record on this computer is newer than the vault; where there is no record, the vault is taken without a question.
```

Replace

```text
The app does not yet remember the newest file it has seen: an older valid copy put in its place opens with the passphrase. A session that stays unlocked refuses to read or write a copy older than the one it last read or wrote, and writes nothing; every unlock, a change of passphrase or path, and opening the file again take the file as it is.
```

with

```text
Beside its settings, in `seen.json`, the app keeps a record of the newest file of each vault that this computer has opened or saved: identifiers and counts, no key. An older copy put in its place is not used just because its passphrase opens it: unlocking and **Open File** say why and ask, a session that is open locks without reading or writing it, and a change of passphrase or of path refuses it. Where several files were looked at, the refusal says which one. One kind of older copy does not stop a change of passphrase: a file left registered after its vault was moved by copying, when the newest file of that vault is registered too. The question, and the refusal that names a file, come only after a passphrase has opened that file: a copy that needs another passphrase is answered there as a wrong passphrase. A session that is open needs no passphrase to notice, and locks. The record belongs to this computer. Whatever puts back both it and the vault leaves nothing to compare: someone who can write both, or a backup that restores both, as a restore of the whole folder does when the vault is in it. A computer without the record takes the first file it is shown, and a file changed on another computer from an older copy passes when its key was replaced more often than this computer knows of, or when it has the same key and a save number that is not lower. If the record cannot be written, the app goes on working and the record stays behind until it can. One thing needs the record written: the answer **Use this copy anyway**, which is kept in it.
```

Replace

```text
every registered 1.2.2 vault upgraded together, and an optional key replacement when the passphrase changes.
```

with

```text
every registered 1.2.2 vault upgraded together, and an optional key replacement when the passphrase changes. Notice an older copy of a vault: a record, beside the settings, of the newest file this computer has opened or saved, and a question before an older one is used.
```

- [ ] **Step 2: The security policy**

In `SECURITY.md`, two replacements.

Replace

```text
| Someone alters the vault file | A change to the header or to the entries is detected when the vault is opened, and nothing is shown. |
```

with

```text
| Someone alters the vault file | A change to the header or to the entries is detected when the vault is opened, and nothing is shown. |
| An older copy of the vault takes the place of the current one: a backup tool restores that file, a synced folder brings it back, or someone replaces it | Beside its settings the computer keeps a record of the newest file of each vault that it has opened or saved. The record holds identifiers and counts from the file's header: no key, and nothing of what the vault holds. A file that is older than that is not used as it is. A session that is open locks without reading or writing it. When you unlock such a file, or open it with **Open File**, and the passphrase opens it, the app says why and asks. A change of path to such a file is refused. A change of passphrase that finds another registered file to be an older copy stops and names that file, unless the newest file of the same vault is registered too. The next section says what this does not cover. |
```

Replace

```text
- An older, valid copy of the vault put in its place. The app does not yet remember the newest file it has seen. Every unlock opens the file with the passphrase you type and takes it as it is, and so do changing the passphrase, changing the vault's path and opening the file again. The page locks itself after 30 seconds without activity, so the next unlock is never far away. There is one check: a session that stays unlocked refuses to read or write a copy older than the one it last read or wrote, and writes nothing. It knows nothing of what another tab or session wrote since.
```

with

```text
- An older copy of the vault, in these cases. The record of the newest file is kept on this computer, beside the settings. Whatever puts back both the vault and the record leaves nothing to compare: someone who can write both files, and also a backup or a synced folder that restores both. By default the vault is in the folder of the settings, so a restore of that whole folder does it. A computer that has never opened the vault, or whose record was deleted, takes the first file it is shown. A copy in the current format that the passphrase you type does not open, such as one from before a change of passphrase, is answered as a wrong passphrase: nothing is said about its age until the passphrase it had opens it. A file that was changed on another computer, starting from an older copy, passes here in two cases: its key was replaced more often than this computer knows of, or it has the same key and a save number that is not lower than the one recorded. The record compares counts, and does not know which file a count came from. When the record cannot be written, or a change of passphrase is cut short after its files are written and before the record has followed, the record stays behind the files until they are opened again: in between, it tells less. When the record cannot be read, a session that is open locks, and the app asks about every file you unlock or open: a yes starts the record again with that one vault. And once you choose **Use this copy anyway**, that copy is the newest for this computer.
```

- [ ] **Step 3: The design**

In `design/2026-12-30-sincronizacion-y-acceso-de-emergencia.md`, one replacement.

Replace

```text
  abrir con la frase se acepta, como hoy.
```

with

```text
  abrir con la frase se acepta, como hoy.
  *Cambio del 1 de enero de 2027, por decisión del dueño:* la parte local de esa
  memoria se adelantó. Cada computadora anota ya, junto a su configuración,
  cuál es el archivo más nuevo que abrió o guardó de cada bóveda: el
  identificador de su llave, cuántas veces se cambió esa llave y su número de
  guardado. No anota la llave ni el archivo. Y no usa uno más viejo sin
  explicar por qué y preguntar. La sincronización lo ampliará con lo que diga
  el servidor. El detalle está en
  `design/2027-01-01-copia-mas-vieja-de-la-boveda.md`.
```

- [ ] **Step 4: Run the suite**

Run: `python -W error -m unittest discover -s tests -v`
Expected: 218 tests, OK.

- [ ] **Step 5: Commit**

```bash
git add README.md SECURITY.md design/2026-12-30-sincronizacion-y-acceso-de-emergencia.md
git commit -m "Say what the record of the newest file does, and what it cannot tell" -m "The README and the security policy said that every unlock takes the file as it is. They now say what the app does with an older copy, and the five cases the record does not cover. The design, which left this memory for synchronisation, notes that its local part was brought forward."
```

**Amended after its first commit.** The first commit of the task, `0bd343e`, has the texts as they stood then. Its implementer noted that the Spanish sentence said the computer notes "su llave", which means which key and can be read as the key itself. Nothing of the kind is kept: the record holds identifiers and counts. `SECURITY.md` and the design are given above as they stand after the change: the policy's row now says what the record holds, and the Spanish sentence says "el identificador de su llave". `tests/test_seen.py`, `test_what_is_recorded_is_told_back_and_kept_in_a_private_file`, holds it: the file is compared whole with the identifiers and the two counts.

The change is the second commit of the task:

- [ ] **Step 6: Say that the record holds no key**

Put `SECURITY.md` and `design/2026-12-30-sincronizacion-y-acceso-de-emergencia.md` in place as Steps 2 and 3 give them, check the two sentences against `src/seen.py`, and run the guard: `python -m unittest discover -s tests -p "test_workflows.py"`, 5 tests, OK.

```bash
git add SECURITY.md design/2026-12-30-sincronizacion-y-acceso-de-emergencia.md
git commit -m "Say that the record holds identifiers and counts, and no key" -m "The Spanish note in the design said the computer notes the key of the newest file, which can be read as the key itself. The record holds the identifier of the key, the count of its replacements and the number of the save. The security policy says so too."
```

**Amended after the review of this task.** The review held every sentence against the code and found two that promised more than the application does, and five smaller things. All seven are corrected, and the three files are given above as they stand after the change.

- "The app says why and asks" is true only once a passphrase has opened the file. A copy from before a change of passphrase is answered as a wrong passphrase, and nothing is said about its age. That is a likely case, and the texts now say it. They say it apart from what needs no passphrase: a session that is open locks. The implementer's check caught a first wording that ran the two together.
- Nothing said that the question also comes when the record cannot be read, for a file that may be the current one, and the README's advice ("only if you put that copy there yourself") pointed the wrong way there.
- "Opened or written" became "opened or saved": an upgrade writes every registered vault and records none.
- A backup or a synced folder that restores the whole folder takes the record back with the vault. The limit read as if only an attacker could do that.
- "One older copy" became "one kind of older copy".
- The Spanish paragraph left out the count of key replacements.
- The README's paragraph on storage now names `seen.json`, and its changelog names the change.

The change is the third commit of the task:

- [ ] **Step 7: Say when the question comes, and what a restore of the whole folder does**

Put the three files in place as Steps 1, 2 and 3 give them. Check every sentence of the table above again, and run the guard: `python -m unittest discover -s tests -p "test_workflows.py"`, 5 tests, OK.

```bash
git add README.md SECURITY.md design/2026-12-30-sincronizacion-y-acceso-de-emergencia.md
git commit -m "Say when the question about an older copy comes, and what it does not cover" -m "The texts said the app says why and asks whenever an older copy is in place. It does so once the passphrase has opened the file: a copy from before a change of passphrase is answered as a wrong passphrase. They now say that, and that a restore of the whole folder takes the record back with the vault, what to answer when the record cannot be read, and that the record is of files opened or saved. The README's storage paragraph and changelog name the record."
```

**Amended once more, after the review of that change.** The review confirmed the seven corrections and the dialog's title, and left wording that was still wider than the code in places. Seven such sentences are made exact here, and the three files are given above as they stand after it.

- The README said "opened" in three places where the record also follows a save.
- "The app says so and asks" applies when a vault is unlocked or opened with **Open File**. A change of path refuses, and says why.
- A copy "from before a change of passphrase" is answered as a wrong passphrase when it is in the current format. One in an older format is refused for its format.
- When the record cannot be read, a session that is open locks; the question comes at unlock and in **Open File**.
- The answer **Use this copy anyway** is what needs the record written, whatever it answers.
- The README now says what becomes of `seen.json` in a backup. The implementer's check caught a first wording that promised a question after every restore without it.

This commit gets no review of its own: the review of the whole branch reads these same sentences.

- [ ] **Step 8: Make seven sentences as narrow as the code**

Put `README.md` and `SECURITY.md` in place as Steps 1 and 2 give them, check each changed sentence against the code, and run the guard: `python -m unittest discover -s tests -p "test_workflows.py"`, 5 tests, OK.

```bash
git add README.md SECURITY.md
git commit -m "Make seven sentences about the older copy as narrow as the code" -m "The record follows a save as well as an open. The app asks when a vault is unlocked or opened with Open File, and refuses a change of path. A copy from before a change of passphrase is answered as a wrong passphrase when it is in the current format. When the record cannot be read a session that is open locks. The answer Use this copy anyway is what needs the record written. And the README says what becomes of the record in a backup."
```

---

### Task 5: macOS leaves the pull-request runs

**Files:**
- Modify: `.github/workflows/ci.yml`, `tests/test_workflows.py`, `README.md`, `design/2026-12-31-fase-2-ajustes-del-dueno.md`

The owner decided it on 2027-01-01, together with making the repository private, where a macOS minute counts ten times. A pull request is checked on Linux and on Windows. The packaged application is checked on macOS when a change reaches `master` and when the workflow is started by hand. What is lost: a fault that shows on macOS alone is seen after the merge, not before it. It is the last task, so that Tasks 1 to 4 are checked on macOS in pull request 1 before it takes effect.

- [ ] **Step 1: The matrix, and its digest**

In `.github/workflows/ci.yml`, one replacement.

Replace

```yaml
        os: [windows-latest, macos-latest]
```

with

```yaml
        # A pull request is checked on Windows alone. macOS joins on a push and on a run started by hand:
        # in a private repository its minutes count ten times.
        os: ${{ fromJSON(github.event_name == 'pull_request' && '["windows-latest"]' || '["windows-latest", "macos-latest"]') }}
```

In `tests/test_workflows.py`, one replacement.

Replace

```python
        ".github/workflows/ci.yml": "0d147075769ee4005281e7267ba28c0a97d49572c967d4828118d604d78558b2",
```

with

```python
        ".github/workflows/ci.yml": "e9050f03896f3a318c63a40692bec396c73779f45f54390381deeb19fdff8535",
```

- [ ] **Step 2: The README, and the owner's list**

The owner's list named five checks to require on `master`. On a pull request there are four from now on, and a required check that never arrives would leave every pull request waiting.

In `README.md`, one replacement.

Replace

```text
Every pull request runs the `Checks` workflow: the suite on Linux with warnings as errors, the packaged check below on Windows and macOS, a scan of the whole history for secrets, and an audit of the pinned dependencies.
```

with

```text
Every pull request runs the `Checks` workflow: the suite on Linux with warnings as errors, the packaged check below on Windows, a scan of the whole history for secrets, and an audit of the pinned dependencies. A push to `master`, and a run started by hand, add the packaged check on macOS.
```

In `design/2026-12-31-fase-2-ajustes-del-dueno.md`, six replacements.

Replace

```text
| Una pasada completa de `Checks` | unos 65, de los que unos 50 son de macOS |
| Una solicitud que se fusiona: su pasada, la pasada en `master` y la construcción de Windows | unos 140 |
```

with

```text
| Una pasada de `Checks` en una solicitud de fusión, sin macOS | unos 15 |
| Una pasada de `Checks` cuando un cambio llega a `master`, con macOS | unos 65, de los que unos 50 son de macOS |
| Una solicitud que se fusiona: su pasada, la pasada en `master` y la construcción de Windows | unos 90 |
```

Replace

```text
Con 2 000 minutos al mes alcanza para unas 14 solicitudes fusionadas. Son menos
```

with

```text
Con 2 000 minutos al mes alcanza para unas 22 solicitudes fusionadas. Son menos
```

Replace

```text
pasada: la solicitud de esta fase corrió `Checks` más de una docena de veces.
```

with

```text
pasada de unos 15 minutos: la solicitud de la fase 2 corrió `Checks` más de una
docena de veces.
```

Replace

```text
Si el repositorio queda privado con cuenta gratuita, hay un cambio que conviene
pedir en ese mismo momento, no después: sacar el trabajo de macOS de las
solicitudes de fusión y dejarlo para los envíos a `master` y para cuando se
lance a mano. Cada pasada de una solicitud bajaría de unos 65 minutos del cupo
a unos 15. Lo que se pierde: un fallo que solo ocurra en macOS se vería después
de fusionar, no antes. Es un cambio de pocas líneas en `ci.yml`.
```

with

```text
Desde el 1 de enero de 2027, por decisión del dueño, el trabajo de macOS ya no
corre en las solicitudes de fusión. Corre cuando un cambio llega a `master` y
cuando el flujo se lanza a mano. Cada pasada de una solicitud bajó de unos 65
minutos del cupo a unos 15. Lo que se pierde: un fallo que solo ocurra en macOS
se ve después de fusionar, no antes.
```

Replace

```text
3. Con las cinco comprobaciones en verde, se fusiona. Con alguna en rojo, no.
```

with

```text
3. Con las cuatro comprobaciones en verde, se fusiona. Con alguna en rojo, no.
   La quinta, la aplicación empaquetada en macOS, corre después, cuando el
   cambio llega a `master`.
```

Replace

```text
- Marcar **Require status checks to pass** y añadir las cinco comprobaciones:
  `Suite on Linux`, `Packaged app on windows-latest`,
  `Packaged app on macos-latest`, `No secret in the history` y
  `Dependencies without known vulnerabilities`.
```

with

```text
- Marcar **Require status checks to pass** y añadir las cuatro comprobaciones
  que corren en cada solicitud: `Suite on Linux`,
  `Packaged app on windows-latest`, `No secret in the history` y
  `Dependencies without known vulnerabilities`. No añadir
  `Packaged app on macos-latest`: en una solicitud no corre, y una
  comprobación obligatoria que nunca llega deja la solicitud esperando para
  siempre.
```

- [ ] **Step 3: Run the guard and the suite**

Run: `python -m unittest discover -s tests -p "test_workflows.py" -v`
Expected: 5 tests, OK. If `test_the_checks_change_only_on_purpose` fails, `ci.yml` is not the file given here. Find the difference. Do not set the digest to the one the message offers.

Run: `python -W error -m unittest discover -s tests -v`
Expected: 218 tests, OK.

- [ ] **Step 4: Commit**

```bash
git add .github/workflows/ci.yml tests/test_workflows.py README.md design/2026-12-31-fase-2-ajustes-del-dueno.md
git commit -m "Check the packaged app on macOS when a change reaches master, not on every pull request" -m "In a private repository a macOS minute counts ten times, and the owner decided to keep it for pushes to master and runs started by hand. A pull request is checked on Linux and on Windows. The owner's list names the four checks that a pull request now has."
```

- [ ] **Step 5: See it on pull request 1**

Expected on the push of this commit: `Suite on Linux`, `Packaged app on windows-latest`, `No secret in the history` and `Dependencies without known vulnerabilities` succeed, and no macOS job is started.
