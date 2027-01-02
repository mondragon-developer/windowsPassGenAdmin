"""`history_scan.py`: a run of the scanner counts only when it shows what it must."""
import contextlib
import io
import os
from pathlib import Path
import shutil
import sys
import tempfile
import unittest
from unittest import mock

import history_scan
from history_scan import LEAKS, NO_REPLY, git, key_shaped, main, message_of, plain, plant, trouble

CLEAN = "3:42PM INF 148 commits scanned.\n3:42PM INF scanned ~2546755 bytes (2.55 MB) in 781ms\n3:42PM INF no leaks found\n"
KEY = dict(RuleID="private-key", StartLine=1, Commit="0123456789abcdef0123", Secret="REDACTED")


class History(unittest.TestCase):
    """The scan of the real history ends without a finding, without an error, and having read commits."""

    def test_a_clean_scan_counts(self):
        self.assertEqual(trouble(0, CLEAN, []), [])

    def test_a_finding_is_named_by_its_place_and_not_by_its_value(self):
        finding = dict(KEY, RuleID="generic-api-key", File="src/x.py", StartLine=7)
        self.assertEqual(trouble(LEAKS, "3:42PM INF 3 commits scanned.\n3:42PM WRN leaks found: 1\n", [finding]),
                         ["generic-api-key in src/x.py, line 7, commit 0123456789ab", f"the scanner ended with status {LEAKS}, not 0"])

    def test_every_way_of_reading_nothing_is_refused(self):
        unread = '3:38PM ERR [git] fatal: not a git repository\n3:38PM ERR error="stderr is not empty"\n3:38PM INF 0 commits scanned.\n'
        cases = {
            "git could not be read": (0, unread + "3:38PM WRN no leaks found in partial scan\n", []),
            "an error among commits that were read": (0, CLEAN + "3:38PM ERR [git] error: Could not read 0123abc\n", []),
            "a scan that stopped half way": (0, "3:38PM INF 12 commits scanned.\n3:38PM WRN partial scan completed in 1s\n", []),
            "a fatal error after a clean summary": (0, CLEAN + "3:38PM FTL could not write the report\n", []),
            "no commit read": (0, "3:38PM INF 0 commits scanned.\n3:38PM INF no leaks found\n", []),
            "no word about commits": (0, "3:38PM INF scanned ~120 bytes (120 bytes) in 40ms\n3:38PM INF no leaks found\n", []),
            "a configuration that could not be read": (1, "3:38PM FTL unable to load gitleaks config\n", None),
            "a scanner that could not start": (127, "", None),
            "success claimed without a report": (0, CLEAN, None),
        }
        for name, (status, printed, findings) in cases.items():
            with self.subTest(name):
                self.assertNotEqual(trouble(status, printed, findings), [])


class Said(unittest.TestCase):
    """The scan of what commits and tags say ends without a finding, without an error, and having read every byte it was handed."""

    READ = "3:42PM INF scanned ~120 bytes (120 bytes) in 40ms\n3:42PM INF no leaks found\n"

    def test_a_clean_scan_of_every_byte_counts(self):
        self.assertEqual(trouble(0, self.READ, [], sent=120), [])

    def test_a_finding_is_named_by_the_commit_that_says_it(self):
        finding = dict(KEY, RuleID="generic-api-key", File=message_of("commit 0123456789ab"), StartLine=7, Commit="")
        self.assertEqual(trouble(LEAKS, self.READ + "3:42PM WRN leaks found: 1\n", [finding], sent=120),
                         ["generic-api-key in the message of commit 0123456789ab", f"the scanner ended with status {LEAKS}, not 0"])

    def test_every_way_of_reading_less_than_was_handed_is_refused(self):
        cases = {
            "text passed over because of how it starts": "3:42PM INF scanned ~0 bytes (0) in 35ms\n3:42PM INF no leaks found\n",
            "a part of the text": "3:42PM INF scanned ~12 bytes (12 bytes) in 35ms\n3:42PM INF no leaks found\n",
            "another text": "3:42PM INF scanned ~1120 bytes (1.12 KB) in 35ms\n3:42PM INF no leaks found\n",
            "commits and no text": "3:42PM INF 148 commits scanned.\n3:42PM INF no leaks found\n",
            "no word about what was read": "3:42PM INF no leaks found\n",
        }
        for name, printed in cases.items():
            with self.subTest(name):
                self.assertEqual(trouble(0, printed, [], sent=120), ["the scanner does not say that it read the 120 bytes it was handed"])


class Planted(unittest.TestCase):
    """The proof run reports the planted key in every place, with the status asked for leaks."""

    PLACES = ["throwaway.pem", "src/throwaway.pem", "merged.pem"]
    PRINTED = "3:42PM INF 2 commits scanned.\n3:42PM WRN leaks found: 3\n"

    def report(self, *places, rule="private-key"):
        return [dict(KEY, File=place, RuleID=rule) for place in places]

    def test_every_planted_key_reported_counts(self):
        self.assertEqual(trouble(LEAKS, self.PRINTED, self.report(*self.PLACES), self.PLACES), [])

    def test_every_way_of_proving_nothing_is_refused(self):
        cases = {
            "a scanner that fails for another reason": (1, self.PRINTED, self.report(*self.PLACES)),
            "a scanner that reports nothing": (0, CLEAN, []),
            "a directory the configuration exempts": (LEAKS, self.PRINTED, self.report("throwaway.pem", "merged.pem")),
            "a merge commit that was not read": (LEAKS, self.PRINTED, self.report("throwaway.pem", "src/throwaway.pem")),
            "the key reported under another rule": (LEAKS, self.PRINTED, self.report(*self.PLACES, rule="generic-api-key")),
            "something else reported with them": (LEAKS, self.PRINTED, self.report(*self.PLACES, "README.md")),
            "no report": (LEAKS, self.PRINTED, None),
            "an error on the way": (LEAKS, self.PRINTED + "3:38PM ERR [git] fatal: bad object\n", self.report(*self.PLACES)),
        }
        for name, (status, printed, findings) in cases.items():
            with self.subTest(name):
                self.assertNotEqual(trouble(status, printed, findings, self.PLACES), [])


class Addresses(unittest.TestCase):
    """An address may stand in a commit or a tag only if nobody reads what is sent to it."""

    def test_only_an_address_that_is_whole_a_no_reply_address_is_one(self):
        for address in ("noreply@example.invalid", "1234+someone@users.noreply.github.com", "1234+some-robot[bot]@users.noreply.github.com"):
            self.assertTrue(NO_REPLY.fullmatch(address), address)
        for address in ("someone@example.invalid", "someone+noreply@example.invalid", "noreply@example.invalid>", "someone@noreply.github.com",
                        "someone@users.noreply.github.com.example.invalid", ""):
            self.assertFalse(NO_REPLY.fullmatch(address), address)


STAND_IN = '''\
"""Stands in for the scanner. Asked about a repository, it reports every .pem file under the folder it is run in.
Handed text, it reports every line that opens a key. STAND_IN tells it what else to do."""
import json, os, pathlib, sys

asked = {"--ignore-gitleaks-allow", "--exit-code=42", "--redact"}
if sys.argv[1] == "git":
    asked.add("--log-opts=--all --diff-merges=first-parent --text")
if not asked <= set(sys.argv):
    sys.exit("the scanner was not asked for " + ", ".join(sorted(asked - set(sys.argv))))
if "--config" not in sys.argv or pathlib.Path(sys.argv[sys.argv.index("--config") + 1]).name != ".gitleaks.toml":
    sys.exit("the scanner was not given the configuration of the repository")
how = os.environ["STAND_IN"]
if sys.argv[1] == "git":
    keys = [] if how == "blind" else sorted(path.as_posix() for path in pathlib.Path(".").rglob("*.pem"))
    found = [dict(File=name, RuleID="private-key", StartLine=1, Commit="0" * 40) for name in keys]
    if how == "leak" and not keys:
        found = [dict(File="src/x.py", RuleID="generic-api-key", StartLine=3, Commit="1" * 40)]
    print("1:00PM INF 2 commits scanned.")
else:
    handed = b"" if how == "deaf" else sys.stdin.buffer.read()
    opened = [number for number, line in enumerate(handed.decode("utf-8").split("\\n"), 1) if "BEGIN PRIVATE KEY" in line]
    found = [] if how == "blind" else [dict(File="", RuleID="private-key", StartLine=number, Commit="") for number in opened]
    print(f"1:00PM INF scanned ~{len(handed)} bytes")
report = next(word.split("=", 1)[1] for word in sys.argv if word.startswith("--report-path="))
pathlib.Path(report).write_text(json.dumps(found), encoding="utf-8")
sys.exit(42 if found else 0)
'''


class Plain(unittest.TestCase):
    """Git runs as it comes, whatever the machine or a hook around the script has set."""

    def test_nothing_of_the_machine_or_of_a_hook_reaches_git(self):
        given = {"PATH": "/usr/bin", "HOME": "/home/someone", "GIT_DIR": "/work/.git", "GIT_INDEX_FILE": "/work/.git/index.lock", "GIT_TRACE": "1"}
        self.assertEqual(plain(given), {
            "PATH": "/usr/bin", "HOME": "/home/someone", "GIT_CONFIG_GLOBAL": os.devnull, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_COUNT": "2",
            "GIT_CONFIG_KEY_0": "core.excludesFile", "GIT_CONFIG_VALUE_0": os.devnull,
            "GIT_CONFIG_KEY_1": "core.attributesFile", "GIT_CONFIG_VALUE_1": os.devnull})


@unittest.skipUnless(shutil.which("git"), "makes throwaway repositories with git")
class Run(unittest.TestCase):
    """The whole script, from a repository to the status it ends with, with a program standing in for the scanner."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.scratch = Path(scratch.name)
        self.repository = self.scratch / "repository"
        (self.repository / "src").mkdir(parents=True)
        git(self.repository, "init", "--quiet")
        git(self.repository, "config", "user.name", "check")
        git(self.repository, "config", "user.email", "noreply@example.invalid")
        for line in ("one", "two"):
            self.commit("src/app.py", (line + "\n").encode(), line)
        self.stand_in = self.scratch / "stand_in.py"
        self.stand_in.write_text(STAND_IN, encoding="utf-8")

    def commit(self, path, held, message, *settings):
        """One more commit of the repository: this file with these bytes, and what the commit says."""
        (self.repository / path).parent.mkdir(parents=True, exist_ok=True)
        (self.repository / path).write_bytes(held)
        git(self.repository, "add", "--all")
        git(self.repository, *settings, "commit", "--quiet", "--message", message)
        return git(self.repository, "rev-parse", "--short=12", "HEAD")

    def run_with(self, how, repository=None):
        with mock.patch.dict(history_scan.PLAIN, STAND_IN=how), contextlib.redirect_stdout(io.StringIO()) as said:
            status = main([sys.executable, str(self.stand_in)], repository or self.repository)
        return status, said.getvalue()

    def test_the_proof_repository_holds_every_trap(self):
        planted = self.scratch / "planted"
        planted.mkdir()
        last = message_of("commit " + "0" * 12)
        with mock.patch.object(history_scan, "message_of", side_effect=lambda which: last if which.startswith("commit ") else which):
            self.assertEqual(plant(planted, self.repository), (["throwaway.pem", "src/throwaway.pem", "merged.pem"], [last]))
        self.assertEqual((planted / ".gitattributes").read_text(encoding="utf-8"), "* -diff\n")
        self.assertTrue((planted / "merged.pem").read_text(encoding="utf-8").splitlines()[0].endswith(" # gitleaks:allow"))
        self.assertEqual(git(planted, "log", "--merges", "--diff-merges=first-parent", "--name-only", "--format="), "merged.pem")
        self.assertIn("BEGIN PRIVATE KEY", git(planted, "log", "--merges", "--format=%B"))

    def test_a_scanner_that_reports_the_planted_keys_and_nothing_else_passes(self):
        status, said = self.run_with("honest")
        self.assertEqual((status, said.splitlines()[0]), (0, "A key planted in 3 files and in what a commit says: every one reported."), said)

    def test_a_scanner_that_sees_nothing_fails(self):
        status, said = self.run_with("blind")
        self.assertEqual(status, 1)
        self.assertIn("PROBLEM: with the planted keys, the key planted in src/throwaway.pem was not reported", said)
        self.assertIn("PROBLEM: with the planted keys, the key planted in merged.pem was not reported", said)
        self.assertIn("PROBLEM: with the planted keys, the key planted in the message of commit ", said)

    def test_a_scanner_that_does_not_read_what_it_is_handed_fails(self):
        status, said = self.run_with("deaf")
        self.assertEqual(status, 1)
        self.assertRegex(said, r"(?m)^PROBLEM: the scanner does not say that it read the \d+ bytes it was handed$")

    def test_a_leak_in_the_history_fails(self):
        status, said = self.run_with("leak")
        self.assertEqual(status, 1)
        self.assertIn("PROBLEM: generic-api-key in src/x.py, line 3, commit 111111111111", said)

    def test_a_key_in_what_a_commit_or_a_tag_says_fails(self):
        told = self.commit("src/app.py", b"three\n", "A change\n\nwith a few words\n\n" + key_shaped())
        self.commit("src/app.py", b"four\n", "four")
        git(self.repository, "tag", "--annotate", "v1", "--message", key_shaped())
        git(self.repository, "tag", "plain")
        status, said = self.run_with("honest")
        self.assertEqual(status, 1)
        self.assertEqual([line for line in said.splitlines() if line.startswith("PROBLEM: private-key")],
                         [f"PROBLEM: private-key in the message of commit {told}", "PROBLEM: private-key in the message of tag v1"])

    def test_a_file_that_is_not_utf_8_text_fails_even_after_it_is_gone(self):
        self.commit("src/notes.txt", "a line as an old shell writes it\r\n".encode("utf-16"), "notes")
        self.commit("src/bare.txt", "the same without a mark\n".encode("utf-16-le"), "bare notes")
        self.commit("src/latin.txt", "se\xf1al\n".encode("latin-1"), "more notes")
        self.commit("web/icon.png", b"\x89PNG\r\n\x1a\n\0\0\0\rIHDR", "an icon")
        git(self.repository, "rm", "--quiet", "src/notes.txt", "src/bare.txt", "src/latin.txt")
        git(self.repository, "commit", "--quiet", "--message", "no notes")
        status, said = self.run_with("honest")
        self.assertEqual(status, 1)
        self.assertEqual([line.split(" is not ")[0] for line in said.splitlines() if " is not UTF-8 text" in line],
                         ["PROBLEM: src/bare.txt", "PROBLEM: src/latin.txt", "PROBLEM: src/notes.txt"])

    def test_an_address_that_is_not_a_no_reply_address_fails_and_is_not_shown(self):
        ours = self.commit("src/app.py", b"three\n", "three", "-c", "user.email=1234+someone@users.noreply.github.com")
        theirs = self.commit("src/app.py", b"four\n", "four", "-c", "user.email=someone+noreply@example.invalid")
        git(self.repository, "-c", "user.email=someone@example.invalid", "tag", "--annotate", "v1", "--message", "one")
        git(self.repository, "tag", "--annotate", "v2", "--message", "two")
        status, said = self.run_with("honest")
        self.assertEqual(status, 1)
        self.assertEqual([line for line in said.splitlines() if "address" in line],
                         [f"PROBLEM: commit {theirs} carries an address that is not a no-reply address",
                          "PROBLEM: tag v1 carries an address that is not a no-reply address"])
        self.assertNotIn("someone", said)
        self.assertNotIn(ours, said)

    def test_a_file_of_quiet_exemptions_fails(self):
        (self.repository / ".gitleaksignore").touch()
        status, said = self.run_with("honest")
        self.assertEqual(status, 1)
        self.assertIn("PROBLEM: a .gitleaksignore exempts findings without saying why", said)

    def test_a_shallow_checkout_fails(self):
        git(self.scratch, "clone", "--quiet", "--depth", "1", self.repository.as_uri(), "shallow")
        status, said = self.run_with("honest", self.scratch / "shallow")
        self.assertEqual(status, 1)
        self.assertIn("PROBLEM: this checkout is shallow", said)

    def test_what_git_says_when_it_refuses_ends_the_script(self):
        with self.assertRaises(SystemExit) as ended:
            git(self.repository, "rev-parse", "--verify", "no-such-branch")
        self.assertRegex(str(ended.exception), r"^git rev-parse --verify no-such-branch failed in .+: \S")


if __name__ == "__main__":
    unittest.main()
