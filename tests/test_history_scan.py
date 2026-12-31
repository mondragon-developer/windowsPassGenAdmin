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
from history_scan import LEAKS, git, main, plain, plant, trouble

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
            "no word about commits": (0, "3:38PM INF no leaks found\n", []),
            "a configuration that could not be read": (1, "3:38PM FTL unable to load gitleaks config\n", None),
            "a scanner that could not start": (127, "", None),
            "success claimed without a report": (0, CLEAN, None),
        }
        for name, (status, printed, findings) in cases.items():
            with self.subTest(name):
                self.assertNotEqual(trouble(status, printed, findings), [])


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


STAND_IN = '''\
"""Stands in for the scanner: it reports every .pem file under the folder it is run in, and what STAND_IN tells it to."""
import json, os, pathlib, sys

asked = {"--ignore-gitleaks-allow", "--exit-code=42", "--redact", "--log-opts=--all --diff-merges=first-parent --text"}
if not asked <= set(sys.argv):
    sys.exit("the scanner was not asked for " + ", ".join(sorted(asked - set(sys.argv))))
if "--config" not in sys.argv or pathlib.Path(sys.argv[sys.argv.index("--config") + 1]).name != ".gitleaks.toml":
    sys.exit("the scanner was not given the configuration of the repository")
how = os.environ["STAND_IN"]
keys = [] if how == "blind" else sorted(path.as_posix() for path in pathlib.Path(".").rglob("*.pem"))
found = [dict(File=name, RuleID="private-key", StartLine=1, Commit="0" * 40) for name in keys]
if how == "leak" and not keys:
    found = [dict(File="src/x.py", RuleID="generic-api-key", StartLine=3, Commit="1" * 40)]
report = next(word.split("=", 1)[1] for word in sys.argv if word.startswith("--report-path="))
pathlib.Path(report).write_text(json.dumps(found), encoding="utf-8")
print("1:00PM INF 2 commits scanned.")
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
        git(self.repository, "config", "user.email", "check@example.invalid")
        for line in ("one", "two"):
            (self.repository / "src" / "app.py").write_text(line + "\n", encoding="utf-8")
            git(self.repository, "add", "--all")
            git(self.repository, "commit", "--quiet", "--message", line)
        self.stand_in = self.scratch / "stand_in.py"
        self.stand_in.write_text(STAND_IN, encoding="utf-8")

    def run_with(self, how, repository=None):
        with mock.patch.dict(history_scan.PLAIN, STAND_IN=how), contextlib.redirect_stdout(io.StringIO()) as said:
            status = main([sys.executable, str(self.stand_in)], repository or self.repository)
        return status, said.getvalue()

    def test_the_proof_repository_holds_every_trap(self):
        planted = self.scratch / "planted"
        planted.mkdir()
        self.assertEqual(plant(planted, self.repository), ["throwaway.pem", "src/throwaway.pem", "merged.pem"])
        self.assertEqual((planted / ".gitattributes").read_text(encoding="utf-8"), "* -diff\n")
        self.assertTrue((planted / "merged.pem").read_text(encoding="utf-8").splitlines()[0].endswith(" # gitleaks:allow"))
        self.assertEqual(git(planted, "log", "--merges", "--diff-merges=first-parent", "--name-only", "--format="), "merged.pem")

    def test_a_scanner_that_reports_the_planted_keys_and_nothing_else_passes(self):
        status, said = self.run_with("honest")
        self.assertEqual((status, said.splitlines()[0]), (0, "A key planted in 3 places: every one reported."), said)

    def test_a_scanner_that_sees_nothing_fails(self):
        status, said = self.run_with("blind")
        self.assertEqual(status, 1)
        self.assertIn("PROBLEM: with the planted keys, the key planted in src/throwaway.pem was not reported", said)
        self.assertIn("PROBLEM: with the planted keys, the key planted in merged.pem was not reported", said)

    def test_a_leak_in_the_history_fails(self):
        status, said = self.run_with("leak")
        self.assertEqual(status, 1)
        self.assertIn("PROBLEM: generic-api-key in src/x.py, line 3, commit 111111111111", said)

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


if __name__ == "__main__":
    unittest.main()
