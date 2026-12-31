"""The judgement of `history_scan.py`: a run of the scanner counts only when it shows what it must."""
import unittest

from history_scan import LEAKS, trouble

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


if __name__ == "__main__":
    unittest.main()
