"""The workflows of this repository keep to its publication rules."""
from pathlib import Path
import re
import unittest

WORKFLOWS = sorted((Path(__file__).resolve().parents[1] / ".github" / "workflows").glob("*.yml"))
USES = re.compile(r"^\s*(?:-\s+)?uses:\s*(\S+)(.*)$")


class Workflows(unittest.TestCase):
    def lines(self):
        for path in WORKFLOWS:
            for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
                yield path.name, number, line

    def test_every_action_is_pinned_to_a_commit_and_names_its_version(self):
        found = 0
        for name, number, line in self.lines():
            match = USES.match(line)
            if not match or match.group(1).startswith("./"):
                continue
            found += 1
            with self.subTest(workflow=name, line=number):
                self.assertRegex(match.group(1), r"^[\w.-]+/[\w./-]+@[0-9a-f]{40}$")
                self.assertRegex(match.group(2), r"^\s+# v\d+(\.\d+)*$")
        self.assertGreater(found, 0)

    def test_every_workflow_starts_from_a_read_only_token(self):
        self.assertTrue(WORKFLOWS)
        for path in WORKFLOWS:
            with self.subTest(workflow=path.name):
                self.assertRegex(path.read_text(encoding="utf-8"), r"(?m)^permissions:\n  contents: read\n(?! )")

    def test_no_workflow_runs_code_from_a_fork_with_secrets(self):
        for name, number, line in self.lines():
            with self.subTest(workflow=name, line=number):
                self.assertNotIn("pull_request_target", line)

    def test_no_checkout_leaves_its_token_in_the_working_copy(self):
        for path in WORKFLOWS:
            text = path.read_text(encoding="utf-8")
            with self.subTest(workflow=path.name):
                self.assertEqual(len(re.findall(r"persist-credentials:\s*false", text)),
                                 len(re.findall(r"uses:\s*actions/checkout@", text)))


if __name__ == "__main__":
    unittest.main()
