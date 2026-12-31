"""The workflows of this repository keep to its publication rules.

The checks read the files as text. They accept the block layout the workflows here are written in
and refuse what they cannot read: a workflow that says the same in another layout fails and has to
be rewritten, which is the safe direction. `Guard` holds the checks themselves to account.
"""
from pathlib import Path
import re
import unittest

FOLDER = Path(__file__).resolve().parents[1] / ".github" / "workflows"
WORKFLOWS = sorted(path for path in FOLDER.glob("*") if path.suffix in (".yml", ".yaml"))
USES = re.compile(r"""\buses:\s*["']?([^\s"'}]+)""")
PINNED = re.compile(r"[\w.-]+/[\w./-]+@[0-9a-f]{40}")
VERSION = re.compile(r"\s# v\d+(\.\d+)*\s*$")


def bare(line):
    """A line without its comment. No workflow here quotes a `#`, so one after a space starts a comment."""
    return re.sub(r"(^|\s)#.*$", "", line).rstrip()


def indent(line):
    return len(line) - len(line.lstrip())


def problems(text):
    """What a workflow does against the rules, one sentence each. Empty when it keeps them all."""
    lines = text.splitlines()
    code = [bare(line) for line in lines]
    found = []

    # Every action is pinned to a commit, and the same line names the version in a comment.
    for number, line in enumerate(lines, 1):
        for action in USES.findall(code[number - 1]):
            if action.startswith("./"):
                continue
            if not PINNED.fullmatch(action):
                found.append(f"line {number}: {action} is not pinned to a commit")
            elif not VERSION.search(line):
                found.append(f"line {number}: the pin of {action.split('@')[0]} does not name its version")

    # The token is read-only unless a job says otherwise: one top-level block, holding contents: read alone.
    blocks = [number for number, line in enumerate(code) if re.match(r"permissions\s*:", line)]
    if len(blocks) != 1 or code[blocks[0]] != "permissions:":
        found.append("there is not exactly one top-level permissions block")
    else:
        granted = []
        for line in code[blocks[0] + 1:]:
            if line and not line[0].isspace():
                break
            if line.strip():
                granted.append(" ".join(line.split()))
        if granted != ["contents: read"]:
            found.append(f"the top-level permissions are {granted}, not contents: read alone")

    # Code from a fork never runs with secrets within reach.
    if any("pull_request_target" in line for line in code):
        found.append("pull_request_target runs the code of a fork with the repository's secrets")
    if any(re.search(r"\bpull_request\b", line) for line in code) and any("secrets." in line for line in code):
        found.append("a workflow that runs on pull requests refers to a secret")

    # No checkout leaves its token in the working copy: the step that checks out says so itself.
    for number, line in enumerate(code):
        if not re.search(r"""\buses:\s*["']?actions/checkout@""", line):
            continue
        step = indent(line) if line.lstrip().startswith("- ") else indent(line) - 2
        end = number + 1
        while end < len(code) and (not code[end].strip() or indent(code[end]) > step):
            end += 1
        if not any(re.fullmatch(r"\s+persist-credentials:\s*false", kept) for kept in code[number + 1:end]):
            found.append(f"line {number + 1}: this checkout keeps its credentials")
    return found


class Workflows(unittest.TestCase):
    def test_every_workflow_keeps_the_rules(self):
        self.assertTrue(WORKFLOWS)
        for path in WORKFLOWS:
            with self.subTest(workflow=path.name):
                self.assertEqual(problems(path.read_text(encoding="utf-8")), [])


COMMIT = "0123456789abcdef0123456789abcdef01234567"
SOUND = f"""\
name: Example

on:
  pull_request:
  push:
    branches: [master]

permissions:
  contents: read  # nothing is written

jobs:
  example:
    runs-on: ubuntu-latest
    permissions:
      contents: write
    steps:
      - name: Checkout
        uses: actions/checkout@{COMMIT} # v4.4.0
        with:
          fetch-depth: 0
          # The token is not needed after the checkout.
          persist-credentials: false
      - uses: actions/setup-python@{COMMIT} # v5
        with:
          python-version: '3.11'
      - uses: ./.github/actions/local
      - run: python -m unittest
"""
# Each entry breaks one rule of SOUND by replacing one fragment of it.
BROKEN = {
    "a moving tag": (f"actions/setup-python@{COMMIT} # v5", "actions/setup-python@v5"),
    "a pin that does not name its version": (f"actions/setup-python@{COMMIT} # v5", f"actions/setup-python@{COMMIT}"),
    "a shortened commit": (f"actions/setup-python@{COMMIT} # v5", f"actions/setup-python@{COMMIT[:12]} # v5"),
    "a moving tag in quotes": (f"uses: actions/setup-python@{COMMIT} # v5", 'uses: "actions/setup-python@v5"'),
    "a moving tag in a step written on one line": ("- run: python -m unittest", "- { uses: actions/cache@v4 }"),
    "no permissions block": ("permissions:\n  contents: read  # nothing is written\n\n", ""),
    "a token that writes": ("contents: read  # nothing is written", "contents: write"),
    "a second permission after a blank line": ("# nothing is written\n", "# nothing is written\n\n  packages: write\n"),
    "a second permission after a comment": ("# nothing is written\n", "# nothing is written\n  # for the upload\n  id-token: write\n"),
    "permissions on one line": ("permissions:\n  contents: read  # nothing is written", "permissions: write-all"),
    "two permissions blocks": ("\njobs:", "\npermissions:\n  contents: write\n\njobs:"),
    "pull_request_target": ("  pull_request:\n", "  pull_request_target:\n"),
    "a secret within reach of a pull request": ("- run: python -m unittest", "- run: deploy --token ${{ secrets.TOKEN }}"),
    "a checkout that keeps its credentials": ("          persist-credentials: false\n", ""),
    "the setting commented out": ("          persist-credentials: false", "          # persist-credentials: false"),
    "the setting on another step": ("          persist-credentials: false\n      - uses: actions/setup-python@" + COMMIT + " # v5\n        with:\n",
                                    "      - uses: actions/setup-python@" + COMMIT + " # v5\n        with:\n          persist-credentials: false\n"),
    "credentials kept on purpose": ("persist-credentials: false", "persist-credentials: true"),
}


class Guard(unittest.TestCase):
    """The checks themselves: a sound workflow passes them, and every way of breaking a rule is reported."""

    def test_a_sound_workflow_is_accepted(self):
        self.assertEqual(problems(SOUND), [])

    def test_every_way_of_breaking_a_rule_is_reported(self):
        for name, (sound, broken) in BROKEN.items():
            with self.subTest(name):
                self.assertEqual(SOUND.count(sound), 1)
                self.assertNotEqual(problems(SOUND.replace(sound, broken)), [])


if __name__ == "__main__":
    unittest.main()
