"""The workflows of this repository keep to its publication rules.

The checks read the files as text, because the application's pinned environment has no YAML reader.
So they accept one way of writing each thing and refuse every other: a workflow that says the same
in another layout fails and has to be rewritten. They guard against mistakes, not against someone
who sets out to hide one: an event name spelled with escape characters would get past them.
`Guard` holds the checks themselves to account.
"""
import hashlib
from pathlib import Path
import re
import unittest

ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / ".github" / "workflows"
WORKFLOWS = sorted(path for path in FOLDER.glob("*") if path.suffix in (".yml", ".yaml"))
USES = re.compile(r"\s*(- )?uses: [\w.-]+/[\w./-]+@[0-9a-f]{40} # v\d+(\.\d+)*")
NOTE = r"(\s+#.*)?"  # what may follow a value on its line


def indent(line):
    return len(line) - len(line.lstrip())


def skipped(line):
    """Blank lines and lines that hold a comment alone say nothing in YAML."""
    return not line.strip() or line.lstrip().startswith("#")


def keeps_credentials(lines, number):
    """Whether the checkout step at this line lacks `persist-credentials: false` right under its `with:`."""
    key = indent(lines[number]) + 2 * lines[number].lstrip().startswith("- ")
    inside = False
    for line in lines[number + 1:]:
        if skipped(line):
            continue
        if indent(line) < key:
            break
        if indent(line) == key:
            inside = re.fullmatch("with:" + NOTE, line.strip()) is not None
        elif inside and indent(line) == key + 2 and re.fullmatch("persist-credentials: false" + NOTE, line.strip()):
            return False
    return True


def problems(text):
    """What a workflow does against the rules, one sentence each. Empty when it keeps them all."""
    lines = text.splitlines()
    found = []

    # Every action is pinned to a commit, and the same line names the version in a comment. A line
    # that speaks of `uses` in any other way is one these checks cannot read, local actions included.
    for number, line in enumerate(lines):
        if skipped(line) or not re.search(r"\buses\b", line, re.IGNORECASE):
            continue
        if not USES.fullmatch(line.rstrip()):
            found.append(f"line {number + 1}: not written as `uses: owner/action@<commit> # v1.2.3`")
        elif re.search(r"uses: actions/checkout\b", line, re.IGNORECASE) and keeps_credentials(lines, number):
            # No checkout leaves its token in the working copy: the step says so under its own `with:`.
            found.append(f"line {number + 1}: this checkout keeps its credentials")

    # The token is read-only unless a job says otherwise: one top-level block, holding contents: read alone.
    blocks = [number for number, line in enumerate(lines) if re.match(r"""["']?permissions\b""", line, re.IGNORECASE)]
    if len(blocks) != 1 or not re.fullmatch("permissions:" + NOTE, lines[blocks[0]].rstrip()):
        found.append("there is not exactly one top-level permissions block")
    else:
        granted = []
        for line in lines[blocks[0] + 1:]:
            if skipped(line):
                continue
            if not line[0].isspace():
                break
            granted.append(" ".join(re.sub(r"\s+#.*$", "", line).split()))
        if granted != ["contents: read"]:
            found.append(f"the top-level permissions are {granted}, not contents: read alone")

    # Code from a fork never runs with secrets within reach. Where pull requests are spoken of at
    # all, the word `secrets` does not appear, whatever it would have meant there.
    for event in ("pull_request_target", "workflow_run"):
        if event in text:
            found.append(f"{event} can run on behalf of a fork with the repository's secrets within reach")
    if "pull_request" in text and re.search(r"\bsecrets\b", text, re.IGNORECASE):
        found.append("a workflow that runs on pull requests speaks of secrets")
    return found


def apart_from_pins(text):
    """The text with the commit and the version of every pinned action left out, so that another pin of the same
    action reads the same. Nothing else that ends like a pin does."""
    return re.sub(r"(?m)^(\s*(- )?uses: [\w.-]+/[\w./-]+)@[0-9a-f]{40} # v\d+(\.\d+)*$", r"\1@pin", text)


class Workflows(unittest.TestCase):
    def test_every_workflow_keeps_the_rules(self):
        self.assertTrue(WORKFLOWS)
        for path in WORKFLOWS:
            with self.subTest(workflow=path.name):
                self.assertEqual(problems(path.read_text(encoding="utf-8")), [])

    # A digest of what `Checks` says, with the pins of its actions left out, of what its scanner may ignore,
    # and of the two scripts that run the scanner and the auditor.
    AGREED = {
        ".github/workflows/ci.yml": "e9050f03896f3a318c63a40692bec396c73779f45f54390381deeb19fdff8535",
        ".gitleaks.toml": "a04384819951305ac932bd0064da731acf23f7569d49cbebcc3efc91f5d609dc",
        "tests/history_scan.py": "08efb56f72a582f94abc6de4178317b973d26409b6cb118c520f1fff38704a03",
        "tests/dependency_audit.py": "3df944948a4ae622ba92bdfb92c8ad7411f753569ce9f38bf7eaee535fb985cd",
    }

    def test_the_checks_change_only_on_purpose(self):
        """A tripwire: whoever changes what runs on every pull request changes this test in the same commit.

        Another pin of the same action does not count, so that Dependabot's weekly proposals pass.
        """
        for name, agreed in self.AGREED.items():
            with self.subTest(name):
                self.assertTrue((ROOT / name).is_file(), f"{name} is gone")
                text = (ROOT / name).read_text(encoding="utf-8")
                says = hashlib.sha256(apart_from_pins(text).encode("utf-8")).hexdigest()
                self.assertEqual(says, agreed, f"{name} changed. If that is meant, and no check or scan became weaker "
                                 f"by it, set its digest in AGREED to {says}.")


COMMIT = "0123456789abcdef0123456789abcdef01234567"
PYTHON = f"- uses: actions/setup-python@{COMMIT} # v5"
SETTING = "          persist-credentials: false"
RUN = "- run: python -m unittest"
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
{SETTING}
      {PYTHON}
        with:
          python-version: '3.11'
      {RUN}
"""
# Each entry breaks one rule of SOUND by replacing one fragment of it. The second half of the table
# is what two reviews got past earlier versions of these checks.
BROKEN = {
    "a moving tag": (PYTHON, "- uses: actions/setup-python@v5"),
    "a pin that does not name its version": (PYTHON, f"- uses: actions/setup-python@{COMMIT}"),
    "a shortened commit": (PYTHON, f"- uses: actions/setup-python@{COMMIT[:12]} # v5"),
    "a local action, which nothing here reads": (RUN, "- uses: ./.github/actions/local"),
    "no permissions block": ("permissions:\n  contents: read  # nothing is written\n\n", ""),
    "a token that writes": ("contents: read  # nothing is written", "contents: write"),
    "permissions on one line": ("permissions:\n  contents: read  # nothing is written", "permissions: write-all"),
    "two permissions blocks": ("\njobs:", "\npermissions:\n  contents: write\n\njobs:"),
    "pull_request_target": ("  pull_request:\n", "  pull_request_target:\n"),
    "a run that follows the checks of a fork": ("  push:\n", "  workflow_run:\n    workflows: [Checks]\n  push:\n"),
    "a secret within reach of a pull request": (RUN, "- run: deploy --token ${{ secrets.TOKEN }}"),
    "a checkout that keeps its credentials": (SETTING + "\n", ""),
    "credentials kept on purpose": (SETTING, SETTING.replace("false", "true")),
    # First review.
    "a second permission after a blank line": ("# nothing is written\n", "# nothing is written\n\n  packages: write\n"),
    "a second permission after a comment": ("# nothing is written\n", "# nothing is written\n  # for the upload\n  id-token: write\n"),
    "the setting commented out": (SETTING, SETTING.replace("persist", "# persist")),
    "the setting on another step": (SETTING + "\n      " + PYTHON + "\n        with:\n", "      " + PYTHON + "\n        with:\n" + SETTING + "\n"),
    "a moving tag in quotes": (PYTHON, '- uses: "actions/setup-python@v5"'),
    "a moving tag in a step written on one line": (RUN, "- { uses: actions/cache@v4 }"),
    # Second review.
    "a moving tag on the line after its key": (RUN, "- uses:\n          actions/cache@v4"),
    "a key in quotes": (RUN, '- "uses": actions/cache@v4'),
    "a space before the colon": (RUN, "- uses : actions/cache@v4"),
    "a step on one line with a # in its name": (RUN, '- { name: "Step # 1", uses: actions/cache@v4 }'),
    "secrets handed to a called workflow": (f"      {RUN}\n", f"      {RUN}\n  called:\n    uses: octo/repo/.github/workflows/x.yml@{COMMIT} # v1\n    secrets: inherit\n"),
    "a secret by index": (RUN, "- run: deploy ${{ secrets['TOKEN'] }}"),
    "every secret at once": (RUN, "- run: deploy '${{ toJSON(secrets) }}'"),
    "a secret in capitals": (RUN, "- run: deploy ${{ SECRETS.TOKEN }}"),
    "a secret after a # inside a string": (RUN, "- run: 'echo \"PR # ${{ secrets.TOKEN }}\"'"),
    "a secret on another pull request event": ("  pull_request:\n", "  pull_request_review:\n    types: [submitted]\n  workflow_dispatch:\n    inputs:\n      token:\n        default: ${{ secrets.TOKEN }}\n"),
    "the setting under another key": ("        with:\n          fetch-depth: 0\n", "        env:\n          fetch-depth: 0\n"),
    "the setting inside a block of text": ("          fetch-depth: 0\n          # The token is not needed after the checkout.\n" + SETTING, "          sparse-checkout: |\n  " + SETTING),
    "a checkout in other letters": (f"uses: actions/checkout@{COMMIT} # v4.4.0\n        with:\n          fetch-depth: 0\n          # The token is not needed after the checkout.\n{SETTING}\n", f"uses: Actions/Checkout@{COMMIT} # v4.4.0\n"),
    "pull_request_target after a # inside a string": ("on:\n  pull_request:\n  push:\n    branches: [master]\n", 'on: {push: {branches: ["a #"]}, pull_request_target: {}}\n'),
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

    def test_only_another_pin_of_the_same_action_reads_the_same(self):
        repinned = SOUND.replace(f"{COMMIT} # v5", f"{COMMIT[::-1]} # v6.1.0")
        self.assertNotEqual(repinned, SOUND)
        self.assertEqual(apart_from_pins(repinned), apart_from_pins(SOUND))
        self.assertNotEqual(apart_from_pins(SOUND.replace("actions/setup-python@", "actions/setup-node@")), apart_from_pins(SOUND))
        one, other = (SOUND.replace(RUN, f"- run: fetch octo/tool@{commit} # v1") for commit in (COMMIT, COMMIT[::-1]))
        self.assertNotEqual(apart_from_pins(one), apart_from_pins(other))


if __name__ == "__main__":
    unittest.main()
