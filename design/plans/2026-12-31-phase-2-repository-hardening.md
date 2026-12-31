# Repository Hardening Implementation Plan (phase 2)

> **For agentic workers:** REQUIRED SUB-SKILL: Use superpowers:subagent-driven-development or superpowers:executing-plans to implement this plan task-by-task. Steps use checkbox (`- [ ]`) syntax for tracking.

**Goal:** Every change to this public repository passes the same checks before it can reach `master`: the suite, the packaged application on Windows and macOS, a scan of the whole history for secrets and an audit of the pinned dependencies; and every workflow is pinned and limited the way section 10 of the design asks.

**Architecture:** One workflow, `Checks`, runs on every pull request, on every push to `master`, weekly, and on the test branches the owner already uses. It has four jobs that share nothing. A test in the suite reads the workflow files and fails when one of them breaks the publication rules, so the rules cannot wear off unnoticed. Settings that only the owner of the repository can change are not touched: the plan ends with a checklist for them.

**Tech Stack:** GitHub Actions; Python 3.11 `unittest`; gitleaks 8.30.1 (a pinned release binary, checked by its SHA-256); pip-audit (pinned with hashes, compiled with `uv`); Dependabot for the pinned actions.

**Spec:** `design/2026-12-30-sincronizacion-y-acceso-de-emergencia.md`, section 10 ("Publicación: repositorio público, sin secretos"), with section 2 ("Lo que sería un fracaso aunque funcione") and section 11. The pending lists for this phase are in `design/2026-12-30-decisiones-fase-1a.md` and `design/2026-12-31-decisiones-fase-1b.md`, section 6.

## Where the repository stands (measured on 2026-12-31)

| What | Found |
|---|---|
| Visibility | Public, no forks, default branch `master`, not protected, no rulesets |
| Workflows | `build-windows-exe.yml`, `migration.yml`, `release-windows-exe.yml`, `test-installers.yml` |
| Actions pinned to a commit | Only in `test-installers.yml`. The other three use moving tags (`@v4`, `@v5`, `@v2`), two of them from third parties in the release workflow |
| Workflow permissions | `build-windows-exe.yml` and `release-windows-exe.yml` have no top-level `permissions`, so their jobs get the repository's default token |
| Checks on a pull request | None. No workflow has a `pull_request` trigger |
| Windows and macOS | `migration.yml` passed on both for commit `4785470` (137 tests and both PASS lines on each; 4 min 52 s and 3 min 52 s) |
| Secret detection | No configuration in the repository. The state of GitHub's own scanning cannot be read with the access this work has |
| Secrets in the history | A pattern search of every commit of `master` and of the working branch found no key material, token or data file. gitleaks 8.30.1, built from its source, has since scanned every commit: all it reports is test data published on purpose (Task 3) |
| Dependencies | `requirements.txt`, `requirements-build.txt` and `tests/browser.txt` are pinned with hashes. pip-audit 2.10.1 reports no known vulnerability in any of them |
| Personal data in files | None found. `gmail.com` appears only as a placeholder for a site name |
| Personal data in commit metadata | 9 of the 16 commits of `master` carry, as author and committer, an e-mail address that is not a GitHub no-reply address. One commit message has a co-author line. None of `master`'s commits is signed |
| Account names in files | The name of the code-signing account and of its certificate profile, in `release-windows-exe.yml` and `installers/windows.ps1`; a bundle identifier derived from the owner's account name, in `installers/build.py` |
| `SECURITY.md` | Absent |

## Global Constraints

- Nothing under `src/`, `web/` or `installers/` changes. The version string stays `1.2.2-dev`. `requirements.txt`, `requirements-build.txt` and `tests/browser.txt` are not regenerated.
- The application gets no new dependency. A tool that only the checks use is pinned: Python packages with hashes in a generated requirements file, actions by full commit, a downloaded binary by its SHA-256.
- Every `uses:` in a workflow names a full 40-character commit, followed by a comment with the version: `uses: owner/action@<commit> # v1.2.3`.
- Every workflow has, at top level, exactly `permissions:` with `contents: read`. A job that needs more says so itself. Every `actions/checkout` step sets `persist-credentials: false`.
- No workflow uses `pull_request_target` or `workflow_run`. A workflow that runs on pull requests references no secret; the guard test reads this strictly, and refuses the word `secrets` anywhere in such a file.
- No workflow uses a local action (`uses: ./…`): nothing would check what it runs.
- A change to `.github/workflows/ci.yml`, other than another pin of an action it already uses, changes its digest in `tests/test_workflows.py` in the same commit. From Task 3 on the same holds for `.gitleaks.toml` and `tests/history_scan.py`, and from Task 4 on for `tests/dependency_audit.py`.
- No file and no commit message carries an e-mail address, an account identifier of a service, a personal domain or a token. `SECURITY.md` gives no e-mail address.
- Test data is fictitious: `example.invalid`, no personal names, domains, e-mails or account identifiers.
- Public documents (`README.md`, `SECURITY.md`) are in English. Notes for the owner are in Spanish, under `design/`.
- The suite keeps passing: 137 tests in the copy that `tests/run_native.py` makes, and the same plus the new guard tests from the repository root.
- Repository settings on GitHub are not changed by this plan.
- Only the working branch is pushed. Pull request 1 runs the checks on it.
- Commit messages are a subject and, if useful, a short body. The owner asked that they carry no `Co-Authored-By:` line, no model name and no session link.

## Review Focus

1. **A pull request from a fork.** It must run the checks with a read-only token and reach no secret. `Checks` uses `pull_request` and references no secret; the guard tests refuse a secret in any workflow that runs on pull requests (Task 1) and notice if `Checks` stops running on them (Task 2).
2. **An action or a tool that changes upstream under the same tag.** A moving tag would run new code with this repository's token. Every action is pinned to a commit (guard test, Task 1) and the scanner's archive is checked against a SHA-256 before it runs (Task 3).
3. **A scanner that reports nothing because of its own configuration.** An allowlist that is too wide turns the scan into a formality. Before it reads the history, the `leaks` job gives the scanner a throwaway repository with a block shaped like a key in every directory, and fails unless every one is reported with this repository's configuration; the configuration and the script that runs the scanner are under the tripwire of Task 2 (Task 3).
4. **A dependency that becomes vulnerable while nothing here changes.** No pull request would trigger the audit. The audit also runs weekly (Tasks 2 and 4), and it covers every pinned requirements file, its own included. Left to itself the auditor passes over every pin that is for another system than the one it runs on, so the job reads the pins itself, asks about each file's pins separately and strictly, and accepts an answer only when it names every pin; and it does so only after the auditor has reported a pin with a known advisory, so that a feed that answers with nothing does not pass for a clean bill.
5. **A workflow added later.** Someone adds a workflow with a moving tag or wide permissions. The guard test reads every file in `.github/workflows/`, so the new file fails the suite until it conforms (Task 1).

## What this plan leaves out

- **Rewriting the history of `master`.** See "Decisions that are the owner's". It is destructive and changes the base of every branch, so it gets its own short plan if the owner asks for it.
- **Repository settings:** branch protection, secret scanning and push protection, private vulnerability reporting, Dependabot alerts. Only the owner can change them. The plan's author writes the checklist at the end (Spanish, under `design/`), with a command that verifies each one afterwards.
- **The release path and code signing.** `release-windows-exe.yml` is pinned and limited here and otherwise left as it is. Its download of the signing client is still unpinned and unverified, and signing failed twice in December; both belong to the repair of the release path, which only the owner can run.
- **What has no code yet:** the lock file of the JavaScript part, the deployment workflow with manual approval, the content security policy of the web app, the guide to deploy an instance, the part of the threat model that is about synchronisation, and two-step verification on the owner's Cloudflare account. They come with phases 3, 5 and 7.
- **Proof of three pins.** `Checks` runs `actions/checkout` and `actions/setup-python` at their pinned commits. `actions/upload-artifact` first runs at its pin on the first push to `master`, and `actions/download-artifact`, `azure/login` and `softprops/action-gh-release` only in a release. Their commits were resolved from the tags; nothing in this plan runs them.
- **Release readiness of the application** (the reason shown when a profile cannot be read at start-up, stale staged copies, the version number): listed in the decision log of phase 1B, not part of repository hardening.

## Decisions that are the owner's

The plan proceeds with the default of each; none of them blocks a task.

| | Decision | Default in this plan | What the plan's author recommends |
|---|---|---|---|
| D1 | Rewrite `master` so that every commit carries a GitHub no-reply address, and the one co-author line goes | Not done | Do it, now: the design's own list of failures includes a personal address in the repository, there are no forks, and `master` has 16 commits. It means a forced push of `master` and of four tags, new hashes for every commit, and a rebase of the working branch. It must happen before `master` is protected against forced pushes |
| D2 | The names of the signing account and of its certificate profile stay in two files | They stay | Leave them: they are not secrets, the account name equals the public name of the repository's owner, and both are already in the public history. The rule from now on: an account identifier of a service (a Cloudflare account, a zone) never enters a file |
| D3 | The bundle identifier `dev.mondragon.securepass.lab` of the macOS test build | It stays | Leave it for the test build; choose a neutral one when a macOS release is prepared |
| D4 | Verifying the workflows needs throwaway branches named `test/securepass-migration-*` to be pushed and deleted | Assumed with the approval of this plan | — |

## What changed after the owner's answers (2026-12-31)

- **D1: yes.** `master` and the working branch were rewritten the same day. The 16 commits of `master` carry only GitHub no-reply addresses, the co-author line is gone, and every commit holds the tree it held before. The access this work has can push to branches but can neither push tags nor delete branches, so four tags and four test branches still reach the old history until the owner moves and deletes them.
- **Pull request 1** (the working branch into `master`) is open. From Task 2 on it runs `Checks` on every push to the working branch. No throwaway branch is needed, so D4 falls away; none could have been deleted afterwards either.
- **The owner will make the repository private.** On a free account a private repository has a monthly allowance of Actions minutes, in which a macOS minute counts ten times and a Windows minute twice, and neither branch protection nor GitHub's own secret scanning is free there. Two consequences for this plan: the weekly run is limited to the audit, the one job whose result can change while the repository does not; and the scan of Task 3 is the secret detection this repository has. `SECURITY.md` is written for the day the repository is published.

## File Structure

| File | Responsibility |
|---|---|
| `tests/test_workflows.py` (new) | The publication rules of the workflows, as tests |
| `.github/workflows/ci.yml` (replaces `migration.yml`) | The `Checks` workflow: `suite`, `packaged`, `leaks`, `audit` |
| `.github/workflows/build-windows-exe.yml`, `release-windows-exe.yml` | Pinned and limited; otherwise unchanged |
| `.gitleaks.toml` (new) | What the secret scanner may ignore, and why |
| `tests/history_scan.py`, `tests/test_history_scan.py` (new) | The scan of every commit, judged without taking the scanner's word; the tests of that judgement and of the script around it |
| `requirements-audit.in`, `requirements-audit.txt` (new) | The pinned auditor |
| `tests/dependency_audit.py`, `tests/test_dependency_audit.py` (new) | The audit of every pin of every requirements file, judged without taking the auditor's word; its tests |
| `.github/dependabot.yml` (new) | Weekly updates of the pinned actions |
| `SECURITY.md` (new), `README.md` | How to report a vulnerability, what is protected, what is not |

The commits each action is pinned to were resolved on 2026-12-31 with `git ls-remote`:

| Action | Commit | Version |
|---|---|---|
| `actions/checkout` | `11d5960a326750d5838078e36cf38b85af677262` | v4.4.0 |
| `actions/setup-python` | `a26af69be951a213d495a4c3e4e4022e16d87065` | v5.6.0 |
| `actions/upload-artifact` | `ea165f8d65b6e75b540449e92b4886f43607fa02` | v4.6.2 |
| `actions/download-artifact` | `d3f86a106a0bac45b974a628896c90dbdf5c8093` | v4.3.0 |
| `azure/login` | `514eba5804f0f7e4d1ff10eb33856fe14bc5f3f2` | v2.3.2 |
| `softprops/action-gh-release` | `3bb12739c298aeb8a4eeaf626c5b8d85266b0e65` | v2.6.2 |

Before using one, resolve it again and compare:

```bash
git ls-remote https://github.com/actions/checkout refs/tags/v4 'refs/tags/v4^{}'
```

The commit is the line that ends in `^{}` when there is one, else the only line. If a tag has moved since, use the commit it points at now, find its version with `git ls-remote --tags https://github.com/<owner>/<action> | grep <commit>`, and say so in the report.

---

### Task 1: A test that guards the workflows, and the existing workflows made to pass it

**Files:**
- Create: `tests/test_workflows.py`
- Modify: `.github/workflows/build-windows-exe.yml`, `.github/workflows/migration.yml`, `.github/workflows/release-windows-exe.yml`
- Read only: `.github/workflows/test-installers.yml` (it already conforms)

**Interfaces:**
- Produces: in `tests/test_workflows.py`, the function `problems(text) -> list[str]` (what one workflow does against the rules), the class `Workflows`, to which Task 2 adds one test, and the class `Guard`, which holds `problems` itself to account with a table of broken workflows. The file is not added to `INPUTS` of `tests/run_native.py`: the copy that script makes holds no workflows.

- [ ] **Step 1: Write the failing tests**

`tests/test_workflows.py`:

```python
"""The workflows of this repository keep to its publication rules.

The checks read the files as text, because the application's pinned environment has no YAML reader.
So they accept one way of writing each thing and refuse every other: a workflow that says the same
in another layout fails and has to be rewritten. They guard against mistakes, not against someone
who sets out to hide one: an event name spelled with escape characters would get past them.
`Guard` holds the checks themselves to account.
"""
from pathlib import Path
import re
import unittest

FOLDER = Path(__file__).resolve().parents[1] / ".github" / "workflows"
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


class Workflows(unittest.TestCase):
    def test_every_workflow_keeps_the_rules(self):
        self.assertTrue(WORKFLOWS)
        for path in WORKFLOWS:
            with self.subTest(workflow=path.name):
                self.assertEqual(problems(path.read_text(encoding="utf-8")), [])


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


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 2: Run them to see them fail**

Run: `python -m unittest tests.test_workflows -v`
Expected: the two tests of `Guard` pass, and `test_every_workflow_keeps_the_rules` fails for three workflows: `build-windows-exe.yml` (4 problems: three actions not written in the pinned form, and no top-level permissions block), `migration.yml` (2 actions) and `release-windows-exe.yml` (15: fourteen actions, and no top-level permissions block). A checkout that is not pinned is reported once, for its pin. Nothing is reported for `test-installers.yml`. If something is, stop and report it.

- [ ] **Step 3: Make the three workflows conform**

In `build-windows-exe.yml`, `migration.yml` and `release-windows-exe.yml`:

- Replace every `uses: <action>@v<N>` with the commit and version of the table above, in the form `uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0`.
- Give `build-windows-exe.yml` and `release-windows-exe.yml` a top-level block, after `on:` and before `jobs:`:

  ```yaml
  permissions:
    contents: read
  ```

  The `release` job of `release-windows-exe.yml` keeps its own `permissions:` with `contents: write`.
- Give every `actions/checkout` step `persist-credentials: false` under `with:` (one in `build-windows-exe.yml`, three in `release-windows-exe.yml`; `migration.yml` has it).

Change nothing else in these files: no step is added, removed or reordered.

- [ ] **Step 4: Run the tests and the suite**

Run: `python -m unittest tests.test_workflows -v`
Expected: 3 tests, OK.

Run: `python -W error -m unittest discover -s tests -v`
Expected: 140 tests, OK.

- [ ] **Step 5: Commit**

```bash
git add tests/test_workflows.py .github/workflows/build-windows-exe.yml .github/workflows/migration.yml .github/workflows/release-windows-exe.yml
git commit -m "Pin every action to a commit and start every workflow from a read-only token"
```

**Amended after the task review, twice.** The test file first given here had four tests that searched the files line by line. The review got past them with a workflow named `.yaml`, with a second permission after a blank line or a comment, with the setting of a checkout commented out, and with a step written on one line. Its replacement looked for each way of breaking a rule, and the next review, asked to get past it, did: an action on the line after its key, `secrets: inherit`, the setting of a checkout under another key. The file above turns the checks around. Each thing may be written in one way, and every other way is refused: a line that speaks of `uses` is in the pinned form or it is a problem, the setting of a checkout sits right under that step's `with:`, and a workflow that speaks of pull requests does not contain the word `secrets`. `Guard` holds a case for each kind of thing the two reviews found. The one form it does not stop, an event name spelled with escape characters, is said in the file's first lines and is not in the table.

---

### Task 2: Checks on every pull request

**Files:**
- Create: `.github/workflows/ci.yml` (with `git mv` from `.github/workflows/migration.yml`)
- Modify: `tests/test_workflows.py`, `README.md`

**Interfaces:**
- Produces: the workflow `Checks` with the jobs `suite` ("Suite on Linux") and `packaged` ("Packaged app on windows-latest", "Packaged app on macos-latest"). Tasks 3 and 4 add the jobs `leaks` and `audit` to the same file. The names in quotes are what the owner will require on `master`.

- [ ] **Step 1: Add the failing test**

In `tests/test_workflows.py`, add `import hashlib` as the first import, and in `Workflows`, after `test_every_workflow_keeps_the_rules`:

```python
    # What `Checks` says, with the versions of its pinned actions left out.
    CHECKS = "892aec9d072f5321efa347820474e79748174fde18313313bb6c3275125c372f"

    def test_the_checks_change_only_on_purpose(self):
        """A tripwire: whoever changes what runs on every pull request changes this test in the same commit.

        A newer release of a pinned action does not count, so that Dependabot's weekly proposals pass.
        """
        self.assertIn("ci.yml", [path.name for path in WORKFLOWS])
        text = (FOLDER / "ci.yml").read_text(encoding="utf-8")
        says = hashlib.sha256(re.sub(r"(?m)@[0-9a-f]{40} # v\d+(\.\d+)*$", "@pin", text).encode("utf-8")).hexdigest()
        self.assertEqual(says, self.CHECKS, f"`Checks` changed. If every pull request still gets the whole suite, the "
                         f"packaged app on Windows and macOS, and every other job it had, set CHECKS to {says}.")
```

`problems` already refuses a secret in any workflow that runs on pull requests. This test is what keeps the checks themselves from disappearing or thinning out unnoticed. It is a tripwire and nothing more: it does not say what the checks must be, it says that they are the ones that were agreed, and it makes whoever changes them say so in the same commit. Tasks 3 and 4 add a job each to the workflow and give its new digest; Task 3 also puts the scanner's configuration under the same test, and `CHECKS` becomes the table `AGREED`.

It has one limit that no test can lift: it runs inside the workflow it watches. A change that keeps the suite from running on a pull request keeps this test from running there too. Such a change shows on the push to `master` that follows the merge, where the suite runs again, and wherever the suite is run by hand. Requiring the checks on `master` would close that gap, and is a setting of the repository, which is the owner's.

- [ ] **Step 2: Run it to see it fail**

Run: `python -m unittest tests.test_workflows -v`
Expected: the new test fails with `'ci.yml' not found in ['build-windows-exe.yml', 'migration.yml', 'release-windows-exe.yml', 'test-installers.yml']`.

- [ ] **Step 3: Replace `migration.yml` with `ci.yml`**

```bash
git mv .github/workflows/migration.yml .github/workflows/ci.yml
```

`.github/workflows/ci.yml`, whole file:

```yaml
name: Checks

on:
  pull_request:
  push:
    branches: [master, 'test/securepass-migration-*', 'test/securepass-security-*']
  schedule:
    # Weekly, for the audit alone: an advisory can appear while nothing changes here.
    - cron: '17 5 * * 1'
  workflow_dispatch:

permissions:
  contents: read

concurrency:
  group: checks-${{ github.event_name }}-${{ github.ref }}
  cancel-in-progress: true

jobs:
  suite:
    name: Suite on Linux
    if: github.event_name != 'schedule'
    runs-on: ubuntu-latest
    timeout-minutes: 15
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          persist-credentials: false
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065 # v5.6.0
        with:
          python-version: '3.11'
      - name: Install the pinned dependencies
        run: python -m pip install --disable-pip-version-check --no-input --require-hashes -r requirements.txt
      - name: Run the whole suite with warnings as errors
        run: python -W error -m unittest discover -s tests -v

  packaged:
    name: Packaged app on ${{ matrix.os }}
    if: github.event_name != 'schedule'
    strategy:
      fail-fast: false
      matrix:
        os: [windows-latest, macos-latest]
    runs-on: ${{ matrix.os }}
    timeout-minutes: 15
    env:
      PYTHONUTF8: "1"
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          persist-credentials: false
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065 # v5.6.0
        with:
          python-version: '3.11'
      - name: Test migration, interrupted writes, restoration and browser controls in the packaged app
        run: python tests/run_native.py --browser
```

- [ ] **Step 4: Point the README at the new file**

In "Native migration and recovery", the sentence "The GitHub Actions workflow in `.github/workflows/migration.yml` adds `--browser` on Windows and macOS." becomes "The `Checks` workflow in `.github/workflows/ci.yml` adds `--browser` on Windows and macOS."

- [ ] **Step 5: Run the tests and the suite**

Run: `python -m unittest tests.test_workflows -v`
Expected: 4 tests, OK.

Run: `python -W error -m unittest discover -s tests -v`
Expected: 141 tests, OK.

- [ ] **Step 6: Commit**

```bash
git add .github/workflows/ci.yml tests/test_workflows.py README.md
git commit -m "Run the suite and the packaged check on every pull request"
```

**Amended after the task review, twice.** The README named the removed workflow in one sentence, which Step 4 now corrects. The concurrency group now includes the event, because the weekly run and a push to `master` share a ref: the weekly run, which skips these jobs, could have cancelled the checks of a push. And the test changed twice. The one first given here only looked for a workflow that mentions pull requests. Its replacement pinned the trigger, the commands, both systems and the only condition a job may carry, and the next review still thinned the checks out: with a filter behind a comment, a condition on a step, a system excluded from the matrix, and a matrix no longer used. As with the guard of Task 1, looking for each way of going wrong does not end. The test above pins the whole file instead, apart from the pins of its actions, which Dependabot moves every week. The review of that last version found its second sentence too narrow, "a newer release of a pinned action": any other pin of the same action passes, an older one included, and a test that reads text cannot tell them apart. Task 3 corrects the sentence.

- [ ] **Step 7: See it run (the controller does this)**

Push the working branch. Pull request 1 starts `Checks` on the new commit; read the run.
Expected: `Suite on Linux` succeeds with 141 tests; `Packaged app on windows-latest` and `Packaged app on macos-latest` succeed, each with 137 tests and both PASS lines.

If `Suite on Linux` fails for a reason that is about the runner and not about the code (a missing system library, for instance), stop and report it with the log lines: the fix is a decision, not a guess.

---

### Task 3: No secret in the history, checked on every change

**Files:**
- Create: `.gitleaks.toml`, `tests/history_scan.py`, `tests/test_history_scan.py`
- Modify: `.github/workflows/ci.yml`, `tests/test_workflows.py`

**Interfaces:**
- Consumes: the workflow of Task 2.
- Produces: the job `leaks` ("No secret in the history"). Its name avoids the word `secrets`, which the guard test refuses in a workflow that runs on pull requests. `tests/history_scan.py`, run as `python tests/history_scan.py <the gitleaks program>`, with `trouble(status, printed, findings, planted=()) -> list[str]`, the judgement of one run, and `main(scanner, root=ROOT) -> int`, where `scanner` is a command as a list of words.

The release binary of gitleaks cannot be downloaded in the environment this plan is executed in. The scanner itself runs there all the same: the same version was built from its published source (`go install github.com/zricethezav/gitleaks/v8@v8.30.1`), which carries the same rules, and was run over every commit the repository holds, the history from before the rewrite included.

With the default rules alone it reported findings in three files and nowhere else, and all of them are data published on purpose:

- `tests/vectors/vault4.json`: the shared test vectors of the VAULT4 format, whose keys and passphrases are the point of the file.
- `tests/test_vault4.py` and `design/plans/2026-12-30-phase-1a-vault4-codec.md`: one constant, `SERVER_AUTH_KAT`. It is the known answer of `keys.server_auth` for the published key `00..1f`, and the plan of phase 1A quotes the test that holds it.

The configuration below takes out exactly those. With it, the scan of every commit reports no leaks.

**What the scanner does not do by itself.** Each of these was seen with the pinned version:

- When git cannot be read (the folder is not a repository, git refuses an option), it prints an error, says `0 commits scanned` and ends in success.
- It does not look at what a merge commit adds, unless git is told to show it.
- It does not look at a file that git was told not to show. One line in `.gitattributes` (`*.py binary`, `*.cfg -diff`) hides those files in every commit, past ones included.
- A comment with its "allow" marker makes it skip a line, and a `.gitleaksignore` file makes it skip any finding listed there. Neither says why.
- A leak and a failure of its own both end with status 1, unless another status is asked for leaks.

So the job does not take the scanner's word. It runs `tests/history_scan.py`, which asks for status 42 on leaks, has the marker ignored, has git show what merges add and show every file as text, refuses a `.gitleaksignore` and a shallow checkout, and counts a run only when it shows what it must. Before the real history, the scanner is given a throwaway repository with a block shaped like a private key in every directory this repository has, and one more that only a merge commit adds, on a line with the marker, all of them in files that a `.gitattributes` tells git not to show. It has to report every one. That proves, on every run, that the binary works, that the configuration exempts no directory, that merges are read, that hidden files are read and that the marker is ignored. The block is random hexadecimal digits in the armour of a key; no key is made, and hexadecimal digits cannot spell `false`, which the default rules take for a placeholder and pass over. Git runs without the settings of the machine it is on, so that a developer's colours, hooks or ignored files change nothing, and without the variables by which a hook points git at a repository of its own, so that the throwaway commits can land nowhere else.

The release and the digest below were read from the project's release page on 2026-12-31: `gitleaks_8.30.1_linux_x64.tar.gz`, SHA-256 `551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb`. From 8.19 on the command is `gitleaks git`; from 8.25 on a global allowlist is written `[[allowlists]]`.

- [ ] **Step 1: Write the failing tests of the judgement**

`tests/test_history_scan.py`, whole file:

```python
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
```

- [ ] **Step 2: Run them to see them fail**

Run: `python -m unittest discover -s tests -p "test_history_scan.py" -v`
Expected: one error, `ModuleNotFoundError: No module named 'history_scan'`.

- [ ] **Step 3: Write the script**

`tests/history_scan.py`, whole file:

```python
"""Scans every commit of this repository for secrets; the `leaks` job of `Checks` runs it.

    python tests/history_scan.py <the gitleaks program>

Left to itself the scanner fails open: it ends in success when git could not be read, it does not
look at what a merge commit adds or at a file that git was told not to show, a comment on a line
makes it look away, and any failure of its own passes for a finding. So nothing here takes its
word. A run counts only when it shows what it must. First the scanner is given a throwaway
repository with a block shaped like a private key in every directory this repository has, and one
more that only a merge commit adds, on a line that asks to be ignored, all of them in files that git
is told not to show: it has to report every one. Then it reads the real history, and has to end
without a finding, without an error, and having read commits.
"""
import json
import os
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LEAKS = 42  # the status asked of the scanner for "leaks found", so that no failure of its own passes for one
OPTIONS = ["--no-banner", "--no-color", "--redact", "--ignore-gitleaks-allow", f"--exit-code={LEAKS}",
           "--log-opts=--all --diff-merges=first-parent --text", "--report-format=json"]


def plain(environment):
    """The environment for git as it comes: none of this machine's settings, and none of the variables by which
    a hook or a caller points git at a repository of its own, which the throwaway commits would otherwise land in."""
    kept = {name: value for name, value in environment.items() if not name.startswith("GIT_")}
    return dict(kept, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_COUNT="2",
                GIT_CONFIG_KEY_0="core.excludesFile", GIT_CONFIG_VALUE_0=os.devnull,
                GIT_CONFIG_KEY_1="core.attributesFile", GIT_CONFIG_VALUE_1=os.devnull)


PLAIN = plain(os.environ)


def git(folder, *words):
    return subprocess.run(["git", "-C", str(folder), *words], check=True, capture_output=True, text=True, env=PLAIN).stdout.strip()


def key_shaped(first_line_ends=""):
    """Random digits in the armour of a private key. The armour is put together here, so that this file holds none."""
    dashes, body = "-" * 5, "".join(secrets.token_hex(32) + "\n" for line in range(24))
    return f"{dashes}BEGIN PRIVATE KEY{dashes}{first_line_ends}\n{body}{dashes}END PRIVATE KEY{dashes}\n"


def plant(folder, root):
    """Makes the throwaway repository in `folder` and returns the files the scanner has to report in it."""
    folders = git(root, "ls-tree", "-r", "-d", "--name-only", "-z", "HEAD").split("\0")
    places = ["throwaway.pem"] + [f"{name}/throwaway.pem" for name in folders if name]
    git(folder, "init", "--quiet")
    git(folder, "config", "user.name", "check")
    git(folder, "config", "user.email", "check@example.invalid")
    (folder / ".gitattributes").write_text("* -diff\n", encoding="utf-8")
    for place in places:
        (folder / place).parent.mkdir(parents=True, exist_ok=True)
        (folder / place).write_text(key_shaped(), encoding="utf-8")
    git(folder, "add", "--all", "--force")
    git(folder, "commit", "--quiet", "--message", "Random digits shaped like a key, in every directory")
    git(folder, "checkout", "--quiet", "-b", "side")
    git(folder, "commit", "--quiet", "--allow-empty", "--message", "A side branch")
    git(folder, "checkout", "--quiet", "-")
    git(folder, "merge", "--quiet", "--no-ff", "--no-commit", "side")
    (folder / "merged.pem").write_text(key_shaped(" # gitleaks:allow"), encoding="utf-8")
    git(folder, "add", "--all", "--force")
    git(folder, "commit", "--quiet", "--message", "The same, added by a merge commit alone, on a line that asks to be ignored")
    return places + ["merged.pem"]


def scan(scanner, folder, config, report):
    """One run of the scanner over a repository: its status, what it printed, and what it reported (None without a report)."""
    done = subprocess.run([*scanner, "git", *OPTIONS, "--config", str(config), f"--report-path={report}", "."],
                          cwd=folder, capture_output=True, text=True, env=PLAIN)
    printed = re.sub(r"\x1b\[[0-9;]*m", "", done.stdout + done.stderr)
    return done.returncode, printed, json.loads(report.read_text(encoding="utf-8")) if report.exists() else None


def trouble(status, printed, findings, planted=()):
    """What keeps a run from counting, one sentence each. `planted` is what it had to report: every planted file, or nothing."""
    expected = {(place, "private-key") for place in planted}
    found = []
    if findings is None:
        found.append("the scanner wrote no report")
    else:
        reported = {(entry["File"], entry["RuleID"]) for entry in findings}
        found += [f"the key planted in {place} was not reported" for place, rule in sorted(expected - reported)]
        found += [f"{entry['RuleID']} in {entry['File']}, line {entry['StartLine']}, commit {entry['Commit'][:12]}"
                  for entry in findings if (entry["File"], entry["RuleID"]) not in expected]
    if status != (LEAKS if planted else 0):
        found.append(f"the scanner ended with status {status}, not {LEAKS if planted else 0}")
    if re.search(r" (ERR|FTL) |partial scan", printed):
        found.append("the scanner printed an error, so it may not have read everything")
    read = re.search(r"(\d+) commits scanned", printed)
    if not read or int(read.group(1)) < 1:
        found.append("the scanner does not say that it read a single commit")
    return found


def main(scanner, root=ROOT):
    """Runs the proof and the scan with `scanner`, a command as a list of words, and returns the status to end with."""
    found = []
    if (root / ".gitleaksignore").exists():
        found.append("a .gitleaksignore exempts findings without saying why; an exemption is an entry of .gitleaks.toml")
    if git(root, "rev-parse", "--is-shallow-repository") != "false":
        found.append("this checkout is shallow, so not every commit is here to be read")
    with tempfile.TemporaryDirectory() as scratch:
        planted = Path(scratch) / "planted"
        planted.mkdir()
        places = plant(planted, root)
        status, printed, findings = scan(scanner, planted, root / ".gitleaks.toml", Path(scratch) / "planted.json")
        proof = trouble(status, printed, findings, places)
        print(f"A key planted in {len(places)} places:", "NOT every one reported.\n" + printed if proof else "every one reported.")
        found += [f"with the planted keys, {sentence}" for sentence in proof]
        status, printed, findings = scan(scanner, root, root / ".gitleaks.toml", Path(scratch) / "history.json")
        print(printed.strip())
        found += trouble(status, printed, findings)
    for sentence in found:
        print("PROBLEM:", sentence)
    print(f"{len(found)} problem(s): this is not a clean scan." if found else "No secret in the history.")
    return 1 if found else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main([sys.argv[1]]))
```

The armour of the planted block is put together at run time on purpose: written out in this file, it would be reported as a private key by the scan the file runs.

- [ ] **Step 4: Run the tests to see them pass**

Run: `python -m unittest discover -s tests -p "test_history_scan.py" -v`
Expected: 12 tests, OK. The six of the class `Run` make throwaway repositories with git, and five of them drive the whole script with a small program that stands in for the scanner.

- [ ] **Step 5: Write the configuration**

`.gitleaks.toml`, whole file:

```toml
# What the secret scanner of the Checks workflow reads.
# The default rules of the pinned gitleaks release apply. An entry below only takes something out,
# and says why. A path is matched as a regular expression against the path inside the repository.
title = "SecurePass"

[extend]
useDefault = true

[[allowlists]]
description = "Keys, passphrases and passwords published on purpose: the shared test vectors of the VAULT4 format"
paths = ['''^tests/vectors/vault4\.json$''']

[[allowlists]]
description = "The constant SERVER_AUTH_KAT in the test that checks it and in the plan that quotes that test: the known answer of the server-authentication derivation for the published key 00..1f"
condition = "AND"
paths = ['''^tests/test_vault4\.py$''', '''^design/plans/2026-12-30-phase-1a-vault4-codec\.md$''']
regexTarget = "match"
regexes = ['''^SERVER_AUTH_KAT = "[0-9a-f]{64}"$''']
```

- [ ] **Step 6: Add the job, and put both files under the tripwire**

In `.github/workflows/ci.yml`, after the `packaged` job (at the end of the file, after one empty line):

```yaml
  leaks:
    name: No secret in the history
    if: github.event_name != 'schedule'
    runs-on: ubuntu-latest
    timeout-minutes: 10
    env:
      GITLEAKS_VERSION: 8.30.1
      GITLEAKS_SHA256: 551f6fc83ea457d62a0d98237cbad105af8d557003051f41f3e7ca7b3f2470eb
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          persist-credentials: false
          fetch-depth: 0
      - name: Fetch the pinned scanner and check its digest
        run: |
          curl --fail --silent --show-error --location --output "$RUNNER_TEMP/gitleaks.tar.gz" \
            "https://github.com/gitleaks/gitleaks/releases/download/v${GITLEAKS_VERSION}/gitleaks_${GITLEAKS_VERSION}_linux_x64.tar.gz"
          echo "${GITLEAKS_SHA256}  ${RUNNER_TEMP}/gitleaks.tar.gz" | sha256sum --check --strict
          tar --extract --gzip --file "$RUNNER_TEMP/gitleaks.tar.gz" --directory "$RUNNER_TEMP" gitleaks
      - name: Prove the scanner on planted keys, then scan every commit that was fetched
        run: python3 tests/history_scan.py "$RUNNER_TEMP/gitleaks"
```

In `tests/test_workflows.py`, the line that defines `FOLDER` becomes two:

```python
ROOT = Path(__file__).resolve().parents[1]
FOLDER = ROOT / ".github" / "workflows"
```

and in `Workflows`, `CHECKS`, the comment above it and the test under it are replaced by:

```python
    # A digest of what `Checks` says, with the pins of its actions left out, of what its scanner may ignore,
    # and of the script that runs the scanner.
    AGREED = {
        ".github/workflows/ci.yml": "038efa30cd30afb06534105b62317e87de3c8aabffbcdea79e0f55487ccd0384",
        ".gitleaks.toml": "a04384819951305ac932bd0064da731acf23f7569d49cbebcc3efc91f5d609dc",
        "tests/history_scan.py": "4d99b6af61208a4da74186b10cd4b0e935e104a2aa2797a45000cfcd1d1f41ac",
    }

    def test_the_checks_change_only_on_purpose(self):
        """A tripwire: whoever changes what runs on every pull request changes this test in the same commit.

        Another pin of the same action does not count, so that Dependabot's weekly proposals pass.
        """
        for name, agreed in self.AGREED.items():
            with self.subTest(name):
                self.assertTrue((ROOT / name).is_file(), f"{name} is gone")
                text = (ROOT / name).read_text(encoding="utf-8")
                says = hashlib.sha256(re.sub(r"(?m)@[0-9a-f]{40} # v\d+(\.\d+)*$", "@pin", text).encode("utf-8")).hexdigest()
                self.assertEqual(says, agreed, f"{name} changed. If that is meant, and no check or scan became weaker "
                                 f"by it, set its digest in AGREED to {says}.")
```

The workflow changed on purpose, which is why its digest does. The scanner's configuration and the script join it: what the scanner may ignore and how it is run are what a change could weaken without touching the workflow.

- [ ] **Step 7: Run the scanner here**

The dispatch says where the locally built scanner is. From the repository root:

Run: `python tests/history_scan.py <scanner>`
Expected: `A key planted in 12 places: every one reported.`, then the scanner's own lines ending in `no leaks found`, then `No secret in the history.`, exit status 0.

Then run the scanner once by itself with a configuration, kept outside the repository, that holds nothing but `[extend]` and `useDefault = true`, and list the files of its report: `<scanner> git --no-banner --redact --config <that file> --log-opts="--all" --report-format json --report-path <a file outside the repository> .`
Expected: findings, every one of them in `tests/vectors/vault4.json`, `tests/test_vault4.py` or `design/plans/2026-12-30-phase-1a-vault4-codec.md`. That shows that both entries are needed and that nothing else is waiting.

If a finding names any other file, stop and report it: Step 10 says how it is settled, and it is not the implementer's decision.

- [ ] **Step 8: Run the guard tests and the suite**

Run: `python -m unittest discover -s tests -p "test_workflows.py" -v`
Expected: 4 tests, OK.

Run: `python -W error -m unittest discover -s tests -v`
Expected: 153 tests, OK.

- [ ] **Step 9: Commit**

```bash
git add .gitleaks.toml .github/workflows/ci.yml tests/history_scan.py tests/test_history_scan.py tests/test_workflows.py
git commit -m "Scan the whole history for secrets on every change"
```

- [ ] **Step 10: See it run, and settle what it finds (the controller does this, with the implementer)**

Push the working branch and read the log of `No secret in the history` in the run that pull request 1 starts.
Expected: the digest check prints `OK`; the last step prints `A key planted in 12 places: every one reported.`, the scanner's lines ending in `no leaks found`, and `No secret in the history.`

If the last step reports findings, each one is settled by this rule, in order:

1. A real credential, or anything whose nature is not certain: **stop**. Nothing else is done until the owner has been told which file, which commit and which rule, without the value. A real credential is revoked first; removing it from the history comes second.
2. Data published on purpose (a key, a passphrase or a known answer written into a test, or a document that quotes one): add one `[[allowlists]]` entry with a `description` that says what the data is, by the narrowest means that names it. One value in a file of code or prose is taken out by its name and its files together: `condition = "AND"`, `paths`, and `regexes` with `regexTarget = "match"`, anchored at both ends. A file that is such data as a whole is taken out by its exact path. Never a directory, a rule for the whole repository, or anything under `src/`, `web/` or `.github/`.

Amend the configuration and its digest in `AGREED`, commit ("Allow the scanner the published test data of <file>"), push again and read the new run, until the last step reports no leaks. Record every finding and its settlement in the report.

**Amended after the task review.** The job first given here called the scanner three times from the workflow: once on a throwaway repository with a real key made by `openssl`, where any failing status counted as "reported", and once on the history, where status 0 counted as "clean". Its first run on GitHub passed, and proved the pinned binary and its digest. The review then showed what that job would not have noticed: a scan that read nothing ends in success, any failure of the scanner looked like a report of the planted key, what a merge commit adds was never read, and the entry for `SERVER_AUTH_KAT` took that name out in every file, `src/` included. It also named two quiet ways of exempting a line, and that nothing watched the configuration. All of it is corrected above: the logic moved from the workflow into a script with tests, the planted repository now proves each of those points on every run, the entry is tied to its two files, and the configuration is under the same tripwire as the workflow. One thing was considered and left out: comparing the number of commits the scanner says it read with the number git holds. The scanner counts only commits that change the text of a file, so the two numbers differ for honest reasons, and a check that fails on an honest commit gets switched off.

**Amended again after its re-review.** The re-review confirmed all of that and found one more blind spot of the same kind: a `.gitattributes` line that marks files as binary hides them from the scan, in past commits too, and the run stayed green. Git is now told to show every file as text, and the planted files sit behind such a line, so every run proves it. Three smaller things were corrected with it. The planted block was random base64, which in about one run in a thousand spelled `false` and was passed over by the default rules, a false alarm; it is hexadecimal now. The script inherited the git settings of the machine, so a developer's global ignore file, hooks or colours made it fail with nothing wrong. And the tests covered the judgement of one run but not the script around it: a script that always ended in success passed them. `main` now takes the scanner as a command, the tests run the whole script against a stand-in, and the script itself is under the tripwire.

**And once more, after the second re-review.** Run from inside a git hook, or with `GIT_DIR` set, the script made its throwaway commits in the developer's own repository: git's variables were inherited, and they outrank the folder git is told to work in. And the default ignore file of a machine, which is read whatever the configuration says, still kept the planted files from being committed, so the script failed with nothing wrong. Every variable that starts with `GIT_` is now dropped, the default ignore and attribute files are pointed at nothing, and the planted files are added by force. Directory names are read with `-z`, so that a name with other letters is planted where it really is. Two more tests pin this, what git is given as its environment and the traps the proof repository holds, and the stand-in now refuses to work unless it is handed the repository's configuration. One thing is given up for it: a checkout that git accepts only because of a `safe.directory` setting of the machine is refused at the script's first git command. The checkout of the job is not such a one.

What stays, and is not the scan's to solve: a git process that is killed without a word half way through would leave a shorter history unnoticed; the default rules leave some kinds of file out (lock files, images, documents, the scanner's own configuration); and text that git takes for binary, such as UTF-16, matches nothing. The scan reads every commit, not every byte.

---

### Task 4: An audit of the pinned dependencies, and updates for the pinned actions

**Files:**
- Create: `requirements-audit.in`, `requirements-audit.txt`, `.github/dependabot.yml`, `tests/dependency_audit.py`, `tests/test_dependency_audit.py`
- Modify: `.github/workflows/ci.yml`, `tests/test_workflows.py`, `README.md`

**Interfaces:**
- Consumes: the workflow of Task 2 and the tripwire as Task 3 left it.
- Produces: the job `audit` ("Dependencies without known vulnerabilities"). `tests/dependency_audit.py`, run as `python tests/dependency_audit.py` from an environment that has the pinned auditor, with `pins(text) -> list[tuple[str, str]]`, `unread(text) -> list[str]`, `lists(pinned) -> list[list[tuple[str, str]]]`, `trouble(pinned, status, entries, known=None) -> list[str]`, the judgement of one answer, and `main(auditor=AUDITOR, root=ROOT, files=FILES) -> int`.

**What the auditor does not do by itself.** Each of these was seen with the pinned version, pip-audit 2.10.1:

- Given the requirements files as they are, it leaves out every package whose line carries a condition that is false where it runs. On the Linux runner that is `pefile` and `pywin32-ctypes` (Windows only) and `macholib` (macOS only): three of the packages that build the released application. It does not say that it left them out, and `--strict` does not change it.
- Without `--strict`, a package it cannot look up is left out with a note, and the run ends in success.
- Given several files at once, it takes them for one set, and fails as soon as two files pin one package at different versions. Three packages are pinned in two files each today, at the same version only because the files were compiled on the same day.
- Given one list that names a package at two versions, it fails too. A compiled file can hold such a pair, each version for its own condition.
- An empty file is a clean result.
- Nothing in a clean result shows that the advisory feed answered with advisories at all.

So the job does not hand the files to the auditor. It runs `tests/dependency_audit.py`, which reads the pins of each file itself, whatever condition their lines carry, asks the auditor about each file's pins separately and strictly, in lists that hold no package twice, and counts an answer only when it names every pin it was asked about, each without an advisory. A line of a file that says something else than a pin (a package by its address, another index, another file to read) cannot be audited this way, so it is a problem by itself and the job fails on it. Before any file, the auditor is asked about one pin with a known advisory, `requests==2.19.1` and `PYSEC-2018-28`, and has to name it. That pin is written to a temporary folder; it is not a dependency of anything here.

- [ ] **Step 1: Pin the auditor**

`requirements-audit.in`, whole file:

```
pip-audit>=2.10
```

Generate the pinned file with the command the other requirements files were made with:

```bash
uv pip compile requirements-audit.in --python-version 3.11 --universal --generate-hashes -o requirements-audit.txt
```

Expected: `requirements-audit.txt` begins with the two comment lines that name this command, and every requirement in it carries `--hash=sha256:` lines.

- [ ] **Step 2: Write the failing tests**

`tests/test_dependency_audit.py`, whole file:

```python
"""`dependency_audit.py`: an answer of the auditor counts only when it names every pin it was asked about."""
import contextlib
import io
import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

from dependency_audit import FILES, ROOT, lists, main, pins, trouble, unread

COMPILED = """\
# This file was autogenerated by uv via the following command:
#    uv pip compile requirements.in --python-version 3.11 --universal --generate-hashes -o requirements.txt
cffi==2.1.1 ; platform_python_implementation != 'PyPy' \\
    --hash=sha256:aa \\
    --hash=sha256:bb
    # via cryptography
Flask[async]==3.1.2 \\
    --hash=sha256:cc
pywin32-ctypes==0.2.3 ; sys_platform == 'win32' \\
    --hash=sha256:dd
typing_extensions==4.16.0
zope.interface==7.2
"""
PINNED = [("cffi", "2.1.1"), ("flask", "3.1.2"), ("pywin32-ctypes", "0.2.3"), ("typing-extensions", "4.16.0"), ("zope-interface", "7.2")]
FORKED = "six==1.16.0 ; python_full_version < '3.12'\nsix==1.17.0 ; python_full_version >= '3.12'\nidna==3.22\n"


def answer(*names, advisory=None):
    return [dict(name=name, version=version, vulns=[advisory] if advisory and name == "flask" else [])
            for name, version in PINNED if name in names or not names]


class Pins(unittest.TestCase):
    def test_every_pin_is_read_whatever_condition_its_line_carries(self):
        self.assertEqual(pins(COMPILED), PINNED)

    def test_a_line_that_says_something_else_than_a_pin_is_named(self):
        others = ["other @ https://example.invalid/other-1.0-py3-none-any.whl", "--index-url https://example.invalid/simple", "-r more.txt"]
        self.assertEqual(unread(COMPILED), [])
        self.assertEqual(unread(COMPILED + "\n".join(others) + "\n"), others)

    def test_a_package_pinned_at_two_versions_is_asked_about_in_two_lists(self):
        self.assertEqual(lists(pins(FORKED)), [[("six", "1.16.0"), ("idna", "3.22")], [("six", "1.17.0")]])
        self.assertEqual(lists(PINNED + PINNED[:1]), [PINNED])

    @unittest.skipUnless(shutil.which("git"), "asks git which files the repository holds")
    def test_every_file_of_the_repository_that_pins_a_package_is_audited(self):
        listed = subprocess.run(["git", "-C", str(ROOT), "ls-files", "-z", "*.txt"], check=True, capture_output=True, text=True).stdout
        pinning = [name for name in listed.split("\0") if name and pins((ROOT / name).read_text(encoding="utf-8"))]
        self.assertEqual(sorted(pinning), sorted(FILES))


class Answer(unittest.TestCase):
    """The answer about a file names every pin of the file, each without an advisory, and ends in success."""

    def test_an_answer_that_names_every_pin_without_an_advisory_counts(self):
        self.assertEqual(trouble(PINNED, 0, answer()), [])

    def test_an_advisory_is_named_once_with_the_release_that_fixes_it(self):
        twice = answer(advisory=dict(id="PYSEC-0000-1", fix_versions=["3.1.3", "3.2.0"]))
        twice[1]["vulns"] *= 2
        found = trouble(PINNED, 1, twice)
        self.assertEqual(found, ["flask 3.1.2 has PYSEC-0000-1, fixed in 3.1.3, 3.2.0", "the auditor ended with status 1, not 0"])

    def test_every_way_of_auditing_less_than_was_asked_is_refused(self):
        skipped = answer("cffi", "flask", "typing-extensions") + [dict(name="pywin32-ctypes", skip_reason="not found")]
        cases = {
            "a pin for another system left out": (PINNED, 0, answer("cffi", "flask", "typing-extensions")),
            "a pin that could not be looked up": (PINNED, 0, skipped),
            "no answer": (PINNED, 1, None),
            "a clean answer from an auditor that failed": (PINNED, 1, answer()),
            "a file without a pin": ([], 0, []),
        }
        for name, (pinned, status, entries) in cases.items():
            with self.subTest(name):
                self.assertNotEqual(trouble(pinned, status, entries), [])


class Proof(unittest.TestCase):
    """Asked about a pin with a known advisory, the auditor names that advisory and ends in failure."""

    KNOWN = [("requests", "2.19.1")]

    def named(self, *advisories):
        return [dict(name="requests", version="2.19.1", vulns=[dict(id=advisory, fix_versions=["2.20.0"]) for advisory in advisories])]

    def test_the_known_advisory_named_counts(self):
        self.assertEqual(trouble(self.KNOWN, 1, self.named("PYSEC-2018-28", "PYSEC-2023-74"), "PYSEC-2018-28"), [])

    def test_every_way_of_proving_nothing_is_refused(self):
        cases = {
            "a feed that answers with nothing": (0, self.named()),
            "another advisory only": (1, self.named("PYSEC-2023-74")),
            "the advisory named by an auditor that ended in success": (0, self.named("PYSEC-2018-28")),
            "no answer": (1, None),
        }
        for name, (status, entries) in cases.items():
            with self.subTest(name):
                self.assertNotEqual(trouble(self.KNOWN, status, entries, "PYSEC-2018-28"), [])


STAND_IN = '''\
"""Stands in for the auditor: it answers for every pin it is asked about, except as STAND_IN tells it."""
import json, os, sys

asked = {"--strict", "--no-deps", "--disable-pip"}
if not asked <= set(sys.argv):
    sys.exit("the auditor was not asked for " + ", ".join(sorted(asked - set(sys.argv))))
how = os.environ["STAND_IN"]
lines = open(sys.argv[sys.argv.index("-r") + 1], encoding="utf-8").read().split()
entries = [dict(name=line.split("==")[0], version=line.split("==")[1], vulns=[]) for line in lines]
if len({entry["name"] for entry in entries}) < len(entries):
    sys.exit("ERROR: a package has duplicate requirements")
for entry in entries:
    if entry["name"] == "requests" and how != "a silent feed":
        entry["vulns"] = [dict(id="PYSEC-2018-28", fix_versions=["2.20.0"])]
    if entry["name"] == "flask" and how == "an advisory":
        entry["vulns"] = [dict(id="PYSEC-0000-1", fix_versions=[])]
if how == "one left out":
    entries = [entry for entry in entries if entry["name"] != "pywin32-ctypes"]
with open(sys.argv[sys.argv.index("--output") + 1], "w", encoding="utf-8") as answer:
    json.dump(dict(dependencies=entries, fixes=[]), answer)
sys.exit(1 if any(entry["vulns"] for entry in entries) else 0)
'''


class Run(unittest.TestCase):
    """The whole script, from the files to the status it ends with, with a program standing in for the auditor."""

    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        (self.root / "requirements.txt").write_text(COMPILED, encoding="utf-8")
        (self.root / "forked.txt").write_text(FORKED, encoding="utf-8")
        (self.root / "stand_in.py").write_text(STAND_IN, encoding="utf-8")

    def run_with(self, how):
        with mock.patch.dict(os.environ, STAND_IN=how), contextlib.redirect_stdout(io.StringIO()) as said:
            status = main([sys.executable, str(self.root / "stand_in.py")], self.root, ["requirements.txt", "forked.txt"])
        return status, said.getvalue()

    def test_an_auditor_that_proves_itself_and_answers_for_every_pin_passes(self):
        status, said = self.run_with("honest")
        self.assertEqual((status, said.splitlines()[:3]), (0, [
            "A pin with a known advisory (requests 2.19.1, PYSEC-2018-28): reported.",
            "requirements.txt: 5 pins, every one audited, none with a known advisory.",
            "forked.txt: 3 pins, every one audited, none with a known advisory."]), said)

    def test_a_feed_that_answers_with_nothing_fails(self):
        status, said = self.run_with("a silent feed")
        self.assertEqual(status, 1)
        self.assertIn("PROBLEM: with the known pin, the auditor did not name PYSEC-2018-28", said)

    def test_a_pin_left_out_of_the_answer_fails(self):
        status, said = self.run_with("one left out")
        self.assertEqual(status, 1)
        self.assertIn("PROBLEM: requirements.txt: pywin32-ctypes 0.2.3 was not audited", said)

    def test_a_line_that_is_not_a_pin_fails(self):
        (self.root / "forked.txt").write_text(FORKED + "other @ https://example.invalid/other-1.0-py3-none-any.whl\n", encoding="utf-8")
        status, said = self.run_with("honest")
        self.assertEqual(status, 1)
        self.assertIn("PROBLEM: forked.txt: this line is not a pin, so nothing audits it: other @ https://example.invalid/", said)

    def test_an_advisory_for_a_pin_fails(self):
        status, said = self.run_with("an advisory")
        self.assertEqual(status, 1)
        self.assertIn("PROBLEM: requirements.txt: flask 3.1.2 has PYSEC-0000-1, fixed in no release yet", said)


if __name__ == "__main__":
    unittest.main()
```

- [ ] **Step 3: Run them to see them fail**

Run: `python -m unittest discover -s tests -p "test_dependency_audit.py" -v`
Expected: one error, `ModuleNotFoundError: No module named 'dependency_audit'`.

- [ ] **Step 4: Write the script**

`tests/dependency_audit.py`, whole file:

```python
"""Audits every pinned requirements file for known vulnerabilities; the `audit` job of `Checks` runs it.

    python tests/dependency_audit.py

Left to itself the auditor fails open. Given the files as they are, it leaves out every package
whose line says "only on Windows" or "only on macOS", because it runs on Linux, and does not say
so. It leaves out a package it cannot look up, unless told to be strict. And nothing in a clean
answer shows that the advisory feed answered at all. So nothing here takes its word. First the
auditor is asked about one pin with a known advisory, and has to name it. Then each file is
audited by itself, from the list of its pins without their conditions, and the answer has to name
every one of them, each without an advisory. A package that a file pins at two versions, each for
its own condition, is asked about in two lists, because the auditor refuses one that names it twice. A line of a file that says something else than a
pin (a package by its address, another index, another file to read) cannot be audited this way, and
is a problem by itself.
"""
import json
from pathlib import Path
import re
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
FILES = ["requirements.txt", "requirements-build.txt", "tests/browser.txt", "requirements-audit.txt"]
KNOWN = ("requests", "2.19.1", "PYSEC-2018-28")  # a pin, and an advisory it has carried since 2018
AUDITOR = [sys.executable, "-m", "pip_audit"]
OPTIONS = ["--strict", "--no-deps", "--disable-pip", "--progress-spinner", "off", "--format", "json"]
PIN = r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;\\]+)"


def canonical(name):
    return re.sub(r"[-_.]+", "-", name).lower()


def pins(text):
    """Every `name==version` of a compiled requirements file, whatever condition its line carries."""
    return [(canonical(name), version) for name, version in re.findall("(?m)^" + PIN, text)]


def lists(pinned):
    """The pins in as few lists as hold no name twice: the auditor refuses a list that names one package at two versions."""
    made = []
    for name, version in dict.fromkeys(pinned):
        fits = next((group for group in made if name not in dict(group)), None)
        if fits is None:
            made.append(fits := [])
        fits.append((name, version))
    return made


def unread(text):
    """The lines of a compiled requirements file that say something and are not a pin."""
    return [line for line in text.splitlines() if line and not line[0].isspace() and not line.startswith("#") and not re.match(PIN, line)]


def ask(auditor, pinned, scratch):
    """One run of the auditor over a list of pins: its status, what it answered (None without an answer) and what it printed."""
    asked, answer = scratch / "pins.txt", scratch / "answer.json"
    asked.write_text("".join(f"{name}=={version}\n" for name, version in pinned), encoding="utf-8")
    answer.unlink(missing_ok=True)
    done = subprocess.run([*auditor, *OPTIONS, "--output", str(answer), "-r", str(asked)], capture_output=True, text=True)
    entries = json.loads(answer.read_text(encoding="utf-8"))["dependencies"] if answer.exists() else None
    return done.returncode, entries, done.stdout + done.stderr


def trouble(pinned, status, entries, known=None):
    """What keeps an answer from counting, one sentence each. `known` is the advisory it had to name, or nothing."""
    if entries is None:
        return [f"the auditor gave no answer and ended with status {status}"]
    found = [] if pinned else ["there is not one pin to audit"]
    audited = {canonical(entry["name"]): entry for entry in entries if "vulns" in entry}
    found += [f"{name} {version} was not audited" for name, version in pinned if name not in audited]
    advisories = list({(name, advisory["id"]): (entry, advisory) for name, entry in audited.items() for advisory in entry["vulns"]}.values())
    if known:
        if known not in [advisory["id"] for entry, advisory in advisories]:
            found.append(f"the auditor did not name {known}")
    else:
        found += [f"{entry['name']} {entry['version']} has {advisory['id']}, fixed in {', '.join(advisory['fix_versions']) or 'no release yet'}"
                  for entry, advisory in advisories]
    if status != (1 if known else 0):
        found.append(f"the auditor ended with status {status}, not {1 if known else 0}")
    return found


def main(auditor=AUDITOR, root=ROOT, files=FILES):
    """Runs the proof and the audit of every file, and returns the status to end with."""
    found = []
    with tempfile.TemporaryDirectory() as scratch:
        name, version, advisory = KNOWN
        status, entries, printed = ask(auditor, [(name, version)], Path(scratch))
        proof = trouble([(name, version)], status, entries, advisory)
        print(f"A pin with a known advisory ({name} {version}, {advisory}):", "NOT reported.\n" + printed if proof else "reported.")
        found += [f"with the known pin, {sentence}" for sentence in proof]
        for file in files:
            text = (root / file).read_text(encoding="utf-8")
            pinned, said = pins(text), ""
            wrong = [f"this line is not a pin, so nothing audits it: {line}" for line in unread(text)]
            for asked in lists(pinned) or [[]]:
                status, entries, printed = ask(auditor, asked, Path(scratch))
                wrong += trouble(asked, status, entries)
                said += printed
            print(f"{file}: {len(pinned)} pins,", "NOT a clean answer.\n" + said if wrong else "every one audited, none with a known advisory.")
            found += [f"{file}: {sentence}" for sentence in wrong]
    for sentence in found:
        print("PROBLEM:", sentence)
    print(f"{len(found)} problem(s): this is not a clean audit." if found else "No pinned dependency with a known vulnerability.")
    return 1 if found else 0


if __name__ == "__main__":
    sys.exit(main())
```

- [ ] **Step 5: Run the tests to see them pass**

Run: `python -m unittest discover -s tests -p "test_dependency_audit.py" -v`
Expected: 14 tests, OK. They need no auditor: the five of the class `Run` drive the whole script with a small program that stands in for it. One test asks git which files the repository holds, and is skipped where there is no git.

- [ ] **Step 6: See the audit pass here**

```bash
python -m venv /tmp/audit && /tmp/audit/bin/python -m pip install --disable-pip-version-check --no-input --require-hashes -r requirements-audit.txt
/tmp/audit/bin/python tests/dependency_audit.py
```

Expected, with status 0:

```
A pin with a known advisory (requests 2.19.1, PYSEC-2018-28): reported.
requirements.txt: 12 pins, every one audited, none with a known advisory.
requirements-build.txt: 8 pins, every one audited, none with a known advisory.
tests/browser.txt: 4 pins, every one audited, none with a known advisory.
requirements-audit.txt: 29 pins, every one audited, none with a known advisory.
No pinned dependency with a known vulnerability.
```

If it names an advisory for a pin of the repository, stop and report the package, the pinned version and the advisory: which version to move to is a decision.

- [ ] **Step 7: Add the job, and put the script under the tripwire**

In `.github/workflows/ci.yml`, after the `leaks` job (at the end of the file, after one empty line):

```yaml
  audit:
    name: Dependencies without known vulnerabilities
    runs-on: ubuntu-latest
    timeout-minutes: 10
    steps:
      - uses: actions/checkout@11d5960a326750d5838078e36cf38b85af677262 # v4.4.0
        with:
          persist-credentials: false
      - uses: actions/setup-python@a26af69be951a213d495a4c3e4e4022e16d87065 # v5.6.0
        with:
          python-version: '3.11'
      - name: Install the pinned auditor
        run: python -m pip install --disable-pip-version-check --no-input --require-hashes -r requirements-audit.txt
      - name: Prove the auditor on a pin with a known advisory, then audit every pin of every requirements file
        run: python tests/dependency_audit.py
```

In `tests/test_workflows.py`, in `AGREED`, the digest of `.github/workflows/ci.yml` becomes `5c1a66f2da5d92d2c846ab912b92115e0cfd284bdbf1a38d46faa1ae63e3c682`, a fourth entry is added after the one of `tests/history_scan.py`:

```python
        "tests/dependency_audit.py": "a3eec6d85a53ab64e9309ddb4da900c83f3cbe94481099565a7cb610a1d99935",
```

and the comment above `AGREED` ends "and of the two scripts that run the scanner and the auditor."

- [ ] **Step 8: Let Dependabot propose updates of the pinned actions**

`.github/dependabot.yml`, whole file:

```yaml
version: 2
updates:
  - package-ecosystem: github-actions
    directory: /
    schedule:
      interval: weekly
    groups:
      actions:
        patterns:
          - "*"
```

The group makes one pull request a week for all the actions together, and so one run of `Checks` where each action by itself would cost one.

- [ ] **Step 9: Update the README**

All four jobs exist now, so the README can describe them.

In "Updates and builds", after the code block with `python -m unittest discover -s tests -v`, add this paragraph:

"Every pull request runs the `Checks` workflow: the suite on Linux with warnings as errors, the packaged check below on Windows and macOS, a scan of the whole history for secrets, and an audit of the pinned dependencies. The scan is `tests/history_scan.py`, which first proves the scanner on planted keys; with gitleaks installed, `python tests/history_scan.py gitleaks` runs it here. The audit is `tests/dependency_audit.py`, which first proves the auditor on a pin with a known advisory and then asks about every pin of every requirements file, whatever system the pin is for; it runs from an environment made from `requirements-audit.txt`. `tests/test_workflows.py` keeps the workflows themselves to the rules: every action pinned to a commit, a read-only token unless a job says otherwise, and no secret within reach of a pull request. It also fails when `Checks` itself, the scanner's configuration or one of those two scripts changes, until the digest it holds is changed in the same commit; another pin of an action it already uses is the one change that needs no such step, so that Dependabot's proposals pass."

In "Browser and build checks", the last paragraph ends with "Review dependency changes before rebuilding." Add after it: "`requirements-audit.txt` pins the auditor that the `Checks` workflow runs over every requirements file, and is refreshed the same way."

- [ ] **Step 10: Run the suite**

Run: `python -W error -m unittest discover -s tests -v`
Expected: 167 tests, OK.

- [ ] **Step 11: Commit**

```bash
git add requirements-audit.in requirements-audit.txt .github/dependabot.yml .github/workflows/ci.yml tests/dependency_audit.py tests/test_dependency_audit.py tests/test_workflows.py README.md
git commit -m "Audit the pinned dependencies on every change and every week"
```

- [ ] **Step 12: See it run (the controller does this)**

Push the working branch and read the run that pull request 1 starts.
Expected: all five checks succeed: `Suite on Linux`, `Packaged app on windows-latest`, `Packaged app on macos-latest`, `No secret in the history`, `Dependencies without known vulnerabilities`. The last one prints the six lines of Step 6.

**Amended after the task review.** The job first given here handed the four files to the auditor in one command, after a step that proved the auditor on the known pin. The plan's author had probed the auditor for ways of passing without auditing, and found one. The review found the one that mattered: the auditor silently leaves out every pin whose line carries a condition that is false on Linux, so the three Windows and macOS packages of the build were never looked at, and the job was green. It also found the job would fail for no reason of its own as soon as two files disagreed on a shared package, and that an empty file passed. The fix is the one of Task 3: the logic moved out of the workflow into a script that compares what it asked with what it was answered, with tests of its own, and the script is under the tripwire. Dependabot's proposals are grouped, which the review suggested for the cost of the runs.

**And after its re-review.** The script as first written had two weaknesses of its own. A compiled file can pin one package at two versions, each for its own condition; with the conditions dropped both went into one list, which the auditor refuses, so such a file would have failed every run with nothing wrong. They are now asked about in separate lists. And a line that is not `name==version`, such as a package given by its address, was passed over without a word while the output said "every one audited"; the command it replaced had at least refused such a file. Such a line is now a problem. The tests gained what the re-review showed they lacked: a second file, a name with an extra and one with a dot, and a list of the repository's pinning files taken from git instead of from two folders. An advisory that the feed lists twice is named once.

---

### Task 5: A security policy

**Files:**
- Create: `SECURITY.md`
- Modify: `README.md`

**Interfaces:**
- Consumes: nothing from the other tasks.
- Produces: the document the owner's checklist points to when private vulnerability reporting is enabled.

Every sentence of `SECURITY.md` has to be true of the application as it is at this commit. Check each row of its table against the code and against "Security boundaries" in the README before committing, and report any sentence you could not confirm instead of softening it.

- [ ] **Step 1: Write `SECURITY.md`**

Whole file:

```markdown
# Security policy

SecurePass is a personal project maintained in spare time. Reports are read. There is no guaranteed response time and no bounty.

## Reporting a vulnerability

Use GitHub's private reporting: open the **Security** tab of this repository and choose **Report a vulnerability**.

Please do not open a public issue for something that could put a vault at risk. Do not include real passwords, passphrases or vault files in a report: a synthetic vault that shows the problem is enough.

## Supported versions

Fixes are made on the `master` branch and ship with the next release. Releases already published are not patched: the answer to a problem in one is the next release.

## What SecurePass protects, and from what

This section and the next describe the code on the `master` branch, version 1.2.2-dev, which is not released yet. The latest release, v1.2.0, does not have these protections: it encrypts in another way, it can download updates, and entries saved by its console may be readable on disk. The top of the README says what to do if you used it.

SecurePass is a local application. It has no network features: its web interface is served to the same computer only.

| Situation | What stops it |
|---|---|
| Someone copies the vault file | The entries are encrypted with AES-256-GCM, under a key derived for each save from a random 256-bit vault key. The passphrase opens that vault key through Argon2id (64 MiB, 3 passes), so every guess is expensive. `design/vault4-format.md` describes the format exactly. |
| Someone alters the vault file | A change to the header or to the entries is detected when the vault is opened, and nothing is shown. |
| A web page in your browser, or another program on the computer, calls the local web interface | A request from another page is refused by its Host and origin. Whatever sends it, a request for vault data needs a token that only the unlocked page holds. A token is given only in exchange for the passphrase, and five wrong attempts within a minute block further attempts for a while. The page locks after 30 seconds without activity and after 15 minutes in any case. |
| Someone learned an old passphrase and kept an old copy of the file | When you change the master passphrase, the app asks whether someone may know the current one, and if so gives every vault it lists a new key. The old copy then opens nothing that is written later. What was already in it stays readable with the old passphrase, so change those passwords at their sites. A vault the app does not list keeps its key, and so does one that is only re-encrypted from another passphrase. |

## What it does not protect from

- A compromised operating system, a malicious browser extension, or any process with access to your account. Locking the vault does not help against these, and Python cannot guarantee that a key is erased from memory.
- A passphrase that can be guessed. The rule is 15 to 256 characters; nothing makes a guessable passphrase safe once the file has been copied.
- An older, valid copy of the vault put in its place. The app does not yet remember the newest file it has seen. Every unlock opens the file with the passphrase you type and takes it as it is, and so do changing the passphrase, changing the vault's path and opening the file again. The page locks itself after 30 seconds without activity, so the next unlock is never far away. There is one check: a session that stays unlocked refuses to read or write a copy older than the one it last read or wrote, and writes nothing. It knows nothing of what another tab or session wrote since.
- The loss of the passphrase. There is no reset and no recovery.
- A build you did not verify. Install only from a release whose signature and publisher you checked, as the README describes.

The README says more about these limits: most of it under "Security boundaries", the passphrase and its loss under "Start locally", and checking a build under "Updates and builds".

## Designed, not built

Synchronisation between devices and an emergency access code are designed (see `design/`, in Spanish) and not built. Their part of the threat model will be added here when they ship.
```

- [ ] **Step 2: Point to it from the README**

At the end of "Security boundaries", add a line of its own: "How to report a vulnerability, and what is and is not protected, is in [SECURITY.md](SECURITY.md)."

In the same section, one sentence of the third item is corrected. "A session that is already unlocked notices it and locks." becomes "A session that stays unlocked refuses to read or write a copy older than the one it last read or wrote, and writes nothing; every unlock, a change of passphrase or path, and opening the file again take the file as it is."

- [ ] **Step 3: Run the suite**

Run: `python -W error -m unittest discover -s tests -v`
Expected: 167 tests, OK.

- [ ] **Step 4: Commit**

```bash
git add SECURITY.md README.md
git commit -m "Add a security policy: how to report, what is protected and what is not"
```

**Amended after the implementer's check.** The task says to check every sentence against the code and to stop on one that is not true. Two were not. The smaller: the README does not hold all the limits under "Security boundaries". The larger is about the application, not about this document: the text first given here, and the README since phase 1B, said that an unlocked session notices an older copy of the vault put in its place, and locks. That holds when the app reads or saves. It does not hold for three actions that open the file again with the passphrase the user types and take what they find without comparing it with what the session held: changing the passphrase, changing the vault's path, and opening a file. The implementer reproduced the first two with synthetic data. The document and the README now say what the application does, down to one more detail the second check brought out: when the next action is an edit, the session refuses it and writes nothing, and locks only when the list is read again. The application itself is outside this plan, which changes nothing under `src/`; closing that gap is recorded for the owner as the first thing to do after this phase. Three looser sentences were tightened with it: the key the entries are encrypted under is derived from the vault key, the Host and origin checks stop other web pages and not another program, and a vault that is only re-encrypted from another passphrase keeps its key.

**Amended again after the task review.** The review ran the corrected text against the application once more and found the promise about an older copy still too strong, in three ways. The check belongs to one unlocked session: after a lock and an unlock, which the page brings about by itself after 30 idle seconds, the older copy is simply opened. It compares with what that session last read or wrote, so a second tab's later save is unknown to it. And an older copy in the earlier file format is refused without the session locking. What is left is a small check and not a protection, so the row left the table of what the application protects, and the limit now says it whole. The review also saw what the plan's author had not: the document read as a description of the released application, and the latest release, v1.2.0, has none of this. The section now says which code it describes, and the line about supported versions says what is true of a project of this size: fixes go to `master` and ship with the next release.
