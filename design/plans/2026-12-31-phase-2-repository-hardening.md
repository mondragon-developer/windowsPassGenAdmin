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
- No file and no commit message carries an e-mail address, an account identifier of a service, a personal domain or a token. `SECURITY.md` gives no e-mail address. From Task 6 on the scan holds part of this by itself: what commits and tags say is read for tokens and keys as the files are, and an author, committer or tagger address has to be a no-reply address. An address written inside a file, or in what a commit says, is still for the reader of a change to catch, because no rule of the scanner knows one.
- Test data is fictitious: `example.invalid`, no personal names, domains, e-mails or account identifiers.
- Public documents (`README.md`, `SECURITY.md`) are in English. Notes for the owner are in Spanish, under `design/`.
- The suite keeps passing: 137 tests in the copy that `tests/run_native.py` makes, and the same plus the new guard tests from the repository root.
- Repository settings on GitHub are not changed by this plan.
- Only the working branch is pushed. Pull request 1 runs the checks on it.
- Commit messages are a subject and, if useful, a short body. The owner asked that they carry no `Co-Authored-By:` line, no model name and no session link.

## Review Focus

1. **A pull request from a fork.** It must run the checks with a read-only token and reach no secret. `Checks` uses `pull_request` and references no secret; the guard tests refuse a secret in any workflow that runs on pull requests (Task 1) and notice if `Checks` stops running on them (Task 2).
2. **An action or a tool that changes upstream under the same tag.** A moving tag would run new code with this repository's token. Every action is pinned to a commit (guard test, Task 1) and the scanner's archive is checked against a SHA-256 before it runs (Task 3).
3. **A scanner that reports nothing because of its own configuration.** An allowlist that is too wide turns the scan into a formality. Before it reads the history, the `leaks` job gives the scanner a throwaway repository with a block shaped like a key in every directory, and fails unless every one is reported with this repository's configuration; the configuration and the script that runs the scanner are under the tripwire of Task 2 (Task 3). Since Task 6 the same proof holds for what commits say: the planted merge commit says a block shaped like a key, and the scan of the messages has to report it.
4. **A dependency that becomes vulnerable while nothing here changes.** No pull request would trigger the audit. The audit also runs weekly (Tasks 2 and 4), and it covers every pinned requirements file, its own included. Left to itself the auditor passes over every pin that is for another system than the one it runs on, so the job reads the pins itself, asks about each file's pins separately and strictly, and accepts an answer only when it names every pin; and it does so only after the auditor has reported a pin with a known advisory, so that a feed that answers with nothing does not pass for a clean bill.
5. **A workflow added later.** Someone adds a workflow with a moving tag or wide permissions. The guard test reads every file in `.github/workflows/`, so the new file fails the suite until it conforms (Task 1).

## What this plan leaves out

- **Rewriting the history of `master`.** See "Decisions that are the owner's". It is destructive and changes the base of every branch, so it gets its own short plan if the owner asks for it.
- **Repository settings:** branch protection, secret scanning and push protection, private vulnerability reporting, Dependabot alerts. Only the owner can change them. The plan's author writes the checklist at the end (Spanish, under `design/`), with a command that verifies each one afterwards.
- **The release path and code signing.** `release-windows-exe.yml` is pinned and limited here and otherwise left as it is. Its download of the signing client is still unpinned and unverified, and signing failed twice in December; both belong to the repair of the release path, which only the owner can run.
- **What has no code yet:** the lock file of the JavaScript part, the deployment workflow with manual approval, the content security policy of the web app, the guide to deploy an instance, the part of the threat model that is about synchronisation, and two-step verification on the owner's Cloudflare account. They come with phases 3, 5 and 7.
- **Proof of four pins, and of this plan's tests on Windows.** `Checks` runs `actions/checkout` and `actions/setup-python` at their pinned commits. `actions/upload-artifact` first runs at its pin when `Build Windows EXE` runs, which is on the first push to `master` unless someone runs it by hand before. That workflow also runs the whole suite on Windows, the tests of this plan included. `Checks` never does: the copy that its `packaged` job builds leaves them out. `actions/download-artifact`, `azure/login` and `softprops/action-gh-release` run only in a release. Their commits were resolved from the tags; nothing in this plan runs them. One run of `Build Windows EXE` by hand on the working branch, before the merge, shows the first two things; the decision log of this phase says how it went.
- **Release readiness of the application** (the reason shown when a profile cannot be read at start-up, stale staged copies, the version number): listed in the decision log of phase 1B, not part of repository hardening.

## Decisions that are the owner's

The plan proceeds with the default of each; none of them blocks a task.

| | Decision | Default in this plan | What the plan's author recommends |
|---|---|---|---|
| D1 | Rewrite `master` so that every commit carries a GitHub no-reply address, and the one co-author line goes | Not done | Do it, now: the design's own list of failures includes a personal address in the repository, there are no forks, and `master` has 16 commits. It means a forced push of `master` and of four tags, new hashes for every commit, and a rebase of the working branch. It must happen before `master` is protected against forced pushes |
| D2 | The names of the signing account and of its certificate profile stay in two files | They stay | Leave them: they are not secrets, the account name equals the public name of the repository's owner, and both are already in the public history. The rule from now on: an account identifier of a service (a Cloudflare account, a zone) never enters a file |
| D3 | The bundle identifier `dev.mondragon.securepass.lab` of the macOS test build | It stays | Leave it for the test build; choose a neutral one when a macOS release is prepared |
| D4 | Verifying the workflows needs throwaway branches named `test/securepass-migration-*` to be pushed and deleted | Assumed with the approval of this plan | — |
| D5 | Which checks run on a pull request once the repository is private | All of them, as while it is public | Decide it together with the change of visibility, not after it. On a free private repository one run of `Checks` takes about 65 of the month's 2,000 minutes, about 50 of them for macOS, and a pull request that is merged takes about 140: its own run, the run on `master`, and the Windows build. That is about fourteen merged pull requests a month, and fewer when one is pushed to more than once: the pull request of this phase ran `Checks` more than a dozen times. When the allowance is spent no job starts, and every check is red with nothing wrong. With macOS taken out of pull requests, so that it runs on pushes to `master` and by hand, a run takes about 15 minutes. Staying public costs nothing |
| D6 | What `SECURITY.md` says about the versions that get fixes | Fixes are made on `master` and ship with the next release; a release already published is not patched | It is a public commitment made in the owner's name, and it is true of a project of this size. It is one sentence to change if the owner wants `v1.2.0` patched |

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
| `tests/history_scan.py`, `tests/test_history_scan.py` (new) | The scan of every commit, of its files and of what it says, judged without taking the scanner's word; the two things that no rule of the scanner covers, a file that is not text and an address that is not a no-reply one, checked directly; the tests of all of it |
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

**Amended after the review of the whole phase.** Task 6 adds one test to `Guard`, for the function with which the tripwire of Task 2 now reads a pin.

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

**Amended after the review of the whole phase.** The tripwire left out anything that ends like a pin, on any line of the four files it reads. Task 6 moves that into a function, `apart_from_pins`, which leaves out the pin of a `uses:` line and nothing else, and gives it a test. The digests of `ci.yml`, of the scan script and of the audit script change there, each together with its file.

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

**Amended after the review of the whole phase.** The script given here reads the files of the commits and nothing else, and what it finds in a file depends on the file being text the scanner can read. Task 6 replaces the script and its tests whole: what commits and tags say is scanned too, a file that is not UTF-8 text is refused, and so is an address that is not a no-reply address. So the last of the three things listed above as staying no longer stays. The first line the script prints changes with it, to `A key planted in 12 files and in what a commit says: every one reported.` The download of the scanner in `ci.yml` gets `--retry 3`.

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

**Amended after the review of the whole phase.** Task 6 changes three things here. A line that starts with a space may only be a hash or a comment, so that a pin moved in from the margin is reported. The test that needs a checkout is skipped without one, and a new test makes the second list of a forked package count. And Dependabot's group takes minor and patch updates only.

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

**Amended after the review of the whole phase.** Task 6 adds to `SECURITY.md` what to do when the report button is missing, which is whenever the repository's setting for private reports is off, and changes two sentences of the README.

---

### Task 6: What the review of the whole phase found

**Files:**
- Modify: `tests/history_scan.py`, `tests/test_history_scan.py`, `tests/dependency_audit.py`, `tests/test_dependency_audit.py`, `tests/test_workflows.py`, `.github/workflows/ci.yml`, `.github/dependabot.yml`, `SECURITY.md`, `README.md`

**Interfaces:**
- Consumes: everything Tasks 1 to 5 produced.
- Produces: in `tests/history_scan.py`, `main(scanner, root=ROOT) -> int` as before; `plant(folder, root)` now returns two lists, the files and then the messages that the scanner has to report; `trouble(status, printed, findings, planted=(), sent=None)`, where `sent` is the size of the text the scanner was handed, or `None` when it was handed a repository; new, `scan_said`, `said`, `message_of`, `files`, `is_text`, `unreadable`, `addressed`, `git_bytes`, and the constants `EVERY_COMMIT`, `BINARY`, `NO_REPLY`, `FIRST_WORDS`. In `tests/test_workflows.py`, `apart_from_pins(text) -> str`.

With every task done, the whole phase was reviewed once more. The review found nothing critical and five important things, and went through every finding that the task reviews had left open. This task is the one round of fixes that follows such a review. Where a task above gives an earlier version of a file, the text here takes its place.

**What was found, and what was decided**

1. **The scan read the files of the commits and nothing else.** A token and a block shaped like a key, in what a commit says, ended in `No secret in the history.` So did the same in what a tag says. The script now hands the scanner a second thing to read: what every commit says, and what every tag with words of its own says, as one text. Three details of that text come from how the pinned scanner reads text, each seen in its source and in a run:
   - It passes over text whose first bytes look like a program or an archive, and says so in a debug line only. Handed a text that began with `MZ`, `BZh` or `%PDF`, with a token on its third line, it read 0 bytes and printed `no leaks found`. A commit whose subject began that way would have hidden every message. So the text opens with a line of plain words, and the answer counts only if the scanner says that it read exactly as many bytes as it was handed.
   - It reads long text in pieces and ends a piece at an empty line where it finds one. So an empty line stands before each message.
   - It tells a finding by the number of its line. The script keeps, for every line it hands over, the commit or the tag that says it, and names the finding by that. With 6,000 messages in a text of 611 kB, a key in one and a token in another were each named by the right one.

   Nothing is exempt in what commits say: the two entries of `.gitleaks.toml` exempt by path. The planted merge commit now says a block shaped like a key, and the proof asks for it.
2. **Nothing noticed an address.** `master` was rewritten because nine of its sixteen commits carried a personal address, and the next commit from a machine with the old settings would bring one back. No rule of the scanner knows an address. The script now refuses a commit on the way to the one it runs on, and a tag on one of them, whose author, committer or tagger address is not a no-reply address: `noreply@` any host, or the form GitHub gives each account. It tells the commit or the tag and never the address, because what it prints is public. It looks at the way to the commit it runs on and not at every ref, because four tags and four branches still reach the old history until the owner removes them.
3. **Text the scanner cannot read.** A file in UTF-16, which is what an old PowerShell writes when the output of a command is sent to a file, went through the scan with a token and a key in it. The script now refuses any file of any commit that is not UTF-8 text without a NUL byte, unless its path is in `BINARY`. Of the 288 files that the commits of every ref hold, two are not: the icons.
4. **The first proposal of Dependabot would have been six major versions in one pull request.** `Checks` runs two of the six actions and can vouch for those two. The group now takes minor and patch updates, and a major version of an action arrives alone.
5. **Two things the owner meets, for which no code changes.** The tests of this plan run on Windows for the first time when `Build Windows EXE` runs, which is on the first push to `master` unless it is run by hand before. And on a free private repository `Checks` uses up the month's allowance within one phase of work. The first is in "What this plan leaves out", the second is D5 of "Decisions that are the owner's", and both come first in the owner's list.

Smaller things, taken in the same round:

- `tests/dependency_audit.py` passed over every line that starts with a space, because the hashes under a pin do. A pin moved in from the margin was neither read nor reported, and pip installs it. Now a line that starts with a space may only be a hash or a comment.
- The test that asks git which files pin a package is skipped outside a checkout of this repository, where it used to end in an error.
- A new test makes the second list of a package pinned at two versions count. Asking about the first list alone used to pass every test.
- When git refuses, the scan script ends with what git said, in place of a traceback that hid it.
- The tripwire left out anything that ends like a pin, on any line of the files it reads. It now leaves out the pin of a `uses:` line and nothing else, in a function with a test of its own. No digest changes by this.
- The download of the scanner is tried again after a timeout or a passing error of the server.
- `SECURITY.md` gave one way to report, a button that is there only while a setting of the repository is on. It now says what to do when the button is missing.
- The README said "the two `.in` files". There are four.

Left as they are, and listed for the owner in the decision log of this phase: `[skip ci]` in a commit message stops `Checks`, and nothing notices; the weekly run is not a dependable alarm by itself; there is no way to accept an advisory that has no fix yet; a test file that a later phase adds and does not list in `INPUTS` of `tests/run_native.py` never runs on Windows or macOS; any count of commits above zero passes for the scan of the files; `test-installers.yml` names a commit that only the old history holds; nothing proposes a newer scanner or auditor; and the scanner passes over some files because of their names, whatever they hold, which is the subject of the next paragraph.

**Amended after its re-review.** The one re-review of this round confirmed each of its fifteen points, and found that the round's own new sentences said too much. The README said that the scanner reads every file of every commit, and the first lines of the script that what the scanner does not read is read for it. Neither was true. The scanner passes over a file because of its name, whatever the file holds: a token and a key in a `package-lock.json`, in an `.svg` or in a `.pdf` ended in `No secret in the history.` The limit is older than this round and Task 3 names it; the sentences were new. Measured with a key planted at each of the 72 paths that the commits of every ref hold: it is reported at 69 of them, and not at `.gitleaks.toml`, at the test vectors that it exempts, and at one icon. The sentences are corrected in the files given below, and the first lines of the script now say what is left unread. The mechanism is not changed in this round, which has no review left. Planting a key at every path the history holds, so that every file passed over by its name has to be listed, is the first task of the next phase, which is also the one that brings a JavaScript lock file. Two smaller sentences were corrected with these: the rule about addresses looks at the author, committer and tagger address of the commits on the way to the one being checked, and not at an address written in what a commit says; and `curl --retry` tries again after a timeout or a passing error of the server, not after a refused connection. In the repository this task is two commits: the fixes, and then these corrections of words.

- [ ] **Step 1: Replace the scan script and its tests**

`tests/history_scan.py`, whole:

```python
"""Scans every commit of this repository for secrets; the `leaks` job of `Checks` runs it.

    python tests/history_scan.py <the gitleaks program>

Left to itself the scanner fails open: it ends in success when git could not be read, it does not
look at what a merge commit adds or at a file that git was told not to show, a comment on a line
makes it look away, and any failure of its own passes for a finding. It also reads the files of the
commits and nothing else, and of those only the ones written as text it can read. So nothing here
takes its word, and most of what it does not read is read for it. The last lines of this note say
what is left unread.

A run counts only when it shows what it must. First the scanner is given a throwaway repository
with a block shaped like a private key in every directory this repository has, one more that only a
merge commit adds, on a line that asks to be ignored, all of them in files that git is told not to
show, and one more in what a commit says: it has to report every one. Then it reads the real
history, the files of every commit and then what every commit and tag says, and has to end both
times without a finding, without an error, and having read what it was given.

Two things that no rule of the scanner covers are checked here. Every file of every commit has to
be UTF-8 text, which is all the scanner is sure to read, unless it is listed in BINARY. And no
commit on the way to this one, and no tag on one of them, may have an author, committer or tagger
address that is not a no-reply address.

What is left unread. The scanner's own rules pass over a file because of its name, whatever it
holds: among them the lock files of npm, yarn, pnpm, Pipenv and Poetry, images such as PNG, JPEG
and SVG, fonts, PDF and Word documents, `.bin` files, `go.sum`, what stands under `node_modules`,
a few libraries by name, such as jQuery, and its own configuration. On 2026-12-31 that was three
of the files this repository had ever held: `.gitleaks.toml`, the test vectors that it exempts on
purpose, and one icon. The planted files have a name of their own, so the proof does not show which
names are passed over. And an address written in a file, or in what a commit says, is not looked
for: only the three addresses that git keeps for a commit and a tag are.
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
OPTIONS = ["--no-banner", "--no-color", "--redact", "--ignore-gitleaks-allow", f"--exit-code={LEAKS}", "--report-format=json"]
EVERY_COMMIT = "--log-opts=--all --diff-merges=first-parent --text"
BINARY = {"web/icon.ico", "web/icon.png"}  # the files that are not text, on purpose
NO_REPLY = re.compile(r"noreply@[\w.-]+|[\w.+\[\]-]+@users\.noreply\.github\.com")
FIRST_WORDS = "What the commits and tags say, one after another."  # the scanner passes over text that starts like a program or an archive


def plain(environment):
    """The environment for git as it comes: none of this machine's settings, and none of the variables by which
    a hook or a caller points git at a repository of its own, which the throwaway commits would otherwise land in."""
    kept = {name: value for name, value in environment.items() if not name.startswith("GIT_")}
    return dict(kept, GIT_CONFIG_GLOBAL=os.devnull, GIT_CONFIG_NOSYSTEM="1", GIT_CONFIG_COUNT="2",
                GIT_CONFIG_KEY_0="core.excludesFile", GIT_CONFIG_VALUE_0=os.devnull,
                GIT_CONFIG_KEY_1="core.attributesFile", GIT_CONFIG_VALUE_1=os.devnull)


PLAIN = plain(os.environ)


def git_bytes(folder, *words, given=None):
    """What git prints for these words in this folder, as bytes. If git refuses, what it says ends the script."""
    done = subprocess.run(["git", "-C", str(folder), *words], input=given, capture_output=True, env=PLAIN)
    if done.returncode:
        sys.exit(f"git {' '.join(words)} failed in {folder}: {done.stderr.decode('utf-8', 'replace').strip()}")
    return done.stdout


def git(folder, *words):
    return git_bytes(folder, *words).decode("utf-8", "replace").strip()


def files(root):
    """Every file of every commit, once: its path and the bytes it holds."""
    listed = [line.split(" ", 1) for line in git(root, "rev-list", "--all", "--objects").split("\n")]
    paths = {name: path[0] for name, *path in listed if path}
    held, at = git_bytes(root, "cat-file", "--batch", given="".join(name + "\n" for name in paths).encode()), 0
    while at < len(held):
        start = held.index(b"\n", at) + 1
        name, kind, *size = held[at:start].decode().split()
        at = start + int(size[0]) + 1 if size else start  # a line without a size says that git does not have the object
        if kind == "blob":
            yield paths[name], held[start:at - 1]


def is_text(held):
    """Whether these bytes are UTF-8 text, which is all the scanner is sure to read: in text written with two bytes
    to a letter it finds nothing."""
    try:
        held.decode("utf-8")
    except UnicodeDecodeError:
        return False
    return b"\0" not in held


def unreadable(root):
    """The files of any commit that are not text the scanner is sure to read, apart from the ones listed as such."""
    return sorted({path for path, held in files(root) if path not in BINARY and not is_text(held)})


def addressed(root):
    """The commits on the way to this one, and the tags on them, that carry an address that is not a no-reply address.
    They are told by what they are and never by the address, because what this script prints is public."""
    commits = git(root, "log", "--abbrev=12", "--format=commit %h %ae %ce", "HEAD").split("\n")
    tags = git(root, "for-each-ref", "refs/tags", "--merged", "HEAD", "--format=tag %(refname:short) %(taggeremail)").split("\n")
    carried = [re.sub("[<>]", " ", line).split() for line in commits + tags if line]
    return [f"{kind} {name}" for kind, name, *addresses in carried if not all(NO_REPLY.fullmatch(address) for address in addresses)]


def said(root):
    """What every commit says, and every tag that has words of its own: pairs of which one it is, and its words."""
    commits = git(root, "log", "--all", "--abbrev=12", "--format=%x00commit %h%n%B").split("\0")
    tags = git(root, "for-each-ref", "refs/tags", "--format=%00%(objecttype) %(refname:short)%0a%(contents)").split("\0")
    entries = [entry for entry in commits if entry] + [entry for entry in tags if entry.startswith("tag ")]
    return [(which, words) for which, newline, words in (entry.partition("\n") for entry in entries)]


def message_of(which):
    return "the message of " + which


def key_shaped(first_line_ends=""):
    """Random digits in the armour of a private key. The armour is put together here, so that this file holds none."""
    dashes, body = "-" * 5, "".join(secrets.token_hex(32) + "\n" for line in range(24))
    return f"{dashes}BEGIN PRIVATE KEY{dashes}{first_line_ends}\n{body}{dashes}END PRIVATE KEY{dashes}\n"


def plant(folder, root):
    """Makes the throwaway repository in `folder`, and returns the files and then the messages that the scanner has to report in it."""
    folders = git(root, "ls-tree", "-r", "-d", "--name-only", "-z", "HEAD").split("\0")
    places = ["throwaway.pem"] + [f"{name}/throwaway.pem" for name in folders if name]
    git(folder, "init", "--quiet")
    git(folder, "config", "user.name", "check")
    git(folder, "config", "user.email", "noreply@example.invalid")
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
    git(folder, "commit", "--quiet", "--message", "The same, added by a merge commit alone, on a line that asks to be ignored\n\n" + key_shaped())
    return places + ["merged.pem"], [message_of("commit " + git(folder, "rev-parse", "--short=12", "HEAD"))]


def answer(done, report):
    """What a run of the scanner gave: its status, what it printed, and what it reported (None without a report)."""
    printed = re.sub(r"\x1b\[[0-9;]*m", "", (done.stdout + done.stderr).decode("utf-8", "replace"))
    return done.returncode, printed, json.loads(report.read_text(encoding="utf-8")) if report.exists() else None


def scan(scanner, folder, config, report):
    """One run of the scanner over the files of every commit of a repository. The last of what it returns is the size
    of the text it was handed, which is None here: it was handed a repository."""
    done = subprocess.run([*scanner, "git", *OPTIONS, EVERY_COMMIT, "--config", str(config), f"--report-path={report}", "."],
                          cwd=folder, capture_output=True, env=PLAIN)
    return *answer(done, report), None


def scan_said(scanner, folder, config, report):
    """One run of the scanner over what the commits and tags of a repository say, handed over as one text with an
    empty line before each message. A finding is told by the commit or tag whose line it stands on."""
    lines = [("", FIRST_WORDS)] + [(which, line) for which, words in said(folder) for line in ("", *words.split("\n"))]
    sent = "".join(line + "\n" for which, line in lines).encode("utf-8")
    done = subprocess.run([*scanner, "stdin", *OPTIONS, "--config", str(config), f"--report-path={report}"],
                          cwd=folder, input=sent, capture_output=True, env=PLAIN)
    status, printed, findings = answer(done, report)
    for entry in findings or []:
        entry.update(File=message_of(lines[entry["StartLine"] - 1][0]), Commit="")
    return status, printed, findings, len(sent)


def trouble(status, printed, findings, planted=(), sent=None):
    """What keeps a run from counting, one sentence each. `planted` is what it had to report: every planted place, or
    nothing. `sent` is the size of the text it was handed, or None when it was handed a repository."""
    expected = {(place, "private-key") for place in planted}
    found = []
    if findings is None:
        found.append("the scanner wrote no report")
    else:
        reported = {(entry["File"], entry["RuleID"]) for entry in findings}
        found += [f"the key planted in {place} was not reported" for place, rule in sorted(expected - reported)]
        found += [f"{entry['RuleID']} in {entry['File']}" + (f", line {entry['StartLine']}, commit {entry['Commit'][:12]}" if entry["Commit"] else "")
                  for entry in findings if (entry["File"], entry["RuleID"]) not in expected]
    if status != (LEAKS if planted else 0):
        found.append(f"the scanner ended with status {status}, not {LEAKS if planted else 0}")
    if re.search(r" (ERR|FTL) |partial scan", printed):
        found.append("the scanner printed an error, so it may not have read everything")
    if sent is None:
        read = re.search(r"(\d+) commits scanned", printed)
        if not read or int(read.group(1)) < 1:
            found.append("the scanner does not say that it read a single commit")
    elif f"scanned ~{sent} bytes" not in printed:
        found.append(f"the scanner does not say that it read the {sent} bytes it was handed")
    return found


def unfit(root):
    """What is wrong with the repository before any scan, one sentence each."""
    found = []
    if (root / ".gitleaksignore").exists():
        found.append("a .gitleaksignore exempts findings without saying why; an exemption is an entry of .gitleaks.toml")
    if git(root, "rev-parse", "--is-shallow-repository") != "false":
        found.append("this checkout is shallow, so not every commit is here to be read")
    found += [f"{path} is not UTF-8 text, which is all the scanner is sure to read; write it as UTF-8, or list it in BINARY of this script"
              for path in unreadable(root)]
    found += [f"{which} carries an address that is not a no-reply address" for which in addressed(root)]
    return found


def main(scanner, root=ROOT):
    """Runs the proof and the scan with `scanner`, a command as a list of words, and returns the status to end with."""
    found, config = unfit(root), root / ".gitleaks.toml"
    with tempfile.TemporaryDirectory() as scratch:
        planted = Path(scratch) / "planted"
        planted.mkdir()
        places, messages = plant(planted, root)
        proof, shown = [], ""
        for look, expected in ((scan, places), (scan_said, messages)):
            status, printed, findings, sent = look(scanner, planted, config, Path(scratch) / f"planted-{look.__name__}.json")
            proof, shown = proof + trouble(status, printed, findings, expected, sent), shown + printed
        print(f"A key planted in {len(places)} files and in what a commit says:", "NOT every one reported.\n" + shown if proof else "every one reported.")
        found += [f"with the planted keys, {sentence}" for sentence in proof]
        for look in (scan, scan_said):
            status, printed, findings, sent = look(scanner, root, config, Path(scratch) / f"{look.__name__}.json")
            print(printed.strip())
            found += trouble(status, printed, findings, sent=sent)
    for sentence in found:
        print("PROBLEM:", sentence)
    print(f"{len(found)} problem(s): this is not a clean scan." if found else "No secret in the history.")
    return 1 if found else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main([sys.argv[1]]))
```

`tests/test_history_scan.py`, whole:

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
```

- [ ] **Step 2: Run them**

Run: `python -W error -m unittest discover -s tests -p "test_history_scan.py" -v`
Expected: 21 tests, OK. Eleven of them, in the class `Run`, make throwaway repositories with git, and ten of those drive the whole script with a small program that stands in for the scanner. `tests/test_workflows.py` fails until Step 4, because the script no longer has the digest that was agreed.

- [ ] **Step 3: The audit reads a line that starts with a space**

In `tests/dependency_audit.py`, three replacements.

Replace

```python
its own condition, is asked about in two lists, because the auditor refuses one that names it twice. A line of a file that says something else than a
pin (a package by its address, another index, another file to read) cannot be audited this way, and
is a problem by itself.
```

with

```python
its own condition, is asked about in two lists, because the auditor refuses one that names it
twice. A line of a file that says something else than a pin, or than the hashes and the comment
under one (a package by its address, another index, another file to read, a pin moved in from the
margin), cannot be audited this way, and is a problem by itself.
```

Replace

```python
PIN = r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;\\]+)"
```

with

```python
PIN = r"([A-Za-z0-9][A-Za-z0-9._-]*)(?:\[[^\]]*\])?==([^\s;\\]+)"
UNDER_A_PIN = r"\s+(--hash=sha256:[0-9a-f]+( \\)?|#.*)"  # all that may stand in from the margin: a hash of the pin above, a comment
```

Replace

```python
    """The lines of a compiled requirements file that say something and are not a pin."""
    return [line for line in text.splitlines() if line and not line[0].isspace() and not line.startswith("#") and not re.match(PIN, line)]
```

with

```python
    """The lines of a compiled requirements file that say something and are neither a pin nor what may stand under one."""
    return [line for line in text.splitlines()
            if line.strip() and not line.startswith("#") and not re.match(PIN, line) and not re.fullmatch(UNDER_A_PIN, line)]
```

In `tests/test_dependency_audit.py`, four replacements.

Replace

```python
        others = ["other @ https://example.invalid/other-1.0-py3-none-any.whl", "--index-url https://example.invalid/simple", "-r more.txt"]
```

with

```python
        others = ["other @ https://example.invalid/other-1.0-py3-none-any.whl", "--index-url https://example.invalid/simple", "-r more.txt",
                  "    requests==2.19.1", "    --hash=sha256:aa requests==2.19.1", "\t-r more.txt"]
```

Replace

```python
    @unittest.skipUnless(shutil.which("git"), "asks git which files the repository holds")
```

with

```python
    @unittest.skipUnless(shutil.which("git") and (ROOT / ".git").exists(), "asks git which files the repository holds, in a checkout of it")
```

Replace

```python
        entry["vulns"] = [dict(id="PYSEC-0000-1", fix_versions=[])]
```

with

```python
        entry["vulns"] = [dict(id="PYSEC-0000-1", fix_versions=[])]
    if entry == dict(name="six", version="1.17.0", vulns=[]) and how == "an advisory for the second version":
        entry["vulns"] = [dict(id="PYSEC-0000-2", fix_versions=["1.18.0"])]
```

Replace

```python
        self.assertIn("PROBLEM: requirements.txt: flask 3.1.2 has PYSEC-0000-1, fixed in no release yet", said)

```

with

```python
        self.assertIn("PROBLEM: requirements.txt: flask 3.1.2 has PYSEC-0000-1, fixed in no release yet", said)

    def test_an_advisory_for_the_second_version_of_a_package_fails(self):
        status, said = self.run_with("an advisory for the second version")
        self.assertEqual(status, 1)
        self.assertIn("PROBLEM: forked.txt: six 1.17.0 has PYSEC-0000-2, fixed in 1.18.0", said)

```

Run: `python -W error -m unittest discover -s tests -p "test_dependency_audit.py" -v`
Expected: 15 tests, OK.

- [ ] **Step 4: The download, Dependabot's group, and the tripwire**

In `.github/workflows/ci.yml`, one replacement.

Replace

```yaml
          curl --fail --silent --show-error --location --output "$RUNNER_TEMP/gitleaks.tar.gz" \
```

with

```yaml
          curl --fail --silent --show-error --location --retry 3 --output "$RUNNER_TEMP/gitleaks.tar.gz" \
```

`.github/dependabot.yml`, whole:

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
        update-types:
          - minor
          - patch
```

In `tests/test_workflows.py`, five replacements.

Replace

```python
    return found


```

with

```python
    return found


def apart_from_pins(text):
    """The text with the commit and the version of every pinned action left out, so that another pin of the same
    action reads the same. Nothing else that ends like a pin does."""
    return re.sub(r"(?m)^(\s*(- )?uses: [\w.-]+/[\w./-]+)@[0-9a-f]{40} # v\d+(\.\d+)*$", r"\1@pin", text)


```

Replace

```python
        ".github/workflows/ci.yml": "5c1a66f2da5d92d2c846ab912b92115e0cfd284bdbf1a38d46faa1ae63e3c682",
```

with

```python
        ".github/workflows/ci.yml": "0d147075769ee4005281e7267ba28c0a97d49572c967d4828118d604d78558b2",
```

Replace

```python
        "tests/history_scan.py": "4d99b6af61208a4da74186b10cd4b0e935e104a2aa2797a45000cfcd1d1f41ac",
        "tests/dependency_audit.py": "a3eec6d85a53ab64e9309ddb4da900c83f3cbe94481099565a7cb610a1d99935",
```

with

```python
        "tests/history_scan.py": "08efb56f72a582f94abc6de4178317b973d26409b6cb118c520f1fff38704a03",
        "tests/dependency_audit.py": "3df944948a4ae622ba92bdfb92c8ad7411f753569ce9f38bf7eaee535fb985cd",
```

Replace

```python
                says = hashlib.sha256(re.sub(r"(?m)@[0-9a-f]{40} # v\d+(\.\d+)*$", "@pin", text).encode("utf-8")).hexdigest()
```

with

```python
                says = hashlib.sha256(apart_from_pins(text).encode("utf-8")).hexdigest()
```

Replace

```python
                self.assertNotEqual(problems(SOUND.replace(sound, broken)), [])

```

with

```python
                self.assertNotEqual(problems(SOUND.replace(sound, broken)), [])

    def test_only_another_pin_of_the_same_action_reads_the_same(self):
        repinned = SOUND.replace(f"{COMMIT} # v5", f"{COMMIT[::-1]} # v6.1.0")
        self.assertNotEqual(repinned, SOUND)
        self.assertEqual(apart_from_pins(repinned), apart_from_pins(SOUND))
        self.assertNotEqual(apart_from_pins(SOUND.replace("actions/setup-python@", "actions/setup-node@")), apart_from_pins(SOUND))
        one, other = (SOUND.replace(RUN, f"- run: fetch octo/tool@{commit} # v1") for commit in (COMMIT, COMMIT[::-1]))
        self.assertNotEqual(apart_from_pins(one), apart_from_pins(other))

```

Run: `python -W error -m unittest discover -s tests -p "test_workflows.py" -v`
Expected: 5 tests, OK. If `test_the_checks_change_only_on_purpose` fails, one of the three files differs from the one given here. Find the difference. Do not set the digest to the one the message offers.

- [ ] **Step 5: The two documents**

In `SECURITY.md`, two replacements.

Replace

```text
Use GitHub's private reporting: open the **Security** tab of this repository and choose **Report a vulnerability**.
```

with

```text
Use GitHub's private reporting: open the **Security** tab of this repository and choose **Report a vulnerability**. If that button is not there, open an issue that says only that you have something to report, and wait for an answer in it.
```

Replace

```text
Please do not open a public issue for something that could put a vault at risk.
```

with

```text
Please do not describe in public something that could put a vault at risk.
```

In `README.md`, two replacements.

Replace

```text
which first proves the scanner on planted keys; with gitleaks installed, `python tests/history_scan.py gitleaks` runs it here.
```

with

```text
which first proves the scanner on planted keys and then has it read the files of every commit and what every commit and tag says. The scanner passes over some files because of their names, such as lock files, images and PDF documents: the first lines of the script say which. The script itself refuses a file that is not UTF-8 text, unless the script lists it, and a commit on the way to the one being checked, or a tag on one of them, whose author, committer or tagger address is not a no-reply address. With gitleaks installed, `python tests/history_scan.py gitleaks` runs it here.
```

Replace

```text
To refresh pins, review the two `.in` files and use the corresponding `uv pip compile` command at the top of each generated requirements file.
```

with

```text
To refresh pins, review the `.in` file of each generated requirements file and use the `uv pip compile` command at its top.
```

- [ ] **Step 6: Run the whole suite**

Run: `python -W error -m unittest discover -s tests -v`
Expected: 178 tests, OK.

- [ ] **Step 7: Commit**

```bash
git add tests/history_scan.py tests/test_history_scan.py tests/dependency_audit.py tests/test_dependency_audit.py tests/test_workflows.py .github/workflows/ci.yml .github/dependabot.yml SECURITY.md README.md
git commit -m "Scan what commits and tags say, and close what the review of the phase found" -m "The scan read the files of the commits and nothing else. It now also reads what every commit and tag says, and the script itself refuses a file that is not UTF-8 text and a commit or a tag with an address that is not a no-reply one.

The audit refuses a pin moved in from the margin. Dependabot groups minor and patch updates only, so that a major version of an action arrives alone. The tripwire leaves out the pin of a uses line and nothing else. SECURITY.md says what to do when the report button is missing."
```

- [ ] **Step 8: Run the scan, where a gitleaks 8.30.1 is at hand**

Run: `python tests/history_scan.py <scanner>`
Expected: `A key planted in 12 files and in what a commit says: every one reported.`, then the scanner's lines for the files of the commits and for what they say, each ending in `no leaks found`, then `No secret in the history.`, exit status 0. On pull request 1 the job `No secret in the history` prints the same.
