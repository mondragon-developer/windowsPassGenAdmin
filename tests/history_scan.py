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
