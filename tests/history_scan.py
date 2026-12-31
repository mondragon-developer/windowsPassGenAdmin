"""Scans every commit of this repository for secrets; the `leaks` job of `Checks` runs it.

    python tests/history_scan.py <the gitleaks program>

Left to itself the scanner fails open: it ends in success when git could not be read, it does not
look at what a merge commit adds, a comment on a line makes it look away, and any failure of its
own passes for a finding. So nothing here takes its word. A run counts only when it shows what it
must. First the scanner is given a throwaway repository with a block shaped like a private key in
every directory this repository has, and one more that only a merge commit adds, on a line that
asks to be ignored: it has to report every one of them. Then it reads the real history, and has to
end without a finding, without an error, and having read commits.
"""
import base64
import json
from pathlib import Path
import re
import secrets
import subprocess
import sys
import tempfile

ROOT = Path(__file__).resolve().parents[1]
LEAKS = 42  # the status asked of the scanner for "leaks found", so that no failure of its own passes for one
OPTIONS = ["--no-banner", "--no-color", "--redact", "--ignore-gitleaks-allow", f"--exit-code={LEAKS}",
           "--config", str(ROOT / ".gitleaks.toml"), "--log-opts=--all --diff-merges=first-parent",
           "--report-format=json"]


def git(folder, *words):
    return subprocess.run(["git", "-C", str(folder), *words], check=True, capture_output=True, text=True).stdout.strip()


def key_shaped(first_line_ends=""):
    """Random bytes in the armour of a private key. The armour is put together here, so that this file holds none."""
    dashes, body = "-" * 5, base64.encodebytes(secrets.token_bytes(1200)).decode()
    return f"{dashes}BEGIN PRIVATE KEY{dashes}{first_line_ends}\n{body}{dashes}END PRIVATE KEY{dashes}\n"


def plant(folder):
    """Makes the throwaway repository in `folder` and returns the files the scanner has to report in it."""
    places = ["throwaway.pem"] + [f"{name}/throwaway.pem" for name in git(ROOT, "ls-tree", "-r", "-d", "--name-only", "HEAD").splitlines()]
    git(folder, "init", "--quiet")
    for setting in ("user.name=check", "user.email=check@example.invalid", "commit.gpgsign=false"):
        git(folder, "config", *setting.split("="))
    for place in places:
        (folder / place).parent.mkdir(parents=True, exist_ok=True)
        (folder / place).write_text(key_shaped(), encoding="utf-8")
    git(folder, "add", "--all")
    git(folder, "commit", "--quiet", "--message", "Random bytes shaped like a key, in every directory")
    git(folder, "checkout", "--quiet", "-b", "side")
    git(folder, "commit", "--quiet", "--allow-empty", "--message", "A side branch")
    git(folder, "checkout", "--quiet", "-")
    git(folder, "merge", "--quiet", "--no-ff", "--no-commit", "side")
    (folder / "merged.pem").write_text(key_shaped(" # gitleaks:allow"), encoding="utf-8")
    git(folder, "add", "--all")
    git(folder, "commit", "--quiet", "--message", "The same, added by a merge commit alone, on a line that asks to be ignored")
    return places + ["merged.pem"]


def scan(scanner, folder, report):
    """One run of the scanner over a repository: its status, what it printed, and what it reported (None without a report)."""
    done = subprocess.run([scanner, "git", *OPTIONS, f"--report-path={report}", "."], cwd=folder, capture_output=True, text=True)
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


def main(scanner):
    found = []
    if (ROOT / ".gitleaksignore").exists():
        found.append("a .gitleaksignore exempts findings without saying why; an exemption is an entry of .gitleaks.toml")
    if git(ROOT, "rev-parse", "--is-shallow-repository") != "false":
        found.append("this checkout is shallow, so not every commit is here to be read")
    with tempfile.TemporaryDirectory() as scratch:
        planted = Path(scratch) / "planted"
        planted.mkdir()
        places = plant(planted)
        status, printed, findings = scan(scanner, planted, Path(scratch) / "planted.json")
        proof = trouble(status, printed, findings, places)
        print(f"A key planted in {len(places)} places:", "NOT every one reported.\n" + printed if proof else "every one reported.")
        found += [f"with the planted keys, {sentence}" for sentence in proof]
        status, printed, findings = scan(scanner, ROOT, Path(scratch) / "history.json")
        print(printed.strip())
        found += trouble(status, printed, findings)
    for sentence in found:
        print("PROBLEM:", sentence)
    print(f"{len(found)} problem(s): this is not a clean scan." if found else "No secret in the history.")
    return 1 if found else 0


if __name__ == "__main__":
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    sys.exit(main(sys.argv[1]))
