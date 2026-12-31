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
