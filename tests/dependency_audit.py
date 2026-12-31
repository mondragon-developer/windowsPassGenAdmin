"""Audits every pinned requirements file for known vulnerabilities; the `audit` job of `Checks` runs it.

    python tests/dependency_audit.py

Left to itself the auditor fails open. Given the files as they are, it leaves out every package
whose line says "only on Windows" or "only on macOS", because it runs on Linux, and does not say
so. It leaves out a package it cannot look up, unless told to be strict. And nothing in a clean
answer shows that the advisory feed answered at all. So nothing here takes its word. First the
auditor is asked about one pin with a known advisory, and has to name it. Then each file is
audited by itself, from the list of its pins without their conditions, and the answer has to name
every one of them, each without an advisory. A package that a file pins at two versions, each for
its own condition, is asked about in two lists, because the auditor refuses one that names it
twice. A line of a file that says something else than a pin, or than the hashes and the comment
under one (a package by its address, another index, another file to read, a pin moved in from the
margin), cannot be audited this way, and is a problem by itself.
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
UNDER_A_PIN = r"\s+(--hash=sha256:[0-9a-f]+( \\)?|#.*)"  # all that may stand in from the margin: a hash of the pin above, a comment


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
    """The lines of a compiled requirements file that say something and are neither a pin nor what may stand under one."""
    return [line for line in text.splitlines()
            if line.strip() and not line.startswith("#") and not re.match(PIN, line) and not re.fullmatch(UNDER_A_PIN, line)]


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
