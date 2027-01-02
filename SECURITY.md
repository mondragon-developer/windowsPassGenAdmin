# Security policy

SecurePass is a personal project maintained in spare time. Reports are read. There is no guaranteed response time and no bounty.

## Reporting a vulnerability

Use GitHub's private reporting: open the **Security** tab of this repository and choose **Report a vulnerability**. If that button is not there, open an issue that says only that you have something to report, and wait for an answer in it.

Please do not describe in public something that could put a vault at risk. Do not include real passwords, passphrases or vault files in a report: a synthetic vault that shows the problem is enough.

## Supported versions

Fixes are made on the `master` branch and ship with the next release. Releases already published are not patched: the answer to a problem in one is the next release.

## What SecurePass protects, and from what

This section and the next describe the code on the `master` branch, version 1.2.2-dev, which is not released yet. The latest release, v1.2.0, does not have these protections: it encrypts in another way, it can download updates, and entries saved by its console may be readable on disk. The top of the README says what to do if you used it.

SecurePass is a local application. It has no network features: its web interface is served to the same computer only.

| Situation | What stops it |
|---|---|
| Someone copies the vault file | The entries are encrypted with AES-256-GCM, under a key derived for each save from a random 256-bit vault key. The passphrase opens that vault key through Argon2id (64 MiB, 3 passes), so every guess is expensive. `design/vault4-format.md` describes the format exactly. |
| Someone alters the vault file | A change to the header or to the entries is detected when the vault is opened, and nothing is shown. |
| An older copy of the vault takes the place of the current one: a backup tool restores that file, a synced folder brings it back, or someone replaces it | Beside its settings the computer keeps a record of the newest file of each vault that it has opened or saved. The record holds identifiers and counts from the file's header: no key, and nothing of what the vault holds. A file that is older than that is not used as it is. A session that is open locks: it shows nothing of that file and writes nothing to it. When you unlock such a file, or open it with **Open File**, and the passphrase opens it, the app says why and asks. A change of path to such a file is refused. A change of passphrase that finds another registered file to be an older copy stops and names that file, unless the newest file of the same vault is registered too. The next section says what this does not cover. |
| A web page in your browser, or another program on the computer, calls the local web interface | A request from another page is refused by its Host and origin. Whatever sends it, a request for vault data needs a token that only the unlocked page holds. A token is given only in exchange for the passphrase, and five wrong attempts within a minute block further attempts for a while. The page locks after 30 seconds without activity and after 15 minutes in any case. |
| Someone learned an old passphrase and kept an old copy of the file | When you change the master passphrase, the app asks whether someone may know the current one, and if so gives every vault it lists a new key. The old copy then opens nothing that is written later. What was already in it stays readable with the old passphrase, so change those passwords at their sites. A vault the app does not list keeps its key, and so does one that is only re-encrypted from another passphrase. |

## What it does not protect from

- A compromised operating system, a malicious browser extension, or any process with access to your account. Locking the vault does not help against these, and Python cannot guarantee that a key is erased from memory.
- A passphrase that can be guessed. The rule is 15 to 256 characters; nothing makes a guessable passphrase safe once the file has been copied.
- An older copy of the vault, in these cases. The record of the newest file is kept on this computer, beside the settings. Whatever puts back both the vault and the record leaves nothing to compare: someone who can write both files, and also a backup or a synced folder that restores both. By default the vault is in the folder of the settings, so a restore of that whole folder does it. A computer that has never opened the vault, or whose record was deleted, takes the first file it is shown. A copy in the current format that the passphrase you type does not open, such as one from before a change of passphrase, is answered as a wrong passphrase: nothing is said about its age until the passphrase it had opens it. A file that was changed on another computer, starting from an older copy, passes here in two cases: its key was replaced more often than this computer knows of, or it has the same key and a save number that is not lower than the one recorded. The record compares counts, and does not know which file a count came from. When the record cannot be written, or a change of passphrase is cut short after its files are written and before the record has followed, the record stays behind the files until they are opened again: in between, it tells less. When the record cannot be read, a session that is open locks, and the app asks about every file you unlock or open: a yes starts the record again with that one vault. And once you choose **Use this copy anyway**, that copy is the newest of its vault for this computer, whichever file you chose it for: after a yes in **Open File** to a copy of the vault you work in, an older copy of your own file opens without a question, also at the next unlock, when it is not older than that copy, until the app next loads or saves your own file.
- The loss of the passphrase. There is no reset and no recovery.
- A build you did not verify. Install only from a release whose signature and publisher you checked, as the README describes.

The README says more about these limits: most of it under "Security boundaries", the passphrase and its loss under "Start locally", and checking a build under "Updates and builds".

## Designed, not built

Synchronisation between devices and an emergency access code are designed (see `design/`, in Spanish) and not built. Their part of the threat model will be added here when they ship.
