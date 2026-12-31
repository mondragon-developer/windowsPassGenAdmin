# Security policy

SecurePass is a personal project maintained in spare time. Reports are read. There is no guaranteed response time and no bounty.

## Reporting a vulnerability

Use GitHub's private reporting: open the **Security** tab of this repository and choose **Report a vulnerability**.

Please do not open a public issue for something that could put a vault at risk. Do not include real passwords, passphrases or vault files in a report: a synthetic vault that shows the problem is enough.

## Supported versions

Only the latest release and the `master` branch receive fixes.

## What SecurePass protects, and from what

SecurePass is a local application. It has no network features: its web interface is served to the same computer only.

| Situation | What stops it |
|---|---|
| Someone copies the vault file | The entries are encrypted with AES-256-GCM, under a key derived for each save from a random 256-bit vault key. The passphrase opens that vault key through Argon2id (64 MiB, 3 passes), so every guess is expensive. `design/vault4-format.md` describes the format exactly. |
| Someone alters the vault file | A change to the header or to the entries is detected when the vault is opened, and nothing is shown. |
| Someone puts an older copy of the vault in its place while the app is unlocked | When the app next reads that file or saves to it, the session notices and writes nothing. It locks then, or, if the action was an edit, when the list is read again. Three actions are not covered: see the third limit below. |
| A web page in your browser, or another program on the computer, calls the local web interface | A request from another page is refused by its Host and origin. Whatever sends it, a request for vault data needs a token that only the unlocked page holds. A token is given for the passphrase alone, and five wrong attempts within a minute block further attempts for a while. The page locks after 30 seconds without activity and after 15 minutes in any case. |
| Someone learned an old passphrase and kept an old copy of the file | When you change the master passphrase, the app asks whether someone may know the current one, and if so gives every vault it lists a new key. The old copy then opens nothing that is written later. A vault the app does not list keeps its key, and so does one that is only re-encrypted from another passphrase. |

## What it does not protect from

- A compromised operating system, a malicious browser extension, or any process with access to your account while the vault is unlocked. Python cannot guarantee that a key is erased from memory.
- A passphrase that can be guessed. The rule is 15 to 256 characters; nothing makes a guessable passphrase safe once the file has been copied.
- An older, valid copy of the vault put in its place while the app is closed, or before you change the passphrase, change the vault's path or open the file again. Those actions, like the first unlock, open the file with the passphrase you type and take it as it is: the app does not yet remember the newest file it has seen.
- The loss of the passphrase. There is no reset and no recovery.
- A build you did not verify. Install only from a release whose signature and publisher you checked, as the README describes.

The README says more about these limits: most of it under "Security boundaries", the passphrase and its loss under "Start locally", and checking a build under "Updates and builds".

## Designed, not built

Synchronisation between devices and an emergency access code are designed (see `design/`, in Spanish) and not built. Their part of the threat model will be added here when they ship.
