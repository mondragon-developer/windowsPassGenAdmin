<p align="center"><img src="web/icon.png" alt="SecurePass" width="140"></p>

# SecurePass · 1.2.2-dev

Local password generator and encrypted vault for a single trusted desktop account. This development build changes the vault format. Use synthetic data until you have tested migration and recovery, reviewed the changes independently and validated the target operating system.

**If you used the 1.2.0 console**, assume its saved entries could be readable on disk. Secure affected files and backups and replace those passwords at the original services. Prioritize email, identity providers, financial accounts and reused passwords. Re-encrypting the vault cannot revoke copies. Replace passwords made with the older generator as well.

## Start locally

Use Python 3.11 and a private virtual environment. From the repository root, run

```sh
python -m pip install --require-hashes -r requirements.txt
python app.py
```

- Choose **2** for the web UI. Waitress binds only to IPv4 loopback on port 5000. If the port is occupied, close the other instance first. Never expose this desktop service with a tunnel, proxy or port forward.
- Create your first vault in the window opened by the launcher. The URL fragment carries a private first-run capability. The page removes it on load. Keep the link private. Restart the app if you lose it.
- Choose **1** or run `python src/cli.py` for the console. Use a private interactive terminal. A generated password is printed to the terminal and can remain in scrollback. Master passphrase input is hidden.
- The optional `python src/gui.py` launcher uses pywebview if installed or opens the default browser. The native wrapper is optional and outside the pinned dependencies.

Choose a unique master passphrase of **15–256 printable characters**. Use several unrelated, randomly chosen words. Store a recovery copy separately in a secure location. There is no reset that can decrypt an existing vault.

## Use the vault

1. Enter the site and username. Choose the required character groups and a length between 8 and 128. Prefer at least 20 when the site allows it.
2. Select **Generate** or **Paste Custom**, review the value and save. Copying can leave sensitive values in clipboard history or on synced devices.
3. Select **Load Passwords** and confirm your passphrase. Use **Edit** and confirm again to change a stored entry. Updating the local record does not change your password on the site.
4. Select **Lock** when finished. The web UI and the server independently expire idle sessions after 30 seconds. Each tab requires its own unlock. Sessions also have a 15-minute absolute lifetime. In console mode, commands entered after an idle prompt times out are rejected when submitted.
5. **Change Path** switches the active file and registers both files for future passphrase changes. Choose working vaults only. Never register backups. New selections are restricted to local `.vault`, `.txt` and `.enc` files under your home directory. Opening or creating another vault asks for your passphrase again: the app keeps the key of the open vault, not the passphrase. **Open File** requires the native file chooser and asks for the passphrase of the chosen file. An edit affects the viewed vault. New entries go to the active vault.
6. The app compares each vault file it opens with the newest one this computer has opened or saved. If an older copy has taken its place, for example through a backup tool or a synced folder, the app says so and asks when you unlock it or open it with **Open File**, once the passphrase you type has opened it. Choose **Use this copy anyway** only if you put that copy there yourself, as when you restore a backup: what was saved after it is not in that file. In the console, type `use this copy`. If you did not put it there, choose **Do not open**: nothing is changed, and you can look for the newer file among the versions your backup or sync tool keeps. Keep a copy of the file that is there, since it can hold entries saved on another computer, and put the newer one back in the vault's place. A yes counts for the vault, not for one file of it: when you have looked at a backup of your own vault through **Open File**, press **Load Passwords** before the page locks or you close the app ("Security boundaries" below says why). A copy in the current format from before a change of passphrase opens only with the passphrase it had then: with your current one the app answers that the passphrase is incorrect. If the app says instead that its record cannot be read, it cannot tell whether the file is the newest. If you have no reason to think the file was replaced, choose **Use this copy anyway**: the record starts again. Then check that your latest entries are there.

## Storage, upgrades and recovery

The default directory is `%LOCALAPPDATA%\SecurePass` on Windows and `~/SecurePass` elsewhere. It holds `.env` (the vault format, the active path and the other registered vaults) and, by default, `passwords.vault`. It also holds `seen.json`, the record of the newest file of each vault that this computer has opened or saved: see "Security boundaries" below. A backup may hold `seen.json` or not. Restored together with the vault, it normally raises no question: a backup made in the middle of a save can hold a record that is one save ahead of its vault, and then the app asks. A vault restored without it is asked about when the record on this computer is newer than the vault; where there is no record, the vault is taken without a question. While `seen.json` cannot be written, no copy can be taken with **Use this copy anyway**: the app says so and names the file. Deleting `seen.json` starts the record again, and until a vault has been opened again the app takes the first file of it that it is shown. A profile in the current format stores no verifier of the passphrase: opening the vault is the only check. Existing source profiles with a project-root `.env` continue to use it. Do not commit or share a profile. Keep the directory private using OS permissions and full-disk encryption.

**Before opening an old installation**, stop all instances. Make an encrypted backup of the matching settings and every vault. Include older custom locations, the Windows Documents folder and any literal `~\passwords.txt` file created in the working directory by earlier Unix builds. Preserve the original working directory when migrating. Test the procedure with copies in an isolated account first.

1. Enter your previous PIN or passphrase. A legacy profile must be upgraded before ordinary access. Confirm the old secret and enter the new phrase twice. You may keep your phrase if it already meets the rule above. A profile from 1.2.2 converts every registered vault together, each into its own new vault. Only a profile older than 1.2.1 is limited to its active file. Every registered vault must be present: if one no longer exists, the upgrade stops and names it. Restore the file, or remove its path from the `OTHER_VAULTS` list in the settings, and start again. Choose **Review vaults**. Check the original path and entry count before confirming. A profile older than 1.2.1 must have a readable, nonempty source. If its implicit path is missing, restart from the original folder or restore the matched profile. Creating an empty vault requires a separate new profile. Its conversion can include old plaintext JSON, older text, legacy XOR records and Fernet records if every record parses with the same secret. Legacy plaintext and XOR records cannot prove their authenticity. Validate their contents separately.
2. The app checks the converted data before replacing the file. A failed read stops conversion. If a vault is missing, contains records under multiple old secrets or has an incompatible format, preserve your backups. Do not reset settings or force an overwrite. A separate recovery or import process is needed for incompatible files.
3. Reopen and check the entry count and values. Older apps cannot read the new format. For subsequent changes follow "Change the master passphrase" below. Retain older phrases for unregistered files and backups.
4. To test recovery, close the app and restore the matching pair in an isolated profile. Verify that PASSWORD_FILE_PATH and every path in the OTHER_VAULTS JSON list in the copied settings point to the restored copies before launching. Use backups taken after a completed operation, with no pending changes. Check that the correct phrase opens all expected entries. Never test over your only copy. A vault from before the upgrade opens only with the settings that were saved with it. Restore both, and the upgrade runs again.

### Change the master passphrase

1. Back up settings and all working files together, with the app stopped. Keep old backup phrases separately. A change of master passphrase does not rotate passwords at websites.
2. Register each working vault via **Change Path**. The profile records these paths locally. Files from earlier versions are not discovered automatically. **Open File** alone does not register them. To reconnect a separate working file that was left on another phrase, select **Re-encrypt a separate vault that uses another phrase**, provide its previous phrase and your current one. This rewrites the selected working file with the current phrase. If interrupted before switching, check the file with the current phrase before retrying.
3. Select **Change Passphrase** and answer whether someone else could know your current passphrase. If you answer yes, every listed vault also gets a new key. In that case the new passphrase must differ from the current one. A change of passphrase alone does not retire the key: someone who knew the old passphrase and kept an older copy of a file can still read what is written to it later. Then choose **Review vaults**. Verify every path and count. Stop if a file is unlisted, a backup is listed, or a count differs. Confirm only once the inventory matches. Missing, unreadable, duplicate or changed files stop the operation. Registered paths must stay available. Restore missing files from a verified matching backup before retrying.
4. Unlock again with the new phrase and check each vault. Other tabs receive a lock signal. Independent browser profiles check the server periodically without renewing their sessions. Background tabs conceal the UI until revalidation. Suspended or disconnected browsers cannot guarantee instantaneous clearing. Close all windows on unattended devices.
5. If the program stops during a multi-file change, keep every file in place, including hidden `.securepass-rotation-*` files next to the settings. After the manifest is saved the next launch finishes outstanding replacements from staged encrypted copies. Before the manifest is saved the old phrase still applies. An abrupt exit at that point can leave unused encrypted stage files. Do not delete stage files or try to repair partial rotations by hand. If recovery stops, preserve the files and restore a complete matched backup in isolation.

## Security boundaries

- Random choices and shuffling use the operating system's cryptographic random source. The shared writer saves only with the key of a vault that was opened with its passphrase.
- Each `[VAULT4]` file holds a header, a slot and the encrypted entries. Argon2id (64 MiB, 3 passes) turns the passphrase into the key that opens the slot, the slot holds the random 256-bit vault key, and each save encrypts the entries with AES-256-GCM under a fresh key derived from the vault key. `design/vault4-format.md` describes the format exactly. The file limit is 16 MiB.
- Writes use a per-profile interprocess lock and a private temporary file in the destination directory, which is read back before it replaces the old file. An upgrade from an earlier format records its state in the settings, so the next launch can finish or undo it. Beside its settings, in `seen.json`, the app keeps a record of the newest file of each vault that this computer has opened or saved: identifiers and counts, no key. An older copy put in its place is not used just because its passphrase opens it: unlocking and **Open File** say why and ask, a session that is open locks, showing nothing of it and writing nothing to it, and a change of passphrase or of path refuses it. Where several files were looked at, the refusal says which one. One kind of older copy does not stop a change of passphrase: a file left registered after its vault was moved by copying, when the newest file of that vault is registered too. Two files of one vault that each got a new key, as a change of passphrase with a new key leaves them when both are registered, are each an older copy of the other for this computer: **Change Path** from one to the other is refused, and a yes in **Open File** does not open that way. To work in the other file, first keep a copy of the file in use somewhere else, since its entries can differ, then copy the other file into its place and unlock it there. The question, and the refusal that names a file, come only after a passphrase has opened that file: a copy that needs another passphrase is answered there as a wrong passphrase. A session that is open needs no passphrase to notice, and locks. A yes counts for the vault and not for one file of it. After a yes in **Open File** to a copy of the vault in use, that copy is the newest of the vault until the app next loads or saves the file in use. Until then, also at the next unlock, an older copy of that file opens without a question when it is not older than the copy that was looked at. A passphrase asked again inside a session does not end that: it compares and moves nothing. After it, the copy that was looked at is an older copy again: the app asks again when it is opened, and a session that still shows it locks when it touches it. The record belongs to this computer. Whatever puts back both it and the vault leaves nothing to compare: someone who can write both, or a backup that restores both, as a restore of the whole folder does when the vault is in it. A computer without the record takes the first file it is shown, and a file changed on another computer from an older copy passes when its key was replaced more often than this computer knows of, or when it has the same key and a save number that is not lower. If the record cannot be written, the app goes on working and the record stays behind until it can. One thing needs the record written: the answer **Use this copy anyway**, which is kept in it.
- The local API checks the Host and browser origin, requires a custom header and JSON POSTs, uses short-lived per-tab tokens held in memory and rejects stale edits. Five incorrect web confirmations or unlock attempts within a minute temporarily block further verification in that process. Local rate limits cannot protect a stolen vault file.
- The server holds the vault key in memory while unlocked, not the passphrase. Python cannot guarantee secure erasure. A compromised operating system, malicious browser extension or process with access to your account can expose secrets. Keep remote access disabled. No mobile sync or cloud backup is included.

How to report a vulnerability, and what is and is not protected, is in [SECURITY.md](SECURITY.md).

## Updates and builds

The previous automatic download and script execution endpoints have been removed. The app does not check for updates. Install manually from a trusted release after checking the signature and expected publisher against a separately trusted identity. On Windows use the file's **Digital Signatures** tab or `Get-AuthenticodeSignature`. Reject invalid, unexpected or unverifiable builds. Development binaries are for testing only.

Run the local regression suite with

```sh
python -m unittest discover -s tests -v
```

Every pull request runs the `Checks` workflow: the suite on Linux with warnings as errors, the packaged check below on Windows, a scan of the whole history for secrets, and an audit of the pinned dependencies. A push to `master`, and a run started by hand, add the packaged check on macOS. The scan is `tests/history_scan.py`, which first proves the scanner on planted keys and then has it read the files of every commit and what every commit and tag says. The scanner passes over some files because of their names, such as lock files, images and PDF documents: the first lines of the script say which. The script itself refuses a file that is not UTF-8 text, unless the script lists it, and a commit on the way to the one being checked, or a tag on one of them, whose author, committer or tagger address is not a no-reply address. With gitleaks installed, `python tests/history_scan.py gitleaks` runs it here. The audit is `tests/dependency_audit.py`, which first proves the auditor on a pin with a known advisory and then asks about every pin of every requirements file, whatever system the pin is for; it runs from an environment made from `requirements-audit.txt`. `tests/test_workflows.py` keeps the workflows themselves to the rules: every action pinned to a commit, a read-only token unless a job says otherwise, and no secret within reach of a pull request. It also fails when `Checks` itself, the scanner's configuration or one of those two scripts changes, until the digest it holds is changed in the same commit; another pin of an action it already uses is the one change that needs no such step, so that Dependabot's proposals pass.

### Native migration and recovery

Close any other service on port 5000 first. Run `py -3.11 tests/run_native.py` on Windows or `python3.11 tests/run_native.py` on macOS. The pinned cryptography wheels support Apple Silicon. Intel Macs may need a source build. The runner creates a temporary copy from an explicit list of files, installs hash-checked dependencies, runs the suite and builds a temporary PyInstaller executable. It needs PyPI connectivity. It does not sign or upload the executable.

The tests use synthetic 1.2.0 and 1.2.2 profiles with mixed encrypted and plaintext entries, including Unicode and punctuation. They exit a subprocess on each side of the vault replacement and verify the correct recovery behavior on restart. The packaged test uses loopback HTTP and restores to another profile while the original is unavailable. Require both suites to pass and the final PASS line with the intended operating system. The `Checks` workflow in `.github/workflows/ci.yml` adds `--browser` on Windows and macOS. This installs hash-pinned test dependencies after packaging and uses local Chromium or downloads the Playwright Chromium headless shell. It drives a packaged migration, a multiline edit, rotation of two working vaults, tab locking across two browser contexts, a restart, and an older copy put back in place of the vault.

### Browser and build checks

For the optional Linux browser check, use a test environment with Playwright and Chromium. The test launches a temporary copy, uses a synthetic profile and needs port 5000 free. Set `SECUREPASS_PYTHON` to the absolute app interpreter if it differs from the Playwright interpreter.

```sh
python tests/browser_smoke.py
CHECK_IDLE=1 python tests/browser_smoke.py /absolute/path/to/SecurePass
```

To build a Windows test executable from the repository root, run

```sh
python -m pip install --require-hashes -r requirements.txt -r requirements-build.txt
python -m PyInstaller --onefile --noconsole --add-data "web;web" --hidden-import tkinter --icon web/icon.ico --name SecurePass --clean app.py
```

The workflows run tests before packaging. For Linux and macOS use `--add-data "web:web"` and omit the Windows icon flag. To refresh pins, review the `.in` file of each generated requirements file and use the `uv pip compile` command at its top. Review dependency changes before rebuilding. `requirements-audit.txt` pins the auditor that the `Checks` workflow runs over every requirements file, and is refreshed the same way.

## Changelog

### Unreleased

Move the vault to the `VAULT4` format: Argon2id and AES-256-GCM, a vault key that sessions hold instead of the passphrase, no stored verifier, every registered 1.2.2 vault upgraded together, and an optional key replacement when the passphrase changes. Notice an older copy of a vault: a record, beside the settings, of the newest file this computer has opened or saved, and a question before an older one is used.

### 1.2.2-dev

Require a verified migration source, preserve unchanged passwords on edit, rotate registered working vaults with crash recovery, and lock other tabs on passphrase changes.

### 1.2.1-dev

Local security changes include mandatory encryption in both consoles, stronger master passphrases, active-vault migration, independent web sessions, local request protections and manual-only updates.

### v1.2.0

- **Stronger encryption**: Saved entries now use AES-128-CBC + HMAC (Fernet) with a key derived via PBKDF2-HMAC-SHA256 (200k iterations) and a random per-file salt, replacing the old XOR scheme. Older `[ENCRYPTED]` files are still read and decrypted.
- **PIN never stored in clear**: Only a one-way PBKDF2 hash of the PIN is saved; legacy plaintext PINs upgrade automatically on first unlock.
- **Passphrases**: Unlock with a 4+ character PIN *or* a full passphrase.
- **Paste Custom Password**: Save your own password instead of generating one.
- **Edit saved entries**: Change an entry's site, username, or password in place (PIN-confirmed, file rewritten atomically).
- **Reveal-on-PIN + auto-lock**: The save location and saved passwords stay hidden until revealed with the PIN, and the app locks itself after 30 seconds of inactivity.
- **Robust storage format**: Entries are stored as JSON, so commas, colons, and quotes in any field no longer break parsing or the UI.

### v1.1.1
- **Code Signing**: Windows EXE is now digitally signed with Azure Trusted Signing (no more SmartScreen warnings!)
- **One-Click Updates**: Seamless auto-update system - just click "Update Now" and the app handles downloading, installing, and restarting
- **Version Display**: Current version number now shown in the header
- **Manual Download Fallback**: If auto-update fails, users can still download manually

### v1.1.0
- Added auto-update checker (notifies when new version available)
- Added character type toggles (uppercase/lowercase/numbers/symbols)

### v1.0.0
- Initial release
- PIN-protected encryption
- Password generation (8-128 characters)
- Web UI with Neon/Classic themes
- CLI mode
- Portable single-file EXE

---

## License

MIT License - Feel free to use, modify, and distribute.
