<p align="center"><img src="web/icon.png" alt="SecurePass" width="140"></p>

# SecurePass · 1.2.1-dev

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
5. **Change Path** switches the active file without moving entries. New selections are restricted to local `.vault`, `.txt` and `.enc` files under your home directory. **Open File** requires the native file chooser and uses the current passphrase. An edit affects the viewed vault. New entries go to the active vault.

## Storage, upgrades and recovery

The default directory is `%LOCALAPPDATA%\SecurePass` on Windows and `~/SecurePass` elsewhere. It holds `.env` (the verifier and active path) and, by default, `passwords.vault`. Existing source profiles with a project-root `.env` continue to use it. Do not commit or share a profile. Keep the directory private using OS permissions and full-disk encryption.

**Before opening an old installation**, stop all instances. Make an encrypted backup of the matching settings and every vault. Include older custom locations, the Windows Documents folder and any literal `~\passwords.txt` file created in the working directory by earlier Unix builds. Preserve the original working directory when migrating. Test the procedure with copies in an isolated account first.

1. Enter your previous PIN or passphrase. A legacy profile must be upgraded before ordinary access. Confirm the old secret and enter the new phrase twice. The **active file only** is converted. Conversion can include old plaintext JSON, older text, legacy XOR records and Fernet records if every record parses with the same secret. Legacy plaintext and XOR records cannot prove their authenticity. Validate their contents separately.
2. The app checks the converted data before replacing the file. A failed read stops conversion. If a vault is missing, contains records under multiple old secrets or has an incompatible format, preserve your backups. Do not reset settings or force an overwrite. A separate recovery or import process is needed for incompatible files.
3. Reopen and check the entry count and values. Older apps cannot read the new format. **Change Passphrase** re-encrypts the active file, invalidates existing web sessions and requires another unlock. Retain the original phrase for all other files and older backups.
4. To test recovery, close the app and restore the matching pair in an isolated profile. Check the absolute path in the copied settings points to the restored copy before launching. Check that the correct phrase opens all expected entries. Never test over your only copy.

## Security boundaries

- Random choices and shuffling use the operating system's cryptographic random source. The shared writer refuses saves without a qualifying passphrase.
- Each `[VAULT3]` file contains a random 16-byte salt, a wrapped random Fernet key and an authenticated encrypted JSON array. PBKDF2-HMAC-SHA256 uses 600,000 iterations to derive the wrapping key. Each write replaces the whole vault with fresh keys and salt. The independent verifier has its own salt. The file limit is 16 MiB.
- Writes use a per-profile interprocess lock and a private temporary file in the destination directory. During a passphrase change, pending verifier and digest fields allow the next launch to finish recovery if the old or new file matches. The format does not prevent restoring an older valid copy.
- The local API checks the Host and browser origin, requires a custom header and JSON POSTs, uses short-lived per-tab tokens held in memory and rejects stale edits. Five incorrect web confirmations or unlock attempts within a minute temporarily block further verification in that process. Local rate limits cannot protect a stolen vault file.
- The server holds the passphrase in memory while unlocked. Python cannot guarantee secure erasure. A compromised operating system, malicious browser extension or process with access to your account can expose secrets. Keep remote access disabled. No mobile sync or cloud backup is included.

## Updates and builds

The previous automatic download and script execution endpoints have been removed. The app does not check for updates. Install manually from a trusted release after checking the signature and expected publisher against a separately trusted identity. On Windows use the file's **Digital Signatures** tab or `Get-AuthenticodeSignature`. Reject invalid, unexpected or unverifiable builds. Development binaries are for testing only.

Run the local regression suite with

```sh
python -m unittest discover -s tests -v
```

### Native migration and recovery

Close any other service on port 5000 first. Run `py -3.11 tests/run_native.py` on Windows or `python3.11 tests/run_native.py` on macOS. The pinned cryptography wheels support Apple Silicon. Intel Macs may need a source build. The runner creates a temporary copy from an explicit list of files, installs hash-checked dependencies, runs the suite and builds a temporary PyInstaller executable. It needs PyPI connectivity. It does not sign or upload the executable.

The tests use synthetic 1.2.0 profiles with mixed encrypted and plaintext entries, including Unicode and punctuation. They exit a subprocess on each side of the vault replacement and verify the correct recovery behavior on restart. The packaged test uses loopback HTTP and restores to another profile while the original is unavailable. Require both suites to pass and the final PASS line with the intended operating system. The GitHub Actions workflow in `.github/workflows/migration.yml` runs the same checks on separate Windows and macOS runners.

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

The workflows run tests before packaging. For Linux and macOS use `--add-data "web:web"` and omit the Windows icon flag. To refresh pins, review the two `.in` files and use the corresponding `uv pip compile` command at the top of each generated requirements file. Review dependency changes before rebuilding.

## Changelog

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
