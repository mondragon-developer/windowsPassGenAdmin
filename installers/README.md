# SecurePass 1.2.2-dev lab installers

Test with fictitious data only. This branch produces temporary GitHub Actions artifacts. It creates no release or tag. The workflow requires the exact lab branch and an explicit `[install-test]` marker in the latest commit message. A Windows build without the explicit `[test-cert]` marker consumes Azure signing operations for the app and installer. Use `[windows-only]` or `[mac-only]` to limit retries. Use the marker only for an authorized signing run.

The reviewed app, storage, web assets and dependency locks are checked against `8bf6436`. Packaging adds test labels to a copy of the HTML and a PyInstaller runtime hook. That hook redirects the process home and working directory to `SecurePass-Lab-1.2.2-dev` inside the current user's home. Keep the lab separate from your real files. This is a separate default profile, not a security sandbox. Never copy personal settings, symlinks or vaults into it. Close other instances before using port 5000. Removing the app leaves lab data in place.

## Windows x64

The Inno Setup package installs per user. The `[test-cert]` mode skips every Azure step. A temporary, non-exportable certificate signs the application and installer. The runner verifies the Authenticode file signatures against the exact certificate with a hash-pinned osslsigncode build, then deletes the test key and checks the installed application. This identity is untrusted by Windows. Do not import the certificate or bypass operating system protections. Use only disposable test machines. Compare the SHA-256 digest to the receipt.

When production signing is explicitly authorized and the credential is active, Azure signs the application and setup. On the runner, SignTool verifies the signatures and timestamps, PowerShell checks the signer against the v1.2.0 publisher name, and the installed executable must match the signed input. Check the downloaded file with `Get-FileHash -Algorithm SHA256` and `Get-AuthenticodeSignature` before running it. Require the expected publisher, a valid signature, timestamp and the recorded digest.

## macOS

Mount the DMG and copy the test app to a separate folder in an isolated test account. The bundle and disk image use local ad-hoc signatures. The runner verifies the mounted and installed copies with codesign and checks the image with hdiutil. The accompanying receipt also includes an independently verifiable detached Ed25519 signature using a temporary key generated for that build. The public key must come from a trusted record of the reviewed run. These checks do not establish an Apple Developer ID or notarization. If macOS blocks the app, stop and keep system protections enabled.

## Verification and recovery

Obtain the receipt from the same trusted workflow run. With the pinned Python dependencies installed, use `python installers/receipt.py PATH_TO_INSTALLER PATH_TO_RECEIPT` to compare the SHA-256 and verify the detached signature on a DMG. The Windows publisher check uses native Authenticode separately.

After installation on disposable runners, the workflow invokes `tests/packaged_migration.py` and `tests/browser_native.py` with `SP_TEST_INSTALLED=1` and the absolute path of the installed executable. These tests generate their own isolated profiles. They require the regular profile to stay untouched, reject a missing source, check the migration of three fictional records, restore the matched settings and vault to a new account directory while the original is offline, and verify browser editing, locking, rotation and restart. No personal devices or network access services are configured.
