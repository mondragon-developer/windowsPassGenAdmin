<p align="center">
  <img src="web/icon.png" alt="SecurePass" width="140">
</p>

<h1 align="center">SecurePass</h1>
<p align="center"><strong>Offline Password Generator & Manager</strong></p>

<p align="center">
  <img src="https://img.shields.io/badge/version-1.1.1-blue?style=flat-square" alt="Version 1.1.1">
  <img src="https://img.shields.io/badge/100%25-Offline-00d4ff?style=flat-square" alt="100% Offline">
  <img src="https://img.shields.io/badge/Zero-Tracking-7b2fff?style=flat-square" alt="Zero Tracking">
  <img src="https://img.shields.io/badge/Open-Source-00ff88?style=flat-square" alt="Open Source">
  <img src="https://img.shields.io/badge/AES-Encrypted-ff6b6b?style=flat-square" alt="AES Encrypted">
</p>

<p align="center">
  <em>Generate strong passwords, save them encrypted, and manage them locally.<br>No cloud. No tracking. No internet required.</em>
</p>

<p align="center">
  <a href="../../releases"><img src="https://img.shields.io/badge/Download-Releases-blue?style=for-the-badge" alt="Download"></a>
  <img src="https://img.shields.io/badge/Windows-0078D6?style=for-the-badge&logo=windows&logoColor=white" alt="Windows">
</p>

---

## Quick Start

### Option 1: Download Pre-built App (Easiest)

1. Go to [**Releases**](../../releases) page
2. Download `SecurePass.exe` for Windows
3. **Run it** - that's all!
4. Your browser opens automatically
5. **Set a PIN or passphrase** (4+ characters) on first run (this encrypts your passwords)
6. Start generating and saving passwords

> **No installation, no Python needed.** Just download and run!

### Option 2: Run from Source

```bash
# Clone the repository
git clone https://github.com/mondragon-developer/windowsPassGenAdmin.git
cd windowsPassGenAdmin

# Install dependencies
pip install -r requirements.txt

# Run the app (shows menu: CLI or Web)
python app.py
```

---

## Features

| Feature | Description |
|---------|-------------|
| **PIN or Passphrase** | Unlock with a 4+ character PIN or a full passphrase; only a one-way hash is stored, never the secret itself |
| **Authenticated Encryption** | Saved entries use AES-128-CBC + HMAC (Fernet) with a key derived via PBKDF2-HMAC-SHA256 and a random per-file salt |
| **Strong Passwords** | Generates random passwords with letters, numbers, and symbols |
| **Paste Custom Password** | Use your own password instead of generating one - click "Paste Custom" to paste/type it |
| **Edit Saved Entries** | Update a saved entry's site, username, or password in place (confirmed with your PIN) |
| **Character Options** | Toggle uppercase, lowercase, numbers, and symbols on/off |
| **Auto-Lock** | Locks itself after 30 seconds of inactivity and re-prompts for the PIN |
| **Reveal on PIN** | The save location and saved passwords stay hidden until you reveal them with your PIN |
| **Custom Save Location** | Choose where to save your password file |
| **View Saved Passwords** | Load and decrypt your saved passwords |
| **Open Any Password File** | Browse and open `.txt` or `.txt.enc` files from anywhere |
| **Modern Web UI** | Clean, responsive interface with Neon/Classic themes |
| **One-Click Updates** | Seamless auto-update - click "Update Now" and the app handles everything |
| **Code Signed** | Digitally signed with Azure Trusted Signing - no SmartScreen warnings |
| **Version Display** | Current version shown in header for easy reference |
| **Portable** | Single EXE file, no installation required |
| **CLI Mode** | Command-line interface available when running from source |

---

## How It Works

### First Time Setup

1. **Run the app** (double-click EXE or `python app.py`)
2. **Set your PIN or passphrase** - At least 4 characters; a longer passphrase is stronger
3. **Done!** - A one-way hash of it is saved, and it encrypts all passwords

### Generating Passwords

1. Enter your PIN to unlock
2. Fill in Site/Service name (e.g., "gmail.com")
3. Fill in Username/Email
4. Toggle character types (uppercase, lowercase, numbers, symbols)
5. Adjust password length (8-128 characters)
6. Click **Generate** - or click **Paste Custom** to supply your own password
7. Click **Save** to encrypt and store

### Using Your Own Password

Prefer a password you already have? Click **Paste Custom** instead of Generate.
The output field becomes editable and is filled from your clipboard (or you can
type it). Fill in the site and username, then **Save** as usual.

### Editing a Saved Entry

In **Saved Passwords**, click **Edit** on any entry to change its site, username,
or password. You confirm the change with your PIN, and the file is rewritten
safely (atomically).

### Viewing and Auto-Lock

- The **save location** and **saved passwords** are hidden until you reveal them with your PIN
- After **30 seconds of inactivity** the app locks and asks for the PIN again

### Where Passwords Are Saved

- **Default:** `Documents\passwords.txt`
- **Change anytime:** Click "Change Path" button
- **Format:** A `[SALT]` header plus one encrypted entry per line, like `[ENC2]gAAAAAB...` (each entry is a JSON object encrypted with Fernet)
- **Older files:** Entries saved by earlier versions (`[ENCRYPTED]...`) are still read and decrypted automatically

---

## Running Modes

| Mode | How to Access | Description |
|------|---------------|-------------|
| **Web GUI** | Double-click EXE | Opens browser automatically, modern interface |
| **CLI + Web Menu** | `python app.py` | Choose between CLI or Web interface |
| **CLI Only** | `python src/cli.py` | Pure command-line experience |
| **Native Window** | `python src/gui.py` | Desktop window (requires `pywebview`) |

---

## Updates

SecurePass includes a seamless auto-update system to keep you on the latest version.

### How Updates Work

1. **Automatic Check**: On startup, the app checks GitHub for new releases
2. **Notification**: If a new version exists, a banner appears at the top
3. **One-Click Update**: Click "Update Now" and the app:
   - Downloads the new version
   - Shows progress in a modal
   - Closes the old version
   - Installs the update
   - Relaunches automatically
4. **Fallback**: If auto-update fails, click "Manual Download" to get the file from GitHub

### Your Data is Safe

- Updates only replace the EXE file
- Your PIN and settings (in `AppData\Local\SecurePass`) are preserved
- Your saved passwords are never touched

### Upgrading from v1.0.0 or v1.1.0 (Manual)

Older versions don't have auto-update. To upgrade manually:

1. **Close SecurePass completely**
   - Right-click the system tray or close the browser tab
   - If it's still running: `Ctrl+Shift+Esc` → Find "SecurePass" → End Task
2. **Delete or replace** the old `SecurePass.exe`
3. **Download** the new version from [Releases](../../releases)
4. **Run** the new EXE - your settings and passwords are preserved!

> Once you're on v1.1.1+, future updates will be automatic with one click.

---

## Security & Privacy

> **This app is designed for privacy-conscious users who want full control over their data.**

### What Makes This App Secure

| Protection | Description |
|------------|-------------|
| **100% Offline** | Runs entirely on your computer. No internet connection required or used. |
| **No Cloud Storage** | Your passwords never leave your machine. No servers, no sync, no uploads. |
| **No Tracking** | Zero analytics, telemetry, cookies, or logging. We don't know you exist. |
| **No Network Calls** | The app doesn't "phone home" or communicate with any external service.* |
| **Local-Only Server** | Binds to `127.0.0.1` - only accessible from your own computer. |
| **Authenticated Encryption** | Saved passwords use AES-128-CBC + HMAC (Fernet); the key is derived with PBKDF2-HMAC-SHA256 (200k iterations) over a random per-file salt. |
| **PIN Never Stored** | Only a one-way PBKDF2 hash of your PIN is written to disk; the PIN itself lives in memory only while unlocked. |
| **Auto-Lock** | The app clears the in-memory PIN after 30 seconds of inactivity and re-prompts. |
| **Open Source** | Full source code available - verify the security yourself. |

*The only network call is the optional update checker, which fetches release info from GitHub. No user data is ever sent.

### Important: PIN and Password Files

> **Each password file is tied to the PIN used when creating it.**

- Passwords are encrypted using your PIN at the time of saving
- If you change your PIN, previously saved passwords **cannot be decrypted** with the new PIN
- Each password file only works with its original PIN
- To access old password files, you must remember the PIN used when they were created

**Example scenario:**
1. You set PIN `1234` and save passwords to `work-passwords.txt`
2. Later, you change PIN to `5678` and save passwords to `personal-passwords.txt`
3. `work-passwords.txt` will only decrypt with PIN `1234`
4. `personal-passwords.txt` will only decrypt with PIN `5678`

**Best practice:** Use one PIN consistently, or keep track of which PIN was used for each password file.

> **Note on "Change PIN":** Changing your PIN updates the stored hash and applies to *new* entries going forward. It does **not** re-encrypt entries already saved in a file - those still require the PIN they were saved with. Editing an entry re-encrypts that file under the current PIN.

### Honest Limitations

| Limitation | Details |
|------------|---------|
| **Secret Strength** | A short numeric PIN is still only as strong as its length. A 4-digit PIN has 10,000 combinations; use a longer passphrase for meaningful protection. |
| **KDF Cost** | PBKDF2 (200k iterations) slows brute-force but isn't as memory-hard as Argon2/scrypt. |
| **Local File Storage** | Anyone with both your password file *and* your secret can decrypt it; keep your secret private. |
| **PIN-Locked Files** | Each file's entries decrypt only with the PIN/passphrase they were saved under. |
| **No Re-Encrypt on PIN Change** | Changing the PIN does not re-key entries already saved (see the note above). |

### Who Is This For?

- Personal password management for everyday accounts
- Users who don't trust cloud-based password managers
- Privacy-conscious individuals who want offline-only solutions
- Anyone who prefers simplicity over enterprise features

### Who Should Use Something Else?

- Storing highly sensitive secrets (banking, crypto keys) - consider KeePass or Bitwarden
- Enterprise or team password sharing and sync needs
- Users requiring a vetted, audited security model with key rotation and recovery

### Verify It Yourself

Since the app is open source, you can:
1. Read the encryption code in `src/password_utils.py`
2. Use network monitoring tools to confirm zero outbound connections
3. Run the app in an isolated environment to verify behavior

---

## File Structure

```
passwordGenerator/
├── app.py                 # Main entry point
├── src/
│   ├── password_utils.py  # Core password/encryption logic
│   ├── web_app.py         # Flask web server
│   ├── cli.py             # Command-line interface
│   └── gui.py             # Native window launcher (uses pywebview)
├── web/
│   ├── index.html         # Web interface
│   ├── styles.css         # Styling (Neon + Classic themes)
│   ├── app.js             # Frontend logic
│   └── icon.png           # App icon
├── requirements.txt       # Python dependencies
├── .gitignore             # Git ignore rules
└── README.md              # This file
```

**Auto-created files (not in repo):**
- `.env` - Your PIN and settings
- `passwords.txt` - Your encrypted passwords

---

## Building the EXE

```bash
# Install PyInstaller
pip install pyinstaller

# Build single-file EXE (web-only, no console)
pyinstaller --onefile --noconsole --add-data "web;web" --add-data "src;src" \
  --hidden-import flask --hidden-import tkinter --hidden-import cryptography \
  --name SecurePass --clean app.py
```

> The bundled `SecurePass.spec` already includes these settings. Encryption now
> depends on the `cryptography` package, so make sure `pip install -r requirements.txt`
> ran before building.

Output: `dist/SecurePass.exe`

---

## Troubleshooting

| Problem | Solution |
|---------|----------|
| **Forgot PIN** | Delete `.env` file and restart. Note: old passwords won't decrypt with new PIN |
| **Can't find passwords** | Check "Save Location" in app. Default: `Documents\passwords.txt` |
| **App won't start** | Make sure port 5000 is free. Close other instances of SecurePass first |
| **[Unable to decrypt]** | The file was created with a different PIN. Use the original PIN to decrypt |
| **Browser doesn't open** | Manually go to `http://127.0.0.1:5000` |
| **Old passwords won't open** | Password files are tied to the PIN used when saving. You need the original PIN |
| **Multiple instances running** | Close all SecurePass processes in Task Manager before starting a new one |

**Where is the `.env` file stored?**
- **EXE mode:** `C:\Users\<YourName>\AppData\Local\SecurePass\.env`
- **Script mode:** In the project folder

---

## For Developers

### Running in Development

```bash
# Install dependencies
pip install -r requirements.txt

# Run with auto-reload
python -c "from src.web_app import app; app.run(debug=True)"
```

### API Endpoints

| Endpoint | Method | Description |
|----------|--------|-------------|
| `/api/generate` | POST | Generate a password (supports character type options) |
| `/api/save` | POST | Save encrypted password (requires verified PIN) |
| `/api/passwords` | GET | Load all passwords (requires verified PIN) |
| `/api/passwords/update` | POST | Edit a saved entry's site/username/password (requires verified PIN) |
| `/api/path` | GET/POST | Get/set save path (GET requires verified PIN) |
| `/api/path/validate` | POST | Validate a file path |
| `/api/path/browse` | POST | Browse for folder (file dialog) |
| `/api/file/browse` | POST | Browse for password file |
| `/api/file/read` | POST | Read passwords from a specific file |
| `/api/pin/status` | GET | Check if PIN is set |
| `/api/pin/verify` | POST | Verify PIN (and start a session) |
| `/api/pin/set` | POST | Set new PIN |
| `/api/pin/lock` | POST | Clear the in-memory PIN (used by auto-lock) |
| `/api/version` | GET | Get current app version |
| `/api/check-update` | GET | Check GitHub for updates |

---

## Changelog

### Unreleased

- **Stronger encryption**: Saved entries now use AES-128-CBC + HMAC (Fernet) with a key derived via PBKDF2-HMAC-SHA256 (200k iterations) and a random per-file salt, replacing the old XOR scheme. Older `[ENCRYPTED]` files are still read and decrypted.
- **PIN never stored in clear**: Only a one-way PBKDF2 hash of the PIN is saved; legacy plaintext PINs upgrade automatically on first unlock.
- **Passphrases**: Unlock with a 4+ character PIN *or* a full passphrase.
- **Paste Custom Password**: Save your own password instead of generating one.
- **Edit saved entries**: Change an entry's site, username, or password in place (PIN-confirmed, file rewritten atomically).
- **Reveal-on-PIN + auto-lock**: The save location and saved passwords stay hidden until revealed with the PIN, and the app locks itself after 30 seconds of inactivity.
- **Robust storage format**: Entries are stored as JSON, so commas, colons, and quotes in any field no longer break parsing or the UI.

### v1.1.1 (Current)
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
