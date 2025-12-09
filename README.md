<p align="center">
  <img src="web/icon.png" alt="SecurePass" width="140">
</p>

<h1 align="center">SecurePass</h1>
<p align="center"><strong>Offline Password Generator & Manager</strong></p>

<p align="center">
  <img src="https://img.shields.io/badge/100%25-Offline-00d4ff?style=flat-square" alt="100% Offline">
  <img src="https://img.shields.io/badge/Zero-Tracking-7b2fff?style=flat-square" alt="Zero Tracking">
  <img src="https://img.shields.io/badge/Open-Source-00ff88?style=flat-square" alt="Open Source">
  <img src="https://img.shields.io/badge/PIN-Encrypted-ff6b6b?style=flat-square" alt="PIN Encrypted">
</p>

<p align="center">
  <em>Generate strong passwords, save them encrypted, and manage them locally.<br>No cloud. No tracking. No internet required.</em>
</p>

<p align="center">
  <a href="../../releases"><img src="https://img.shields.io/badge/Download-Releases-blue?style=for-the-badge" alt="Download"></a>
  <img src="https://img.shields.io/badge/Windows-0078D6?style=for-the-badge&logo=windows&logoColor=white" alt="Windows">
  <img src="https://img.shields.io/badge/macOS-000000?style=for-the-badge&logo=apple&logoColor=white" alt="macOS">
  <img src="https://img.shields.io/badge/Linux-FCC624?style=for-the-badge&logo=linux&logoColor=black" alt="Linux">
</p>

---

## Quick Start

### Option 1: Download Pre-built App (Easiest)

1. Go to [**Releases**](../../releases) page
2. Download for your platform:
   - **Windows:** `SecurePass-Windows.exe`
   - **macOS:** `SecurePass-macOS`
   - **Linux:** `SecurePass-Linux`
3. **Run it** - that's all!
4. Your browser opens automatically
5. **Set a 4-digit PIN** on first run (this encrypts your passwords)
6. Start generating and saving passwords

> **No installation, no Python needed.** Just download and run!

**Note for macOS/Linux:** You may need to make the file executable first:
```bash
chmod +x SecurePass-macOS   # or SecurePass-Linux
./SecurePass-macOS          # Run it
```

### Option 2: Run from Source

```bash
# Clone the repository
git clone https://github.com/yourusername/passwordGenerator.git
cd passwordGenerator

# Install dependencies
pip install -r requirements.txt

# Run the app (shows menu: CLI or Web)
python app.py
```

---

## Features

| Feature | Description |
|---------|-------------|
| **PIN Protection** | 4-digit PIN locks the app and encrypts all saved passwords |
| **Strong Passwords** | Generates random passwords with letters, numbers, and symbols |
| **Encrypted Storage** | All passwords are encrypted with your PIN before saving |
| **Custom Save Location** | Choose where to save your password file |
| **View Saved Passwords** | Load and decrypt your saved passwords |
| **Open Any Password File** | Browse and open `.txt` or `.txt.enc` files from anywhere |
| **Modern Web UI** | Clean, responsive interface with Neon/Classic themes |
| **Portable** | Single EXE file, no installation required |
| **CLI Mode** | Command-line interface available when running from source |

---

## How It Works

### First Time Setup

1. **Run the app** (double-click EXE or `python app.py`)
2. **Set your PIN** - Enter any 4 digits you'll remember
3. **Done!** - Your PIN is saved and will encrypt all passwords

### Generating Passwords

1. Enter your PIN to unlock
2. Fill in Site/Service name (e.g., "gmail.com")
3. Fill in Username/Email
4. Adjust password length (8-128 characters)
5. Click **Generate**
6. Click **Save** to encrypt and store

### Where Passwords Are Saved

- **Default:** `C:\passwords.txt`
- **Change anytime:** Click "Change Path" button
- **Format:** Encrypted entries like `[ENCRYPTED]abc123...`

---

## Running Modes

| Mode | How to Access | Description |
|------|---------------|-------------|
| **Web GUI** | Double-click EXE | Opens browser automatically, modern interface |
| **CLI + Web Menu** | `python app.py` | Choose between CLI or Web interface |
| **CLI Only** | `python src/cli.py` | Pure command-line experience |

---

## Security & Privacy

> **This app is designed for privacy-conscious users who want full control over their data.**

### What Makes This App Secure

| Protection | Description |
|------------|-------------|
| **100% Offline** | Runs entirely on your computer. No internet connection required or used. |
| **No Cloud Storage** | Your passwords never leave your machine. No servers, no sync, no uploads. |
| **No Tracking** | Zero analytics, telemetry, cookies, or logging. We don't know you exist. |
| **No Network Calls** | The app doesn't "phone home" or communicate with any external service. |
| **Local-Only Server** | Binds to `127.0.0.1` - only accessible from your own computer. |
| **PIN Encryption** | All saved passwords are encrypted before writing to disk. |
| **Open Source** | Full source code available - verify the security yourself. |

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

### Honest Limitations

| Limitation | Details |
|------------|---------|
| **Basic Encryption** | Uses XOR + SHA-256 (obfuscation-level, not military-grade AES) |
| **4-Digit PIN** | 10,000 possible combinations - good for casual protection |
| **Local File Storage** | If someone accesses your computer, they could attempt to brute-force |
| **PIN-Locked Files** | Password files only decrypt with the PIN used when saving them |

### Who Is This For?

- Personal password management for everyday accounts
- Users who don't trust cloud-based password managers
- Privacy-conscious individuals who want offline-only solutions
- Anyone who prefers simplicity over enterprise features

### Who Should Use Something Else?

- Storing highly sensitive secrets (banking, crypto keys) - consider KeePass or Bitwarden
- Enterprise or team password sharing needs
- Users requiring military-grade encryption (AES-256)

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
│   └── gui.py             # Tkinter GUI (optional)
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
  --hidden-import flask --hidden-import tkinter --name SecurePass --clean app.py
```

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
| `/api/generate` | POST | Generate a password |
| `/api/save` | POST | Save encrypted password |
| `/api/passwords` | GET | Load all passwords |
| `/api/path` | GET/POST | Get/set save path |
| `/api/pin/verify` | POST | Verify PIN |
| `/api/pin/set` | POST | Set new PIN |
| `/api/pin/change` | POST | Change existing PIN |
| `/api/browse` | POST | Browse for folder (file dialog) |
| `/api/validate-path` | POST | Validate a file path |
| `/api/open-file` | POST | Open a password file |

---

## License

MIT License - Feel free to use, modify, and distribute.
