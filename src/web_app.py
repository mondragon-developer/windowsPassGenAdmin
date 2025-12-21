import os
import sys
import urllib.request
import json

# Add parent directory to path so we can import from src
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

# Import version from app.py
try:
    from app import APP_VERSION, GITHUB_REPO
except ImportError:
    APP_VERSION = "1.0.0"
    GITHUB_REPO = "mondragon-developer/windowsPassGenAdmin"

from flask import Flask, request, jsonify, send_from_directory
from src.password_utils import (
    generate_password,
    save_password,
    read_passwords,
    get_password_file_path,
    set_password_file_path,
    validate_path,
    get_pin,
    set_pin,
    verify_pin,
)

# Get project root - handle both EXE and script modes
if getattr(sys, 'frozen', False):
    # Running as compiled EXE - use the temp extraction folder where PyInstaller extracts files
    PROJECT_ROOT = sys._MEIPASS
else:
    # Running as script - use parent of src/
    PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

WEB_FOLDER = os.path.join(PROJECT_ROOT, 'web')

app = Flask(__name__, static_folder=WEB_FOLDER, static_url_path='')

# Disable caching for development
app.config['SEND_FILE_MAX_AGE_DEFAULT'] = 0

# Store verified PIN in session (simple approach)
verified_pin = None

@app.after_request
def add_no_cache_headers(response):
    response.headers['Cache-Control'] = 'no-store, no-cache, must-revalidate, max-age=0'
    response.headers['Pragma'] = 'no-cache'
    response.headers['Expires'] = '0'
    return response

@app.route('/')
def index():
    return send_from_directory(WEB_FOLDER, 'index.html')

@app.route('/static/<path:path>')
def static_files(path):
    return send_from_directory(WEB_FOLDER, path)

@app.route('/api/generate', methods=['POST'])
def api_generate():
    data = request.json or {}
    length = int(data.get('length', 20))
    uppercase = data.get('uppercase', True)
    lowercase = data.get('lowercase', True)
    numbers = data.get('numbers', True)
    symbols = data.get('symbols', True)

    try:
        pw = generate_password(length, uppercase, lowercase, numbers, symbols)
        return jsonify({'password': pw})
    except ValueError as e:
        return jsonify({'error': str(e)}), 400

@app.route('/api/save', methods=['POST'])
def api_save():
    global verified_pin
    data = request.json or {}
    site = data.get('site', '').strip()
    username = data.get('username', '').strip()
    password = data.get('password', '').strip()

    if not site or not username or not password:
        return jsonify({'ok': False, 'error': 'site, username, and password required'}), 400

    try:
        file_path = get_password_file_path()
        # Use the verified PIN for encryption
        pin = verified_pin or get_pin()
        save_password(site, username, password, file_path, pin)
        return jsonify({'ok': True, 'path': file_path})
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 400

@app.route('/api/passwords', methods=['GET'])
def api_get_passwords():
    """Read and return all saved passwords (decrypted if PIN provided)."""
    global verified_pin
    try:
        file_path = get_password_file_path()
        pin = verified_pin or get_pin()
        entries = read_passwords(file_path, pin)
        return jsonify({'ok': True, 'entries': entries, 'count': len(entries)})
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 400

@app.route('/api/path', methods=['GET', 'POST'])
def api_path():
    if request.method == 'GET':
        return jsonify({'path': get_password_file_path()})
    else:
        data = request.json or {}
        new_path = data.get('path')
        create_dirs = data.get('create_dirs', False)

        if not new_path:
            return jsonify({'ok': False, 'error': 'path required'}), 400

        try:
            final = set_password_file_path(new_path, persist=True, create_dirs=create_dirs)
            return jsonify({'ok': True, 'path': final})
        except Exception as e:
            return jsonify({'ok': False, 'error': str(e)}), 400

@app.route('/api/path/validate', methods=['POST'])
def api_validate_path():
    """Validate a path and return info about what would be created."""
    data = request.json or {}
    path = data.get('path', '')

    result = validate_path(path)
    return jsonify(result)

@app.route('/api/path/browse', methods=['POST'])
def api_browse_folder():
    """Open a native folder browser dialog and return the selected path."""
    try:
        import tkinter as tk
        from tkinter import filedialog

        # Create a hidden root window
        root = tk.Tk()
        root.withdraw()
        root.attributes('-topmost', True)  # Bring dialog to front

        # Open folder selection dialog
        folder_path = filedialog.askdirectory(
            title="Select folder to save passwords"
        )

        root.destroy()

        if folder_path:
            # Convert to Windows path format and add default filename
            folder_path = folder_path.replace('/', '\\')
            full_path = folder_path + '\\passwords.txt'
            return jsonify({'ok': True, 'path': full_path, 'folder': folder_path})
        else:
            return jsonify({'ok': False, 'error': 'No folder selected'})
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)})

@app.route('/api/file/browse', methods=['POST'])
def api_browse_file():
    """Open a native file browser dialog to select a password file."""
    try:
        import tkinter as tk
        from tkinter import filedialog

        # Create a hidden root window
        root = tk.Tk()
        root.withdraw()
        root.attributes('-topmost', True)  # Bring dialog to front

        # Open file selection dialog - support both .txt and .txt.enc
        file_path = filedialog.askopenfilename(
            title="Open Password File",
            filetypes=[
                ("Password files", "*.txt *.txt.enc"),
                ("Text files", "*.txt"),
                ("Encrypted files", "*.txt.enc"),
                ("All files", "*.*")
            ]
        )

        root.destroy()

        if file_path:
            # Convert to Windows path format
            file_path = file_path.replace('/', '\\')
            return jsonify({'ok': True, 'path': file_path})
        else:
            return jsonify({'ok': False, 'error': 'No file selected'})
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)})

@app.route('/api/file/read', methods=['POST'])
def api_read_file():
    """Read passwords from a specific file path (without changing current save location)."""
    global verified_pin
    data = request.json or {}
    file_path = data.get('path', '').strip()

    if not file_path:
        return jsonify({'ok': False, 'error': 'File path required'}), 400

    if not os.path.exists(file_path):
        return jsonify({'ok': False, 'error': f'File not found: {file_path}'}), 404

    try:
        pin = verified_pin or get_pin()
        entries = read_passwords(file_path, pin)
        return jsonify({
            'ok': True,
            'entries': entries,
            'count': len(entries),
            'path': file_path
        })
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 400

@app.route('/api/pin/status', methods=['GET'])
def api_pin_status():
    pin = get_pin()
    return jsonify({'has_pin': pin is not None})

@app.route('/api/pin/set', methods=['POST'])
def api_pin_set():
    global verified_pin
    data = request.json or {}
    pin = data.get('pin')
    try:
        set_pin(pin, persist=True)
        verified_pin = pin  # Store for encryption
        return jsonify({'ok': True})
    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 400

@app.route('/api/pin/verify', methods=['POST'])
def api_pin_verify():
    global verified_pin
    data = request.json or {}
    pin = data.get('pin')

    stored_pin = get_pin()

    # If no PIN set, this is first time setup
    if stored_pin is None:
        return jsonify({'ok': False, 'is_new': True})

    if verify_pin(pin):
        verified_pin = pin  # Store for encryption
        return jsonify({'ok': True})
    return jsonify({'ok': False}), 403

@app.route('/api/version', methods=['GET'])
def api_version():
    """Return current app version."""
    return jsonify({'version': APP_VERSION})

@app.route('/api/download-update', methods=['POST'])
def api_download_update():
    """Download latest version and prepare updater script."""
    import tempfile
    import subprocess

    try:
        # Get latest release info
        url = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
        req = urllib.request.Request(url, headers={'User-Agent': 'SecurePass-UpdateChecker'})

        with urllib.request.urlopen(req, timeout=10) as response:
            data = json.loads(response.read().decode('utf-8'))

        # Find Windows EXE asset
        assets = data.get('assets', [])
        windows_asset = None
        for asset in assets:
            name = asset.get('name', '').lower()
            if 'windows' in name and name.endswith('.exe'):
                windows_asset = asset
                break

        if not windows_asset:
            return jsonify({'ok': False, 'error': 'Windows download not found'}), 404

        download_url = windows_asset.get('browser_download_url')

        # Get current EXE path
        if getattr(sys, 'frozen', False):
            current_exe = sys.executable
        else:
            return jsonify({'ok': False, 'error': 'Auto-update only works in EXE mode. Please download manually.'}), 400

        # Download to temp folder
        temp_dir = os.path.join(os.environ.get('LOCALAPPDATA', tempfile.gettempdir()), 'SecurePass', 'update')
        os.makedirs(temp_dir, exist_ok=True)
        new_exe_path = os.path.join(temp_dir, 'SecurePass-new.exe')

        # Download the file
        req = urllib.request.Request(download_url, headers={'User-Agent': 'SecurePass-Updater'})
        with urllib.request.urlopen(req, timeout=120) as response:
            with open(new_exe_path, 'wb') as f:
                f.write(response.read())

        # Create updater batch script
        updater_script = os.path.join(temp_dir, 'updater.bat')
        script_content = f'''@echo off
echo Updating SecurePass...
timeout /t 2 /nobreak >nul
copy /Y "{new_exe_path}" "{current_exe}"
del "{new_exe_path}"
start "" "{current_exe}"
del "%~f0"
'''
        with open(updater_script, 'w') as f:
            f.write(script_content)

        return jsonify({
            'ok': True,
            'updater_script': updater_script,
            'message': 'Update downloaded. App will restart.'
        })

    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/api/run-updater', methods=['POST'])
def api_run_updater():
    """Run the updater script and shutdown the app."""
    import subprocess

    try:
        data = request.get_json() or {}
        updater_script = data.get('updater_script')

        if not updater_script or not os.path.exists(updater_script):
            return jsonify({'ok': False, 'error': 'Updater script not found'}), 400

        # Run updater script in background
        subprocess.Popen(
            f'cmd /c "{updater_script}"',
            shell=True,
            creationflags=subprocess.CREATE_NO_WINDOW if hasattr(subprocess, 'CREATE_NO_WINDOW') else 0
        )

        # Shutdown Flask after a short delay
        def shutdown():
            import time
            time.sleep(1)
            os._exit(0)

        import threading
        threading.Thread(target=shutdown, daemon=True).start()

        return jsonify({'ok': True, 'message': 'Updater started, app shutting down...'})

    except Exception as e:
        return jsonify({'ok': False, 'error': str(e)}), 500

@app.route('/api/check-update', methods=['GET'])
def api_check_update():
    """Check GitHub for latest release version."""
    try:
        url = f"https://api.github.com/repos/{GITHUB_REPO}/releases/latest"
        req = urllib.request.Request(url, headers={'User-Agent': 'SecurePass-UpdateChecker'})

        with urllib.request.urlopen(req, timeout=5) as response:
            data = json.loads(response.read().decode('utf-8'))

        latest_version = data.get('tag_name', '').lstrip('v')
        release_url = data.get('html_url', f'https://github.com/{GITHUB_REPO}/releases')
        release_name = data.get('name', f'v{latest_version}')

        # Compare versions (simple string comparison works for semver)
        current_parts = [int(x) for x in APP_VERSION.split('.')]
        latest_parts = [int(x) for x in latest_version.split('.')]

        update_available = latest_parts > current_parts

        return jsonify({
            'ok': True,
            'current_version': APP_VERSION,
            'latest_version': latest_version,
            'update_available': update_available,
            'release_url': release_url,
            'release_name': release_name
        })
    except Exception as e:
        # Silently fail - update check is not critical
        return jsonify({
            'ok': False,
            'current_version': APP_VERSION,
            'error': str(e)
        })

def run_server(host='127.0.0.1', port=5000, debug=False):
    """Run the Flask server"""
    app.run(host=host, port=port, debug=debug)

if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    app.run(host='127.0.0.1', port=port)
