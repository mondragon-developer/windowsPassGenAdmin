"""Run a disposable source and packaged migration check with Python 3.11."""
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[1]
INPUTS = [
    "app.py", "requirements.txt", "requirements-build.txt",
    "src/__init__.py", "src/cli.py", "src/gui.py", "src/password_utils.py",
    "src/rotation.py", "src/sessions.py", "src/vault.py", "src/web_app.py",
    "web/app.js", "web/index.html", "web/styles.css", "web/icon.png", "web/icon.ico",
    "tests/browser_native.py", "tests/browser.txt",
    "tests/test_migration.py", "tests/test_security.py", "tests/packaged_migration.py",
    "src/vault4/__init__.py", "src/vault4/keys.py", "src/vault4/entries.py", "src/vault4/layout.py",
    "src/vault4/codec.py", "tests/test_vault4.py", "tests/test_vault4_vectors.py", "tests/vault4_vectors.py",
    "tests/vectors/vault4.json", "src/vaults.py", "tests/test_vaults.py", "src/seen.py", "tests/test_seen.py",
]


def main():
    if sys.version_info[:2] != (3, 11):
        raise SystemExit("Run with Python 3.11")
    print(platform.system(), platform.release(), platform.machine(), sys.version, flush=True)
    with tempfile.TemporaryDirectory(prefix="sp-") as work:
        root = Path(work).resolve()
        for name in INPUTS:
            dest = root / name
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(ROOT / name, dest)
        env = dict(os.environ, PYTHONUTF8="1", PYINSTALLER_CONFIG_DIR=str(root / "cache"))
        env.pop("PYTHONPATH", None)
        env.pop("PYTHONHOME", None)
        subprocess.run([sys.executable, "-I", "-m", "venv", "venv"], cwd=root, env=env, check=True)
        python = root / "venv" / ("Scripts/python.exe" if os.name == "nt" else "bin/python")

        def run(*args):
            subprocess.run([str(python), *args], cwd=root, env=env, check=True)

        run("-m", "pip", "install", "--disable-pip-version-check", "--no-input", "--require-hashes",
            "-r", "requirements.txt", "-r", "requirements-build.txt")
        run("-m", "pip", "check")
        run("-m", "unittest", "discover", "-s", "tests", "-v")
        run("-m", "PyInstaller", "--noconfirm", "--onefile", "--noconsole", "--add-data", "web:web",
            "--hidden-import", "tkinter", "--name", "SecurePass", "app.py")
        binary = "dist/SecurePass.exe" if os.name == "nt" else "dist/SecurePass"
        run("tests/packaged_migration.py", binary)
        if "--browser" in sys.argv[1:]:
            run("-m", "pip", "install", "--disable-pip-version-check", "--no-input",
                "--require-hashes", "-r", "tests/browser.txt")
            run("-m", "pip", "check")
            if not shutil.which("chromium"):
                run("-m", "playwright", "install", "--only-shell", "chromium")
            run("tests/browser_native.py", binary)
    print("PASS: source, interrupted migration, restore and packaged restart on", platform.system())


if __name__ == "__main__":
    main()
