"""Package the reviewed app with a separate test home and visible demo branding."""
from pathlib import Path
import platform
import shutil
import subprocess
import sys

ROOT = Path(__file__).resolve().parents[1]


def main():
    if sys.version_info[:2] != (3, 11):
        raise RuntimeError("Build with Python 3.11")
    web = ROOT / "build" / "lab-web"
    shutil.copytree(ROOT / "web", web)
    index = web / "index.html"
    html = index.read_text(encoding="utf-8")
    for old, new in (
        ("<title>SecurePass", "<title>TEST ONLY · SecurePass"),
        ("🔐 Master Passphrase", "SecurePass TEST · Fictitious data only"),
        ('<header class="topbar" inert>', '<header class="topbar" inert><strong>TEST · Fictitious data only</strong>'),
    ):
        if html.count(old) != 1:
            raise ValueError("Unexpected web UI. Review test labels.")
        html = html.replace(old, new)
    index.write_text(html, encoding="utf-8")
    args = [sys.executable, "-m", "PyInstaller", "--noconfirm", "--clean", "--noconsole",
            "--noupx", "--runtime-hook", "installers/lab_profile.py",
            "--add-data", "build/lab-web:web", "--hidden-import", "tkinter", "--name", "SecurePass-Test"]
    if sys.platform == "darwin":
        args += ["--onedir", "--osx-bundle-identifier", "dev.mondragon.securepass.lab"]
    else:
        args += ["--onefile"]
        if sys.platform == "win32":
            args += ["--icon", "web/icon.ico"]
    subprocess.run([*args, "app.py"], cwd=ROOT, check=True)
    print("Built test app for", platform.system(), platform.machine())


if __name__ == "__main__":
    main()
