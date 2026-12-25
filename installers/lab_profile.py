"""PyInstaller runtime hook. Only test installers load this before importing the app."""
import os
from pathlib import Path


def use_test_home():
    home = Path.home().resolve()
    lab = home / "SecurePass-Lab-1.2.2-dev"
    lab.mkdir(mode=0o700, exist_ok=True)
    base = lab / "AppData" / "Local" if os.name == "nt" else lab
    if lab.is_symlink() or lab.resolve() != lab or base.resolve() != base:
        raise RuntimeError("Test profile must be a local directory.")
    data = base / "SecurePass"
    if data.is_symlink() or data.resolve() != data:
        raise RuntimeError("Test profile data must stay in the lab.")
    # Redirect both the modern settings and the implicit pre-1.2.1 paths.
    os.environ.update(HOME=str(lab), USERPROFILE=str(lab), LOCALAPPDATA=str(base))
    os.chdir(lab)


use_test_home()
