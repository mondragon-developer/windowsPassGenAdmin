#!/usr/bin/env python3
"""SecurePass desktop launcher."""
import sys
import webbrowser

from src.cli import main as run_cli

APP_VERSION = "1.2.2-dev"
IS_WINDOWED = getattr(sys, "frozen", False)


def run_web():
    from src.web_app import launch_url, local_server

    server = local_server()
    url = launch_url()
    if not IS_WINDOWED and sys.stdout:
        print("SecurePass running locally. Press Ctrl+C to lock and stop.")
        if sys.stdout.isatty():
            print("Open this private link only on this computer:", url)
    webbrowser.open(url)
    server.run()


def main():
    if IS_WINDOWED:
        return run_web()
    print("SECUREPASS - Offline Password Manager\n1. Command Line (CLI)\n2. Web Browser (GUI)\n3. Exit")
    choice = input("Choose interface (1-3): ").strip()
    if choice == "1":
        return run_cli()
    if choice == "2":
        return run_web()
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (KeyboardInterrupt, EOFError):
        pass
    except OSError:
        if not IS_WINDOWED and sys.stdout:
            print("Cannot start. Check the profile directory and local port 5000.")
        sys.exit(1)
