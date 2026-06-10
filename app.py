#!/usr/bin/env python3
"""
Password Generator - Standalone Application
Double-click to run. Launches web interface automatically.
"""
import os
import sys

# App version - update this for each release
APP_VERSION = "1.1.1"
GITHUB_REPO = "mondragon-developer/windowsPassGenAdmin"
import threading
import time
import webbrowser

# Get the directory where the executable/script is located
if getattr(sys, 'frozen', False):
    # Running as compiled EXE - always use web mode (built with --noconsole)
    APP_DIR = os.path.dirname(sys.executable)
    IS_WINDOWED = True
else:
    # Running as script
    APP_DIR = os.path.dirname(os.path.abspath(__file__))
    IS_WINDOWED = False

# Add to path for imports
sys.path.insert(0, APP_DIR)

from src.password_utils import (
    get_password_file_path,
    set_password_file_path,
    generate_password,
    has_pin,
    set_pin,
    verify_pin,
    save_password
)


def run_cli():
    """Run the CLI interface"""
    print("\n" + "="*60)
    print("  SECUREPASS - Offline Password Manager")
    print("="*60 + "\n")

    # Check if PIN exists; if not, set it up
    if not has_pin():
        print(">>> First time? Let's set a PIN or passphrase (4+ characters) to protect your app.\n")
        while True:
            pin = input("Enter a PIN or passphrase (at least 4 characters): ").strip()
            if len(pin) >= 4:
                set_pin(pin)
                print("PIN saved!")
                break
            else:
                print("  Please enter at least 4 characters.\n")

    # Verify PIN
    attempts = 3
    while attempts > 0:
        pin_input = input(f"\nEnter your PIN or passphrase ({attempts} attempts left): ").strip()
        if verify_pin(pin_input):
            print("PIN correct!\n")
            break
        else:
            attempts -= 1
            if attempts > 0:
                print("  Wrong PIN. Try again.\n")
    else:
        print("\nToo many failed attempts. Exiting.\n")
        return

    # Main loop
    while True:
        print("\n" + "-"*60)
        print("MENU")
        print("-"*60)
        print("1. Generate & Save a Password")
        print("2. Show Current Save Path")
        print("3. Change Save Path")
        print("4. Exit")
        print("-"*60)
        choice = input("Choose (1-4): ").strip()

        if choice == "1":
            site = input("\nEnter site/service name (e.g., gmail.com): ").strip()
            if not site:
                print("  Site name cannot be empty.\n")
                continue

            username = input("Enter username/email: ").strip()
            if not username:
                print("  Username cannot be empty.\n")
                continue

            while True:
                try:
                    length = int(input("Password length (default 20): ").strip() or "20")
                    if length < 8 or length > 128:
                        print("  Length must be between 8 and 128.\n")
                        continue
                    break
                except ValueError:
                    print("  Please enter a valid number.\n")

            pwd = generate_password(length)
            print(f"\n  Generated: {pwd}")

            save_choice = input("\nSave this password? (y/n): ").strip().lower()
            if save_choice == "y":
                save_password(site, username, pwd, get_password_file_path())
                print("Password saved!\n")
            else:
                print("  Password not saved.\n")

        elif choice == "2":
            path = get_password_file_path()
            print(f"\n  Current save path: {path}\n")

        elif choice == "3":
            new_path = input("\nEnter new save path (full path to file): ").strip()
            if new_path:
                set_password_file_path(new_path, persist=True)
                print(f"Save path updated to: {new_path}\n")
            else:
                print("  Path cannot be empty.\n")

        elif choice == "4":
            print("\nGoodbye!\n")
            break

        else:
            print("  Invalid choice. Please choose 1-4.\n")


def run_web():
    """Run the Web GUI interface"""
    try:
        from src.web_app import app
    except ImportError:
        if not IS_WINDOWED:
            print("Error: Flask not installed. Run: pip install flask")
            input("Press Enter to exit...")
        return

    def start_flask():
        # Suppress Flask logging in windowed mode
        import logging
        if IS_WINDOWED:
            log = logging.getLogger('werkzeug')
            log.setLevel(logging.ERROR)
        app.run(host='127.0.0.1', port=5000, debug=False, use_reloader=False, threaded=True)

    if not IS_WINDOWED:
        print("\nStarting web server...")

    flask_thread = threading.Thread(target=start_flask, daemon=True)
    flask_thread.start()

    time.sleep(2)
    url = 'http://127.0.0.1:5000'

    if not IS_WINDOWED:
        print(f"Opening browser at {url}")

    webbrowser.open(url)

    if not IS_WINDOWED:
        print("\n" + "="*60)
        print("  SECUREPASS - Web Interface Running")
        print("="*60)
        print(f"\n  URL: {url}")
        print("\n  Press Ctrl+C or close this window to stop.\n")

    try:
        while True:
            time.sleep(1)
    except KeyboardInterrupt:
        if not IS_WINDOWED:
            print("\nShutting down...")


def main():
    # If running as windowed EXE, skip menu and go straight to web
    if IS_WINDOWED:
        run_web()
        return

    print("\n" + "="*60)
    print("  SECUREPASS - Offline Password Manager")
    print("="*60)
    print("\nChoose interface:")
    print("  1. Command Line (CLI)")
    print("  2. Web Browser (GUI)")
    print("  3. Exit")
    print("-"*60)

    choice = input("Enter choice (1-3): ").strip()

    if choice == "1":
        run_cli()
    elif choice == "2":
        run_web()
    elif choice == "3":
        print("\nGoodbye!\n")
    else:
        print("\nInvalid choice. Running CLI by default...\n")
        run_cli()


if __name__ == "__main__":
    if IS_WINDOWED:
        # Windowed mode - just run web, no error handling with print
        try:
            main()
        except:
            pass
    else:
        try:
            main()
        except KeyboardInterrupt:
            print("\n\nGoodbye!\n")
        except Exception as e:
            print(f"\nError: {e}\n")
            input("Press Enter to exit...")
