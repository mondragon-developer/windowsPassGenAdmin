#!/usr/bin/env python3
"""
Simple Password Generator Launcher
Run this script to generate and save passwords.
On first run, set a PIN or passphrase (4+ characters). Then use the app!
"""
import os
import sys

# Add parent directory to path so we can import from src
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from src.password_utils import (
    get_password_file_path,
    set_password_file_path,
    generate_password,
    create_and_save_password,
    has_pin,
    set_pin,
    verify_pin,
    save_password
)

def print_header():
    print("\n" + "="*60)
    print("  SECUREPASS - Offline Password Manager")
    print("="*60 + "\n")

def setup_pin():
    """Setup PIN on first run"""
    print(">>> First time? Let's set a PIN or passphrase (4+ characters) to protect your app.\n")
    while True:
        pin = input("Enter a PIN or passphrase (at least 4 characters): ").strip()
        if len(pin) >= 4:
            set_pin(pin)
            print("PIN saved!")
            return
        else:
            print("  Please enter at least 4 characters.\n")

def verify_pin_screen():
    """Verify PIN before using app"""
    attempts = 3
    while attempts > 0:
        pin_input = input(f"\nEnter your PIN or passphrase ({attempts} attempts left): ").strip()
        if verify_pin(pin_input):
            print("PIN correct!\n")
            return True
        else:
            attempts -= 1
            if attempts > 0:
                print(f"  Wrong PIN. Try again.\n")
    print("\nToo many failed attempts. Exiting.\n")
    return False

def show_menu():
    """Show main menu"""
    print("\n" + "-"*60)
    print("MENU")
    print("-"*60)
    print("1. Generate & Save a Password")
    print("2. Show Current Save Path")
    print("3. Change Save Path")
    print("4. Exit")
    print("-"*60)
    choice = input("Choose (1-4): ").strip()
    return choice

def main():
    print_header()

    # Check if PIN exists; if not, set it up
    if not has_pin():
        setup_pin()

    # Verify PIN
    if not verify_pin_screen():
        sys.exit(0)

    # Main loop
    while True:
        choice = show_menu()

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
            print(f"  (Copied to clipboard)")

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

if __name__ == "__main__":
    try:
        main()
    except KeyboardInterrupt:
        print("\n\nGoodbye!\n")
        sys.exit(0)
    except Exception as e:
        print(f"\nError: {e}\n")
        sys.exit(1)
