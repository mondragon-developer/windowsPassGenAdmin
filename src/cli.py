"""Console UI for both supported launchers."""
from getpass import GetPassWarning, getpass
import warnings
from pathlib import Path
import sys
from time import monotonic

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src import password_utils as store
from src.sessions import IDLE


def new_passphrase():
    pin = getpass("New master passphrase (15–256 characters): ")
    if pin != getpass("Repeat new passphrase: "):
        raise store.VaultError("Passphrases do not match.")
    return pin


def unlock():
    if not store.has_pin():
        secret = new_passphrase()
        store.set_pin(secret)
        return secret
    for attempt in range(3):
        secret = getpass("Master passphrase or previous PIN: ")
        if store.verify_pin(secret):
            if store.requires_upgrade(secret):
                print("Upgrade required. Back up your vault and settings securely first.")
                plan = store.change_plan(secret)
                for item in plan:
                    print("Source", item["path"], "Records", item["count"])
                if input("Re-encrypt the active vault including old records? (y/N) ").lower() != "y":
                    return None
                new = new_passphrase()
                store.change_pin(secret, new, expected=plan)
                return new
            return secret
        print("Incorrect passphrase.")
    return None


def run():
    print("SECUREPASS - Offline Password Manager")
    secret = unlock()
    if not secret:
        return

    def prompt(question):
        start = monotonic()
        answer = input(question).strip()
        if monotonic() - start >= IDLE:
            raise store.VaultError("Session timed out. Unlock again.")
        return answer

    while True:
        print("1. Generate and save\n2. Show save path\n3. Change save path\n4. Lock and exit")
        choice = prompt("Choose (1-4): ")
        if choice == "4":
            return
        if choice == "1":
            site = prompt("Site: ")
            username = prompt("Username: ")
            value = prompt("Length (default 20): ") or "20"
            if not site or not username or not value.isdecimal() or len(value) > 3:
                print("Check site, username and length.")
                continue
            password = store.generate_password(int(value))
            print("Generated:", password)
            if prompt("Save encrypted? (y/N) ").lower() == "y":
                with store.transaction():
                    if not store.verify_pin(secret) or store.requires_upgrade(secret):
                        raise store.VaultError("Profile changed. Unlock again.")
                    store.save_password(site, username, password, store.get_password_file_path(), secret)
                print("Password saved.")
        elif choice == "2":
            print(store.get_password_file_path())
        elif choice == "3":
            path = prompt("New absolute vault path inside your home: ")
            print("Save path:", store.set_password_file_path(path, pin=secret))


def main():
    try:
        with warnings.catch_warnings():
            warnings.simplefilter("error", GetPassWarning)
            run()
    except GetPassWarning:
        print("Use an interactive terminal with hidden passphrase input.")
        return 1
    except store.VaultError as exc:
        print(exc)
        return 1
    except OSError:
        print("Cannot access local storage.")
        return 1
    except (EOFError, KeyboardInterrupt):
        print("Locked.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
