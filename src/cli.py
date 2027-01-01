"""Console UI for both supported launchers."""
from getpass import GetPassWarning, getpass
import warnings
from pathlib import Path
import sys
from time import monotonic

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from src import password_utils as store, vaults
from src.sessions import IDLE


def new_passphrase():
    pin = getpass("New master passphrase (15–256 characters): ")
    if pin != getpass("Repeat new passphrase: "):
        raise store.VaultError("Passphrases do not match.")
    return pin


def open_active(secret):
    """The key of the active vault. An older copy is opened only after the person was told and says so.

    The yes is for the reason that was printed. If the file has another by then, that one is printed
    and the question is asked again.
    """
    yes = None
    while True:
        try:
            return store.unlock(secret, accept_older=yes)
        except vaults.NotNewest as older:
            print(older.why)
            answer = input('Type "use this copy" to open it anyway, or press Enter to leave it: ')
            if answer.strip().lower() != "use this copy":
                raise store.VaultError("Not opened.") from None
            yes = older.why


def upgrade(secret):
    print("Upgrade required. Back up your vault and settings securely first.")
    plan = store.change_plan(secret)
    for item in plan:
        print("Source", item["path"], "Records", item["count"])
    if input("Re-encrypt the listed vaults including old records? (y/N) ").lower() != "y":
        return None
    new = new_passphrase()
    store.change_pin(secret, new, expected=plan)
    return open_active(new)


def unlock():
    """The key of the active vault. The passphrase is not kept."""
    if not store.has_pin():
        secret = new_passphrase()
        store.set_pin(secret)
        return upgrade(secret) if store.requires_upgrade(secret) else open_active(secret)
    for attempt in range(3):
        secret = getpass("Master passphrase or previous PIN: ")
        if store.requires_upgrade(secret):
            if store.verify_pin(secret):
                return upgrade(secret)
        else:
            held = open_active(secret)
            if held is not None:
                return held
        print("Incorrect passphrase.")
    return None


def change_path(path):
    secret = getpass("Master passphrase: ")
    with store.transaction():
        print("Save path:", store.set_password_file_path(path, pin=secret))
        return open_active(secret)


def run():
    print("SECUREPASS - Offline Password Manager")
    held = unlock()
    if held is None:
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
                    store.save_password(site, username, password, store.get_password_file_path(), held)
                print("Password saved.")
        elif choice == "2":
            print(store.get_password_file_path())
        elif choice == "3":
            path = prompt("New absolute vault path inside your home: ")
            held = change_path(path)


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
