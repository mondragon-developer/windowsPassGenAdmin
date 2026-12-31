"""Optional Linux smoke test, run with Playwright and a local Chromium."""
import os
from pathlib import Path
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import time

from playwright.sync_api import sync_playwright, expect

ROOT = Path(__file__).resolve().parents[1]
MASTER = "fictional peacock alpine harbor"
NEXT = "replacement pelican thunder ocean"
ORIGIN = "http://127.0.0.1:5000"


def exercise(browser, url, home):
    errors = []
    tab = browser.new_context(viewport={"width": 1440, "height": 1000}).new_page()
    tab.on("pageerror", lambda err: errors.append(err.name))
    tab.set_default_timeout(5000)
    tab.goto(url)
    expect(tab.locator("#pinSubmit")).to_be_enabled()
    assert not tab.url.split("/")[-1]
    # Setup that finds an older vault is answered with `upgrade`, which is supplied here. The page
    # leaves first-run mode, or the unlock after the upgrade would be sent to setup again.
    found = tab.context.new_page()
    found.goto(ORIGIN)
    expect(found.locator("#pinSubmit")).to_have_text("Create vault")
    found.route("**/api/pin/set", lambda route: route.fulfill(status=403, json={"ok": False, "upgrade": True}))
    found.fill("#pinInput", MASTER)
    found.fill("#setupRepeat", MASTER)
    found.click("#pinSubmit")
    expect(found.locator("#changePinModal")).to_be_visible()
    expect(found.locator("#suspectedChoice")).to_be_hidden()
    found.click("#closePinModal")
    expect(found.locator("#pinSubmit")).to_have_text("Unlock")
    expect(found.locator("#setupRepeat")).to_be_hidden()
    assert (found.input_value("#pinInput"), found.input_value("#setupRepeat")) == ("", "")
    found.close()
    tab.fill("#pinInput", MASTER)
    tab.fill("#setupRepeat", MASTER)
    tab.click("#pinSubmit")
    expect(tab.locator("#pinModal")).to_be_hidden()
    second = tab.context.new_page()
    second.goto(ORIGIN)
    expect(second.locator("#pinModal")).to_be_visible()
    assert second.evaluate("""async () => (await fetch('/api/passwords',
        {headers: {'X-SecurePass': '1'}})).status""") == 401
    second.close()
    tab.fill("#site", "example.invalid")
    tab.fill("#username", "example")
    tab.click("#generate")
    expect(tab.locator("#generated")).not_to_have_value("")
    password = tab.input_value("#generated")
    tab.click("#save")
    expect(tab.locator("#generated")).to_have_value("")
    tab.click("#loadPasswords")
    tab.fill("#confirmPinInput", MASTER)
    tab.click("#confirmPinSubmit")
    expect(tab.locator(".edit-btn")).to_be_visible()
    assert tab.locator(".password-value").last.text_content() == password
    tab.click(".edit-btn")
    tab.check("#replacePassword")
    tab.fill("#editPassword", ' <sample "secret"> ')
    tab.click("#editSubmit")
    tab.fill("#confirmPinInput", MASTER)
    tab.click("#confirmPinSubmit")
    expect(tab.locator(".password-value").last).to_have_text('<sample "secret">')
    tab.click("#changePinBtn")
    tab.fill("#currentPinInput", MASTER)
    tab.fill("#newPinInput", NEXT)
    tab.fill("#repeatPinInput", NEXT)
    tab.click("#changePinSubmit")
    expect(tab.locator("#changePinError")).to_contain_text("Answer")
    expect(tab.locator("#vaultPlan li")).to_have_count(0)
    # The answer travels with the change as it was given. "No" is stopped here, before the server sees it.
    answers = []

    def stopped(route):
        answers.append(route.request.post_data_json["suspected"])
        route.fulfill(status=400, json={"ok": False, "error": "Stopped by the test."})

    tab.route("**/api/pin/change", stopped)
    tab.check("#suspectedNo")
    tab.click("#changePinSubmit")
    expect(tab.locator("#vaultPlan li")).to_have_count(1)
    tab.click("#changePinSubmit")
    expect(tab.locator("#changePinError")).to_contain_text("Stopped by the test.")
    assert answers == [False]
    tab.unroute("**/api/pin/change")
    # Closing the dialog forgets the answer together with the passphrases.
    tab.click("#closePinModal")
    tab.click("#changePinBtn")
    expect(tab.locator("#suspectedNo")).not_to_be_checked()
    expect(tab.locator("#suspectedYes")).not_to_be_checked()
    assert tab.input_value("#currentPinInput") == ""
    # Answering yes and keeping the passphrase would protect nothing, so the page stops before the review.
    tab.fill("#currentPinInput", MASTER)
    tab.fill("#newPinInput", MASTER)
    tab.fill("#repeatPinInput", MASTER)
    tab.check("#suspectedYes")
    tab.click("#changePinSubmit")
    expect(tab.locator("#changePinError")).to_contain_text("Choose a new passphrase")
    expect(tab.locator("#vaultPlan li")).to_have_count(0)
    tab.fill("#newPinInput", NEXT)
    tab.fill("#repeatPinInput", NEXT)
    tab.click("#changePinSubmit")
    expect(tab.locator("#vaultPlan li")).to_have_count(1)
    with tab.expect_request("**/api/pin/change") as change:
        tab.click("#changePinSubmit")
    assert change.value.post_data_json["suspected"] is True
    expect(tab.locator("#pinModal")).to_be_visible()
    assert "sample" not in tab.content()
    assert tab.input_value("#editPassword") == ""
    tab.fill("#pinInput", NEXT)
    tab.click("#pinSubmit")
    expect(tab.locator("#pinModal")).to_be_hidden()
    tab.click("#loadPasswords")
    tab.fill("#confirmPinInput", NEXT)
    tab.click("#confirmPinSubmit")
    expect(tab.locator(".edit-btn")).to_be_visible()
    assert tab.locator(".password-value").last.text_content() == ' <sample "secret"> '
    # An edit belongs to the list it was opened from. The native chooser leaves the page usable, so an
    # edit can be started while it is open. When the chosen file then opens, that edit is closed, or it
    # would be saved into the other file. The chooser's answer and the server's are supplied here.
    chosen = []
    tab.route("**/api/file/browse", lambda route: chosen.append(route))
    tab.route("**/api/file/read", lambda route: route.fulfill(json={
        "ok": True, "path": str(home / "other.vault"), "count": 1,
        "entries": ['{"site": "other.invalid", "username": "example", "password": "shown"}']}))
    tab.click("#openFileBtn")
    tab.click(".edit-btn")
    expect(tab.locator("#editEntryModal")).to_be_visible()
    while not chosen:
        tab.wait_for_timeout(50)
    chosen.pop().fulfill(json={"ok": True, "path": str(home / "other.vault")})
    tab.fill("#confirmPinInput", "phrase of the other file")
    tab.click("#confirmPinSubmit")
    expect(tab.locator(".password-site").last).to_have_text("other.invalid")
    expect(tab.locator("#editEntryModal")).to_be_hidden()
    tab.unroute("**/api/file/browse")
    tab.unroute("**/api/file/read")
    # Another vault takes the passphrase again: the server keeps the key of the open one, nothing else.
    second = home / "second.vault"
    tab.click("#changePath")
    tab.fill("#newPath", str(second))
    tab.click("#changePathSubmit")
    expect(tab.locator("#changePathError")).to_contain_text("passphrase")
    assert not second.exists()
    tab.fill("#pathCurrent", NEXT)
    tab.click("#changePathSubmit")
    expect(tab.locator("#changePathModal")).to_be_hidden()
    assert second.read_bytes().startswith(b"[VAULT4]")
    assert tab.input_value("#pathCurrent") == ""
    # Open File. The chooser is a native window, so its answer and the server's are supplied here:
    # what is checked is that the page asks for the passphrase of that file and sends it with the path.
    sent = {}

    def read(route):
        sent.update(route.request.post_data_json)
        route.fulfill(json={"ok": True, "path": str(second), "count": 1, "entries": [
            '{"site": "opened.invalid", "username": "example", "password": "shown"}']})

    tab.route("**/api/file/browse", lambda route: route.fulfill(json={"ok": True, "path": str(second)}))
    tab.route("**/api/file/read", read)
    tab.click("#openFileBtn")
    expect(tab.locator("#confirmPinModal")).to_be_visible()
    tab.click("#confirmPinSubmit")
    expect(tab.locator("#confirmPinError")).to_contain_text("Enter the passphrase")
    assert not sent
    tab.fill("#confirmPinInput", "phrase of the other file")
    tab.click("#confirmPinSubmit")
    expect(tab.locator(".password-site").last).to_have_text("opened.invalid")
    assert sent == {"path": str(second), "pin": "phrase of the other file"}
    assert tab.input_value("#confirmPinInput") == ""
    # Saving an edit of the viewed file reads its list again. The session holds that file's key,
    # so the page sends the path alone and does not ask for the passphrase a second time.
    tab.route("**/api/passwords/update", lambda route: route.fulfill(json={"ok": True}))
    tab.click(".edit-btn")
    tab.fill("#editSite", "edited.invalid")
    tab.click("#editSubmit")
    tab.fill("#confirmPinInput", NEXT)
    with tab.expect_request("**/api/file/read") as again:
        tab.click("#confirmPinSubmit")
    assert again.value.post_data_json == {"path": str(second)}
    expect(tab.locator("#editEntryModal")).to_be_hidden()
    expect(tab.locator("#confirmPinModal")).to_be_hidden()
    # Choosing the file that is already in view, and giving no passphrase, changes nothing.
    expect(tab.locator(".password-site").last).to_have_text("opened.invalid")
    sent.clear()
    tab.click("#openFileBtn")
    tab.click("#confirmPinCancel")
    expect(tab.locator("#confirmPinModal")).to_be_hidden()
    expect(tab.locator(".edit-btn")).to_be_visible()
    expect(tab.locator("#openedFilePath")).to_be_visible()
    # Choosing another file moves the server to it at once. The file in view can no longer be edited,
    # so it leaves the screen whether or not the other one opens. Here its passphrase is never given.
    # An edit of the file in view, started while the chooser was open, leaves with it.
    tab.unroute("**/api/file/browse")
    tab.route("**/api/file/browse", lambda route: chosen.append(route))
    tab.click("#openFileBtn")
    tab.click(".edit-btn")
    expect(tab.locator("#editEntryModal")).to_be_visible()
    while not chosen:
        tab.wait_for_timeout(50)
    chosen.pop().fulfill(json={"ok": True, "path": str(home / "other.vault")})
    expect(tab.locator("#confirmPinModal")).to_be_visible()
    expect(tab.locator("#editEntryModal")).to_be_hidden()
    tab.click("#confirmPinCancel")
    expect(tab.locator("#confirmPinModal")).to_be_hidden()
    expect(tab.locator(".edit-btn")).to_have_count(0)
    expect(tab.locator("#openedFilePath")).to_be_hidden()
    assert not sent
    for route in ("file/browse", "file/read", "passwords/update"):
        tab.unroute("**/api/" + route)
    if os.environ.get("CHECK_IDLE"):
        # Give the server no lock notification. Verify both clocks independently.
        tab.route("**/api/pin/lock", lambda route: route.abort())
        tab.evaluate("window.testTicket = sessionToken")
        tab.wait_for_timeout(31500)
        assert tab.evaluate("""async () => (await fetch('/api/passwords',
            {headers: {'X-SecurePass': '1', 'X-Session': window.testTicket}})).status""") == 401
    else:
        tab.click("#lockBtn")
    expect(tab.locator("#pinModal")).to_be_visible()
    assert "sample" not in tab.content()
    assert not errors, errors


def main():
    with socket.socket() as check:
        check.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        check.bind(("127.0.0.1", 5000))
    with tempfile.TemporaryDirectory() as temp, sync_playwright() as pw:
        # A private browser stub captures the one-use local setup URL in the test sandbox.
        directory = Path(temp)
        stub = directory / "browser"
        stub.write_text('#!/bin/sh\nprintf "%s" "$1" > "$HOME/url"\n')
        stub.chmod(0o700)
        env = dict(os.environ, HOME=temp, LOCALAPPDATA=temp, BROWSER=str(stub))
        if len(sys.argv) > 1:
            cmd = [str(Path(sys.argv[1]).resolve())]
        else:
            for name in ("src", "web"):
                shutil.copytree(ROOT / name, directory / name)
            shutil.copy(ROOT / "app.py", directory)
            cmd = [os.getenv("SECUREPASS_PYTHON", sys.executable), "app.py"]
        process = subprocess.Popen(cmd, cwd=temp, env=env, start_new_session=True,
                                   stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
        try:
            if len(sys.argv) == 1:
                process.stdin.write(b"2\n")
                process.stdin.flush()
            for _ in range(100):
                if (directory / "url").exists() and (directory / "url").stat().st_size:
                    break
                if process.poll() is not None:
                    raise RuntimeError("Server exited before setup")
                time.sleep(.1)
            url = (directory / "url").read_text()
            assert url.startswith(ORIGIN + "/#setup=")
            browser = pw.chromium.launch(executable_path=shutil.which("chromium"))
            exercise(browser, url, directory.resolve())
            browser.close()
            print("Browser smoke passed.")
        finally:
            if process.poll() is None:
                os.killpg(process.pid, signal.SIGTERM)
            process.wait(timeout=10)


if __name__ == "__main__":
    main()
