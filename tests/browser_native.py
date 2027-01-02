"""Packaged UI regressions with synthetic credentials on native runners."""
import json
from pathlib import Path
import shutil
import sys
import tempfile

from playwright.sync_api import expect, sync_playwright

from packaged_migration import api, launch, test_home
from test_migration import FINAL, NEW, OLD, RECORDS, legacy_profile

URL = "http://127.0.0.1:5000/"
CUSTOM = "  apple β\nsecond line ☀  "


def confirm(tab, phrase):
    tab.fill("#confirmPinInput", phrase)
    tab.click("#confirmPinSubmit")


def unlock(tab, phrase):
    tab.goto(URL)
    expect(tab.locator("#pinSubmit")).to_be_enabled()
    tab.fill("#pinInput", phrase)
    tab.click("#pinSubmit")
    expect(tab.locator("#pinModal")).to_be_hidden()


def reveal(tab, phrase):
    tab.click("#loadPasswords")
    confirm(tab, phrase)
    expect(tab.locator(".password-value").last).to_be_visible()


def change(tab, current, new, files, suspected=None):
    tab.fill("#currentPinInput", current)
    tab.fill("#newPinInput", new)
    tab.fill("#repeatPinInput", new)
    if suspected is None:  # an upgrade replaces every key anyway, so it does not ask
        assert tab.locator("#suspectedChoice").is_hidden()
    else:
        tab.check("#suspectedYes" if suspected else "#suspectedNo")
    tab.click("#changePinSubmit")
    rows = tab.locator("#vaultPlan li")
    expect(rows).to_have_count(len(files))
    assert rows.all_text_contents() == [f"{path} — {count} entries" for path, count in files]
    tab.click("#changePinSubmit")
    expect(tab.locator("#pinMessage")).to_contain_text("updated", timeout=15000)
    assert not rows.count()


def check_locked(tab):
    expect(tab.locator("#pinModal")).to_be_visible(timeout=5000)
    assert tab.locator(".password-value").count() == 0
    assert tab.locator("#editEntryModal").is_hidden()
    for field in ("#editPassword", "#site", "#editSite", "#generated", "#newPinInput", "#currentPinInput",
                  "#pathCurrent"):
        assert tab.input_value(field) == ""
    assert "second line" not in tab.content()


def check_foreground_validation(page):
    # Hold two real status replies. The one begun before the visibility
    # transition must not uncover entries while the new check is outstanding.
    pending = []

    def hold(route):
        pending.append((route, route.fetch()))

    def release():
        route, response = pending.pop(0)
        assert response.ok
        route.fulfill(response=response)

    def wait_request():
        for _ in range(100):
            if pending:
                return
            page.wait_for_timeout(50)
        raise AssertionError("Missing session revalidation")

    page.route("**/api/session", hold)
    wait_request()
    page.evaluate("document.dispatchEvent(new Event('visibilitychange'))")
    release()
    wait_request()
    assert page.locator("#app").is_hidden()
    release()
    page.unroute("**/api/session", hold)
    expect(page.locator(".password-value").last).to_be_visible()


def older_copy(browser, path, phrase):
    """The page says why an older copy is not opened, and opens it only when the person says so."""
    tab = browser.new_page()
    unlock(tab, phrase)
    older = Path(path).read_bytes()
    tab.fill("#site", "later.invalid")
    tab.fill("#username", "test")
    tab.click("#pasteCustom")
    tab.fill("#generated", "saved after the copy")
    tab.click("#save")
    expect(tab.locator("#generated")).to_have_value("")
    Path(path).write_bytes(older)
    # Nobody answers. The passphrase waits behind the question no longer than an upgrade may wait.
    tab.goto(URL)
    expect(tab.locator("#pinSubmit")).to_be_enabled()
    tab.fill("#pinInput", phrase)
    tab.click("#pinSubmit")
    expect(tab.locator("#olderModal")).to_be_visible()
    tab.wait_for_timeout(5000)
    expect(tab.locator("#olderModal")).to_be_visible()  # there is time to read it
    expect(tab.locator("#olderModal")).to_be_hidden(timeout=40000)
    expect(tab.locator("#pinMessage")).to_have_text("Locked. Enter your master passphrase.")
    expect(tab.locator("#pinError")).to_have_text("Not opened.")
    assert tab.input_value("#pinInput") == ""
    assert Path(path).read_bytes() == older
    for button, shown in (("#olderRefuse", "Not opened."), ("#olderAccept", None)):
        tab.goto(URL)
        expect(tab.locator("#pinSubmit")).to_be_enabled()
        tab.fill("#pinInput", phrase)
        tab.click("#pinSubmit")
        expect(tab.locator("#olderModal")).to_be_visible()
        expect(tab.locator("#olderText")).to_contain_text("The last one this computer opened was save")
        assert tab.locator("main").get_attribute("inert") is not None  # nothing is unlocked while the question stands
        tab.click(button)
        expect(tab.locator("#olderModal")).to_be_hidden()
        if shown:
            expect(tab.locator("#pinModal")).to_be_visible()
            expect(tab.locator("#pinError")).to_have_text(shown)
            expect(tab.locator("#pinInput")).to_be_focused()
            assert tab.input_value("#pinInput") == ""
    expect(tab.locator("#pinModal")).to_be_hidden()
    reveal(tab, phrase)
    assert "later.invalid" not in tab.content()
    assert Path(path).read_bytes() == older
    tab.close()


def exercise(browser, home, first):
    errors = []
    ctx = browser.new_context(permissions=[], viewport={"width": 1420, "height": 960})
    ctx.on("weberror", lambda error: errors.append(error.error.name))
    a = ctx.new_page()
    unlock(a, OLD)
    change(a, OLD, NEW, [(first, len(RECORDS))])
    unlock(a, NEW)
    a.click("#changePath")
    confirm(a, NEW)
    second = home / "secondary.vault"
    a.fill("#newPath", str(second))
    a.fill("#pathCurrent", NEW)
    a.click("#changePathSubmit")
    expect(a.locator("#changePathModal")).to_be_hidden()
    a.fill("#site", "sample.invalid")
    a.fill("#username", "test")
    a.click("#pasteCustom")
    a.fill("#generated", CUSTOM)
    a.click("#save")
    expect(a.locator("#generated")).to_have_value("")
    a.click("#loadPasswords")
    expect(a.locator(".password-value").last).to_be_visible()
    assert a.locator(".password-value").last.text_content() == CUSTOM
    check_foreground_validation(a)
    a.click(".edit-btn")
    assert a.locator("#editPassword").is_hidden()
    a.fill("#editSite", "changed.invalid")
    a.click("#editSubmit")
    confirm(a, NEW)
    expect(a.locator(".password-site")).to_have_text("changed.invalid")

    # The same browser and a completely independent storage partition.
    b = ctx.new_page()
    c = browser.new_page()
    for tab in (b, c):
        unlock(tab, NEW)
        reveal(tab, NEW)
        assert tab.locator(".password-value").last.text_content() == CUSTOM
        tab.click(".edit-btn")
        tab.check("#replacePassword")
        tab.fill("#editPassword", "unsaved synthetic data")
    a.bring_to_front()
    a.click("#changePinBtn")
    change(a, NEW, FINAL, [(second, 1), (first, len(RECORDS))], suspected=True)
    for tab in (b, c):
        tab.bring_to_front()
        check_locked(tab)
    ctx.close()
    c.close()
    assert not errors, errors


def main():
    binary = Path(sys.argv[1]).resolve(strict=True)
    with tempfile.TemporaryDirectory() as temp, sync_playwright() as pw:
        home = test_home(Path(temp).resolve() / "test")
        first = legacy_profile(home)
        browser = pw.chromium.launch(executable_path=shutil.which("chromium"))
        print("Test browser", browser.version, flush=True)
        with launch(binary, home):
            exercise(browser, home, first)
        with launch(binary, home):
            api("pin/verify", {"pin": NEW}, expected=403)
            token = api("pin/verify", {"pin": FINAL})["token"]
            api("pin/confirm", {"pin": FINAL}, token)
            data = api("passwords", token=token)
            assert [json.loads(row) for row in data["entries"]] == [
                dict(site="changed.invalid", username="test", password=CUSTOM)]
            api("path", {"path": str(first), "current": FINAL}, token)
            restored = api("passwords", token=token)
            assert [json.loads(row) for row in restored["entries"]] == RECORDS
            older_copy(browser, first, FINAL)
        browser.close()
    print("PASS: packaged UI migration, exact edit, two vaults, tab revocation, restart and an older copy")


if __name__ == "__main__":
    main()
