"""Exercise an installed-format synthetic profile via a local PyInstaller build."""
from contextlib import contextmanager
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import signal
import socket
import subprocess
import sys
import tempfile
import time
import unittest

from test_migration import NEW, OLD, RECORDS, check_profile, legacy_profile, profile_env, restore_to


def api(route, body=None, token="", expected=200):
    # No proxy, discovery, redirects or external services.
    connection = HTTPConnection("127.0.0.1", 5000, timeout=10)
    try:
        headers = {"X-SecurePass": "1", "X-Session": token, "Content-Type": "application/json"}
        connection.request("GET" if body is None else "POST", "/api/" + route,
                           None if body is None else json.dumps(body), headers)
        response = connection.getresponse()
        if response.status != expected:
            raise AssertionError(f"{route} returned {response.status} instead of {expected}")
        return json.loads(response.read())
    finally:
        connection.close()


@contextmanager
def launch(binary, home):
    with socket.socket() as check:
        if os.name == "nt":
            # A previous launch can leave closed sockets in TIME_WAIT.
            if check.connect_ex(("127.0.0.1", 5000)) == 0:
                raise RuntimeError("Close the existing listener on port 5000 before testing")
        else:
            check.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            check.bind(("127.0.0.1", 5000))
    env = profile_env(home)
    env["BROWSER"] = "python -c pass %s"
    process = subprocess.Popen([str(binary)], cwd=home, env=env, start_new_session=os.name != "nt")
    try:
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if process.poll() is not None:
                raise RuntimeError(f"SecurePass terminated during startup ({process.returncode})")
            try:
                if api("pin/status")["has_pin"] is not True:
                    raise AssertionError("The packaged app did not find the synthetic profile")
                break
            except ConnectionRefusedError:
                time.sleep(.2)
        else:
            raise TimeoutError("SecurePass did not start")
        yield
    finally:
        if process.poll() is None:
            # Only stop the PyInstaller process tree started by this test.
            if os.name == "nt":
                subprocess.run(["taskkill", "/PID", str(process.pid), "/T", "/F"], check=True)
            else:
                os.killpg(process.pid, signal.SIGTERM)
        process.wait(timeout=15)


def confirm_entries():
    api("pin/verify", {"pin": OLD}, expected=403)
    token = api("pin/verify", {"pin": NEW})["token"]
    api("pin/confirm", {"pin": NEW}, token)
    entries = api("passwords", token=token)["entries"]
    if [json.loads(item) for item in entries] != RECORDS:
        raise AssertionError("Restored credentials differ from the synthetic records")
    api("pin/lock", {}, token)
    api("passwords", token=token, expected=401)


class PackagedMigration(unittest.TestCase):
    def test_migrate_restart_and_restore(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp).resolve()
            home = root / "primary"
            path = legacy_profile(home)
            with launch(BINARY, home):
                result = api("pin/verify", {"pin": OLD}, expected=403)
                self.assertTrue(result["upgrade"])
                self.assertNotIn("token", result)
                self.assertTrue(api("pin/change", {"current": OLD, "pin": NEW, "upgrade": True})["ok"])
                check_profile(home, path)
                confirm_entries()
            with launch(BINARY, home):
                confirm_entries()
            restored = root / "restored"
            backup = restore_to(home, path, restored)
            # Make it impossible to pass by accidentally opening the original.
            home.rename(root / "offline")
            with launch(BINARY, restored):
                confirm_entries()
                check_profile(restored, backup)


if __name__ == "__main__":
    BINARY = Path(sys.argv.pop(1)).resolve(strict=True)
    unittest.main(verbosity=2)
