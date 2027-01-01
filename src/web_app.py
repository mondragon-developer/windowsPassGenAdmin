"""Loopback-only desktop API. Never mount this behind a remote proxy."""
from functools import wraps
import hashlib
import hmac
from pathlib import Path
import secrets
import sys
from time import monotonic

if __package__ in (None, ""):
    sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from flask import Flask, abort, g, jsonify, request, send_from_directory
from werkzeug.exceptions import HTTPException

from src import password_utils as store, vault, vaults
from src.sessions import SessionStore

WEB_FOLDER = Path(__file__).resolve().parents[1] / "web"
app = Flask(__name__, static_folder=str(WEB_FOLDER), static_url_path="")
app.config.update(MAX_CONTENT_LENGTH=64 * 1024, LOCAL_HOST="127.0.0.1:5000")
sessions = SessionStore()
setup_token = secrets.token_urlsafe(32)


@app.before_request
def local_only():
    host = app.config["LOCAL_HOST"]
    if (request.remote_addr != "127.0.0.1" or request.host != host
            or request.headers.get("Origin", f"http://{host}") != f"http://{host}"
            or request.headers.get("Sec-Fetch-Site") not in (None, "same-origin", "none")):
        abort(403)
    if request.path.startswith("/api/"):
        # Cross-origin forms cannot send this header. No CORS or preflight grants.
        if request.headers.get("X-SecurePass") != "1":
            abort(403)
        if request.method == "POST":
            if not request.is_json or not isinstance(request.get_json(), dict):
                abort(400)
            g.body = request.get_json()
        g.token = request.headers.get("X-Session", "")


@app.after_request
def secure_headers(response):
    response.headers.update({
        "Cache-Control": "no-store",
        "Pragma": "no-cache",
        "Content-Security-Policy": "default-src 'none'; script-src 'self'; connect-src 'self'; "
                                   "style-src 'self' 'unsafe-inline'; img-src 'self'; "
                                   "frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "no-referrer",
        "Cross-Origin-Resource-Policy": "same-origin",
        "Cross-Origin-Opener-Policy": "same-origin",
    })
    return response


def error(message, status=400):
    return jsonify(ok=False, error=message), status


def older(exc):
    """The answer to a passphrase that opens an older copy: why, for the page to ask whether to use it.

    The yes is that reason sent back in `accept_older`. It takes the file only while the reason still holds.
    """
    return jsonify(ok=False, error=str(exc), older=exc.why), 409


@app.errorhandler(HTTPException)
def http_error(exc):
    return error(exc.name, exc.code)


@app.errorhandler(store.VaultError)
def vault_error(exc):
    return error(str(exc))


@app.errorhandler(vaults.Locked)
def locked(exc):
    sessions.revoke(g.token)
    return error("Session locked. Unlock again.", 401)


@app.errorhandler(OSError)
def io_error(exc):
    return error("Local storage unavailable. Check file permissions and backups.", 503)


def protected(*, reveal=False):
    def decorate(view):
        @wraps(view)
        def guarded():
            with store.transaction():
                g.session = sessions.access(g.token, store.profile_id())
                if g.session is None:
                    return error("Session locked. Unlock again.", 401)
                if reveal and not g.session.revealed:
                    return error("Confirm your passphrase first.", 403)
                return view()
        return guarded
    return decorate


@app.get("/")
def index():
    return send_from_directory(WEB_FOLDER, "index.html")


@app.get("/api/version")
def api_version():
    from app import APP_VERSION
    return jsonify(version=APP_VERSION)


@app.get("/api/pin/status")
def status():
    return jsonify(has_pin=store.has_pin())


def start_session(key):
    sessions.revoke(g.token)
    held = {store.get_password_file_path(): key}
    return jsonify(ok=True, token=sessions.issue(held, store.profile_id()))


def throttled():
    if sessions.throttled():
        return error("Too many attempts. Wait one minute.", 429)


def refused():
    sessions.failed()
    return error("Incorrect passphrase.", 403)


def authenticate(pin):
    failure = throttled()
    if failure:
        return failure
    if not store.verify_pin(pin):
        return refused()


@app.post("/api/pin/set")
def setup():
    with store.transaction():
        if store.has_pin():
            return error("Passphrase already set.", 409)
        # Only the window launched locally gets the first-run fragment.
        supplied = request.headers.get("X-Setup", "")
        if not hmac.compare_digest(supplied.encode(), setup_token.encode()):
            return error("Use the window opened by SecurePass to set up your vault.", 403)
        pin = g.body.get("pin")
        store.set_pin(pin)
        try:
            key = store.unlock(pin)
        except vaults.NotNewest as exc:
            return older(exc)
        if key is None:  # an older vault was found without its settings
            return jsonify(ok=False, upgrade=True), 403
        return start_session(key)


@app.post("/api/pin/verify")
def verify():
    with store.transaction():
        failure = throttled()
        if failure:
            return failure
        pin = g.body.get("pin")
        if store.requires_upgrade(pin):
            return authenticate(pin) or (jsonify(ok=False, upgrade=True), 403)
        # Unlocking is the check, so the passphrase is derived only once.
        try:
            key = store.unlock(pin, accept_older=g.body.get("accept_older"))
        except vaults.NotNewest as exc:
            return older(exc)
        return refused() if key is None else start_session(key)


@app.post("/api/pin/confirm")
@protected()
def confirm():
    failure = authenticate(g.body.get("pin"))
    if failure:
        return failure
    g.session.revealed = True
    if g.body.get("edit") is True:
        g.session.edit_until = monotonic() + 10
    return jsonify(ok=True)


@app.post("/api/pin/plan")
@app.post("/api/pin/change")
def change():
    with store.transaction():
        current = g.body.get("current")
        failure = authenticate(current)
        if failure:
            return failure
        # An older profile, or a passphrase below today's rule, can only be upgraded.
        upgrade = store.requires_upgrade(current)
        if upgrade:
            if g.body.get("upgrade") is not True:
                return error("Confirm migration before continuing.", 403)
        elif not sessions.access(g.token, store.profile_id()):
            return error("Session locked.", 401)
        if request.path == "/api/pin/plan":
            return jsonify(ok=True, vaults=store.change_plan(current))
        if not isinstance(g.body.get("vaults"), list):
            return error("Review the vaults and entry counts before confirming.")
        suspected = g.body.get("suspected")
        if not upgrade and not isinstance(suspected, bool):
            return error("Answer whether someone else may know your current passphrase.")
        if suspected is True and store.same_passphrase(g.body.get("pin"), current):
            return error("Choose a new passphrase. The current one may be known.")
        try:
            store.change_pin(current, g.body.get("pin"), expected=g.body["vaults"], rotate=suspected is True)
        except OSError:
            sessions.clear()
            raise
        sessions.clear()
        return jsonify(ok=True)


@app.post("/api/pin/hide")
@protected()
def hide():
    g.session.revealed = False
    g.session.edit_until = 0
    g.session.selected_file = None
    g.session.viewed = None
    active = store.get_password_file_path()
    g.session.held = {path: key for path, key in g.session.held.items() if path == active}
    return jsonify(ok=True)


@app.post("/api/pin/lock")
def lock():
    sessions.revoke(g.token)
    return jsonify(ok=True)


@app.get("/api/session")
def session_status():
    # A background check must never extend the idle deadline.
    with store.transaction():
        if not sessions.access(g.token, store.profile_id(), touch=False):
            return error("Session locked.", 401)
        return jsonify(ok=True)


@app.post("/api/activity")
@protected()
def activity():
    return jsonify(ok=True)


@app.post("/api/generate")
@protected()
def generate():
    options = {k: g.body[k] for k in ("length", "uppercase", "lowercase", "numbers", "symbols")
               if k in g.body}
    return jsonify(password=store.generate_password(**options))


def entry_fields(*, editing=False):
    keep = editing and g.body.get("keep_password") is True
    if keep and "password" in g.body:
        raise store.VaultError("Choose whether to keep or replace the password.")
    keys = ("site", "username") if keep else ("site", "username", "password")
    fields = [g.body.get(k) for k in keys]
    if not all(isinstance(v, str) and v and len(v) <= 4096 for v in fields):
        raise store.VaultError("Enter a site, username and password (up to 4096 characters each).")
    return fields[0].strip(), fields[1].strip(), None if keep else fields[2]


def held(path):
    """The key this session holds for a vault file."""
    key = g.session.held.get(path)
    if key is None:
        raise vaults.Locked("Session locked. Unlock again.")
    return key


@app.post("/api/save")
@protected()
def save():
    path = store.get_password_file_path()
    store.save_password(*entry_fields(), path, held(path))
    return jsonify(ok=True)


def revision(path):
    return path, hashlib.sha256(vault.contents(path) or b"").digest()


def listing(path):
    entries = store.read_passwords(path, held(path))
    g.session.viewed = revision(path)
    return jsonify(ok=True, entries=entries, count=len(entries), path=path)


@app.get("/api/passwords")
@protected(reveal=True)
def passwords():
    return listing(store.get_password_file_path())


def selected_file():
    path = g.body.get("path")
    if not path or path != g.session.selected_file or not Path(path).is_file():
        abort(403)
    return path


@app.post("/api/passwords/update")
@protected(reveal=True)
def update():
    if monotonic() >= g.session.edit_until:
        return error("Confirm this edit again.", 403)
    g.session.edit_until = 0
    path = selected_file() if "path" in g.body else store.get_password_file_path()
    if g.session.viewed != revision(path):
        return error("Vault changed. Reload the list and review the entry again.", 409)
    store.update_password(path, g.body.get("index"), *entry_fields(editing=True), held(path))
    g.session.viewed = None
    return jsonify(ok=True)


@app.route("/api/path", methods=["GET", "POST"])
@protected(reveal=True)
def path():
    if request.method == "POST":
        current = g.body.get("current")
        failure = authenticate(current)
        if failure:
            return failure
        previous = g.body.get("previous")
        try:
            store.set_password_file_path(g.body.get("path"), create_dirs=g.body.get("create_dirs") is True,
                                         pin=current, previous=previous)
        except vaults.NotNewest:
            raise  # the phrases were right: being told of an older copy is not a failed attempt
        except store.VaultError:
            if previous is not None:
                sessions.failed()
            raise
        g.session.held = {store.get_password_file_path(): store.unlock(current)}
        g.session.selected_file = None
        g.session.viewed = None
        g.session.profile = store.profile_id()
    return jsonify(ok=True, path=store.get_password_file_path())


@app.post("/api/path/validate")
@protected(reveal=True)
def validate():
    return jsonify(store.validate_path(g.body.get("path")))


@app.post("/api/path/browse")
@app.post("/api/file/browse")
def browse():
    # Don't hold a vault transaction or retain a session while a dialog is open.
    with store.transaction():
        session = sessions.access(g.token, store.profile_id())
        if not session or not session.revealed:
            return error("Unlock and confirm your passphrase.", 401)
        del session

    folder = request.path == "/api/path/browse"
    try:
        import tkinter as tk
        from tkinter import filedialog
    except ImportError:
        return error("File picker unavailable.")
    try:
        root = tk.Tk()
        try:
            root.withdraw()
            root.attributes("-topmost", True)
            choice = (filedialog.askdirectory(title="Select vault folder") if folder
                      else filedialog.askopenfilename(title="Open vault",
                                                       filetypes=[("Vault", "*.vault *.txt *.enc")]))
        finally:
            root.destroy()
    except (tk.TclError, RuntimeError):
        return error("File picker unavailable.")
    with store.transaction():
        session = sessions.access(g.token, store.profile_id())
        if not session or not session.revealed:
            return error("Session locked.", 401)
        if not choice:
            return error("No folder selected" if folder else "No file selected")
        result = store.validate_path(choice)
        if not result["valid"]:
            return error(result["error"])
        if not folder:
            session.selected_file = result["path"]
        return jsonify(ok=True, path=result["path"], folder=choice if folder else None)


@app.post("/api/file/read")
@protected(reveal=True)
def read_file():
    path = selected_file()
    if "pin" not in g.body and path in g.session.held:  # the page reads the file again after an edit
        return listing(path)
    failure = throttled()
    if failure:
        return failure
    try:
        key = store.open_file(path, g.body.get("pin"), accept_older=g.body.get("accept_older"))
    except vaults.NotNewest as exc:
        return older(exc)
    if key is None:
        return refused()
    g.session.held[path] = key
    return listing(path)


def local_server():
    from waitress import create_server
    # Bind before launching a browser so an occupied port fails closed.
    # Keep decrypted JSON below the server's disk-spooling threshold.
    return create_server(app, host="127.0.0.1", port=5000, max_request_body_size=65536,
                         outbuf_overflow=4 * vault.MAX_BYTES,
                         clear_untrusted_proxy_headers=True)


def launch_url():
    url = "http://" + app.config["LOCAL_HOST"] + "/"
    return url if store.has_pin() else url + "#setup=" + setup_token


if __name__ == "__main__":
    import webbrowser
    server = local_server()
    webbrowser.open(launch_url())
    server.run()
