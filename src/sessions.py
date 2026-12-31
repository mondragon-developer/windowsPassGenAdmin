"""Short-lived capabilities for a single local SecurePass process."""
from collections import deque
from dataclasses import dataclass
import secrets
from threading import RLock, Timer
from time import monotonic

IDLE = 30
LIFETIME = 15 * 60
MAX_SESSIONS = 8
WINDOW = 60
MAX_FAILURES = 5


@dataclass(repr=False)
class Session:
    held: dict  # vault path to vaults.Held, never a passphrase
    profile: tuple
    started: float
    last_activity: float
    revealed: bool = False
    edit_until: float = 0
    selected_file: str | None = None
    viewed: tuple | None = None

    def expired(self, now):
        return now - self.last_activity >= IDLE or now - self.started >= LIFETIME


class SessionStore:
    def __init__(self):
        self._lock = RLock()
        self._sessions = {}
        self._timer = None
        self._failures = deque()

    def issue(self, held, profile):
        with self._lock:
            now = monotonic()
            if len(self._sessions) >= MAX_SESSIONS:
                self._sessions.pop(next(iter(self._sessions)))
            token = secrets.token_urlsafe(32)
            self._sessions[token] = Session(held, profile, now, now)
            if self._timer is None:
                self._schedule(IDLE)
            return token

    def _schedule(self, delay):
        self._timer = Timer(delay, self._purge)
        self._timer.daemon = True
        self._timer.start()

    def _purge(self):
        # Release references even when the browser was killed or disconnected.
        with self._lock:
            now = monotonic()
            self._timer = None
            self._sessions = {k: s for k, s in self._sessions.items() if not s.expired(now)}
            if self._sessions:
                deadline = min(min(s.last_activity + IDLE, s.started + LIFETIME)
                               for s in self._sessions.values())
                self._schedule(deadline - now)

    def access(self, token, profile, *, touch=True):
        with self._lock:
            now = monotonic()
            session = self._sessions.get(token)
            if not session or session.expired(now) or session.profile != profile:
                self.revoke(token)
                return None
            if touch:
                session.last_activity = now
            return session

    def revoke(self, token):
        with self._lock:
            self._sessions.pop(token, None)

    def clear(self):
        with self._lock:
            self._sessions.clear()

    # Serialized by the profile transaction. All local clients share a budget.
    def throttled(self):
        now = monotonic()
        while self._failures and self._failures[0] <= now - WINDOW:
            self._failures.popleft()
        return len(self._failures) >= MAX_FAILURES

    def failed(self):
        self._failures.append(monotonic())
