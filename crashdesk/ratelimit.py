"""Sliding-window limits kept in memory. Addresses are never stored: only salted hashes, and the salt is new at every
start. One server process is assumed (the Docker image runs one); with several, each counts on its own."""

import hashlib
import os
import threading
import time
from collections import OrderedDict

MAX_KEYS = 10000


class RateLimit:
    def __init__(self, limit: int, seconds: float):
        self.limit = limit
        self.seconds = seconds
        self.salt = os.urandom(16)
        self.lock = threading.Lock()
        self.visits: OrderedDict[bytes, list[float]] = OrderedDict()

    def _key(self, *parts: str) -> bytes:
        return hashlib.sha256(self.salt + "\0".join(parts).encode()).digest()

    def allows(self, *parts: str, now: float | None = None) -> bool:
        """Counts one visit if it is allowed."""
        now = time.monotonic() if now is None else now
        key = self._key(*parts)
        with self.lock:
            recent = [visit for visit in self.visits.pop(key, []) if now - visit < self.seconds]
            allowed = len(recent) < self.limit
            self.visits[key] = [*recent, now] if allowed else recent
            while len(self.visits) > MAX_KEYS:
                self.visits.popitem(last=False)
        return allowed

    def reset(self, *parts: str) -> None:
        with self.lock:
            self.visits.pop(self._key(*parts), None)
