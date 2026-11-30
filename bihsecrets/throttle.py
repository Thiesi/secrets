"""
In-memory rate limits (sliding window). The app runs as one process, and a
restart forgetting the counts is harmless.
"""
import threading
import time
from collections import defaultdict, deque

_lock = threading.Lock()
_hits: dict[tuple, deque] = defaultdict(deque)


def allow(key: tuple, limit: int, window_s: int) -> bool:
    """Count one hit for key; False if the limit is already reached."""
    now = time.monotonic()
    with _lock:
        hits = _hits[key]
        while hits and hits[0] <= now - window_s:
            hits.popleft()
        if len(hits) >= limit:
            return False
        hits.append(now)
        return True


def remaining(key: tuple, limit: int, window_s: int) -> int:
    now = time.monotonic()
    with _lock:
        hits = _hits[key]
        while hits and hits[0] <= now - window_s:
            hits.popleft()
        return max(0, limit - len(hits))


def reset() -> None:
    with _lock:
        _hits.clear()
