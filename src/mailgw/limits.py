import threading
import time
from collections import deque

from .errors import GatewayError


class Window:
    """Al massimo `count` eventi ogni `seconds`, sommati su tutti i chiamanti."""

    def __init__(self, count: int, seconds: float, clock=time.monotonic):
        self._count, self._seconds, self._clock = count, seconds, clock
        self._events: deque = deque()
        self._lock = threading.Lock()

    def _prune(self, now: float) -> None:
        while self._events and now - self._events[0] >= self._seconds:
            self._events.popleft()

    def full(self, cost: int = 1) -> bool:
        if cost <= 0:
            return False
        with self._lock:
            self._prune(self._clock())
            return self._count <= 0 or len(self._events) + cost > self._count

    def record(self) -> None:
        with self._lock:
            now = self._clock()
            self._prune(now)
            if self._count > 0:
                if len(self._events) >= self._count:
                    self._events.popleft()
                self._events.append(now)

    def take(self, cost: int = 1) -> None:
        if cost <= 0:
            return
        with self._lock:
            now = self._clock()
            self._prune(now)
            if self._count <= 0 or len(self._events) + cost > self._count:
                raise GatewayError("RATE_LIMITED")
            self._events.extend([now] * cost)
