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

    def take(self) -> None:
        with self._lock:
            now = self._clock()
            while self._events and now - self._events[0] >= self._seconds:
                self._events.popleft()
            if len(self._events) >= self._count:
                raise GatewayError("RATE_LIMITED")
            self._events.append(now)
