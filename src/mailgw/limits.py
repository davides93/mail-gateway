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

    def take(self, cost: int = 1) -> None:
        if cost <= 0:
            return
        with self._lock:
            now = self._clock()
            while self._events and now - self._events[0] >= self._seconds:
                self._events.popleft()
            if len(self._events) + cost > self._count:
                raise GatewayError("RATE_LIMITED")
            self._events.extend([now] * cost)
