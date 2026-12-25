"""ID opachi emessi dal servizio e legati ad account (e messaggio).

La mappa è in memoria: dopo un riavvio gli ID danno NOT_FOUND e si ripete la ricerca.
"""

import hashlib
import hmac
import secrets
import threading
from collections import OrderedDict

MAX_HANDLES = 20_000


class Handles:
    def __init__(self):
        self._key = secrets.token_bytes(32)
        self._items: OrderedDict[str, tuple] = OrderedDict()
        self._lock = threading.Lock()

    def issue(self, prefix: str, *value) -> str:
        digest = hmac.new(
            self._key, repr((prefix, value)).encode(), hashlib.sha256
        ).hexdigest()
        handle = f"{prefix}_{digest[:32]}"
        with self._lock:
            self._items[handle] = value
            self._items.move_to_end(handle)
            while len(self._items) > MAX_HANDLES:
                self._items.popitem(last=False)
        return handle

    def resolve(self, prefix: str, handle: str) -> tuple | None:
        if not handle.startswith(prefix + "_"):
            return None
        with self._lock:
            return self._items.get(handle)
