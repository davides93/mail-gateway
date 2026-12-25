"""Cache LRU in memoria con budget in byte, TTL monotono e single-flight per i messaggi."""

import threading
import time
from collections import OrderedDict
from collections.abc import Callable, Iterable
from dataclasses import dataclass

from .errors import GatewayError
from .mime import ParsedMessage

DEFAULT_CACHE_MAX_BYTES = 32 * 1024 * 1024
DEFAULT_CACHE_TTL_SECONDS = 180.0


@dataclass(frozen=True, slots=True)
class MessageMeta:
    """Metadati leggeri di `Fetched` (senza i byte grezzi RFC 5322)."""

    received_at: str | None = None
    thread_id: str | None = None


@dataclass(slots=True)
class _Entry:
    value: tuple[MessageMeta, ParsedMessage]
    size_bytes: int
    expires_at: float


@dataclass(slots=True)
class _InFlight:
    done: threading.Event
    waiters: int = 0
    value: tuple[MessageMeta, ParsedMessage] | None = None
    error: BaseException | None = None


def _utf8_len(text: str | None) -> int:
    return len(text.encode("utf-8")) if text else 0


def _estimate_calendar_event(event) -> int:
    total = (
        _utf8_len(event.method)
        + _utf8_len(event.status)
        + _utf8_len(event.uid)
        + _utf8_len(event.recurrence_id)
        + _utf8_len(event.summary)
        + _utf8_len(event.start)
        + _utf8_len(event.end)
        + _utf8_len(event.timezone)
        + _utf8_len(event.duration)
        + _utf8_len(event.recurrence)
        + _utf8_len(event.location)
        + _utf8_len(event.organizer)
        + _utf8_len(event.description)
    )
    for attendee in event.attendees:
        for v in attendee.values():
            total += _utf8_len(v)
    for url in event.meeting_urls:
        total += _utf8_len(url)
    return total


def _estimate_attached_message(attached) -> int:
    total = (
        _utf8_len(attached.headers_warning)
        + _utf8_len(attached.subject)
        + _utf8_len(attached.sender)
        + _utf8_len(attached.date)
        + _utf8_len(attached.body)
    )
    for addr in attached.to:
        total += _utf8_len(addr)
    for addr in attached.cc:
        total += _utf8_len(addr)
    for meta in attached.attachments:
        total += _utf8_len(str(meta.get("filename", ""))) + _utf8_len(
            str(meta.get("mime_type", ""))
        )
    for event in attached.calendar_events:
        total += _estimate_calendar_event(event)
    for nested in attached.attached_messages:
        total += _estimate_attached_message(nested)
    return total


def estimate_size(meta: MessageMeta, msg: ParsedMessage) -> int:
    """Stima deterministica in byte di `MessageMeta` + `ParsedMessage`."""
    total = (
        _utf8_len(meta.received_at)
        + _utf8_len(meta.thread_id)
        + _utf8_len(msg.subject)
        + _utf8_len(msg.sender)
        + _utf8_len(msg.date)
        + _utf8_len(msg.message_id)
        + _utf8_len(msg.body)
        + _utf8_len(msg.body_source)
        + _utf8_len(msg.envelope_from)
    )
    for addr in msg.to:
        total += _utf8_len(addr)
    for addr in msg.cc:
        total += _utf8_len(addr)
    for header in msg.auth_headers:
        total += _utf8_len(header)
    for key, value in msg.triage_headers.items():
        total += _utf8_len(key) + _utf8_len(value)
    for attachment in msg.attachments:
        total += (
            _utf8_len(attachment.name)
            + _utf8_len(attachment.content_type)
            + _utf8_len(attachment.charset)
            + len(attachment.data)
        )
    for event in msg.calendar_events:
        total += _estimate_calendar_event(event)
    for attached in msg.attached_messages:
        total += _estimate_attached_message(attached)
    return total


class MessageCache:
    """Cache LRU thread-safe con tetto in byte, TTL monotono e deduplicazione single-flight."""

    def __init__(
        self,
        max_bytes: int = DEFAULT_CACHE_MAX_BYTES,
        ttl_seconds: float = DEFAULT_CACHE_TTL_SECONDS,
        clock: Callable[[], float] = time.monotonic,
    ):
        if isinstance(max_bytes, bool) or max_bytes < 0:
            raise ValueError("cache_max_bytes deve essere >= 0")
        if isinstance(ttl_seconds, bool) or ttl_seconds < 0:
            raise ValueError("cache_ttl_seconds deve essere >= 0")
        self._max_bytes = max_bytes
        self._ttl_seconds = float(ttl_seconds)
        self._clock = clock
        self._lock = threading.Lock()
        self._entries: OrderedDict[tuple[str, str], _Entry] = OrderedDict()
        self._inflight: dict[tuple[str, str], _InFlight] = {}
        self._current_bytes = 0
        self._clear_generation = 0
        self._account_generations: dict[str, int] = {}

    @property
    def max_bytes(self) -> int:
        return self._max_bytes

    @property
    def ttl_seconds(self) -> float:
        return self._ttl_seconds

    @property
    def current_bytes(self) -> int:
        with self._lock:
            return self._current_bytes

    def __len__(self) -> int:
        with self._lock:
            return len(self._entries)

    def account_generation(self, account: str) -> tuple[int, int]:
        """Restituisce la generazione corrente dell'account per rilevare invalidazioni in volo."""
        with self._lock:
            return self._account_generation_locked(account)

    def get(self, key: tuple[str, str]) -> tuple[MessageMeta, ParsedMessage] | None:
        """Restituisce la voce valida in cache (promuovendola LRU) o None."""
        with self._lock:
            return self._get_locked(key, self._clock())

    def get_many(
        self,
        keys: Iterable[tuple[str, str]],
    ) -> dict[tuple[str, str], tuple[MessageMeta, ParsedMessage]]:
        """Restituisce tutte le voci valide in cache per `keys` con promozione LRU."""
        hits: dict[tuple[str, str], tuple[MessageMeta, ParsedMessage]] = {}
        with self._lock:
            now = self._clock()
            for key in keys:
                value = self._get_locked(key, now)
                if value is not None:
                    hits[key] = value
        return hits

    def put(
        self,
        key: tuple[str, str],
        value: tuple[MessageMeta, ParsedMessage],
        *,
        expected_generation: tuple[int, int] | None = None,
    ) -> bool:
        """Inserisce una voce in cache se entro budget/TTL e non invalidata durante il caricamento."""
        if self._max_bytes <= 0 or self._ttl_seconds <= 0:
            return False
        size_bytes = estimate_size(*value)
        if size_bytes > self._max_bytes:
            return False
        with self._lock:
            if (
                expected_generation is not None
                and self._account_generation_locked(key[0]) != expected_generation
            ):
                return False
            self._put_locked(key, value, size_bytes, self._clock())
            return True

    def put_many(
        self,
        items: Iterable[tuple[tuple[str, str], tuple[MessageMeta, ParsedMessage]]],
        *,
        expected_generation: tuple[int, int] | None = None,
    ) -> int:
        """Inserisce più voci in cache, saltando quelle fuori budget o di account invalidati."""
        if self._max_bytes <= 0 or self._ttl_seconds <= 0:
            return 0
        sized: list[tuple[tuple[str, str], tuple[MessageMeta, ParsedMessage], int]] = []
        for key, value in items:
            size_bytes = estimate_size(*value)
            if size_bytes <= self._max_bytes:
                sized.append((key, value, size_bytes))
        if not sized:
            return 0
        stored = 0
        with self._lock:
            now = self._clock()
            for key, value, size_bytes in sized:
                if (
                    expected_generation is not None
                    and self._account_generation_locked(key[0]) != expected_generation
                ):
                    continue
                self._put_locked(key, value, size_bytes, now)
                stored += 1
        return stored

    def get_or_load(
        self,
        key: tuple[str, str],
        loader: Callable[[], tuple[MessageMeta, ParsedMessage]],
    ) -> tuple[MessageMeta, ParsedMessage]:
        """Restituisce la voce in cache o carica con single-flight (mai lock durante I/O)."""
        with self._lock:
            hit = self._get_locked(key, self._clock())
            if hit is not None:
                return hit
            flight = self._inflight.get(key)
            if flight is None:
                flight = _InFlight(done=threading.Event())
                self._inflight[key] = flight
                is_leader = True
            else:
                flight.waiters += 1
                is_leader = False

        if not is_leader:
            flight.done.wait()
            if flight.error is not None:
                if isinstance(flight.error, GatewayError):
                    raise GatewayError(flight.error.code, flight.error.message)
                raise flight.error
            assert flight.value is not None
            return flight.value

        try:
            value = loader()
            size_bytes = estimate_size(*value)
        except BaseException as exc:
            with self._lock:
                flight.error = exc
                if self._inflight.get(key) is flight:
                    del self._inflight[key]
                flight.done.set()
            raise

        with self._lock:
            flight.value = value
            active = self._inflight.get(key) is flight
            if active:
                del self._inflight[key]
                if (
                    self._max_bytes > 0
                    and self._ttl_seconds > 0
                    and size_bytes <= self._max_bytes
                ):
                    self._put_locked(key, value, size_bytes, self._clock())
            flight.done.set()
        return value

    def invalidate_accounts(self, accounts: Iterable[str]) -> None:
        """Scarta voci in cache e voli attivi per gli account rimossi o sostituiti."""
        targets = set(accounts)
        if not targets:
            return
        with self._lock:
            for account in targets:
                self._account_generations[account] = (
                    self._account_generations.get(account, 0) + 1
                )
            for key in [k for k in self._entries if k[0] in targets]:
                self._remove_locked(key)
            for key in [k for k in self._inflight if k[0] in targets]:
                del self._inflight[key]

    def clear(self) -> None:
        with self._lock:
            self._clear_generation += 1
            self._account_generations.clear()
            self._entries.clear()
            self._inflight.clear()
            self._current_bytes = 0

    def _account_generation_locked(self, account: str) -> tuple[int, int]:
        return (self._clear_generation, self._account_generations.get(account, 0))

    def _get_locked(
        self,
        key: tuple[str, str],
        now: float,
    ) -> tuple[MessageMeta, ParsedMessage] | None:
        entry = self._entries.get(key)
        if entry is None:
            return None
        if entry.expires_at > now:
            self._entries.move_to_end(key)
            return entry.value
        self._remove_locked(key)
        return None

    def _remove_locked(self, key: tuple[str, str]) -> None:
        entry = self._entries.pop(key, None)
        if entry is not None:
            self._current_bytes -= entry.size_bytes

    def _purge_expired_locked(self, now: float) -> None:
        expired = [k for k, e in self._entries.items() if e.expires_at <= now]
        for key in expired:
            self._remove_locked(key)

    def _put_locked(
        self,
        key: tuple[str, str],
        value: tuple[MessageMeta, ParsedMessage],
        size_bytes: int,
        now: float,
    ) -> None:
        self._remove_locked(key)
        self._purge_expired_locked(now)
        while self._entries and self._current_bytes + size_bytes > self._max_bytes:
            _, evicted = self._entries.popitem(last=False)
            self._current_bytes -= evicted.size_bytes
        self._entries[key] = _Entry(
            value=value,
            size_bytes=size_bytes,
            expires_at=now + self._ttl_seconds,
        )
        self._entries.move_to_end(key)
        self._current_bytes += size_bytes
