"""Test per la cache LRU limitata in byte, TTL monotono e single-flight in MailService."""

import hashlib
import logging
import threading
import time
from email.message import EmailMessage

import pytest

from mailgw import mime
from mailgw.cache import MessageCache, MessageMeta, estimate_size
from mailgw.errors import GatewayError
from mailgw.limits import Window
from mailgw.providers.base import MAX_MESSAGE_BYTES, Draft, Fetched, Summary
from mailgw.service import MailService


def _build_raw_message(
    *,
    subject: str = "Oggetto riservato",
    sender: str = "mittente@example.test",
    body: str = "Corpo del messaggio",
    message_id: str = "<msg-1@example.test>",
    attachments: list[tuple[str, bytes]] | None = None,
) -> bytes:
    msg = EmailMessage()
    msg["From"] = sender
    msg["To"] = "dest@example.test"
    msg["Subject"] = subject
    msg["Date"] = "Mon, 07 Dec 2026 10:00:00 +0100"
    msg["Message-ID"] = message_id
    msg.set_content(body)
    for filename, data in attachments or []:
        msg.add_attachment(
            data,
            maintype="application",
            subtype="octet-stream",
            filename=filename,
        )
    return msg.as_bytes()


class CountingProvider:
    kind = "gmail"

    def __init__(self, address: str, messages: dict[str, Fetched], *, fetch_hook=None):
        self.address = address
        self._messages = messages
        self._fetch_hook = fetch_hook
        self._lock = threading.Lock()
        self.fetch_calls: list[str] = []
        self.fetched_bytes = 0
        self.drafts: list[Draft] = []

    def search(self, criteria, limit, cursor):
        summaries = [
            Summary(
                native_id=nid,
                received_at=f.received_at,
                size_bytes=len(f.raw),
                has_attachments=True,
                subject="s",
                sender="a@example.test",
            )
            for nid, f in self._messages.items()
        ]
        return summaries[:limit], None

    def fetch(self, native_id: str) -> Fetched:
        if self._fetch_hook is not None:
            self._fetch_hook(native_id)
        with self._lock:
            self.fetch_calls.append(native_id)
            fetched = self._messages.get(native_id)
            if fetched is None:
                raise GatewayError("NOT_FOUND")
            self.fetched_bytes += len(fetched.raw)
            return fetched

    def create_draft(self, draft: Draft) -> None:
        with self._lock:
            self.drafts.append(draft)


class FakeClock:
    def __init__(self, start: float = 1000.0):
        self.now = start

    def __call__(self) -> float:
        return self.now

    def advance(self, seconds: float) -> None:
        self.now += seconds


def _search_ids(service: MailService, account: str) -> dict[str, str]:
    """Restituisce {native_id: message_id} per tutti i messaggi del CountingProvider."""
    provider = service._accounts[account]
    res = service.dispatch("search_messages", {"account_id": account, "limit": 50})
    native_ids = list(provider._messages.keys())
    return {
        nid: item["message_id"]
        for nid, item in zip(native_ids, res["messages"], strict=True)
    }


def test_six_step_triage_fetches_and_parses_once(monkeypatch):
    # Fixture ~8.15 MiB: corpo >20k char (2 pagine) + 2 allegati binari da ~3 MiB ciascuno.
    body = "Riga di testo triage email.\n" * 1000  # ~28k char -> 2 pagine da 20k
    att1 = bytes(range(256)) * (12 * 1024)  # 3 MiB
    att2 = bytes(reversed(range(256))) * (12 * 1024)  # 3 MiB
    raw = _build_raw_message(
        subject="Report trimestrale",
        body=body,
        message_id="<triage-8mb@example.test>",
        attachments=[("report.bin", att1), ("allegato2.bin", att2)],
    )
    assert len(raw) > 8 * 1024 * 1024

    provider = CountingProvider(
        "user@example.test",
        {
            "native-1": Fetched(
                raw=raw, received_at="2026-12-07T09:00:00Z", thread_id="thr-1"
            )
        },
    )
    service = MailService({"gmail": provider}, requests=Window(100, 60))

    parse_calls = 0
    real_parse = mime.parse

    def counting_parse(data: bytes, pec: bool = False):
        nonlocal parse_calls
        parse_calls += 1
        return real_parse(data, pec=pec)

    monkeypatch.setattr(mime, "parse", counting_parse)

    mid = _search_ids(service, "gmail")["native-1"]

    # Step 1: read_message pagina 1
    p1 = service.dispatch(
        "read_message",
        {"account_id": "gmail", "message_id": mid, "offset": 0, "max_chars": 20_000},
    )
    assert p1["truncated"] is True and p1["next_offset"] == 20_000
    assert p1["received_at"] == "2026-12-07T09:00:00Z"

    # Step 2: read_message pagina 2
    p2 = service.dispatch(
        "read_message",
        {
            "account_id": "gmail",
            "message_id": mid,
            "offset": 20_000,
            "max_chars": 20_000,
        },
    )
    assert p2["truncated"] is False and p2["next_offset"] is None
    assert (
        p1["untrusted_content"]["body_text"] + p2["untrusted_content"]["body_text"]
        == body
    )

    # Step 3: list_attachments
    listed = service.dispatch(
        "list_attachments", {"account_id": "gmail", "message_id": mid}
    )
    assert len(listed["attachments"]) == 2
    aid1 = listed["attachments"][0]["attachment_id"]
    aid2 = listed["attachments"][1]["attachment_id"]

    # Step 4 & 5: fetch_attachment per entrambi gli allegati
    f1 = service.dispatch(
        "fetch_attachment",
        {"account_id": "gmail", "message_id": mid, "attachment_id": aid1},
    )
    f2 = service.dispatch(
        "fetch_attachment",
        {"account_id": "gmail", "message_id": mid, "attachment_id": aid2},
    )
    assert f1["sha256"] == hashlib.sha256(att1).hexdigest()
    assert f2["sha256"] == hashlib.sha256(att2).hexdigest()

    # Step 6: create_draft di risposta
    draft_res = service.dispatch(
        "create_draft",
        {
            "account_id": "gmail",
            "to": ["reply@example.test"],
            "subject": "Re: Report trimestrale",
            "body_text": "Ricevuto, grazie.",
            "reply_to_message_id": mid,
        },
    )
    assert draft_res["draft_id"].startswith("d_")
    assert len(provider.drafts) == 1
    assert provider.drafts[0].in_reply_to == "<triage-8mb@example.test>"
    assert provider.drafts[0].thread_id == "thr-1"

    # Solo 1 fetch e 1 parse su tutte e 6 le operazioni
    assert provider.fetch_calls == ["native-1"]
    assert provider.fetched_bytes == len(raw)
    assert parse_calls == 1


def test_precheck_and_dispatch_share_cached_message(monkeypatch):
    raw = _build_raw_message(
        subject="Fattura",
        body="In allegato la fattura.",
        message_id="<fattura@example.test>",
        attachments=[("fattura.pdf", b"%PDF-1.4\n" + b"x" * 4096)],
    )
    provider = CountingProvider(
        "user@example.test",
        {"m1": Fetched(raw=raw, received_at="2026-12-07T09:00:00Z", thread_id="t-fat")},
    )
    service = MailService({"gmail": provider})

    parse_calls = 0
    real_parse = mime.parse

    def counting_parse(data: bytes, pec: bool = False):
        nonlocal parse_calls
        parse_calls += 1
        return real_parse(data, pec=pec)

    monkeypatch.setattr(mime, "parse", counting_parse)

    mid = _search_ids(service, "gmail")["m1"]
    listed = service.dispatch(
        "list_attachments", {"account_id": "gmail", "message_id": mid}
    )
    aid = listed["attachments"][0]["attachment_id"]

    # Simula Gate: precheck() seguito da dispatch(..., approved=True)
    ctx = service.precheck(
        "fetch_attachment",
        {"account_id": "gmail", "message_id": mid, "attachment_id": aid},
    )
    res = service.dispatch(
        "fetch_attachment",
        {"account_id": "gmail", "message_id": mid, "attachment_id": aid},
        approved=True,
    )
    assert ctx["sha256"] == res["sha256"]

    reply_params = {
        "account_id": "gmail",
        "to": ["a@example.test"],
        "subject": "Re: Fattura",
        "body_text": "Ok",
        "reply_to_message_id": mid,
    }
    reply_ctx = service.precheck("create_draft", reply_params)
    assert reply_ctx["reply_subject"] == "Fattura"
    service.dispatch("create_draft", reply_params, approved=True)

    assert provider.fetch_calls == ["m1"]
    assert parse_calls == 1


def test_lru_eviction_and_byte_budget():
    clock = FakeClock()
    # 3 messaggi ciascuno con allegato da 1000 byte (stima ~1100 byte).
    messages = {
        f"m{i}": Fetched(
            raw=_build_raw_message(
                subject=f"Subj {i}",
                body=f"Body {i}",
                attachments=[(f"f{i}.bin", bytes([i]) * 1000)],
            ),
            received_at="2026-12-07T09:00:00Z",
        )
        for i in range(3)
    }
    # Budget sufficiente per 2 messaggi ma non per 3.
    sample_parsed = mime.parse(messages["m0"].raw)
    single_size = estimate_size(
        MessageMeta(received_at="2026-12-07T09:00:00Z"), sample_parsed
    )
    budget = single_size * 2 + 100

    provider = CountingProvider("user@example.test", messages)
    service = MailService(
        {"gmail": provider}, cache_max_bytes=budget, cache_ttl_seconds=180, clock=clock
    )
    ids = _search_ids(service, "gmail")

    # Carica m0 e m1
    service.dispatch("read_message", {"account_id": "gmail", "message_id": ids["m0"]})
    service.dispatch("read_message", {"account_id": "gmail", "message_id": ids["m1"]})
    assert len(service._cache) == 2
    assert service._cache.current_bytes <= budget

    # Tocca m0 così m1 diventa il meno usato di recente (LRU)
    service.dispatch("read_message", {"account_id": "gmail", "message_id": ids["m0"]})
    assert provider.fetch_calls == ["m0", "m1"]

    # Carica m2: deve espellere m1 (LRU) e tenere m0 e m2
    service.dispatch("read_message", {"account_id": "gmail", "message_id": ids["m2"]})
    assert service._cache.current_bytes <= budget
    assert len(service._cache) == 2

    # m0 è ancora in cache (nessun fetch), m1 è stato espulso (richiede fetch)
    service.dispatch("read_message", {"account_id": "gmail", "message_id": ids["m0"]})
    assert provider.fetch_calls == ["m0", "m1", "m2"]

    service.dispatch("read_message", {"account_id": "gmail", "message_id": ids["m1"]})
    assert provider.fetch_calls == ["m0", "m1", "m2", "m1"]
    assert service._cache.current_bytes <= budget


def test_oversized_message_bypasses_cache_without_evicting_valid_entries():
    small_raw = _build_raw_message(
        subject="Piccolo", body="ok", attachments=[("s.bin", b"a" * 200)]
    )
    big_raw = _build_raw_message(
        subject="Grande", body="ok", attachments=[("b.bin", b"z" * 4000)]
    )

    provider = CountingProvider(
        "user@example.test",
        {
            "small": Fetched(raw=small_raw, received_at="2026-12-07T09:00:00Z"),
            "big": Fetched(raw=big_raw, received_at="2026-12-07T09:00:00Z"),
        },
    )
    service = MailService({"gmail": provider}, cache_max_bytes=1000)
    ids = _search_ids(service, "gmail")

    service.dispatch(
        "read_message", {"account_id": "gmail", "message_id": ids["small"]}
    )
    assert len(service._cache) == 1
    bytes_before = service._cache.current_bytes

    # Il messaggio grande supera cache_max_bytes: torna normalmente ma non entra in cache
    # e non espelle "small".
    res = service.dispatch(
        "read_message", {"account_id": "gmail", "message_id": ids["big"]}
    )
    assert res["untrusted_content"]["subject"] == "Grande"
    assert len(service._cache) == 1
    assert service._cache.current_bytes == bytes_before

    # "small" è ancora caldo
    service.dispatch(
        "read_message", {"account_id": "gmail", "message_id": ids["small"]}
    )
    assert provider.fetch_calls == ["small", "big"]

    # "big" non è in cache: un secondo read esegue un nuovo fetch
    service.dispatch("read_message", {"account_id": "gmail", "message_id": ids["big"]})
    assert provider.fetch_calls == ["small", "big", "big"]


def test_ttl_expiration_refreshes_cleanly():
    clock = FakeClock(start=500.0)
    raw = _build_raw_message(subject="TTL", body="contenuto")
    provider = CountingProvider(
        "user@example.test",
        {"m1": Fetched(raw=raw, received_at="2026-12-07T09:00:00Z")},
    )
    service = MailService({"gmail": provider}, cache_ttl_seconds=60.0, clock=clock)
    mid = _search_ids(service, "gmail")["m1"]

    service.dispatch("read_message", {"account_id": "gmail", "message_id": mid})
    clock.advance(59.9)
    service.dispatch("read_message", {"account_id": "gmail", "message_id": mid})
    assert provider.fetch_calls == ["m1"]

    # Allo scadere del TTL (60s) deve ricaricare dal provider
    clock.advance(0.1)
    service.dispatch("read_message", {"account_id": "gmail", "message_id": mid})
    assert provider.fetch_calls == ["m1", "m1"]


def test_single_flight_deduplicates_concurrent_requests_without_holding_lock():
    entered_m1 = threading.Event()
    release_m1 = threading.Event()

    def fetch_hook(native_id: str) -> None:
        if native_id == "m1":
            entered_m1.set()
            assert release_m1.wait(timeout=5), "timeout attesa rilascio fetch m1"

    raw1 = _build_raw_message(
        subject="Concorrente", body="corpo 1", attachments=[("a.txt", b"hello")]
    )
    raw2 = _build_raw_message(subject="Altro", body="corpo 2")
    provider = CountingProvider(
        "user@example.test",
        {
            "m1": Fetched(raw=raw1, received_at="2026-12-07T09:00:00Z"),
            "m2": Fetched(raw=raw2, received_at="2026-12-07T09:00:00Z"),
        },
        fetch_hook=fetch_hook,
    )
    service = MailService({"gmail": provider}, requests=Window(100, 60))
    ids = _search_ids(service, "gmail")

    # Pre-riscalda m2 in cache
    service.dispatch("read_message", {"account_id": "gmail", "message_id": ids["m2"]})
    assert provider.fetch_calls == ["m2"]

    results: list[dict] = []
    errors: list[BaseException] = []
    barrier = threading.Barrier(4)

    def worker(op: str):
        try:
            barrier.wait(timeout=5)
            results.append(
                service.dispatch(op, {"account_id": "gmail", "message_id": ids["m1"]})
            )
        except BaseException as exc:  # noqa: BLE001
            errors.append(exc)

    threads = [
        threading.Thread(target=worker, args=("read_message",)),
        threading.Thread(target=worker, args=("read_message",)),
        threading.Thread(target=worker, args=("list_attachments",)),
        threading.Thread(target=worker, args=("list_attachments",)),
    ]
    for t in threads:
        t.start()

    assert entered_m1.wait(timeout=5), "fetch di m1 non avviato"

    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        with service._cache._lock:
            flight = service._cache._inflight.get(("gmail", "m1"))
            if flight is not None and flight.waiters == 3:
                break
        time.sleep(0.005)
    else:
        pytest.fail("i thread in attesa non si sono agganciati al single-flight")

    # Mentre m1 è bloccato in rete, un altro thread DEVE poter leggere m2 dalla cache
    # senza bloccarsi sul lock della cache.
    m2_res = service.dispatch(
        "read_message", {"account_id": "gmail", "message_id": ids["m2"]}
    )
    assert m2_res["untrusted_content"]["subject"] == "Altro"

    release_m1.set()
    for t in threads:
        t.join(timeout=5)
        assert not t.is_alive()

    assert errors == []
    assert len(results) == 4
    # Un solo fetch per m1 nonostante 4 chiamate concorrenti
    assert provider.fetch_calls == ["m2", "m1"]


@pytest.mark.parametrize(
    ("error_code", "expected_status"),
    [
        ("AUTH_REQUIRED", "needs_reauth"),
        ("PROVIDER_UNAVAILABLE", "unavailable"),
        ("LIMIT_EXCEEDED", "ready"),
        ("NOT_FOUND", "ready"),
    ],
)
def test_errors_are_not_cached_and_propagate_to_single_flight_waiters(
    error_code, expected_status
):
    entered = threading.Event()
    release = threading.Event()
    should_fail = True

    def fetch_hook(_native_id: str) -> None:
        if should_fail:
            entered.set()
            assert release.wait(timeout=5)
            if error_code != "LIMIT_EXCEEDED":
                raise GatewayError(error_code)

    raw_ok = _build_raw_message(subject="Recuperato", body="ok")
    raw_oversized = b"x" * (MAX_MESSAGE_BYTES + 1)

    class FlakyProvider(CountingProvider):
        def fetch(self, native_id: str) -> Fetched:
            self.fetch_calls.append(native_id)
            fetch_hook(native_id)
            if should_fail and error_code == "LIMIT_EXCEEDED":
                return Fetched(raw=raw_oversized, received_at="2026-12-07T09:00:00Z")
            return Fetched(raw=raw_ok, received_at="2026-12-07T09:00:00Z")

    provider = FlakyProvider(
        "user@example.test",
        {"m1": Fetched(raw=raw_ok, received_at="2026-12-07T09:00:00Z")},
    )
    service = MailService({"gmail": provider}, requests=Window(100, 60))
    mid = _search_ids(service, "gmail")["m1"]

    caught: list[str] = []
    barrier = threading.Barrier(3)

    def worker():
        barrier.wait(timeout=5)
        with pytest.raises(GatewayError) as exc_info:
            service.dispatch("read_message", {"account_id": "gmail", "message_id": mid})
        caught.append(exc_info.value.code)

    threads = [threading.Thread(target=worker) for _ in range(3)]
    for t in threads:
        t.start()

    assert entered.wait(timeout=5)
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        with service._cache._lock:
            flight = service._cache._inflight.get(("gmail", "m1"))
            if flight is not None and flight.waiters == 2:
                break
        time.sleep(0.005)
    else:
        pytest.fail("i thread in attesa non si sono agganciati al single-flight")
    release.set()
    for t in threads:
        t.join(timeout=5)
        assert not t.is_alive()

    assert caught == [error_code, error_code, error_code]
    assert provider.fetch_calls == ["m1"]
    assert len(service._cache) == 0

    accounts = {
        a["account_id"]: a["status"] for a in service.list_accounts()["accounts"]
    }
    assert accounts["gmail"] == expected_status

    # La chiamata successiva non vede l'errore in cache e ritenta con successo
    should_fail = False
    ok = service.dispatch("read_message", {"account_id": "gmail", "message_id": mid})
    assert ok["untrusted_content"]["subject"] == "Recuperato"
    assert provider.fetch_calls == ["m1", "m1"]
    accounts = {
        a["account_id"]: a["status"] for a in service.list_accounts()["accounts"]
    }
    assert accounts["gmail"] == "ready"


def test_account_isolation_and_reload_invalidation():
    raw_a = _build_raw_message(subject="Solo Account A", body="segreto A")
    raw_b = _build_raw_message(subject="Solo Account B", body="segreto B")
    # Stesso native_id "shared-1" su due account diversi
    prov_a = CountingProvider(
        "a@example.test",
        {"shared-1": Fetched(raw=raw_a, received_at="2026-12-07T09:00:00Z")},
    )
    prov_b = CountingProvider(
        "b@example.test",
        {"shared-1": Fetched(raw=raw_b, received_at="2026-12-07T09:00:00Z")},
    )

    service = MailService({"account_a": prov_a, "account_b": prov_b})
    mid_a = _search_ids(service, "account_a")["shared-1"]
    mid_b = _search_ids(service, "account_b")["shared-1"]

    res_a = service.dispatch(
        "read_message", {"account_id": "account_a", "message_id": mid_a}
    )
    assert res_a["untrusted_content"]["subject"] == "Solo Account A"

    # Cross-account handle -> NOT_FOUND prima ancora di consultare la cache
    with pytest.raises(GatewayError) as exc_info:
        service.dispatch(
            "read_message", {"account_id": "account_b", "message_id": mid_a}
        )
    assert exc_info.value.code == "NOT_FOUND"
    assert prov_b.fetch_calls == []

    # Account B legge il proprio messaggio (nessuna contaminazione da account_a)
    res_b = service.dispatch(
        "read_message", {"account_id": "account_b", "message_id": mid_b}
    )
    assert res_b["untrusted_content"]["subject"] == "Solo Account B"
    assert prov_b.fetch_calls == ["shared-1"]

    # reload() che sostituisce account_a invalida solo account_a e lascia caldo account_b
    raw_a2 = _build_raw_message(subject="Nuovo Account A", body="nuovo")
    prov_a2 = CountingProvider(
        "a2@example.test",
        {"shared-1": Fetched(raw=raw_a2, received_at="2026-12-07T09:00:00Z")},
    )
    service.reload({"account_a": prov_a2, "account_b": prov_b}, None, 10 * 1024 * 1024)

    res_b_cached = service.dispatch(
        "read_message", {"account_id": "account_b", "message_id": mid_b}
    )
    assert res_b_cached["untrusted_content"]["subject"] == "Solo Account B"
    assert prov_b.fetch_calls == ["shared-1"]

    res_a2 = service.dispatch(
        "read_message", {"account_id": "account_a", "message_id": mid_a}
    )
    assert res_a2["untrusted_content"]["subject"] == "Nuovo Account A"
    assert prov_a2.fetch_calls == ["shared-1"]


def test_raw_bytes_not_retained_in_cache_and_nothing_logged(caplog):
    caplog.set_level(logging.DEBUG, logger="mailgw")
    raw = _build_raw_message(
        subject="OggettoTopSecret",
        sender="segreto@example.test",
        body="CorpoConfidenziale",
        attachments=[("segreto.txt", b"contenuto-allegato")],
    )
    provider = CountingProvider(
        "user@example.test",
        {
            "native-secret-id": Fetched(
                raw=raw, received_at="2026-12-07T09:00:00Z", thread_id="thr-9"
            )
        },
    )
    service = MailService({"gmail": provider})
    mid = _search_ids(service, "gmail")["native-secret-id"]

    service.dispatch("read_message", {"account_id": "gmail", "message_id": mid})
    service.dispatch("read_message", {"account_id": "gmail", "message_id": mid})

    # Verifica che la voce memorizzata contenga solo MessageMeta e ParsedMessage (nessun `raw`)
    entry = service._cache._entries[("gmail", "native-secret-id")]
    meta, parsed = entry.value
    assert isinstance(meta, MessageMeta)
    assert not hasattr(meta, "raw")
    assert meta.received_at == "2026-12-07T09:00:00Z"
    assert meta.thread_id == "thr-9"
    assert parsed.subject == "OggettoTopSecret"

    # Nessun dato privato o native_id nei log
    for private in (
        "OggettoTopSecret",
        "segreto@example.test",
        "CorpoConfidenziale",
        "segreto.txt",
        "native-secret-id",
    ):
        assert private not in caplog.text


def test_cache_parameter_validation_and_zero_disables_storage():
    with pytest.raises(ValueError):
        MessageCache(max_bytes=-1)
    with pytest.raises(ValueError):
        MessageCache(ttl_seconds=-1)
    with pytest.raises(ValueError):
        MessageCache(max_bytes=True)
    with pytest.raises(ValueError):
        MessageCache(ttl_seconds=False)

    raw = _build_raw_message(subject="NoCache", body="ok")
    provider = CountingProvider(
        "user@example.test",
        {"m1": Fetched(raw=raw, received_at="2026-12-07T09:00:00Z")},
    )
    service = MailService({"gmail": provider}, cache_max_bytes=0)
    mid = _search_ids(service, "gmail")["m1"]
    service.dispatch("read_message", {"account_id": "gmail", "message_id": mid})
    service.dispatch("read_message", {"account_id": "gmail", "message_id": mid})
    assert len(service._cache) == 0
    assert provider.fetch_calls == ["m1", "m1"]


class BatchCountingProvider(CountingProvider):
    """CountingProvider con `fetch_many` per testare il percorso batch."""

    def __init__(
        self, address: str, messages: dict[str, Fetched], *, fetch_many_hook=None
    ):
        super().__init__(address, messages)
        self._fetch_many_hook = fetch_many_hook
        self.fetch_many_calls: list[list[str]] = []

    def fetch_many(self, native_ids: list[str], deadline=None, clock=None):
        if self._fetch_many_hook is not None:
            self._fetch_many_hook(list(native_ids))
        with self._lock:
            self.fetch_many_calls.append(list(native_ids))
        out = {}
        for nid in native_ids:
            with self._lock:
                self.fetch_calls.append(nid)
                fetched = self._messages.get(nid)
                if fetched is None:
                    out[nid] = GatewayError("NOT_FOUND")
                else:
                    self.fetched_bytes += len(fetched.raw)
                    out[nid] = fetched
        return out


def test_batch_cache_helpers_ttl_lru_budget_and_generation_invalidation():
    clock = FakeClock(start=100.0)
    entries = {}
    for i in range(3):
        raw = _build_raw_message(
            subject=f"Msg {i}",
            body=f"Corpo {i}",
            attachments=[(f"a{i}.bin", bytes([i]) * 500)],
        )
        entries[f"m{i}"] = (
            MessageMeta(received_at="2026-12-07T09:00:00Z"),
            mime.parse(raw),
        )

    single_size = estimate_size(*entries["m0"])
    cache = MessageCache(max_bytes=single_size * 2 + 50, ttl_seconds=60.0, clock=clock)

    gen = cache.account_generation("acc")
    assert (
        cache.put_many(
            [(("acc", "m0"), entries["m0"]), (("acc", "m1"), entries["m1"])],
            expected_generation=gen,
        )
        == 2
    )
    assert len(cache) == 2

    # get_many promuove m0 a MRU -> inserire m2 espelle m1
    hits = cache.get_many([("acc", "m0"), ("acc", "missing")])
    assert list(hits.keys()) == [("acc", "m0")]
    assert cache.put(("acc", "m2"), entries["m2"], expected_generation=gen) is True
    assert cache.get(("acc", "m1")) is None
    assert cache.get(("acc", "m0")) is not None
    assert cache.get(("acc", "m2")) is not None

    # Voce troppo grande viene saltata senza espellere voci valide
    big_raw = _build_raw_message(
        subject="Big", body="x", attachments=[("big.bin", b"z" * 4000)]
    )
    big_val = (MessageMeta(received_at="2026-12-07T09:00:00Z"), mime.parse(big_raw))
    assert cache.put(("acc", "big"), big_val) is False
    assert cache.put_many([(("acc", "big"), big_val)]) == 0
    assert len(cache) == 2

    # Scadenza TTL
    clock.advance(60.0)
    assert cache.get_many([("acc", "m0"), ("acc", "m2")]) == {}
    assert len(cache) == 0

    # Invalidazione account blocca scritture stale con generazione precedente
    gen_before_inv = cache.account_generation("acc")
    cache.invalidate_accounts(["acc"])
    assert (
        cache.put(("acc", "m0"), entries["m0"], expected_generation=gen_before_inv)
        is False
    )
    assert (
        cache.put_many(
            [(("acc", "m0"), entries["m0"])], expected_generation=gen_before_inv
        )
        == 0
    )
    assert len(cache) == 0

    # clear() blocca scritture stale con generazione precedente
    gen_before_clear = cache.account_generation("acc")
    cache.clear()
    assert (
        cache.put(("acc", "m0"), entries["m0"], expected_generation=gen_before_clear)
        is False
    )
    assert (
        cache.put_many(
            [(("acc", "m0"), entries["m0"])], expected_generation=gen_before_clear
        )
        == 0
    )
    assert len(cache) == 0

    # Cache disabilitata con max_bytes=0 o ttl_seconds=0
    for disabled in (
        MessageCache(max_bytes=0, ttl_seconds=60.0),
        MessageCache(max_bytes=10_000, ttl_seconds=0),
    ):
        assert disabled.put(("acc", "m0"), entries["m0"]) is False
        assert disabled.put_many([(("acc", "m0"), entries["m0"])]) == 0
        assert disabled.get(("acc", "m0")) is None
        assert disabled.get_many([("acc", "m0")]) == {}


@pytest.mark.parametrize("use_fetch_many", [False, True])
def test_read_messages_ask_mode_precheck_and_dispatch_fetches_and_parses_once(
    monkeypatch, use_fetch_many
):
    messages = {
        f"m{i}": Fetched(
            raw=_build_raw_message(
                subject=f"Oggetto {i}",
                sender=f"s{i}@example.test",
                body=f"Corpo {i}",
                message_id=f"<m{i}@example.test>",
            ),
            received_at="2026-12-07T09:00:00Z",
            thread_id=f"thr-{i}",
        )
        for i in range(1, 5)
    }
    cls = BatchCountingProvider if use_fetch_many else CountingProvider
    provider = cls("user@example.test", messages)
    service = MailService({"gmail": provider}, requests=Window(100, 60))

    parse_calls = 0
    real_parse = mime.parse

    def counting_parse(data: bytes, pec: bool = False):
        nonlocal parse_calls
        parse_calls += 1
        return real_parse(data, pec=pec)

    monkeypatch.setattr(mime, "parse", counting_parse)

    ids = _search_ids(service, "gmail")
    batch_ids = [ids[f"m{i}"] for i in range(1, 5)]

    # Simula modalità ask: precheck() seguito da dispatch(..., approved=True)
    ctx = service.precheck(
        "read_messages", {"account_id": "gmail", "message_ids": batch_ids}
    )
    assert [m["subject"] for m in ctx["messages"]] == [
        f"Oggetto {i}" for i in range(1, 5)
    ]

    res = service.dispatch(
        "read_messages",
        {"account_id": "gmail", "message_ids": batch_ids},
        approved=True,
    )
    assert res["retrieved_count"] == 4 and res["failed_count"] == 0
    assert [m["untrusted_content"]["subject"] for m in res["messages"]] == [
        f"Oggetto {i}" for i in range(1, 5)
    ]

    assert provider.fetch_calls == ["m1", "m2", "m3", "m4"]
    assert provider.fetched_bytes == sum(len(m.raw) for m in messages.values())
    assert parse_calls == 4
    if use_fetch_many:
        # fetch_many chiamato solo in precheck, saltato completamente in dispatch
        assert provider.fetch_many_calls == [["m1", "m2", "m3", "m4"]]


@pytest.mark.parametrize("use_fetch_many", [False, True])
def test_read_messages_cross_tool_cache_reuse(monkeypatch, use_fetch_many):
    att1 = b"%PDF-1.4\n" + b"a" * 2048
    messages = {
        "m1": Fetched(
            raw=_build_raw_message(
                subject="Contratto",
                sender="legale@example.test",
                body="In allegato il contratto.",
                message_id="<contratto@example.test>",
                attachments=[("contratto.pdf", att1)],
            ),
            received_at="2026-12-07T09:00:00Z",
            thread_id="thr-1",
        ),
        "m2": Fetched(
            raw=_build_raw_message(
                subject="Aggiornamento",
                sender="pm@example.test",
                body="Stato lavori.",
                message_id="<agg@example.test>",
            ),
            received_at="2026-12-07T09:05:00Z",
            thread_id="thr-2",
        ),
        "m3": Fetched(
            raw=_build_raw_message(
                subject="Pre-caricato",
                sender="ops@example.test",
                body="Già letto.",
                message_id="<pre@example.test>",
            ),
            received_at="2026-12-07T09:10:00Z",
            thread_id="thr-3",
        ),
    }
    cls = BatchCountingProvider if use_fetch_many else CountingProvider
    provider = cls("user@example.test", messages)
    service = MailService({"gmail": provider}, requests=Window(100, 60))

    parse_calls = 0
    real_parse = mime.parse

    def counting_parse(data: bytes, pec: bool = False):
        nonlocal parse_calls
        parse_calls += 1
        return real_parse(data, pec=pec)

    monkeypatch.setattr(mime, "parse", counting_parse)

    ids = _search_ids(service, "gmail")

    # 1) read_message riscalda m3; poi read_messages su [m1, m2, m3] scarica solo m1 e m2
    service.dispatch("read_message", {"account_id": "gmail", "message_id": ids["m3"]})
    assert provider.fetch_calls == ["m3"]
    assert parse_calls == 1

    batch = service.dispatch(
        "read_messages",
        {
            "account_id": "gmail",
            "message_ids": [ids["m1"], ids["m2"], ids["m3"]],
        },
    )
    assert batch["retrieved_count"] == 3
    assert provider.fetch_calls == ["m3", "m1", "m2"]
    assert parse_calls == 3
    if use_fetch_many:
        assert provider.fetch_many_calls == [["m1", "m2"]]

    # Verifica forma tupla in cache: solo (MessageMeta, ParsedMessage), nessun `raw`
    entry = service._cache._entries[("gmail", "m1")]
    meta, _ = entry.value
    assert isinstance(meta, MessageMeta)
    assert not hasattr(meta, "raw")
    assert meta.thread_id == "thr-1"

    # 2) Follow-up su m1: read_message, list_attachments, fetch_attachment, create_draft -> 0 fetch/parse
    r1 = service.dispatch(
        "read_message", {"account_id": "gmail", "message_id": ids["m1"]}
    )
    assert r1["received_at"] == "2026-12-07T09:00:00Z"
    assert r1["untrusted_content"]["subject"] == "Contratto"

    listed = service.dispatch(
        "list_attachments", {"account_id": "gmail", "message_id": ids["m1"]}
    )
    assert len(listed["attachments"]) == 1
    aid = listed["attachments"][0]["attachment_id"]

    fetched_att = service.dispatch(
        "fetch_attachment",
        {
            "account_id": "gmail",
            "message_id": ids["m1"],
            "attachment_id": aid,
        },
    )
    assert fetched_att["sha256"] == hashlib.sha256(att1).hexdigest()

    draft = service.dispatch(
        "create_draft",
        {
            "account_id": "gmail",
            "to": ["legale@example.test"],
            "subject": "Re: Contratto",
            "body_text": "Ricevuto.",
            "reply_to_message_id": ids["m1"],
        },
    )
    assert draft["draft_id"].startswith("d_")
    assert provider.drafts[0].in_reply_to == "<contratto@example.test>"
    assert provider.drafts[0].thread_id == "thr-1"

    assert provider.fetch_calls == ["m3", "m1", "m2"]
    assert parse_calls == 3


def test_fetch_many_reload_invalidation_prevents_stale_cache_write():
    raw_old = _build_raw_message(subject="Vecchio", body="vecchio corpo")
    raw_new = _build_raw_message(subject="Nuovo", body="nuovo corpo")
    entered = threading.Event()
    release = threading.Event()

    def hook(_native_ids: list[str]) -> None:
        entered.set()
        assert release.wait(timeout=5)

    old_provider = BatchCountingProvider(
        "old@example.test",
        {"m1": Fetched(raw=raw_old, received_at="2026-12-07T09:00:00Z")},
        fetch_many_hook=hook,
    )
    new_provider = BatchCountingProvider(
        "new@example.test",
        {"m1": Fetched(raw=raw_new, received_at="2026-12-07T09:05:00Z")},
    )
    service = MailService({"acc": old_provider}, requests=Window(100, 60))
    mid = _search_ids(service, "acc")["m1"]

    batch_result: list[dict] = []
    batch_errors: list[BaseException] = []

    def worker():
        try:
            batch_result.append(
                service.dispatch(
                    "read_messages", {"account_id": "acc", "message_ids": [mid]}
                )
            )
        except BaseException as exc:  # noqa: BLE001
            batch_errors.append(exc)

    thread = threading.Thread(target=worker)
    thread.start()
    assert entered.wait(timeout=5)

    # reload() sostituisce il provider mentre fetch_many è in volo
    service.reload({"acc": new_provider}, None, 10 * 1024 * 1024)
    release.set()
    thread.join(timeout=5)
    assert not thread.is_alive()
    assert batch_errors == []
    assert batch_result[0]["messages"][0]["untrusted_content"]["subject"] == "Vecchio"

    # La scrittura stale del vecchio provider NON deve entrare in cache
    assert len(service._cache) == 0
    fresh = service.dispatch("read_message", {"account_id": "acc", "message_id": mid})
    assert fresh["untrusted_content"]["subject"] == "Nuovo"
    assert new_provider.fetch_calls == ["m1"]


def test_batch_errors_and_unresolved_handles_are_not_cached():
    raw_ok = _build_raw_message(subject="OK", body="ok")
    raw_big = b"From: a@b.test\r\nSubject: big\r\n\r\n" + (
        b"x" * (MAX_MESSAGE_BYTES + 10)
    )
    fail_mode = True

    class FlakyBatchProvider:
        kind = "pec"
        address = "me@pec.test"

        def __init__(self):
            self.fetch_many_calls: list[list[str]] = []

        def search(self, criteria, limit, cursor):
            return [
                Summary(k, "2026-12-07T09:00:00Z", 10, False, k, "a@b.test", [], "")
                for k in ("ok", "missing", "big", "down", "auth")
            ], None

        def fetch_many(self, native_ids, deadline=None, clock=None):
            self.fetch_many_calls.append(list(native_ids))
            if "auth" in native_ids:
                raise GatewayError("AUTH_REQUIRED")
            out = {}
            for nid in native_ids:
                if nid == "ok":
                    out[nid] = Fetched(raw_ok, "2026-12-07T09:00:00Z")
                elif nid == "missing":
                    out[nid] = (
                        GatewayError("NOT_FOUND")
                        if fail_mode
                        else Fetched(raw_ok, "2026-12-07T09:00:00Z")
                    )
                elif nid == "big":
                    out[nid] = (
                        Fetched(raw_big, "2026-12-07T09:00:00Z")
                        if fail_mode
                        else Fetched(raw_ok, "2026-12-07T09:00:00Z")
                    )
                elif nid == "down":
                    out[nid] = (
                        GatewayError("PROVIDER_UNAVAILABLE")
                        if fail_mode
                        else Fetched(raw_ok, "2026-12-07T09:00:00Z")
                    )
            return out

    provider = FlakyBatchProvider()
    service = MailService({"pec": provider}, requests=Window(100, 60))
    found = service.dispatch("search_messages", {"account_id": "pec"})["messages"]
    id_ok, id_missing, id_big, id_down, id_auth = [m["message_id"] for m in found]

    res1 = service.dispatch(
        "read_messages",
        {
            "account_id": "pec",
            "message_ids": [id_ok, id_missing, id_big, id_down, "m_unresolved_handle"],
        },
    )
    assert res1["retrieved_count"] == 1 and res1["failed_count"] == 4
    assert len(service._cache) == 1
    assert ("pec", "ok") in service._cache._entries

    # AUTH_REQUIRED interrompe immediatamente il batch e non viene memorizzato in cache
    with pytest.raises(GatewayError) as exc_info:
        service.dispatch(
            "read_messages", {"account_id": "pec", "message_ids": [id_ok, id_auth]}
        )
    assert exc_info.value.code == "AUTH_REQUIRED"
    assert provider.fetch_many_calls[-1] == ["auth"]

    # Al tentativo successivo gli errori precedenti vengono ritentati, mentre `ok` resta in cache
    fail_mode = False
    res2 = service.dispatch(
        "read_messages",
        {
            "account_id": "pec",
            "message_ids": [id_ok, id_missing, id_big, id_down],
        },
    )
    assert res2["retrieved_count"] == 4 and res2["failed_count"] == 0
    assert provider.fetch_many_calls[-1] == ["missing", "big", "down"]
