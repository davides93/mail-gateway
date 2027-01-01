"""Unit and benchmark tests for concurrent Gmail metadata fetching."""

import datetime
import json
import threading
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from fakes import _serve, measure_until, timed_wait, wait_stretch
from mailgw.errors import GatewayError
from mailgw.providers import gmail, oauth
from mailgw.providers.base import Criteria
from mailgw.providers.http import HttpTransport


def _make_provider(port: int, token=None, refresh=None) -> gmail.GmailProvider:
    transport = HttpTransport(
        f"http://127.0.0.1:{port}",
        frozenset({("127.0.0.1", port)}),
        gmail.ROUTES,
        token or (lambda: "FINTO-token"),
        allow_loopback_http=True,
        refresh=refresh,
    )
    return gmail.GmailProvider("io@example.test", transport)


class _GmailStubHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _reply(self, status: int, data: dict):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        body = self.rfile.read(int(self.headers.get("Content-Length") or 0))
        s = self.server
        if self.path == "/token":
            if s.token_delay:
                time.sleep(s.token_delay)
            with s.lock:
                s.token_requests.append(
                    {k: v[0] for k, v in parse_qs(body.decode()).items()}
                )
                number = len(s.token_requests)
                s.valid_token = f"FINTO-access-{number}"
            return self._reply(
                200, {"access_token": f"FINTO-access-{number}", "expires_in": 3600}
            )
        self._reply(404, {})

    def do_GET(self):
        s = self.server
        path = unquote(urlsplit(self.path).path)
        token = self.headers.get("Authorization", "").removeprefix("Bearer ")

        if path == "/gmail/v1/users/me/messages":
            if s.rtt:
                timed_wait(s, s.rtt)
            with s.lock:
                s.list_calls += 1
                if s.valid_token is not None and token != s.valid_token:
                    return self._reply(401, {})
                if s.invalidate_after_list:
                    s.valid_token = "revoked-before-metadata"
                payload = {"messages": [{"id": mid} for mid in s.message_ids]}
                if s.next_page_token is not None:
                    payload["nextPageToken"] = s.next_page_token
            return self._reply(200, payload)

        prefix = "/gmail/v1/users/me/messages/"
        if path.startswith(prefix):
            msg_id = path[len(prefix) :]
            with s.lock:
                s.in_flight += 1
                if s.in_flight > s.max_conc:
                    s.max_conc = s.in_flight
                s.meta_calls.append(msg_id)
                barrier = s.meta_barrier
                wait_on_barrier = (
                    barrier is not None and s.barrier_entered < barrier.parties
                )
                if wait_on_barrier:
                    s.barrier_entered += 1
            try:
                if wait_on_barrier:
                    try:
                        barrier.wait()
                    except threading.BrokenBarrierError:
                        with s.lock:
                            s.barrier_broken = True
                delay = s.delays.get(msg_id, s.rtt)
                if delay:
                    timed_wait(s, delay)
                with s.lock:
                    valid_token = s.valid_token
                if valid_token is not None and token != valid_token:
                    status, payload = 401, {}
                elif msg_id in s.fail_status:
                    status, payload = s.fail_status[msg_id], {}
                else:
                    status, payload = (
                        200,
                        s.metadata.get(
                            msg_id,
                            {
                                "internalDate": "1796634000000",
                                "sizeEstimate": 1024,
                                "snippet": f"Snippet {msg_id}",
                                "payload": {
                                    "headers": [
                                        {
                                            "name": "Subject",
                                            "value": f"Subject {msg_id}",
                                        },
                                        {
                                            "name": "From",
                                            "value": f"Sender <{msg_id}@example.test>",
                                        },
                                        {"name": "To", "value": "io@example.test"},
                                        {
                                            "name": "Date",
                                            "value": "Mon, 07 Dec 2026 10:00:00 +0000",
                                        },
                                    ]
                                },
                            },
                        ),
                    )
            finally:
                # A client may schedule its next request as soon as it receives
                # the body. End the work measurement before sending that body.
                with s.lock:
                    s.in_flight -= 1
            return self._reply(status, payload)

        self._reply(404, {})


class _GmailStubServer(ThreadingHTTPServer):
    request_queue_size = 64


@pytest.fixture
def gmail_stub():
    server = _GmailStubServer(("127.0.0.1", 0), _GmailStubHandler)
    server.daemon_threads = True
    server.lock = threading.Lock()
    server.message_ids = []
    server.next_page_token = None
    server.metadata = {}
    server.delays = {}
    server.fail_status = {}
    server.rtt = 0.0
    server.stretches = []
    server.in_flight = 0
    server.max_conc = 0
    server.meta_barrier = None
    server.barrier_entered = 0
    server.barrier_broken = False
    server.list_calls = 0
    server.meta_calls = []
    server.valid_token = None
    server.invalidate_after_list = False
    server.token_delay = 0.0
    server.token_requests = []
    _serve(server)
    yield server
    server.shutdown()
    server.server_close()


def test_zero_and_one_message_execute_inline_without_thread_pool(
    gmail_stub, monkeypatch
):
    def fail_executor(*args, **kwargs):
        raise AssertionError(
            "ThreadPoolExecutor must not be instantiated for <= 1 messages"
        )

    monkeypatch.setattr(gmail, "ThreadPoolExecutor", fail_executor)
    provider = _make_provider(gmail_stub.server_address[1])

    # 0 messages
    gmail_stub.message_ids = []
    gmail_stub.next_page_token = None
    results, cursor = provider.search(Criteria(folder="inbox"), 20, None)
    assert results == []
    assert cursor is None
    assert gmail_stub.meta_calls == []

    # 1 message
    gmail_stub.message_ids = ["m0"]
    gmail_stub.next_page_token = "tok_1"
    results, cursor = provider.search(Criteria(folder="inbox"), 20, None)
    assert len(results) == 1
    assert results[0].native_id == "m0"
    assert results[0].subject == "Subject m0"
    assert cursor == "tok_1"
    assert gmail_stub.meta_calls == ["m0"]


def test_preserves_exact_order_when_responses_arrive_out_of_order(gmail_stub):
    ids = [f"msg_{i:02d}" for i in range(12)]
    gmail_stub.message_ids = ids
    gmail_stub.next_page_token = "next_cursor_42"
    # Earlier messages take noticeably longer so later messages complete first.
    gmail_stub.delays = {mid: (len(ids) - idx) * 0.015 for idx, mid in enumerate(ids)}
    gmail_stub.metadata = {
        mid: {
            "internalDate": str(1796634000000 + idx * 1000),
            "sizeEstimate": 500 + idx,
            "labelIds": ["INBOX", "UNREAD"] if idx % 2 == 0 else ["INBOX"],
            "snippet": f"Anteprima {idx}\ncon a capo",
            "payload": {
                "headers": [
                    {"name": "Subject", "value": f"=?utf-8?q?Oggetto_{idx}?="},
                    {"name": "From", "value": f"Mittente {idx} <s{idx}@example.test>"},
                    {
                        "name": "To",
                        "value": f"a{idx}@example.test, b{idx}@example.test",
                    },
                ],
                "parts": [{"filename": f"doc_{idx}.pdf"}] if idx % 3 == 0 else [],
            },
        }
        for idx, mid in enumerate(ids)
    }

    provider = _make_provider(gmail_stub.server_address[1])
    results, cursor = provider.search(Criteria(folder="inbox"), 20, None)

    assert cursor == "next_cursor_42"
    assert [r.native_id for r in results] == ids
    for idx, summary in enumerate(results):
        assert summary.size_bytes == 500 + idx
        assert summary.has_attachments is (idx % 3 == 0)
        assert summary.is_unread is (idx % 2 == 0)
        assert summary.subject == f"Oggetto {idx}"
        assert summary.sender == f"Mittente {idx} <s{idx}@example.test>"
        assert summary.to == [f"a{idx}@example.test", f"b{idx}@example.test"]
        assert summary.snippet == f"Anteprima {idx} con a capo"
        assert summary.received_at is not None


def test_50_message_search_runs_concurrently_with_bounded_workers(gmail_stub):
    gmail_stub.message_ids = [f"m{i:02d}" for i in range(50)]
    gmail_stub.rtt = 0.050
    barrier = threading.Barrier(gmail.MAX_METADATA_WORKERS, timeout=3.0)
    gmail_stub.meta_barrier = barrier
    provider = _make_provider(gmail_stub.server_address[1])

    try:
        results, cursor = provider.search(Criteria(folder="inbox"), 50, None)
    finally:
        barrier.abort()

    assert cursor is None
    assert [r.native_id for r in results] == gmail_stub.message_ids
    assert gmail_stub.list_calls == 1
    assert len(gmail_stub.meta_calls) == 50
    # The barrier opens only with MAX_METADATA_WORKERS requests in flight: no clock needed.
    assert not gmail_stub.barrier_broken, (
        "expected MAX_METADATA_WORKERS concurrent metadata requests"
    )
    assert 1 < gmail_stub.max_conc <= gmail.MAX_METADATA_WORKERS


@pytest.mark.parametrize(
    "status,expected_code",
    [
        (404, "NOT_FOUND"),
        (429, "RATE_LIMITED"),
        (500, "PROVIDER_UNAVAILABLE"),
    ],
)
def test_error_cancels_pending_work_propagates_code_and_leaks_no_threads(
    gmail_stub, status, expected_code
):
    gmail_stub.message_ids = [f"m{i:02d}" for i in range(50)]
    gmail_stub.rtt = 0.05
    # Fail an early message immediately while other workers are busy and remaining futures are queued.
    gmail_stub.delays["m01"] = 0.0
    gmail_stub.fail_status["m01"] = status
    provider = _make_provider(gmail_stub.server_address[1])

    with pytest.raises(GatewayError) as caught:
        provider.search(Criteria(folder="inbox"), 50, None)

    assert caught.value.code == expected_code
    # Pending queued futures must have been cancelled rather than running all 50 requests.
    assert len(gmail_stub.meta_calls) < 50
    # No worker threads from the metadata pool may remain alive.
    leaked = [t for t in threading.enumerate() if t.name.startswith("gmail-meta")]
    assert leaked == []


def test_concurrent_401_triggers_single_oauth_refresh_and_succeeds(gmail_stub):
    port = gmail_stub.server_address[1]
    gmail_stub.message_ids = [f"m{i:02d}" for i in range(16)]
    gmail_stub.rtt = 0.02
    gmail_stub.token_delay = 0.05
    gmail_stub.valid_token = ""  # forces initial token fetch
    gmail_stub.invalidate_after_list = True

    tokens = oauth.OAuthToken(
        f"http://127.0.0.1:{port}/token",
        frozenset({("127.0.0.1", port)}),
        lambda: "FINTO-client-id",
        lambda: "FINTO-refresh",
        client_secret=lambda: "FINTO-client-secret",
        allow_loopback_http=True,
    )
    provider = _make_provider(port, token=tokens.token, refresh=tokens.refresh)

    results, cursor = provider.search(Criteria(folder="inbox"), 16, None)

    assert cursor is None
    assert [r.native_id for r in results] == gmail_stub.message_ids
    # 1 initial token fetch (for list) + 1 deduplicated refresh (for concurrent 401s on metadata)
    assert len(gmail_stub.token_requests) == 2


def test_asc_zero_and_one_message_execute_inline_without_thread_pool(
    gmail_stub, monkeypatch
):
    def fail_executor(*args, **kwargs):
        raise AssertionError(
            "ThreadPoolExecutor must not be instantiated for <= 1 messages"
        )

    monkeypatch.setattr(gmail, "ThreadPoolExecutor", fail_executor)
    provider = _make_provider(gmail_stub.server_address[1])

    # 0 messages
    gmail_stub.message_ids = []
    results, cursor = provider.search(Criteria(folder="inbox", order="asc"), 20, None)
    assert results == []
    assert cursor is None
    assert gmail_stub.meta_calls == []

    # 1 message
    gmail_stub.message_ids = ["m0"]
    results, cursor = provider.search(Criteria(folder="inbox", order="asc"), 20, None)
    assert [r.native_id for r in results] == ["m0"]
    assert cursor is None
    assert gmail_stub.meta_calls == ["m0"]

    # Multiple messages, unbounded limit=1 -> runs inline without thread pool
    gmail_stub.meta_calls.clear()
    gmail_stub.message_ids = ["m_new", "m_old"]  # newest-first from Gmail API
    results, cursor = provider.search(Criteria(folder="inbox", order="asc"), 1, None)
    assert [r.native_id for r in results] == ["m_old"]
    assert cursor is not None and cursor.endswith(":1")
    assert gmail_stub.meta_calls == ["m_old"]

    # Resuming cursor with 1 remaining ID -> runs inline without thread pool
    gmail_stub.meta_calls.clear()
    results, cursor = provider.search(Criteria(folder="inbox", order="asc"), 20, cursor)
    assert [r.native_id for r in results] == ["m_new"]
    assert cursor is None
    assert gmail_stub.meta_calls == ["m_new"]


def test_asc_preserves_exact_order_out_of_order_and_resumes_discarded_tail(
    gmail_stub, monkeypatch
):
    # Ascending order: r0..r4 (rejected), m0..m14 (in range). Gmail returns newest-first.
    t_rejected = int(
        datetime.datetime(2026, 12, 16, 8, 0, tzinfo=datetime.UTC).timestamp() * 1000
    )
    t_in_range = int(
        datetime.datetime(2026, 12, 16, 12, 0, tzinfo=datetime.UTC).timestamp() * 1000
    )
    asc_ids = [f"r{i:02d}" for i in range(5)] + [f"m{i:02d}" for i in range(15)]
    gmail_stub.message_ids = list(reversed(asc_ids))
    # Earlier ascending messages take longer so later messages in each chunk complete first.
    gmail_stub.delays = {
        mid: (len(asc_ids) - idx) * 0.004 for idx, mid in enumerate(asc_ids)
    }
    gmail_stub.metadata = {
        mid: {
            "internalDate": str(
                t_rejected if mid.startswith("r") else t_in_range + idx * 1000
            ),
            "sizeEstimate": 500 + idx,
            "snippet": f"Snippet {mid}",
            "payload": {
                "headers": [
                    {"name": "Subject", "value": f"Subject {mid}"},
                    {"name": "From", "value": f"Sender <{mid}@example.test>"},
                    {"name": "To", "value": "io@example.test"},
                ]
            },
        }
        for idx, mid in enumerate(asc_ids)
    }

    created_executors = 0
    real_executor = gmail.ThreadPoolExecutor

    def counting_executor(*args, **kwargs):
        nonlocal created_executors
        created_executors += 1
        return real_executor(*args, **kwargs)

    monkeypatch.setattr(gmail, "ThreadPoolExecutor", counting_executor)

    provider = _make_provider(gmail_stub.server_address[1])
    criteria = Criteria(
        folder="inbox",
        order="asc",
        after=datetime.datetime(2026, 12, 16, 10, 0, tzinfo=datetime.UTC),
    )

    # Page 1 (limit=5): chunk 1 fetches r00..r04 + m00..m02 (8 items, 3 matches),
    # chunk 2 fetches m03..m10 (8 items, reaches limit at m04, discards m05..m10).
    page1, cursor1 = provider.search(criteria, 5, None)
    assert [r.native_id for r in page1] == [f"m{i:02d}" for i in range(5)]
    assert cursor1 is not None and cursor1.endswith(":10")
    # Single executor reused across both chunks of page 1.
    assert created_executors == 1
    # Tail items m05..m10 were prefetched in chunk 2 and discarded.
    assert "m05" in gmail_stub.meta_calls

    # Page 2 must resume at offset 10, returning discarded m05 first.
    page2, cursor2 = provider.search(criteria, 5, cursor1)
    assert [r.native_id for r in page2] == [f"m{i:02d}" for i in range(5, 10)]
    assert cursor2 is not None and cursor2.endswith(":15")

    # Page 3 returns remaining m10..m14 and finishes with cursor=None.
    page3, cursor3 = provider.search(criteria, 5, cursor2)
    assert [r.native_id for r in page3] == [f"m{i:02d}" for i in range(10, 15)]
    assert cursor3 is None


def test_asc_50_message_benchmark_under_250ms_and_bounded_concurrency(gmail_stub):
    asc_ids = [f"m{i:02d}" for i in range(50)]
    gmail_stub.message_ids = list(reversed(asc_ids))  # Gmail API returns newest-first
    gmail_stub.rtt = 0.020

    def elapsed_ms() -> float:
        gmail_stub.list_calls = 0
        gmail_stub.meta_calls.clear()
        gmail_stub.max_conc = 0
        gmail_stub.stretches.clear()
        provider = _make_provider(gmail_stub.server_address[1])
        start = time.perf_counter()
        results, cursor = provider.search(
            Criteria(folder="inbox", order="asc"), 50, None
        )
        elapsed = (time.perf_counter() - start) * 1000.0

        assert cursor is None
        assert [r.native_id for r in results] == asc_ids
        assert gmail_stub.list_calls == 1
        assert len(gmail_stub.meta_calls) == 50
        assert 1 < gmail_stub.max_conc <= gmail.MAX_METADATA_WORKERS
        return elapsed / wait_stretch(gmail_stub)

    measured = measure_until(elapsed_ms, lambda ms: ms < 250.0)
    assert min(measured) < 250.0, (
        f"50-message asc search took {measured} ms (limit 250 ms)"
    )


def test_asc_boundary_rejections_parallel_exact_order_and_cursor(gmail_stub):
    t_rejected = int(
        datetime.datetime(2026, 12, 16, 8, 0, tzinfo=datetime.UTC).timestamp() * 1000
    )
    t_match = int(
        datetime.datetime(2026, 12, 16, 12, 0, tzinfo=datetime.UTC).timestamp() * 1000
    )
    rejected_ids = [f"r{i:03d}" for i in range(100)]
    match_ids = [f"m{i:03d}" for i in range(52)]
    asc_ids = rejected_ids + match_ids
    gmail_stub.message_ids = list(reversed(asc_ids))
    gmail_stub.rtt = 0.020
    gmail_stub.metadata = {
        mid: {
            "internalDate": str(t_rejected if mid.startswith("r") else t_match),
            "sizeEstimate": 256,
            "snippet": f"Snippet {mid}",
            "payload": {"headers": [{"name": "Subject", "value": f"Subject {mid}"}]},
        }
        for mid in asc_ids
    }
    criteria = Criteria(
        folder="inbox",
        order="asc",
        after=datetime.datetime(2026, 12, 16, 10, 0, tzinfo=datetime.UTC),
    )

    runs = []

    def elapsed_ms() -> float:
        gmail_stub.meta_calls.clear()
        gmail_stub.max_conc = 0
        gmail_stub.stretches.clear()
        provider = _make_provider(gmail_stub.server_address[1])
        start = time.perf_counter()
        results, cursor = provider.search(criteria, 50, None)
        elapsed = (time.perf_counter() - start) * 1000.0

        assert [r.native_id for r in results] == match_ids[:50]
        assert cursor is not None and cursor.endswith(":150")
        assert len(gmail_stub.meta_calls) == 150
        assert 1 < gmail_stub.max_conc <= gmail.MAX_METADATA_WORKERS
        runs.append((provider, cursor))
        return elapsed / wait_stretch(gmail_stub)

    measured = measure_until(elapsed_ms, lambda ms: ms < 700.0)
    assert min(measured) < 700.0, (
        f"asc boundary-rejection search took {measured} ms (limit 700 ms)"
    )

    # Resuming returns the remaining 2 matches and terminates cleanly.
    provider, cursor = runs[-1]
    page2, cursor2 = provider.search(criteria, 50, cursor)
    assert [r.native_id for r in page2] == match_ids[50:]
    assert cursor2 is None


@pytest.mark.parametrize(
    "status,expected_code",
    [
        (404, "NOT_FOUND"),
        (429, "RATE_LIMITED"),
        (500, "PROVIDER_UNAVAILABLE"),
    ],
)
def test_asc_error_cancels_pending_work_propagates_code_and_leaks_no_threads(
    gmail_stub, status, expected_code
):
    asc_ids = [f"m{i:02d}" for i in range(50)]
    gmail_stub.message_ids = list(reversed(asc_ids))
    gmail_stub.rtt = 0.05
    # Fail an early ascending message immediately while other workers are busy and futures are queued.
    gmail_stub.delays["m01"] = 0.0
    gmail_stub.fail_status["m01"] = status
    provider = _make_provider(gmail_stub.server_address[1])

    with pytest.raises(GatewayError) as caught:
        provider.search(Criteria(folder="inbox", order="asc"), 50, None)

    assert caught.value.code == expected_code
    assert len(gmail_stub.meta_calls) < 50
    leaked = [t for t in threading.enumerate() if t.name.startswith("gmail-meta")]
    assert leaked == []


def test_asc_concurrent_401_triggers_single_oauth_refresh_and_succeeds(gmail_stub):
    port = gmail_stub.server_address[1]
    asc_ids = [f"m{i:02d}" for i in range(16)]
    gmail_stub.message_ids = list(reversed(asc_ids))
    gmail_stub.rtt = 0.02
    gmail_stub.token_delay = 0.05
    gmail_stub.valid_token = ""  # forces initial token fetch
    gmail_stub.invalidate_after_list = True

    tokens = oauth.OAuthToken(
        f"http://127.0.0.1:{port}/token",
        frozenset({("127.0.0.1", port)}),
        lambda: "FINTO-client-id",
        lambda: "FINTO-refresh",
        client_secret=lambda: "FINTO-client-secret",
        allow_loopback_http=True,
    )
    provider = _make_provider(port, token=tokens.token, refresh=tokens.refresh)

    results, cursor = provider.search(Criteria(folder="inbox", order="asc"), 16, None)

    assert cursor is None
    assert [r.native_id for r in results] == asc_ids
    # 1 initial token fetch (for list) + 1 deduplicated refresh (for concurrent 401s on metadata)
    assert len(gmail_stub.token_requests) == 2
