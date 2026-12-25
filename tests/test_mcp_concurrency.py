"""Test di concorrenza per McpProxy: pool limitato, lock su stdout, drain su EOF."""

import io
import json
import os
import threading
import time

import pytest

from mailgw_proxy.attachments import AttachmentStore
from mailgw_proxy.mcp import DEFAULT_MAX_WORKERS, McpProxy

DRAFT_ARGS = {
    "account_id": "pec",
    "to": ["a@example.test"],
    "subject": "oggetto",
    "body_text": "corpo",
}


class StubClient:
    """Client finto thread-safe per simulare latenze e blocchi del gateway."""

    def __init__(self, handler):
        self._handler = handler

    def call(self, operation: str, params: dict) -> dict:
        return self._handler(operation, params)


def _start_pipe_proxy(client, max_workers=DEFAULT_MAX_WORKERS, max_inflight=None):
    in_r, in_w = os.pipe()
    out_r, out_w = os.pipe()
    stdin_r = os.fdopen(in_r, "r", encoding="utf-8")
    stdin_w = os.fdopen(in_w, "w", encoding="utf-8")
    stdout_r = os.fdopen(out_r, "r", encoding="utf-8")
    stdout_w = os.fdopen(out_w, "w", encoding="utf-8")

    proxy = McpProxy(
        client,
        AttachmentStore(None, 1024),
        max_workers=max_workers,
        max_inflight=max_inflight,
    )
    thread = threading.Thread(target=proxy.run, args=(stdin_r, stdout_w), daemon=True)
    thread.start()

    def send(payload):
        if isinstance(payload, str):
            stdin_w.write(payload)
        else:
            stdin_w.write(json.dumps(payload) + "\n")
        stdin_w.flush()

    def recv():
        line = stdout_r.readline()
        assert line, "stdout chiuso inattesamente"
        return json.loads(line)

    def close():
        if not stdin_w.closed:
            stdin_w.close()
        thread.join(timeout=5)
        assert not thread.is_alive(), "McpProxy.run non è terminato dopo EOF"
        stdout_w.close()
        stdin_r.close()
        stdout_r.close()

    return send, recv, close, stdin_w, thread


def test_fast_requests_complete_before_slow_create_draft():
    draft_started = threading.Event()
    release_draft = threading.Event()

    def handler(op, params):
        if op == "create_draft":
            draft_started.set()
            assert release_draft.wait(timeout=5)
            return {
                "draft_id": "d_1",
                "account_id": "pec",
                "to": ["a@example.test"],
                "cc": [],
                "note": "Bozza non inviata.",
            }
        if op == "list_accounts":
            time.sleep(0.01)
            return {
                "accounts": [
                    {
                        "account_id": "pec",
                        "provider": "pec",
                        "address": "a@pec.test",
                        "status": "ready",
                    }
                ]
            }
        raise AssertionError(f"op inattesa: {op}")

    send, recv, close, _, _ = _start_pipe_proxy(StubClient(handler))
    try:
        send(
            {
                "jsonrpc": "2.0",
                "id": "draft",
                "method": "tools/call",
                "params": {"name": "create_draft", "arguments": DRAFT_ARGS},
            }
        )
        assert draft_started.wait(timeout=2)

        t0 = time.monotonic()
        send({"jsonrpc": "2.0", "id": "ping", "method": "ping"})
        send(
            {
                "jsonrpc": "2.0",
                "id": "list",
                "method": "tools/call",
                "params": {"name": "list_accounts", "arguments": {}},
            }
        )

        first = recv()
        second = recv()
        fast_elapsed = time.monotonic() - t0
        assert {first["id"], second["id"]} == {"ping", "list"}
        assert fast_elapsed < 2.0, (
            f"richieste veloci bloccate troppo a lungo: {fast_elapsed:.3f}s"
        )

        # Ora sblocchiamo la bozza e verifichiamo che arrivi per ultima.
        release_draft.set()
        third = recv()
        assert third["id"] == "draft"
        assert third["result"]["isError"] is False
    finally:
        release_draft.set()
        close()


def test_parallel_search_messages_batch_runs_concurrently():
    batch_size = 4
    all_in_flight = threading.Barrier(batch_size, timeout=5.0)
    barrier_broken = threading.Event()
    lock = threading.Lock()
    active = 0
    peak = 0

    def handler(op, params):
        nonlocal active, peak
        assert op == "search_messages"
        with lock:
            active += 1
            peak = max(peak, active)
        try:
            try:
                all_in_flight.wait()
            except threading.BrokenBarrierError:
                barrier_broken.set()
                raise
            return {
                "messages": [{"message_id": f"m_{params.get('text', '')}"}],
                "next_cursor": None,
            }
        finally:
            with lock:
                active -= 1

    send, recv, close, _, _ = _start_pipe_proxy(StubClient(handler))
    try:
        for i in range(batch_size):
            send(
                {
                    "jsonrpc": "2.0",
                    "id": f"s-{i}",
                    "method": "tools/call",
                    "params": {
                        "name": "search_messages",
                        "arguments": {"account_id": "pec", "text": str(i)},
                    },
                }
            )
        responses = [recv() for _ in range(batch_size)]

        assert not barrier_broken.is_set(), (
            "attesa esecuzione parallela: tutte e 4 le richieste devono sovrapporsi"
        )
        assert peak == batch_size
        for r in responses:
            assert r["result"]["isError"] is False
        by_id = {
            r["id"]: json.loads(r["result"]["content"][0]["text"]) for r in responses
        }
        assert set(by_id) == {f"s-{i}" for i in range(batch_size)}
        for i in range(batch_size):
            assert by_id[f"s-{i}"]["messages"][0]["message_id"] == f"m_{i}"
    finally:
        all_in_flight.abort()
        close()


def test_concurrent_stdout_framing_has_no_corrupted_lines():
    total = 32

    def handler(op, params):
        if op == "get_capabilities":
            time.sleep(0.005)
            return {"enabled_tools": ["list_accounts", "search_messages"]}
        idx = int(params["text"])
        time.sleep(0.005 * ((idx % 4) + 1))
        return {
            "messages": [{"message_id": f"m_{idx}", "pad": "x" * (200 + idx * 17)}],
            "next_cursor": None,
        }

    requests = []
    for i in range(total):
        if i % 5 == 0:
            requests.append(
                {"jsonrpc": "2.0", "id": f"list-{i}", "method": "tools/list"}
            )
        else:
            requests.append(
                {
                    "jsonrpc": "2.0",
                    "id": i,
                    "method": "tools/call",
                    "params": {
                        "name": "search_messages",
                        "arguments": {"account_id": "pec", "text": str(i)},
                    },
                }
            )

    stdin = io.StringIO("".join(json.dumps(r) + "\n" for r in requests))
    stdout = io.StringIO()
    proxy = McpProxy(StubClient(handler), AttachmentStore(None, 1024), max_workers=8)
    proxy.run(stdin, stdout)

    lines = [line for line in stdout.getvalue().splitlines() if line]
    assert len(lines) == total
    parsed = [json.loads(line) for line in lines]
    seen_ids = [item["id"] for item in parsed]
    expected_ids = [r["id"] for r in requests]
    assert len(seen_ids) == len(set(seen_ids)) == total
    assert set(seen_ids) == set(expected_ids)
    for item in parsed:
        assert item["jsonrpc"] == "2.0"
        assert "result" in item


def test_eof_drains_all_inflight_responses_before_returning():
    in_flight = 6

    def handler(op, params):
        time.sleep(0.08)
        return {"messages": [{"message_id": params["text"]}], "next_cursor": None}

    send, recv, close, stdin_w, thread = _start_pipe_proxy(StubClient(handler))
    try:
        for i in range(in_flight):
            send(
                {
                    "jsonrpc": "2.0",
                    "id": i,
                    "method": "tools/call",
                    "params": {
                        "name": "search_messages",
                        "arguments": {"account_id": "pec", "text": f"m{i}"},
                    },
                }
            )
        # Chiude subito stdin mentre tutte le richieste sono ancora in corso.
        stdin_w.close()
        thread.join(timeout=5)
        assert not thread.is_alive()

        seen = set()
        for _ in range(in_flight):
            resp = recv()
            seen.add(resp["id"])
        assert seen == set(range(in_flight))
    finally:
        close()


def test_local_requests_do_not_block_behind_full_worker_pool():
    workers = 2
    started = threading.Barrier(workers + 1, timeout=5)
    release = threading.Event()

    def handler(op, params):
        started.wait()
        assert release.wait(timeout=5)
        return {"accounts": []}

    send, recv, close, _, _ = _start_pipe_proxy(
        StubClient(handler), max_workers=workers
    )
    try:
        for i in range(workers):
            send(
                {
                    "jsonrpc": "2.0",
                    "id": f"slow-{i}",
                    "method": "tools/call",
                    "params": {"name": "list_accounts", "arguments": {}},
                }
            )
        started.wait()  # Tutti i worker sono occupati.

        # Notifica senza id (nessuna risposta) + richieste locali veloci.
        send({"jsonrpc": "2.0", "method": "notifications/initialized"})
        send(
            {
                "jsonrpc": "2.0",
                "id": "init",
                "method": "initialize",
                "params": {"protocolVersion": "2025-06-18"},
            }
        )
        send({"jsonrpc": "2.0", "id": "ping", "method": "ping"})
        send("{json non valido\n")
        send({"jsonrpc": "2.0", "id": "unknown", "method": "nope/method"})

        responses = [recv() for _ in range(4)]
        assert [r["id"] for r in responses] == ["init", "ping", None, "unknown"]
        assert responses[0]["result"]["serverInfo"]["name"] == "mailgw"
        assert responses[1]["result"] == {}
        assert responses[2]["error"]["code"] == -32700
        assert responses[3]["error"]["code"] == -32601

        release.set()
        slow_responses = [recv() for _ in range(workers)]
        assert {r["id"] for r in slow_responses} == {
            f"slow-{i}" for i in range(workers)
        }
    finally:
        release.set()
        close()


def test_bounded_semaphore_caps_concurrency():
    lock = threading.Lock()
    active = 0
    peak = 0

    def handler(op, params):
        nonlocal active, peak
        with lock:
            active += 1
            peak = max(peak, active)
        try:
            time.sleep(0.03)
            return {"accounts": []}
        finally:
            with lock:
                active -= 1

    stdin = io.StringIO(
        "".join(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": i,
                    "method": "tools/call",
                    "params": {"name": "list_accounts", "arguments": {}},
                }
            )
            + "\n"
            for i in range(12)
        )
    )
    stdout = io.StringIO()
    proxy = McpProxy(
        StubClient(handler), AttachmentStore(None, 1024), max_workers=3, max_inflight=4
    )
    proxy.run(stdin, stdout)

    lines = stdout.getvalue().splitlines()
    assert len(lines) == 12
    assert peak <= 3


def test_bounded_semaphore_caps_queued_inflight_tasks():
    first_started = threading.Event()
    release = threading.Event()
    read_count = 0
    third_read = threading.Event()

    def handler(op, params):
        first_started.set()
        assert release.wait(timeout=5)
        return {"accounts": []}

    def lines():
        nonlocal read_count
        for i in range(4):
            read_count += 1
            if read_count == 3:
                third_read.set()
            yield (
                json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": i,
                        "method": "tools/call",
                        "params": {"name": "list_accounts", "arguments": {}},
                    }
                )
                + "\n"
            )

    stdout = io.StringIO()
    proxy = McpProxy(
        StubClient(handler), AttachmentStore(None, 1024), max_workers=1, max_inflight=2
    )
    worker = threading.Thread(target=proxy.run, args=(lines(), stdout), daemon=True)
    worker.start()

    try:
        assert first_started.wait(timeout=2)
        # Con max_inflight=2, la terza richiesta viene letta ma resta bloccata su inflight.acquire()
        # quindi la quarta non viene letta finché non si libera uno slot.
        assert third_read.wait(timeout=2)
        time.sleep(0.05)
        assert read_count == 3
    finally:
        release.set()

    worker.join(timeout=5)
    assert not worker.is_alive()
    assert read_count == 4
    assert len(stdout.getvalue().splitlines()) == 4


def test_subprocess_proxy_stdio_handles_local_requests_and_exits_cleanly():
    import subprocess
    import sys
    from pathlib import Path

    root = Path(__file__).resolve().parents[1]
    proc = subprocess.Popen(
        [
            sys.executable,
            "tests/testproxy.py",
            "--socket",
            "/tmp/nonexistent-mailgw.sock",
        ],
        cwd=root,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env={"PYTHONPATH": str(root / "src"), "PYTHONDONTWRITEBYTECODE": "1"},
    )
    try:
        assert proc.stdin is not None and proc.stdout is not None
        proc.stdin.write(
            json.dumps({"jsonrpc": "2.0", "id": 1, "method": "ping"}) + "\n"
        )
        proc.stdin.write(
            json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 2,
                    "method": "initialize",
                    "params": {"protocolVersion": "2025-06-18"},
                }
            )
            + "\n"
        )
        proc.stdin.flush()
        proc.stdin.close()
        lines = [json.loads(line) for line in proc.stdout.read().splitlines() if line]
        assert proc.wait(timeout=5) == 0
        assert [r["id"] for r in lines] == [1, 2]
        assert lines[0]["result"] == {}
        assert lines[1]["result"]["serverInfo"]["name"] == "mailgw"
    finally:
        if proc.poll() is None:
            proc.kill()
            proc.wait(timeout=5)


def test_invalid_pool_limits_raise_value_error():
    client = StubClient(lambda op, params: {})
    store = AttachmentStore(None, 1024)
    with pytest.raises(ValueError):
        McpProxy(client, store, max_workers=0)
    with pytest.raises(ValueError):
        McpProxy(client, store, max_workers=2, max_inflight=0)


def test_resource_gateway_routing_and_local_templates():
    from mailgw_proxy.mcp import _is_gateway_request

    assert _is_gateway_request({"id": 1, "method": "resources/list"}) is True
    assert (
        _is_gateway_request(
            {
                "id": 2,
                "method": "resources/read",
                "params": {"uri": "mailgw://accounts"},
            }
        )
        is True
    )
    assert _is_gateway_request({"id": 3, "method": "resources/templates/list"}) is False

    workers = 1
    started = threading.Event()
    release = threading.Event()

    def handler(op, params):
        assert op == "list_accounts"
        started.set()
        assert release.wait(timeout=5)
        return {
            "accounts": [
                {
                    "account_id": "pec",
                    "provider": "pec",
                    "address": "a@pec.test",
                    "status": "ready",
                }
            ]
        }

    send, recv, close, _, _ = _start_pipe_proxy(
        StubClient(handler), max_workers=workers
    )
    try:
        send(
            {
                "jsonrpc": "2.0",
                "id": "res-read",
                "method": "resources/read",
                "params": {"uri": "mailgw://accounts"},
            }
        )
        assert started.wait(timeout=2)

        # resources/templates/list is local and must not block behind a saturated worker pool
        send({"jsonrpc": "2.0", "id": "res-tpl", "method": "resources/templates/list"})
        tpl_resp = recv()
        assert tpl_resp["id"] == "res-tpl"
        assert (
            tpl_resp["result"]["resourceTemplates"][0]["uriTemplate"]
            == "mailgw://accounts/{account_id}"
        )

        release.set()
        read_resp = recv()
        assert read_resp["id"] == "res-read"
        assert (
            json.loads(read_resp["result"]["contents"][0]["text"])["accounts"][0][
                "account_id"
            ]
            == "pec"
        )
    finally:
        release.set()
        close()
