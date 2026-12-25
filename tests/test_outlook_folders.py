"""Unit, concurrency, security, and benchmark tests for Outlook folder traversal and exclusion lookup."""

import json
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, unquote, urlsplit

import pytest

from fakes import _serve
from mailgw.errors import GatewayError
from mailgw.providers import outlook
from mailgw.providers.base import Criteria
from mailgw.providers.http import HttpTransport
from mailgw.service import MailService


def _make_provider(port: int) -> outlook.OutlookProvider:
    transport = HttpTransport(
        f"http://127.0.0.1:{port}",
        frozenset({("127.0.0.1", port)}),
        outlook.ROUTES,
        lambda: "FINTO-token",
        allow_loopback_http=True,
    )
    return outlook.OutlookProvider("io@outlook.test", transport)


class _OutlookStubHandler(BaseHTTPRequestHandler):
    def log_message(self, *args):
        pass

    def _reply(self, status: int, data: dict):
        body = json.dumps(data).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        s = self.server
        parsed = urlsplit(self.path)
        path = unquote(parsed.path)
        qs = parse_qs(parsed.query)

        with s.lock:
            s.requests.append((self.command, path, qs))

        # Graph v1.0: mailFolder non ha wellKnownName, chiederlo è un errore
        if "wellKnownName" in ",".join(qs.get("$select", [])):
            return self._reply(400, {"error": {"code": "BadRequest"}})

        # Well-known single-folder lookup: /v1.0/me/mailFolders/{deleteditems|junkemail}
        if path in (
            "/v1.0/me/mailFolders/deleteditems",
            "/v1.0/me/mailFolders/junkemail",
        ):
            well_known = path.rsplit("/", 1)[-1]
            with s.lock:
                s.exclusion_calls.append((well_known, qs))
                if s.on_exclusion_enter is not None:
                    hook = s.on_exclusion_enter
                else:
                    hook = None
            if hook is not None:
                hook(well_known)
            delay = s.delays.get(path, s.exclusion_rtt)
            if delay:
                time.sleep(delay)
            with s.lock:
                fail_seq = s.fail_sequence.get(path)
                if fail_seq:
                    status = fail_seq.pop(0)
                    if status != 200:
                        return self._reply(status, {})
                if (
                    well_known in s.well_known_status
                    and s.well_known_status[well_known] != 200
                ):
                    return self._reply(s.well_known_status[well_known], {})
                folder = s.well_known.get(well_known)
            if folder is None:
                return self._reply(404, {})
            return self._reply(200, folder)

        # Root folders list (supports pagination via $skiptoken)
        if path == "/v1.0/me/mailFolders":
            delay = s.delays.get(path, s.rtt)
            if delay:
                time.sleep(delay)
            token = (qs.get("$skiptoken") or [None])[0]
            if s.root_pages is not None:
                idx = int(token) if token is not None else 0
                payload = {"value": s.root_pages[idx]}
                if idx + 1 < len(s.root_pages):
                    payload["@odata.nextLink"] = (
                        f"https://graph.microsoft.com/v1.0/me/mailFolders?$skiptoken={idx + 1}"
                    )
                return self._reply(200, payload)
            return self._reply(200, {"value": s.root_folders})

        # Child folders list
        if path.startswith("/v1.0/me/mailFolders/") and path.endswith("/childFolders"):
            parent_id = path[len("/v1.0/me/mailFolders/") : -len("/childFolders")]
            with s.lock:
                s.child_in_flight += 1
                if s.child_in_flight > s.max_child_conc:
                    s.max_child_conc = s.child_in_flight
                s.child_calls.append((parent_id, qs))
            try:
                delay = s.delays.get(parent_id, s.rtt)
                if delay:
                    time.sleep(delay)
                with s.lock:
                    status = s.child_fail_status.get(parent_id, 200)
                    children = s.children.get(parent_id, [])
                if status != 200:
                    payload = {}
                else:
                    payload = {"value": children}
            finally:
                with s.lock:
                    s.child_in_flight -= 1
            return self._reply(status, payload)

        # All-mail messages search
        if path == "/v1.0/me/messages":
            return self._reply(200, {"value": s.messages})

        return self._reply(404, {})


@pytest.fixture
def outlook_stub():
    server = ThreadingHTTPServer(("127.0.0.1", 0), _OutlookStubHandler)
    server.daemon_threads = True
    server.lock = threading.Lock()
    server.requests = []
    server.exclusion_calls = []
    server.child_calls = []
    server.child_in_flight = 0
    server.max_child_conc = 0
    server.rtt = 0.0
    server.exclusion_rtt = 0.0
    server.delays = {}
    server.root_folders = []
    server.root_pages = None
    server.children = {}
    server.child_fail_status = {}
    server.well_known = {}
    server.well_known_status = {}
    server.fail_sequence = {}
    server.on_exclusion_enter = None
    server.messages = []
    _serve(server)
    yield server
    server.shutdown()
    server.server_close()


def test_parallel_list_folders_benchmark_3x_speedup_and_bounded_concurrency(
    outlook_stub, monkeypatch
):
    # 20 top-level folders each with 1 child folder (20 childFolders GET requests)
    outlook_stub.root_folders = [
        {"id": f"F_{i:02d}", "displayName": f"Folder {i:02d}", "childFolderCount": 1}
        for i in range(20)
    ]
    outlook_stub.children = {
        f"F_{i:02d}": [
            {"id": f"C_{i:02d}", "displayName": f"Child {i:02d}", "childFolderCount": 0}
        ]
        for i in range(20)
    }
    outlook_stub.rtt = 0.030

    # Serial baseline (1 worker)
    monkeypatch.setattr(outlook, "MAX_FOLDER_WORKERS", 1)
    serial_provider = _make_provider(outlook_stub.server_address[1])
    t0 = time.perf_counter()
    serial_folders, serial_trunc = serial_provider.list_folders()
    serial_elapsed = time.perf_counter() - t0
    serial_provider.close()

    # Reset counters and run bounded parallel traversal (4 workers)
    monkeypatch.setattr(outlook, "MAX_FOLDER_WORKERS", 4)
    outlook_stub.requests.clear()
    outlook_stub.child_calls.clear()
    outlook_stub.max_child_conc = 0

    parallel_provider = _make_provider(outlook_stub.server_address[1])
    t1 = time.perf_counter()
    parallel_folders, parallel_trunc = parallel_provider.list_folders()
    parallel_elapsed = time.perf_counter() - t1
    parallel_provider.close()

    assert serial_trunc is False
    assert parallel_trunc is False
    assert len(parallel_folders) == 40
    assert [f.native_id for f in parallel_folders] == [
        f.native_id for f in serial_folders
    ]
    assert 1 < outlook_stub.max_child_conc <= 4
    speedup = serial_elapsed / parallel_elapsed
    assert speedup >= 3.0, (
        f"Expected >=3x speedup on 20 nested folders, got {speedup:.2f}x "
        f"(serial={serial_elapsed * 1000:.1f}ms, parallel={parallel_elapsed * 1000:.1f}ms)"
    )

    # Every folder GET must include $select=id,displayName,wellKnownName,childFolderCount
    folder_reqs = [
        qs
        for _, path, qs in outlook_stub.requests
        if path == "/v1.0/me/mailFolders" or path.endswith("/childFolders")
    ]
    assert len(folder_reqs) == 21
    for qs in folder_reqs:
        assert qs.get("$select") == [
            "id,displayName,childFolderCount,unreadItemCount,totalItemCount"
        ]


def test_list_folders_preserves_deterministic_order_under_out_of_order_delays(
    outlook_stub,
):
    outlook_stub.root_folders = [
        {"id": f"P_{i}", "displayName": f"Parent {i}", "childFolderCount": 2}
        for i in range(6)
    ]
    outlook_stub.children = {
        f"P_{i}": [
            {"id": f"P_{i}_A", "displayName": f"Child {i}A", "childFolderCount": 0},
            {"id": f"P_{i}_B", "displayName": f"Child {i}B", "childFolderCount": 0},
        ]
        for i in range(6)
    }
    # Earlier parents sleep noticeably longer so later parents finish first.
    outlook_stub.delays = {f"P_{i}": (6 - i) * 0.015 for i in range(6)}

    provider = _make_provider(outlook_stub.server_address[1])
    try:
        folders, truncated = provider.list_folders()
    finally:
        provider.close()

    assert truncated is False
    expected_ids = [f"P_{i}" for i in range(6)] + [
        cid for i in range(6) for cid in (f"P_{i}_A", f"P_{i}_B")
    ]
    assert [f.native_id for f in folders] == expected_ids
    for i in range(6):
        by_id = {f.native_id: f for f in folders}
        assert by_id[f"P_{i}_A"].parent_native_id == f"P_{i}"
        assert by_id[f"P_{i}_B"].parent_native_id == f"P_{i}"


def test_list_folders_enforces_max_folders_cap_and_pagination_select(outlook_stub):
    # Paginated root: exactly 200 non-excluded folders + 1 excluded -> truncated must be False
    outlook_stub.root_pages = [
        [
            {"id": f"F_{i:03d}", "displayName": f"Folder {i}", "childFolderCount": 0}
            for i in range(100)
        ],
        [
            {"id": f"F_{i:03d}", "displayName": f"Folder {i}", "childFolderCount": 0}
            for i in range(100, 200)
        ]
        + [
            {
                "id": "F_DEL",
                "displayName": "Deleted Items",
                "wellKnownName": "deleteditems",
                "childFolderCount": 0,
            }
        ],
    ]
    provider = _make_provider(outlook_stub.server_address[1])
    try:
        folders, truncated = provider.list_folders()
    finally:
        provider.close()

    assert len(folders) == 200
    assert truncated is False
    assert len(outlook_stub.requests) == 2
    for _, _, qs in outlook_stub.requests:
        assert qs.get("$select") == [
            "id,displayName,childFolderCount,unreadItemCount,totalItemCount"
        ]

    # Exceeding 200 across multiple child branches -> capped at 200 and truncated=True
    outlook_stub.root_pages = None
    outlook_stub.root_folders = [
        {"id": f"P_{i}", "displayName": f"Parent {i}", "childFolderCount": 50}
        for i in range(5)
    ]
    outlook_stub.children = {
        f"P_{i}": [
            {"id": f"C_{i}_{j}", "displayName": f"Child {i}-{j}", "childFolderCount": 0}
            for j in range(50)
        ]
        for i in range(5)
    }
    provider2 = _make_provider(outlook_stub.server_address[1])
    try:
        folders2, truncated2 = provider2.list_folders()
    finally:
        provider2.close()

    assert len(folders2) == 200
    assert truncated2 is True


def test_cold_all_mail_search_uses_direct_well_known_lookups_only(outlook_stub):
    outlook_stub.well_known = {
        "deleteditems": {"id": "F_DEL"},
        "junkemail": {"id": "F_JUNK"},
    }
    outlook_stub.messages = [
        {
            "id": "M_INBOX",
            "subject": "Keep inbox",
            "parentFolderId": "F_INBOX",
            "receivedDateTime": "2026-12-07T09:00:00Z",
            "hasAttachments": False,
        },
        {
            "id": "M_CUSTOM",
            "subject": "Keep custom",
            "parentFolderId": "F_CUSTOM",
            "receivedDateTime": "2026-12-07T08:00:00Z",
            "hasAttachments": False,
        },
        {
            "id": "M_DEL",
            "subject": "Drop deleted",
            "parentFolderId": "F_DEL",
            "receivedDateTime": "2026-12-07T07:00:00Z",
            "hasAttachments": False,
        },
        {
            "id": "M_JUNK",
            "subject": "Drop junk",
            "parentFolderId": "F_JUNK",
            "receivedDateTime": "2026-12-07T06:00:00Z",
            "hasAttachments": False,
        },
    ]

    provider = _make_provider(outlook_stub.server_address[1])
    try:
        service = MailService({"out": provider})
        res = service.dispatch(
            "search_messages", {"account_id": "out", "folder": "all"}
        )
        subjects = [m["untrusted_content"]["subject"] for m in res["messages"]]
        assert subjects == ["Keep inbox", "Keep custom"]

        # Verify request sequence: 2 direct lookups with $select=id, their subfolders, zero root list
        paths = [path for _, path, _ in outlook_stub.requests]
        assert "/v1.0/me/mailFolders" not in paths
        assert paths == [
            "/v1.0/me/mailFolders/deleteditems",
            "/v1.0/me/mailFolders/junkemail",
            "/v1.0/me/mailFolders/F_JUNK/childFolders",
            "/v1.0/me/mailFolders/F_DEL/childFolders",
            "/v1.0/me/messages",
        ]
        for _, qs in outlook_stub.exclusion_calls:
            assert qs.get("$select") == ["id"]

        # Subsequent search reuses cached exclusion IDs without additional folder lookups
        outlook_stub.requests.clear()
        res2 = service.dispatch(
            "search_messages", {"account_id": "out", "folder": "all"}
        )
        assert [m["untrusted_content"]["subject"] for m in res2["messages"]] == [
            "Keep inbox",
            "Keep custom",
        ]
        assert [path for _, path, _ in outlook_stub.requests] == ["/v1.0/me/messages"]
    finally:
        provider.close()


@pytest.mark.parametrize(
    "present",
    [
        {"junkemail": {"id": "F_JUNK"}},
        {"deleteditems": {"id": "F_DEL"}},
        {},
    ],
)
def test_cold_all_mail_search_fails_when_well_known_folders_are_not_found(
    outlook_stub, present
):
    outlook_stub.well_known = present
    outlook_stub.messages = [
        {
            "id": "M_INBOX",
            "subject": "Keep inbox",
            "parentFolderId": "F_INBOX",
            "receivedDateTime": "2026-12-07T09:00:00Z",
            "hasAttachments": False,
        },
    ]

    provider = _make_provider(outlook_stub.server_address[1])
    try:
        with pytest.raises(GatewayError) as caught:
            provider.search(Criteria(folder="all"), 20, None)
        assert caught.value.code == "PROVIDER_UNAVAILABLE"
        assert "/v1.0/me/messages" not in [path for _, path, _ in outlook_stub.requests]
    finally:
        provider.close()


def test_concurrent_cold_all_mail_searches_single_flight(outlook_stub):
    outlook_stub.well_known = {
        "deleteditems": {"id": "F_DEL"},
        "junkemail": {"id": "F_JUNK"},
    }
    outlook_stub.exclusion_rtt = 0.05
    outlook_stub.messages = [
        {
            "id": "M_INBOX",
            "subject": "Keep inbox",
            "parentFolderId": "F_INBOX",
            "receivedDateTime": "2026-12-07T09:00:00Z",
            "hasAttachments": False,
        },
        {
            "id": "M_DEL",
            "subject": "Drop deleted",
            "parentFolderId": "F_DEL",
            "receivedDateTime": "2026-12-07T07:00:00Z",
            "hasAttachments": False,
        },
        {
            "id": "M_JUNK",
            "subject": "Drop junk",
            "parentFolderId": "F_JUNK",
            "receivedDateTime": "2026-12-07T06:00:00Z",
            "hasAttachments": False,
        },
    ]

    provider = _make_provider(outlook_stub.server_address[1])
    n_callers = 6
    barrier = threading.Barrier(n_callers)

    def worker():
        barrier.wait(timeout=5)
        results, _ = provider.search(Criteria(folder="all"), 20, None)
        return [r.subject for r in results]

    try:
        with ThreadPoolExecutor(max_workers=n_callers) as pool:
            futures = [pool.submit(worker) for _ in range(n_callers)]
            outputs = [f.result(timeout=10) for f in futures]
    finally:
        provider.close()

    assert outputs == [["Keep inbox"]] * n_callers
    # Only one exclusion lookup pair (deleteditems + junkemail) across all 6 concurrent callers
    assert [wk for wk, _ in outlook_stub.exclusion_calls] == [
        "deleteditems",
        "junkemail",
    ]


def test_single_flight_releases_waiters_and_retries_after_transient_error(outlook_stub):
    outlook_stub.well_known = {
        "deleteditems": {"id": "F_DEL"},
        "junkemail": {"id": "F_JUNK"},
    }
    # First deleteditems request returns 500; subsequent requests succeed
    outlook_stub.fail_sequence["/v1.0/me/mailFolders/deleteditems"] = [500]
    outlook_stub.messages = [
        {
            "id": "M_INBOX",
            "subject": "Keep inbox",
            "parentFolderId": "F_INBOX",
            "receivedDateTime": "2026-12-07T09:00:00Z",
            "hasAttachments": False,
        },
        {
            "id": "M_DEL",
            "subject": "Drop deleted",
            "parentFolderId": "F_DEL",
            "receivedDateTime": "2026-12-07T07:00:00Z",
            "hasAttachments": False,
        },
    ]

    leader_entered = threading.Event()
    release_leader = threading.Event()
    first_call = [True]

    def hook(well_known):
        if well_known == "deleteditems" and first_call[0]:
            first_call[0] = False
            leader_entered.set()
            release_leader.wait(timeout=5)

    outlook_stub.on_exclusion_enter = hook
    provider = _make_provider(outlook_stub.server_address[1])

    leader_outcome: list = []
    waiter_outcome: list = []

    def run_leader():
        try:
            leader_outcome.append(
                ("ok", provider.search(Criteria(folder="all"), 20, None))
            )
        except GatewayError as exc:
            leader_outcome.append(("err", exc.code))

    def run_waiter():
        try:
            res, _ = provider.search(Criteria(folder="all"), 20, None)
            waiter_outcome.append(("ok", [r.subject for r in res]))
        except GatewayError as exc:
            waiter_outcome.append(("err", exc.code))

    try:
        t1 = threading.Thread(target=run_leader)
        t1.start()
        assert leader_entered.wait(timeout=5)

        t2 = threading.Thread(target=run_waiter)
        t2.start()
        # Give t2 a moment to block on the single-flight event
        time.sleep(0.05)
        release_leader.set()

        t1.join(timeout=5)
        t2.join(timeout=5)
        assert not t1.is_alive() and not t2.is_alive()

        # Leader received the 500 error; waiter was released cleanly, retried, and succeeded
        assert leader_outcome == [("err", "PROVIDER_UNAVAILABLE")]
        assert waiter_outcome == [("ok", ["Keep inbox"])]
        assert provider._excluded_loaded is True
    finally:
        provider.close()


def test_list_folders_display_name_exclusions_add_to_all_mail_search(outlook_stub):
    # Folder excluded only by displayName (no wellKnownName)
    outlook_stub.well_known = {
        "deleteditems": {"id": "F_DEL"},
        "junkemail": {"id": "F_JUNK"},
    }
    outlook_stub.root_folders = [
        {
            "id": "F_INBOX",
            "displayName": "Inbox",
            "wellKnownName": "inbox",
            "childFolderCount": 0,
        },
        {"id": "F_CUSTOM_JUNK", "displayName": "Junk Email", "childFolderCount": 0},
    ]
    outlook_stub.messages = [
        {
            "id": "M_INBOX",
            "subject": "Keep inbox",
            "parentFolderId": "F_INBOX",
            "receivedDateTime": "2026-12-07T09:00:00Z",
            "hasAttachments": False,
        },
        {
            "id": "M_JUNK",
            "subject": "Drop display-name junk",
            "parentFolderId": "F_CUSTOM_JUNK",
            "receivedDateTime": "2026-12-07T06:00:00Z",
            "hasAttachments": False,
        },
    ]

    provider = _make_provider(outlook_stub.server_address[1])
    try:
        folders, _ = provider.list_folders()
        assert [f.native_id for f in folders] == ["F_INBOX"]

        outlook_stub.requests.clear()
        results, _ = provider.search(Criteria(folder="all"), 20, None)
        assert [r.subject for r in results] == ["Keep inbox"]
        # Listing alone is not enough: the direct lookups still run before the search
        assert [path for _, path, _ in outlook_stub.requests][:2] == [
            "/v1.0/me/mailFolders/deleteditems",
            "/v1.0/me/mailFolders/junkemail",
        ]
    finally:
        provider.close()


def test_route_guard_allows_only_well_known_exclusions_and_blocks_batch_and_mutations(
    outlook_stub,
):
    outlook_stub.well_known = {
        "deleteditems": {"id": "F_DEL"},
        "junkemail": {"id": "F_JUNK"},
    }
    provider = _make_provider(outlook_stub.server_address[1])
    try:
        assert provider._http.json(
            "GET", "/v1.0/me/mailFolders/deleteditems", params={"$select": "id"}
        ) == {"id": "F_DEL"}
        assert provider._http.json(
            "GET", "/v1.0/me/mailFolders/junkemail", params={"$select": "id"}
        ) == {"id": "F_JUNK"}

        outlook_stub.requests.clear()
        for method, path in (
            ("GET", "/v1.0/me/mailFolders/inbox"),
            ("GET", "/v1.0/me/mailFolders/F1"),
            ("POST", "/v1.0/$batch"),
            ("POST", "/v1.0/me/mailFolders/deleteditems"),
            ("PATCH", "/v1.0/me/mailFolders/deleteditems"),
            ("DELETE", "/v1.0/me/mailFolders/deleteditems"),
            ("DELETE", "/v1.0/me/mailFolders/junkemail"),
        ):
            with pytest.raises(GatewayError) as caught:
                provider._http.request(method, path)
            assert caught.value.code == "INTERNAL"
        assert outlook_stub.requests == []
    finally:
        provider.close()


def test_parallel_list_folders_error_cancels_pending_and_leaks_no_threads(outlook_stub):
    outlook_stub.root_folders = [
        {"id": f"F_{i:02d}", "displayName": f"Folder {i:02d}", "childFolderCount": 1}
        for i in range(20)
    ]
    outlook_stub.rtt = 0.05
    outlook_stub.delays["F_01"] = 0.0
    outlook_stub.child_fail_status["F_01"] = 500

    provider = _make_provider(outlook_stub.server_address[1])
    try:
        with pytest.raises(GatewayError) as caught:
            provider.list_folders()
        assert caught.value.code == "PROVIDER_UNAVAILABLE"
        assert len(outlook_stub.child_calls) < 20
        assert provider._excluded_loaded is False
        leaked = [
            t for t in threading.enumerate() if t.name.startswith("outlook-folders")
        ]
        assert leaked == []
    finally:
        provider.close()


_ITALIAN_ROOT = [
    {"id": "F_IN", "displayName": "Posta in arrivo", "childFolderCount": 0},
    {"id": "F_DEL", "displayName": "Posta eliminata", "childFolderCount": 1},
    {"id": "F_JUNK", "displayName": "Posta indesiderata", "childFolderCount": 0},
]


def _italian_mailbox(stub):
    stub.root_folders = _ITALIAN_ROOT
    stub.well_known = {"deleteditems": {"id": "F_DEL"}, "junkemail": {"id": "F_JUNK"}}
    stub.children = {
        "F_DEL": [{"id": "F_OLD", "displayName": "Vecchie", "childFolderCount": 1}],
        "F_OLD": [
            {
                "id": "F_OLDER",
                "displayName": "Ancora più vecchie",
                "childFolderCount": 0,
            }
        ],
    }
    stub.messages = [
        {
            "id": f"M_{folder}",
            "subject": folder,
            "parentFolderId": folder,
            "receivedDateTime": "2026-12-07T09:00:00Z",
            "hasAttachments": False,
        }
        for folder in ("F_IN", "F_DEL", "F_OLD", "F_OLDER", "F_JUNK")
    ]


def test_list_folders_selects_only_graph_v1_properties(outlook_stub):
    _italian_mailbox(outlook_stub)
    provider = _make_provider(outlook_stub.server_address[1])
    try:
        folders, _ = provider.list_folders()
    finally:
        provider.close()

    assert "F_IN" in [f.native_id for f in folders]
    for _, _, qs in outlook_stub.requests:
        assert qs.get("$select") == [
            "id,displayName,childFolderCount,unreadItemCount,totalItemCount"
        ]


@pytest.mark.parametrize("list_first", [False, True])
def test_all_mail_search_excludes_trash_and_junk_with_italian_names(
    outlook_stub, list_first
):
    _italian_mailbox(outlook_stub)
    provider = _make_provider(outlook_stub.server_address[1])
    try:
        if list_first:
            provider.list_folders()
        results, _ = provider.search(Criteria(folder="all"), 20, None)
    finally:
        provider.close()

    assert [r.subject for r in results] == ["F_IN"]


@pytest.mark.parametrize("broken", ["deleteditems", "junkemail", "subfolders"])
def test_all_mail_search_fails_when_excluded_ids_cannot_be_read(outlook_stub, broken):
    _italian_mailbox(outlook_stub)
    if broken == "subfolders":
        outlook_stub.child_fail_status["F_OLD"] = 500
    else:
        del outlook_stub.well_known[broken]
    provider = _make_provider(outlook_stub.server_address[1])
    try:
        with pytest.raises(GatewayError) as caught:
            provider.search(Criteria(folder="all"), 20, None)
        assert caught.value.code == "PROVIDER_UNAVAILABLE"
        assert "/v1.0/me/messages" not in [path for _, path, _ in outlook_stub.requests]

        # Nessun risultato parziale in memoria: alla lettura riuscita l'esclusione è completa
        outlook_stub.child_fail_status.clear()
        outlook_stub.well_known = {
            "deleteditems": {"id": "F_DEL"},
            "junkemail": {"id": "F_JUNK"},
        }
        results, _ = provider.search(Criteria(folder="all"), 20, None)
        assert [r.subject for r in results] == ["F_IN"]
    finally:
        provider.close()
