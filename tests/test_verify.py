"""Unit, concurrency, cache-invalidation, and leak tests for in-process verification and KeyCache."""

from __future__ import annotations

import base64
import ctypes
import json
import os
import resource
import subprocess
import tempfile
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

from mailgw import config
from mailgw import verify as verify_mod
from mailgw.__main__ import build_app
from mailgw.errors import GatewayError
from mailgw.gate import Gate
from mailgw.history import History
from mailgw.service import MailService
from mailgw.verify import KeyCache, KeyError_, pem_to_der, verify


def _gen_keypair(folder, name: str) -> tuple[str, bytes, bytes]:
    priv = str(folder / f"{name}.key")
    subprocess.run(
        [
            "/usr/bin/openssl",
            "ecparam",
            "-name",
            "prime256v1",
            "-genkey",
            "-noout",
            "-out",
            priv,
        ],
        check=True,
        capture_output=True,
    )
    pem = subprocess.run(
        ["/usr/bin/openssl", "ec", "-in", priv, "-pubout"],
        check=True,
        capture_output=True,
    ).stdout
    return priv, pem, pem_to_der(pem)


def _sign(priv: str, message: bytes) -> bytes:
    return subprocess.run(
        ["/usr/bin/openssl", "dgst", "-sha256", "-sign", priv],
        input=message,
        check=True,
        capture_output=True,
    ).stdout


def _write_keys_file(
    path, approval_der: bytes, channel_der: bytes, mode: int = 0o644
) -> None:
    payload = json.dumps(
        {
            "approval": base64.b64encode(approval_der).decode("ascii"),
            "channel": base64.b64encode(channel_der).decode("ascii"),
        }
    ).encode("utf-8")
    tmp = f"{path}.tmp.{os.getpid()}.{time.monotonic_ns()}"
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, mode)
    with os.fdopen(fd, "wb") as handle:
        handle.write(payload)
    os.chmod(tmp, mode)
    os.replace(tmp, path)


@pytest.fixture(scope="module")
def keypairs(tmp_path_factory):
    folder = tmp_path_factory.mktemp("verify-keys")
    return (
        _gen_keypair(folder, "a"),
        _gen_keypair(folder, "b"),
        _gen_keypair(folder, "c"),
    )


@pytest.fixture
def trusted_dir(tmp_path):
    """Create a trusted directory hierarchy under /tmp owned by current uid with 0700 perms."""
    base = tmp_path / "trusted"
    base.mkdir(mode=0o700)
    # Ensure intermediate pytest tmp_path dirs are not group/world writable
    cur = base
    while cur != cur.parent:
        info = os.lstat(cur)
        if info.st_uid == os.getuid() and (info.st_mode & 0o022):
            os.chmod(cur, info.st_mode & ~0o022)
        cur = cur.parent
    return base


# ---- verify() correctness -------------------------------------------------------------------


def test_verify_valid_and_invalid_signatures(keypairs):
    (priv_a, pem_a, _), (_, pem_b, _), _ = keypairs
    messages = [
        b"",
        b"mailgw-approval-v2\nbot-a\ncreate_draft\n" + b"0" * 64 + b"\nnonce\n12345\n",
        b"\x00\x01\x02embedded\x00nul\x00bytes\xff",
        b"x" * 65536,
    ]
    for msg in messages:
        sig = _sign(priv_a, msg)
        assert verify(pem_a, msg, sig) is True
        # Mutated message
        assert verify(pem_a, msg + b"!", sig) is False
        # Mutated signature (flip last byte)
        bad_sig = sig[:-1] + bytes([sig[-1] ^ 0x01])
        assert verify(pem_a, msg, bad_sig) is False
        # Wrong key
        assert verify(pem_b, msg, sig) is False
        # Truncated DER signature
        assert verify(pem_a, msg, sig[:12]) is False
        assert verify(pem_a, msg, sig[:-3]) is False


def test_verify_rejects_malformed_inputs(keypairs):
    (priv_a, pem_a, _), _, _ = keypairs
    msg = b"hello"
    sig = _sign(priv_a, msg)

    # Signature length bounds
    assert verify(pem_a, msg, b"") is False
    assert verify(pem_a, msg, b"\x30" * 7) is False
    assert verify(pem_a, msg, b"\x30" * 81) is False
    # Malformed DER inside length bounds
    assert verify(pem_a, msg, b"\x00" * 32) is False
    assert verify(pem_a, msg, b"\x30\x44" + b"\x00" * 68) is False
    # Invalid PEM / non-P256 key
    assert verify(b"not a pem", msg, sig) is False
    assert (
        verify(
            b"-----BEGIN PUBLIC KEY-----\nAAAA\n-----END PUBLIC KEY-----\n", msg, sig
        )
        is False
    )
    # Wrong types
    assert verify("not-bytes", msg, sig) is False  # type: ignore[arg-type]
    assert verify(pem_a, "not-bytes", sig) is False  # type: ignore[arg-type]
    assert verify(pem_a, msg, "not-bytes") is False  # type: ignore[arg-type]


def test_verify_spawns_no_subprocess_and_creates_no_tempdir(keypairs, monkeypatch):
    (priv_a, pem_a, _), _, _ = keypairs
    msg = b"no-subprocess-or-tempdir"
    sig = _sign(priv_a, msg)

    def forbidden(*args, **kwargs):
        raise AssertionError("verify() must not spawn subprocesses or create temp dirs")

    monkeypatch.setattr(subprocess, "run", forbidden)
    monkeypatch.setattr(subprocess, "Popen", forbidden)
    monkeypatch.setattr(tempfile, "TemporaryDirectory", forbidden)
    monkeypatch.setattr(tempfile, "mkdtemp", forbidden)

    assert verify(pem_a, msg, sig) is True
    assert verify(pem_a, b"wrong", sig) is False


def test_verify_concurrent_and_no_memory_leak(keypairs):
    (priv_a, pem_a, _), _, _ = keypairs
    msg = b"rss-stability-check"
    sig = _sign(priv_a, msg)
    bad_sig = sig[:-1] + bytes([sig[-1] ^ 0xFF])

    # Warm up backend initialization
    assert verify(pem_a, msg, sig) is True
    assert verify(pem_a, msg, bad_sig) is False

    # Concurrent 4-thread check
    def worker(i: int) -> bool:
        return (
            verify(pem_a, msg, sig) if i % 2 == 0 else (not verify(pem_a, msg, bad_sig))
        )

    with ThreadPoolExecutor(max_workers=4) as pool:
        assert all(pool.map(worker, range(200)))

    # 10,000 iterations RSS check (valid + invalid to exercise error paths too)
    def rss_kb() -> int:
        if os.path.exists("/proc/self/statm"):
            with open("/proc/self/statm", encoding="ascii") as f:
                pages = int(f.read().split()[1])
            return (pages * os.sysconf("SC_PAGE_SIZE")) // 1024
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss

    # Run a small batch first so allocator arenas stabilize
    for _ in range(500):
        assert verify(pem_a, msg, sig) is True
        assert verify(pem_a, msg, bad_sig) is False
    before_kb = rss_kb()
    for _ in range(5000):
        assert verify(pem_a, msg, sig) is True
        assert verify(pem_a, msg, bad_sig) is False
    after_kb = rss_kb()
    # Allow small allocator variance, fail on any real native handle leak
    assert after_kb - before_kb < 4096, (
        f"RSS grew by {after_kb - before_kb} KiB over 10,000 calls"
    )


# ---- acl_allows() CDLL caching --------------------------------------------------------------


def test_acl_allows_initializes_cdll_once(monkeypatch):
    calls = []

    class FakeLibc:
        class _Fn:
            def __init__(self, fn):
                self._fn = fn
                self.argtypes = None
                self.restype = None

            def __call__(self, *args):
                return self._fn(*args)

        def __init__(self):
            self.acl_get_link_np = self._Fn(
                lambda path, typ: (ctypes.set_errno(2), None)[1]
            )
            self.acl_to_text = self._Fn(lambda acl, lp: None)
            self.acl_free = self._Fn(lambda ptr: 0)

    def fake_cdll(name, use_errno=False):
        calls.append((name, use_errno))
        return FakeLibc()

    monkeypatch.setattr(verify_mod, "_acl_libc", None)
    monkeypatch.setattr(verify_mod.sys, "platform", "darwin")
    monkeypatch.setattr(verify_mod.ctypes, "CDLL", fake_cdll)

    for _ in range(5):
        assert verify_mod.acl_allows("/tmp") is False
    assert len(calls) == 1


# ---- KeyCache -------------------------------------------------------------------------------


def test_key_cache_hits_and_reloads_on_create_and_replace(
    trusted_dir, keypairs, monkeypatch
):
    (_, pem_a, der_a), (_, pem_b, der_b), (_, pem_c, der_c) = keypairs
    keys_path = trusted_dir / "keys.json"
    cache = KeyCache(str(keys_path), owner_uid=os.getuid())

    # Initially missing -> raises KeyError_
    with pytest.raises(KeyError_):
        cache()

    # Count actual load_keys invocations
    load_count = 0
    real_load_keys = verify_mod.load_keys

    def counting_load_keys(path, owner_uid=0):
        nonlocal load_count
        load_count += 1
        return real_load_keys(path, owner_uid)

    monkeypatch.setattr(verify_mod, "load_keys", counting_load_keys)

    # Create keys.json -> immediately detected and loaded
    _write_keys_file(keys_path, der_a, der_b)
    assert cache() == (pem_a, pem_b)
    assert load_count == 1

    # Repeated calls hit cache without calling load_keys()
    for _ in range(20):
        assert cache() == (pem_a, pem_b)
    assert load_count == 1

    # Atomic replacement -> cache misses and reloads updated keys
    _write_keys_file(keys_path, der_c, der_b)
    assert cache() == (pem_c, pem_b)
    assert load_count == 2

    # Subsequent calls hit cache again
    assert cache() == (pem_c, pem_b)
    assert load_count == 2

    # Explicit invalidate() forces reload
    cache.invalidate()
    assert cache() == (pem_c, pem_b)
    assert load_count == 3


def test_key_cache_rejects_after_chmod_or_symlink_on_file_or_ancestor(
    trusted_dir, keypairs
):
    (_, pem_a, der_a), (_, pem_b, der_b), _ = keypairs
    sub = trusted_dir / "sub"
    sub.mkdir(mode=0o700)
    keys_path = sub / "keys.json"
    _write_keys_file(keys_path, der_a, der_b)

    cache = KeyCache(str(keys_path), owner_uid=os.getuid())
    assert cache() == (pem_a, pem_b)

    # 1. chmod keys.json to group/world writable -> rejected immediately
    os.chmod(keys_path, 0o664)
    with pytest.raises(KeyError_):
        cache()
    os.chmod(keys_path, 0o644)
    assert cache() == (pem_a, pem_b)

    # 2. chmod ancestor directory to group/world writable -> rejected immediately
    os.chmod(sub, 0o775)
    with pytest.raises(KeyError_):
        cache()
    os.chmod(sub, 0o700)
    assert cache() == (pem_a, pem_b)

    # 3. Replace keys.json with a symlink -> rejected immediately
    target = trusted_dir / "real-keys.json"
    _write_keys_file(target, der_a, der_b)
    keys_path.unlink()
    keys_path.symlink_to(target)
    with pytest.raises(KeyError_):
        cache()
    keys_path.unlink()
    _write_keys_file(keys_path, der_a, der_b)
    assert cache() == (pem_a, pem_b)

    # 4. Replace ancestor directory with a symlink -> rejected immediately
    moved = trusted_dir / "moved-sub"
    sub.rename(moved)
    sub.symlink_to(moved)
    with pytest.raises(KeyError_):
        cache()


def test_build_app_reload_invalidates_key_cache(trusted_dir, keypairs, monkeypatch):
    (_, pem_a, der_a), (_, pem_b, der_b), _ = keypairs
    keys_path = trusted_dir / "keys.json"
    _write_keys_file(keys_path, der_a, der_b)

    # Use current uid so load_keys succeeds without root in unit test
    real_load_keys = verify_mod.load_keys
    calls = 0

    def counting_load(path, owner_uid=0):
        nonlocal calls
        calls += 1
        return real_load_keys(path, owner_uid=os.getuid())

    monkeypatch.setattr(verify_mod, "load_keys", counting_load)

    raw = {
        "socket_path": str(trusted_dir / "s"),
        "allowed_uids": [os.getuid()],
        "secrets_dir": str(trusted_dir),
        "keys_file": str(keys_path),
        "accounts": {},
    }
    cfg = config.build(raw)
    service = MailService({}, enabled_tools=sorted(cfg.enabled_tools))
    app = build_app(str(trusted_dir / "config.json"), cfg, service, load=lambda: cfg)

    assert app.gate._keys() == (pem_a, pem_b)
    assert app.gate._keys() == (pem_a, pem_b)
    assert calls == 1

    # SIGHUP calls app.reload() -> must invalidate KeyCache
    assert app.reload() is True
    assert app.gate._keys() == (pem_a, pem_b)
    assert calls == 2


# ---- Gate._open() lock concurrency ----------------------------------------------------------


def test_gate_open_does_not_hold_changed_lock_during_key_load(keypairs):
    (_, pem_a, _), (_, pem_b, _), _ = keypairs
    entered_load = threading.Event()
    release_load = threading.Event()

    def slow_load_keys():
        entered_load.set()
        assert release_load.wait(timeout=5), "timed out waiting for release"
        return pem_a, pem_b

    service = MailService({})
    gate = Gate(service, slow_load_keys, History(None), state_dir=None, wait=0.1)

    errors = []

    def bot_call():
        try:
            gate.dispatch(
                "create_draft",
                {
                    "account_id": "pec",
                    "to": ["a@example.test"],
                    "subject": "s",
                    "body_text": "b",
                },
                requester="bot-a",
            )
        except GatewayError as exc:
            errors.append(exc.code)

    t = threading.Thread(target=bot_call)
    t.start()

    assert entered_load.wait(timeout=5), "slow_load_keys was not invoked"

    # While slow_load_keys() is blocked, another thread MUST be able to acquire gate.changed
    acquired = threading.Event()

    def concurrent_reader():
        with gate.changed:
            _ = gate.pending()
            gate.bump()
        acquired.set()

    reader = threading.Thread(target=concurrent_reader)
    reader.start()
    try:
        assert acquired.wait(timeout=1.0), (
            "gate.changed was held during uncached key load!"
        )
    finally:
        release_load.set()
        reader.join(timeout=5)
        t.join(timeout=5)

    assert errors == ["APPROVAL_PENDING"] or errors == ["UNKNOWN_ACCOUNT"]
