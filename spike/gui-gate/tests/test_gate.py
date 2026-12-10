"""Test del gate. Solo stdlib. I test col MailService vero richiedono Python >= 3.10."""
import base64
import json
import os
import socket
import struct
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path[:0] = [str(HERE.parent / "gate"), str(HERE.parents[2] / "src")]
import register_key  # noqa: E402
from gate import Gate, GateError, app_message, signed_message, token_hash  # noqa: E402
from verify import KeyError_, acl_allows, der_to_pem, load_keys, pem_to_der, verify  # noqa: E402

MODERN = sys.version_info >= (3, 10)
DRAFT = {"account_id": "x", "to": ["a@example.test"], "subject": "s", "body_text": "b"}
TOKENS = {"A": "bot-a", "B": "bot-b"}
HASHED = {token_hash(k): v for k, v in TOKENS.items()}


class SoftKey:
    """Chiave P-256 software, solo per i test (la vera sta nel Secure Enclave)."""

    def __init__(self, folder, name):
        self.private = os.path.join(folder, name + ".key")
        run = lambda *a: subprocess.run(["/usr/bin/openssl", *a], check=True, capture_output=True).stdout
        run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", self.private)
        self.pem = run("ec", "-in", self.private, "-pubout")
        self.b64 = base64.b64encode(pem_to_der(self.pem)).decode()

    def sign(self, message):
        return subprocess.run(["/usr/bin/openssl", "dgst", "-sha256", "-sign", self.private],
                              input=message, check=True, capture_output=True).stdout


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = os.path.realpath(self.tmp.name)
        self.key, self.other = SoftKey(self.dir, "approval"), SoftKey(self.dir, "channel")
        self.now, self.calls = 1_000_000.0, []

    def tearDown(self):
        self.tmp.cleanup()

    def gate(self, **kw):
        kw.setdefault("wait", 0)
        kw.setdefault("precheck", lambda op, p: {"account_address": "demo@example.test"})
        kw.setdefault("verify_signature", lambda m, s: verify(self.key.pem, m, s))
        return Gate(lambda op, p: self.calls.append((op, p)) or {"ok": op}, tokens=HASHED,
                    verify_channel=lambda m, s: verify(self.other.pem, m, s),
                    clock=lambda: self.now, **kw)

    def code(self, fn, *args):
        with self.assertRaises(GateError) as caught:
            fn(*args)
        return caught.exception.code

    def ask(self, gate, params=DRAFT, op="create_draft", token="A"):
        self.assertEqual(self.code(gate.dispatch, token, op, params), "APPROVAL_PENDING")
        return gate.pending()[-1]

    def sign(self, item, key=None, **changes):
        item = {**item, **changes}
        return (key or self.key).sign(signed_message(
            item["requester"], item["op"], item["details"].encode(), item["nonce"], item["expires"]))

    def app(self, action, nonce="-", salt="1" * 32, ts=None, key=None):
        ts = int(self.now) if ts is None else ts
        return ts, salt, (key or self.other).sign(app_message(action, nonce, ts, salt))


class Flow(Base):
    def test_token_required_even_for_reads(self):
        gate = self.gate()
        for token in (None, "", "C", 7, "A\ud800"):
            self.assertEqual(self.code(gate.dispatch, token, "list_accounts", {}), "UNAUTHORIZED")
        gate.dispatch("A", "list_accounts", {})
        self.assertEqual(len(self.calls), 1)

    def test_unknown_op_and_hostile_params(self):
        gate = self.gate()
        self.assertEqual(self.code(gate.dispatch, "A", "send_message", {}), "INVALID_ARGUMENT")
        self.assertEqual(self.code(gate.dispatch, "A", "create_draft", {"b": "x" * 70_000}), "LIMIT_EXCEEDED")
        for bad in ({"b": float("nan")}, {"b": "\ud800"}):
            self.assertEqual(self.code(gate.dispatch, "A", "create_draft", bad), "INVALID_ARGUMENT")
        self.assertEqual(gate.pending(), [])

    def test_refused_by_precheck_never_asks(self):
        def precheck(op, params):
            raise ValueError("no")
        gate = self.gate(precheck=precheck)
        self.assertEqual(self.code(gate.dispatch, "A", "create_draft", DRAFT), "INTERNAL")
        self.assertEqual(gate.pending(), [])

    def test_approval_runs_once_for_identical_request(self):
        gate = self.gate()
        item = self.ask(gate)
        gate.approve(item["nonce"], self.sign(item))
        self.assertEqual(gate.dispatch("A", "create_draft", dict(reversed(list(DRAFT.items())))),
                         {"ok": "create_draft"})
        self.assertNotEqual(self.ask(gate)["nonce"], item["nonce"])
        self.assertEqual(len(self.calls), 1)

    def test_replay_and_tampering_rejected(self):
        gate = self.gate()
        first = self.ask(gate)
        signature = self.sign(first)
        changed = first["details"].replace("a@example.test", "z@example.test")
        for change in ({"details": changed}, {"op": "fetch_attachment"}, {"requester": "bot-b"},
                       {"expires": first["expires"] + 1}, {"nonce": "0" * 32}):
            self.assertEqual(self.code(gate.approve, first["nonce"], self.sign(first, **change)), "BAD_SIGNATURE")
        self.assertEqual(self.code(gate.approve, first["nonce"], self.sign(first, self.other)), "BAD_SIGNATURE")
        gate.approve(first["nonce"], signature)
        self.assertEqual(self.code(gate.approve, first["nonce"], signature), "ALREADY_DECIDED")
        gate.dispatch("A", "create_draft", DRAFT)
        self.assertEqual(self.code(gate.approve, first["nonce"], signature), "UNKNOWN_REQUEST")
        second = self.ask(gate)
        self.assertEqual(self.code(gate.approve, second["nonce"], signature), "BAD_SIGNATURE")

    def test_attack_reuse_by_another_requester(self):
        gate = self.gate()
        item = self.ask(gate)
        gate.approve(item["nonce"], self.sign(item))
        other = self.ask(gate, token="B")  # stessi parametri: serve una nuova approvazione
        self.assertEqual(other["requester"], "bot-b")
        self.assertEqual(self.calls, [])
        self.assertEqual(self.code(gate.approve, other["nonce"], self.sign(item)), "BAD_SIGNATURE")
        gate.dispatch("A", "create_draft", DRAFT)  # quella di A resta valida solo per A
        self.assertEqual(len(self.calls), 1)

    def test_attack_one_requester_saturates(self):
        gate = self.gate()
        for n in range(2):
            self.ask(gate, {"n": n})
        for n in range(2, 7):
            self.assertEqual(self.code(gate.dispatch, "A", "create_draft", {"n": n}), "RATE_LIMITED")
        self.ask(gate, token="B")
        self.assertEqual(len(gate.pending()), 3)

    def test_open_and_call_rates_are_per_requester(self):
        gate = self.gate(open_limit=(2, 600), max_pending=9)
        self.ask(gate, {"n": 1})
        self.ask(gate, {"n": 2})
        self.assertEqual(self.code(gate.dispatch, "A", "create_draft", {"n": 3}), "RATE_LIMITED")
        self.ask(gate, {"n": 3}, token="B")
        gate = self.gate(call_limit=(1, 60))
        gate.dispatch("A", "list_accounts", {})
        self.assertEqual(self.code(gate.dispatch, "A", "list_accounts", {}), "RATE_LIMITED")
        gate.dispatch("B", "list_accounts", {})

    def test_waiting_threads_are_capped_per_requester(self):
        gate = self.gate(wait=3, max_waiters=1)
        first = threading.Thread(target=lambda: self.code(gate.dispatch, "A", "create_draft", {"n": 1}))
        first.start()
        while not gate.pending():
            time.sleep(0.01)
        start = time.monotonic()
        self.ask(gate, {"n": 2})
        self.assertLess(time.monotonic() - start, 1)
        gate.app_deny(gate.pending()[0]["nonce"], *self.app("deny", gate.pending()[0]["nonce"]))
        first.join(5)

    def test_attack_fake_signature_does_not_block_gate(self):
        release, entered = threading.Event(), threading.Event()

        def slow(message, signature):
            if signature == b"fake-signature":
                entered.set()
                release.wait(10)
                return False
            return verify(self.key.pem, message, signature)

        gate = self.gate(verify_signature=slow)
        item = self.ask(gate)
        attack = threading.Thread(target=lambda: self.code(gate.approve, item["nonce"], b"fake-signature"))
        attack.start()
        self.assertTrue(entered.wait(5))
        start = time.monotonic()
        gate.dispatch("B", "list_accounts", {})
        gate.approve(item["nonce"], self.sign(item))
        gate.dispatch("A", "create_draft", DRAFT)
        self.assertLess(time.monotonic() - start, 3)
        release.set()
        attack.join(5)
        self.assertEqual(len(self.calls), 2)

    def test_list_and_deny_only_for_app(self):
        gate = self.gate()
        item = self.ask(gate)
        nonce = item["nonce"]
        self.assertEqual(self.code(gate.app_list, *self.app("list", key=self.key)), "UNAUTHORIZED")
        self.assertEqual(self.code(gate.app_deny, nonce, *self.app("deny", nonce, key=self.key)), "UNAUTHORIZED")
        self.assertEqual(self.code(gate.app_deny, nonce, *self.app("list")), "UNAUTHORIZED")
        self.assertEqual(self.code(gate.app_list, *self.app("list", ts=int(self.now) - 31)), "UNAUTHORIZED")
        listing = self.app("list")
        self.assertEqual(len(gate.app_list(*listing)), 1)
        self.assertEqual(self.code(gate.app_list, *listing), "UNAUTHORIZED")  # riuso
        gate.app_deny(nonce, *self.app("deny", nonce, salt="2" * 32))
        self.assertEqual(self.code(gate.dispatch, "A", "create_draft", DRAFT), "APPROVAL_DENIED")

    def test_expired_rejected(self):
        gate = self.gate()
        item = self.ask(gate)
        signature = self.sign(item)
        self.now += 301
        self.assertEqual(self.code(gate.approve, item["nonce"], signature), "UNKNOWN_REQUEST")
        item = self.ask(gate)
        gate.approve(item["nonce"], self.sign(item))
        self.now += 301
        self.ask(gate)
        self.assertEqual(self.calls, [])

    def test_caller_mutation_does_not_change_execution(self):
        gate, params = self.gate(wait=5), json.loads(json.dumps(DRAFT))
        worker = threading.Thread(target=gate.dispatch, args=("A", "create_draft", params))
        worker.start()
        while not gate.pending():
            time.sleep(0.01)
        item = gate.pending()[0]
        params["to"][0] = "z@example.test"
        gate.approve(item["nonce"], self.sign(item))
        worker.join(5)
        self.assertEqual(self.calls[0][1]["to"], ["a@example.test"])


class Keys(Base):
    def setUp(self):
        super().setUp()
        self.me, self.path = os.getuid(), os.path.join(self.dir, "keys.json")
        self.print = register_key.fingerprint(pem_to_der(self.key.pem), pem_to_der(self.other.pem))

    def register(self, typed=None, **kw):
        kw.setdefault("required_uid", self.me)
        return register_key.register(self.key.b64, self.other.b64, ask=lambda: (typed or self.print[:16]) + "\n",
                                     path=self.path, **kw)

    def test_fingerprint_must_match(self):
        for typed in ("0" * 16, self.print[:15], " "):
            with self.assertRaises(KeyError_):
                self.register(typed)
        self.assertFalse(os.path.exists(self.path))
        self.register(self.print[:16].upper())

    def test_register_once_and_load(self):
        self.register()
        with self.assertRaises(KeyError_):
            self.register()
        self.assertEqual([pem_to_der(p) for p in load_keys(self.path, owner_uid=self.me)],
                         [pem_to_der(self.key.pem), pem_to_der(self.other.pem)])
        self.assertEqual(os.stat(self.path).st_mode & 0o777, 0o644)
        self.assertEqual([n for n in os.listdir(self.dir) if n.startswith(".")], [])

    def test_production_refuses_non_root(self):
        with self.assertRaises(KeyError_):
            self.register(required_uid=0)
        self.register()
        with self.assertRaises(KeyError_):
            load_keys(self.path)
        with self.assertRaises(KeyError_):
            der_to_pem(b"\0" * 91)

    def test_symlinks_and_writable_refused(self):
        os.symlink("/dev/null", self.path)
        with self.assertRaises(KeyError_):
            self.register()
        os.unlink(self.path)
        self.register()
        os.symlink(self.path, self.path + ".link")
        with self.assertRaises(KeyError_):
            load_keys(self.path + ".link", owner_uid=self.me)
        for target, mode, back in ((self.path, 0o666, 0o644), (self.dir, 0o777, 0o700)):
            os.chmod(target, mode)
            with self.assertRaises(KeyError_):
                load_keys(self.path, owner_uid=self.me)
            os.chmod(target, back)

    def test_acl_that_grants_is_refused(self):
        self.register()
        self.assertFalse(acl_allows(self.path))
        subprocess.run(["/bin/chmod", "+a", "everyone deny delete", self.path], check=True)
        self.assertFalse(acl_allows(self.path))
        load_keys(self.path, owner_uid=self.me)
        subprocess.run(["/bin/chmod", "-N", self.path], check=True)
        for target in (self.path, self.dir):
            subprocess.run(["/bin/chmod", "+a", "everyone allow write", target], check=True)
            self.assertTrue(acl_allows(target))
            with self.assertRaises(KeyError_):
                load_keys(self.path, owner_uid=self.me)
            subprocess.run(["/bin/chmod", "-N", target], check=True)


class Source(unittest.TestCase):
    """build.sh deve costruire il commit chiesto, non ciò che il repository dice che sia."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.repo = Path(self.tmp.name, "repo")
        self.repo.mkdir()
        self.git("init", "-q")
        Path(self.repo, "gate.py").write_text("buono\n")
        self.git("add", "-A")
        self.git("commit", "-qm", "buono")
        self.commit = self.git("rev-parse", "HEAD")
        self.tree = self.git("rev-parse", "HEAD^{tree}")

    def git(self, *args):
        env = {"PATH": "/usr/bin:/bin", "HOME": self.tmp.name, "GIT_CONFIG_NOSYSTEM": "1",
               "GIT_AUTHOR_NAME": "t", "GIT_AUTHOR_EMAIL": "t@example.test",
               "GIT_COMMITTER_NAME": "t", "GIT_COMMITTER_EMAIL": "t@example.test"}
        return subprocess.run(["/usr/bin/git", "-C", str(self.repo), *args], env=env, check=True,
                              capture_output=True, text=True).stdout.strip()

    def export(self):
        dest = Path(tempfile.mkdtemp(dir=self.tmp.name))
        done = subprocess.run([str(HERE.parent / "export-commit.sh"), str(self.repo), self.commit, str(dest)],
                              capture_output=True, text=True)
        return done, dest

    def test_clean_export(self):
        done, dest = self.export()
        self.assertEqual(done.returncode, 0, done.stderr)
        self.assertEqual(Path(dest, "gate.py").read_text(), "buono\n")

    def test_attack_git_replace(self):
        good = self.git("rev-parse", "HEAD:gate.py")
        Path(self.repo, "gate.py").write_text("alterato\n")
        self.git("replace", good, self.git("hash-object", "-w", "gate.py"))
        # senza protezioni l'attacco riesce: stesso commit, contenuto diverso
        self.assertEqual(self.git("show", self.commit + ":gate.py"), "alterato")
        done, dest = self.export()
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("refs/replace", done.stderr)
        self.assertEqual(list(dest.iterdir()), [])

    def test_attack_info_attributes_and_grafts(self):
        for name in ("attributes", "grafts"):
            path = Path(self.repo, ".git", "info", name)
            path.parent.mkdir(exist_ok=True)
            path.write_text("gate.py export-ignore\n")
            done, _ = self.export()
            self.assertNotEqual(done.returncode, 0)
            self.assertIn(name, done.stderr)
            path.unlink()

    def test_attack_rewritten_object(self):
        good = self.git("rev-parse", "HEAD:gate.py")
        Path(self.repo, "gate.py").write_text("alterato\n")
        bad = self.git("hash-object", "-w", "gate.py")
        target = Path(self.repo, ".git", "objects", good[:2], good[2:])
        content = Path(self.repo, ".git", "objects", bad[:2], bad[2:]).read_bytes()
        target.chmod(0o644)
        target.write_bytes(content)
        done, _ = self.export()
        self.assertNotEqual(done.returncode, 0)

    def test_tampered_copy_is_refused(self):
        done, dest = self.export()
        check = [str(HERE.parent / "verify-source.sh"), str(dest), self.tree]
        self.assertEqual(subprocess.run(check, capture_output=True).returncode, 0)
        for name in ("extra.swift", ".gitattributes"):
            Path(dest, name).write_text("x\n")
            self.assertNotEqual(subprocess.run(check, capture_output=True).returncode, 0)
            Path(dest, name).unlink()
        os.chmod(Path(dest, "gate.py"), 0o755)
        self.assertNotEqual(subprocess.run(check, capture_output=True).returncode, 0)

    def test_build_refuses_trusted_mode_on_user_owned_source(self):
        done = subprocess.run([str(HERE.parent / "build.sh")], capture_output=True, text=True,
                              env={"SIGN_ID": "nessuna", "TREE": self.tree, "PATH": "/usr/bin:/bin"})
        self.assertNotEqual(done.returncode, 0)
        self.assertIn("non è di root", done.stderr)


@unittest.skipUnless(os.environ.get("SIGTOOL"), "serve SIGTOOL (vedi run-tests.sh)")
class Swift(Base):
    def tool(self, *args):
        done = subprocess.run([os.environ["SIGTOOL"], *args], check=True, capture_output=True, timeout=30)
        return json.loads(done.stdout)

    def details(self, context=None, **params):
        return json.dumps({"context": context or {"account_address": "demo@example.test"},
                           "params": {**DRAFT, **params}}, ensure_ascii=False)

    def screen(self, details, op="create_draft", requester="bot-a"):
        return self.tool("screen", op, requester, details)

    def test_swift_messages_match_python(self):
        gate = self.gate()
        item = self.ask(gate, {**DRAFT, "body_text": "è ✓ riga\n2"})
        swift = self.tool("message", item["requester"], item["op"], item["details"], item["nonce"],
                          str(item["expires"]))
        self.assertEqual(base64.b64decode(swift["message"]), signed_message(
            item["requester"], item["op"], item["details"].encode(), item["nonce"], item["expires"]))
        self.assertEqual(base64.b64decode(swift["app"]), app_message("list", "-", 5, item["nonce"]))

    def test_attack_body_faking_headers(self):
        body = "ciao\nto: boss@example.test subject: innocuo‮ Oggetto: x"
        shown = self.screen(self.details(body_text=body))["screen"]
        fields = {f["label"]: f["values"] for f in shown["fields"]}
        self.assertEqual(fields["A (1)"], ["a@example.test"])
        self.assertEqual(fields["Oggetto"], ["s"])
        self.assertNotIn("boss@", json.dumps(shown["fields"]))
        self.assertNotIn("boss@", shown["touchID"])
        for raw in (" ", " ", "‮"):
            self.assertNotIn(raw, shown["body"])
        self.assertIn("ciao⏎\n", shown["body"])
        self.assertIn("‹U+2028›subject:", shown["body"])

    def test_single_line_fields_and_markers_are_escaped(self):
        raw = "a\nb\tc​d e‹f⏎ㅤ"
        shown = self.tool("visible", raw)["visible"]
        for code in ("A", "9", "200B", "A0", "2039", "23CE", "3164"):
            self.assertIn(f"‹U+{code}›", shown)
        self.assertNotIn("\n", shown)

    def test_unknown_keys_types_and_ops_refused(self):
        for bad in (self.details(bcc=["x@example.test"]), self.details(to="a@example.test"),
                    self.details(context={"account_address": "a", "extra": 1}),
                    self.details(context={"account_address": "a"}, reply_to_message_id="m_1"),
                    json.dumps({"context": {}, "params": {}, "x": 1}), "[]", "non json"):
            self.assertIn("refused", self.screen(bad), bad)
        self.assertIn("refused", self.screen(self.details(), op="send_message"))
        self.assertIn("refused", self.screen(self.details(), requester="Utente\nok"))

    def test_touch_id_text_is_specific(self):
        shown = self.screen(self.details(cc=["c@example.test"]))["screen"]
        self.assertIn("bot-a", shown["touchID"])
        self.assertIn("a@example.test e altri 1", shown["touchID"])
        attachment = json.dumps({"context": {"account_address": "d", "filename": "fattura.pdf",
                                             "mime_type": "application/pdf", "size_bytes": 3, "sha256": "00"},
                                 "params": {"account_id": "x", "message_id": "m", "attachment_id": "a"}})
        self.assertIn("fattura.pdf", self.screen(attachment, op="fetch_attachment")["screen"]["touchID"])

    def test_touch_id_text_is_cut_in_the_middle(self):
        name = "fattura.pdf" + "_" * 80 + ".command"
        attachment = json.dumps({"context": {"account_address": "d", "filename": name, "mime_type": "x",
                                             "size_bytes": 1, "sha256": "00"},
                                 "params": {"account_id": "x", "message_id": "m", "attachment_id": "a"}})
        text = self.screen(attachment, op="fetch_attachment")["screen"]["touchID"]
        self.assertIn("«fattura.pdf", text)
        self.assertIn("….", text.replace("_", ""))
        self.assertIn(".command»", text)
        long_to = "a" * 60 + "@" + "b" * 40 + ".example.test"
        self.assertIn(".example.test", self.screen(self.details(to=[long_to]))["screen"]["touchID"])

    def roundtrip(self, mode):
        gate = self.gate()
        item = self.ask(gate)
        message = signed_message(item["requester"], item["op"], item["details"].encode(), item["nonce"],
                                 item["expires"])
        result = self.tool(mode, base64.b64encode(message).decode())
        self.assertIn("signature", result, result)
        self.key.pem = result["pem"].encode() + b"\n"
        gate.approve(item["nonce"], base64.b64decode(result["signature"]))

    def test_cryptokit_software_signature(self):
        self.roundtrip("software")

    def test_secure_enclave_signature(self):
        self.roundtrip("enclave-nopresence")  # chiave di canale: prova formato e hardware

    def test_biometry_key_cannot_sign_without_interaction(self):
        result = self.tool("enclave-biometry", base64.b64encode(b"x").decode())
        self.assertNotIn("signature", result)
        print("\n  firma senza interazione rifiutata:", result["error"])

    def test_app_sends_nothing_to_wrong_peer(self):
        path = os.path.join(tempfile.mkdtemp(dir="/tmp"), "s")  # percorso corto per AF_UNIX
        listener = socket.socket(socket.AF_UNIX)
        self.addCleanup(os.rmdir, os.path.dirname(path))
        self.addCleanup(os.unlink, path)
        self.addCleanup(listener.close)
        listener.bind(path)
        listener.listen(1)
        result = self.tool("peer", path, str(os.getuid() + 1))
        self.assertIn("non è il servizio", result["error"])
        conn, _ = listener.accept()
        with conn:
            self.assertEqual(conn.recv(100), b"")


@unittest.skipUnless(MODERN, "il servizio richiede Python >= 3.10")
class RealService(Base):
    """Il gate davanti al MailService esistente (importato, non modificato), con casella finta."""

    def setUp(self):
        super().setUp()
        self.drafts = []
        self.fresh()
        self.good = {**DRAFT, "account_id": "demo"}

    def fresh(self):
        """Gate e servizio nuovi: limiti per richiedente puliti."""
        from mailgw.service import MailService
        from precheck import make_precheck
        drafts = self.drafts

        class Provider:
            kind, address, supports_reply = "imap", "demo@example.test", False

            def create_draft(self, draft):
                drafts.append(draft)

        self.service = MailService({"demo": Provider()})
        self.real = Gate(self.service.dispatch, lambda m, s: verify(self.key.pem, m, s), tokens=HASHED,
                         verify_channel=lambda m, s: verify(self.other.pem, m, s),
                         precheck=make_precheck(self.service), wait=0)

    def test_invalid_requests_never_reach_the_user(self):
        for change, code in (({"account_id": "nope"}, "UNKNOWN_ACCOUNT"),
                             ({"to": ["non un indirizzo"]}, "INVALID_ARGUMENT"),
                             ({"subject": "a b"}, "INVALID_ARGUMENT"),
                             ({"body_text": "a to: x"}, "INVALID_ARGUMENT"),
                             ({"body_text": "a‮b"}, "INVALID_ARGUMENT"),
                             ({"body_text": "x" * 20_001}, "INVALID_ARGUMENT"),
                             ({"bcc": []}, "INVALID_ARGUMENT")):
            self.fresh()
            self.assertEqual(self.code(self.real.dispatch, "A", "create_draft", {**self.good, **change}), code)
            self.assertEqual(self.real.pending(), [])

    def test_approved_draft_runs_once(self):
        item = self.ask(self.real, self.good)
        self.real.approve(item["nonce"], self.sign(item))
        self.real.dispatch("A", "create_draft", self.good)
        self.assertEqual(len(self.drafts), 1)

    def test_attachment_and_reply_context(self):
        from email.message import EmailMessage

        from mailgw.providers.base import Fetched
        mail = EmailMessage()
        mail["From"], mail["Subject"], mail["Message-ID"] = "x@example.test", "oggetto vero", "<1@example.test>"
        mail.set_content("ciao")
        mail.add_attachment(b"abc", maintype="application", subtype="octet-stream", filename="../a\u202egpj.sh")
        provider = self.service._accounts["demo"]
        provider.supports_reply = True
        provider.fetch = lambda native: Fetched(raw=mail.as_bytes(), received_at="", thread_id=None)
        mid = self.service._handles.issue("m", "demo", "1")
        listed = self.service.dispatch("list_attachments", {"account_id": "demo", "message_id": mid})
        params = {"account_id": "demo", "message_id": mid,
                  "attachment_id": listed["attachments"][0]["attachment_id"]}
        item = self.ask(self.real, params, "fetch_attachment")
        context = json.loads(item["details"])["context"]
        self.assertEqual((context["size_bytes"], len(context["sha256"])), (3, 64))
        self.assertNotIn("data_base64", item["details"])
        self.real.approve(item["nonce"], self.sign(item))
        self.assertEqual(self.real.dispatch("A", "fetch_attachment", params)["size_bytes"], 3)
        reply = self.ask(self.real, {**self.good, "reply_to_message_id": mid})
        self.assertEqual(json.loads(reply["details"])["context"]["reply_subject"], "oggetto vero")

    def test_attachment_changed_after_approval_is_not_delivered(self):
        from email.message import EmailMessage

        from mailgw.providers.base import Fetched

        def mail(data):
            message = EmailMessage()
            message["From"], message["Subject"] = "x@example.test", "s"
            message.set_content("ciao")
            message.add_attachment(data, maintype="application", subtype="octet-stream", filename="a.bin")
            return Fetched(raw=message.as_bytes(), received_at="", thread_id=None)

        provider, current = self.service._accounts["demo"], [mail(b"approvato")]
        provider.fetch = lambda native: current[0]
        mid = self.service._handles.issue("m", "demo", "1")
        listed = self.service.dispatch("list_attachments", {"account_id": "demo", "message_id": mid})
        params = {"account_id": "demo", "message_id": mid,
                  "attachment_id": listed["attachments"][0]["attachment_id"]}
        item = self.ask(self.real, params, "fetch_attachment")
        self.real.approve(item["nonce"], self.sign(item))
        current[0] = mail(b"sostituito")
        self.assertEqual(self.code(self.real.dispatch, "A", "fetch_attachment", params), "CONTENT_CHANGED")

    def test_socket_end_to_end(self):
        import server
        folder = tempfile.mkdtemp(dir="/tmp")
        path = os.path.join(folder, "s")
        sock = server.listen(path)
        self.addCleanup(os.rmdir, folder)
        self.addCleanup(os.unlink, path)
        self.addCleanup(sock.close)
        threading.Thread(target=server.serve, args=(self.real, sock, frozenset({os.getuid()})), daemon=True).start()

        def send(**request):
            payload = json.dumps({"v": 1, "id": "1", **request}).encode()
            with socket.socket(socket.AF_UNIX) as client:
                client.settimeout(10)
                client.connect(path)
                client.sendall(struct.pack(">I", len(payload)) + payload)
                return json.loads(client.makefile("rb").read()[4:])

        self.assertEqual(send(op="list_accounts", params={})["error"]["code"], "UNAUTHORIZED")
        self.assertEqual(send(op="create_draft", params=self.good, token="A")["error"]["code"], "APPROVAL_PENDING")
        for op in ("approval_list", "approval_deny"):  # senza firma dell'app
            self.assertEqual(send(op=op, nonce="0" * 32)["error"]["code"], "UNAUTHORIZED")
        ts = int(time.time())
        signature = base64.b64encode(self.other.sign(app_message("list", "-", ts, "3" * 32))).decode()
        item = send(op="approval_list", ts=ts, salt="3" * 32, signature=signature)["result"]["pending"][0]
        send(op="approval_approve", nonce=item["nonce"], signature=base64.b64encode(self.sign(item)).decode())
        self.assertTrue(send(op="create_draft", params=self.good, token="A")["ok"])


if __name__ == "__main__":
    unittest.main()
