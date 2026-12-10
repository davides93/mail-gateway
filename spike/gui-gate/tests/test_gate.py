"""Test del gate. Solo stdlib: /usr/bin/python3 -m unittest. SIGTOOL=percorso abilita i test Swift."""
import base64
import json
import os
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent / "gate"))
import register_key  # noqa: E402
from gate import Gate, GateError, signed_message  # noqa: E402
from verify import KeyError_, der_to_pem, load_approver_key, pem_to_der, verify  # noqa: E402

DRAFT = {"account_id": "x", "to": ["a@example.test"], "subject": "s", "body_text": "b"}


class SoftKey:
    """Chiave P-256 software, solo per i test (la vera sta nel Secure Enclave)."""

    def __init__(self, folder, name):
        self.private = os.path.join(folder, name + ".key")
        run = lambda *a: subprocess.run(["/usr/bin/openssl", *a], check=True, capture_output=True).stdout
        run("ecparam", "-name", "prime256v1", "-genkey", "-noout", "-out", self.private)
        self.pem = run("ec", "-in", self.private, "-pubout")

    def sign(self, message):
        return subprocess.run(["/usr/bin/openssl", "dgst", "-sha256", "-sign", self.private],
                              input=message, check=True, capture_output=True).stdout


class Base(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = os.path.realpath(self.tmp.name)
        self.key, self.other = SoftKey(self.dir, "good"), SoftKey(self.dir, "other")
        self.now, self.calls = 1_000_000.0, []

    def tearDown(self):
        self.tmp.cleanup()

    def gate(self, **kw):
        kw.setdefault("wait", 0)
        return Gate(lambda op, p: self.calls.append((op, p)) or {"ok": op},
                    lambda m, s: verify(self.key.pem, m, s), clock=lambda: self.now, **kw)

    def code(self, fn, *args):
        with self.assertRaises(GateError) as caught:
            fn(*args)
        return caught.exception.code

    def sign(self, item, key=None, **changes):
        item = {**item, **changes}
        return (key or self.key).sign(signed_message(
            item["op"], item["details"].encode(), item["nonce"], item["expires"]))


class Flow(Base):
    def ask(self, gate, params=DRAFT, op="create_draft", uid=501):
        self.assertEqual(self.code(gate.dispatch, uid, op, params), "APPROVAL_PENDING")
        return gate.pending()[-1]

    def test_reads_are_free(self):
        gate = self.gate()
        for op in ("list_accounts", "search_messages", "read_message", "list_attachments"):
            gate.dispatch(501, op, {})
        self.assertEqual(gate.pending(), [])

    def test_writes_and_unknown_ops_ask(self):
        gate = self.gate()
        for op in ("create_draft", "fetch_attachment", "nuova_operazione"):
            self.ask(gate, {"n": op}, op)
        self.assertEqual(self.calls, [])

    def test_approval_runs_once_for_identical_request(self):
        gate = self.gate()
        item = self.ask(gate)
        gate.approve(item["nonce"], self.sign(item))
        self.assertEqual(gate.dispatch(501, "create_draft", dict(reversed(list(DRAFT.items())))),
                         {"ok": "create_draft"})
        self.assertNotEqual(self.ask(gate)["nonce"], item["nonce"])
        self.assertEqual(len(self.calls), 1)

    def test_other_key_rejected(self):
        gate = self.gate()
        item = self.ask(gate)
        self.assertEqual(self.code(gate.approve, item["nonce"], self.sign(item, self.other)), "BAD_SIGNATURE")
        self.ask(gate)
        self.assertEqual(self.calls, [])

    def test_replay_rejected(self):
        gate = self.gate()
        first = self.ask(gate)
        signature = self.sign(first)
        gate.approve(first["nonce"], signature)
        self.assertEqual(self.code(gate.approve, first["nonce"], signature), "ALREADY_DECIDED")
        gate.dispatch(501, "create_draft", DRAFT)
        self.assertEqual(self.code(gate.approve, first["nonce"], signature), "UNKNOWN_REQUEST")
        second = self.ask(gate)  # stessa richiesta, nonce nuovo: la vecchia firma non vale
        self.assertEqual(self.code(gate.approve, second["nonce"], signature), "BAD_SIGNATURE")

    def test_modified_request_rejected(self):
        gate = self.gate()
        item = self.ask(gate)
        changed = item["details"].replace("a@example.test", "z@example.test")
        for change in ({"details": changed}, {"op": "fetch_attachment"}, {"expires": item["expires"] + 1},
                       {"nonce": "0" * 32}):
            self.assertEqual(self.code(gate.approve, item["nonce"], self.sign(item, **change)), "BAD_SIGNATURE")
        gate.approve(item["nonce"], self.sign(item))
        self.ask(gate, {**DRAFT, "to": ["z@example.test"]})  # parametri diversi: nuova approvazione
        self.ask(gate, uid=502)  # altro utente: l'approvazione non passa
        self.assertEqual(self.calls, [])

    def test_caller_mutation_does_not_change_execution(self):
        gate, params = self.gate(wait=5), json.loads(json.dumps(DRAFT))
        worker = threading.Thread(target=gate.dispatch, args=(501, "create_draft", params))
        worker.start()
        while not gate.pending():
            time.sleep(0.01)
        item = gate.pending()[0]
        params["to"][0] = "z@example.test"
        gate.approve(item["nonce"], self.sign(item))
        worker.join(5)
        self.assertEqual(self.calls[0][1]["to"], ["a@example.test"])

    def test_expired_rejected(self):
        gate = self.gate()
        item = self.ask(gate)
        signature = self.sign(item)
        self.now += 301
        self.assertEqual(self.code(gate.approve, item["nonce"], signature), "UNKNOWN_REQUEST")
        item = self.ask(gate)
        gate.approve(item["nonce"], self.sign(item))
        self.now += 301  # approvata ma non usata in tempo
        self.ask(gate)
        self.assertEqual(self.calls, [])

    def test_deny_and_flood_limit(self):
        gate = self.gate(max_pending=2)
        item = self.ask(gate)
        gate.deny(item["nonce"])
        self.assertEqual(self.code(gate.dispatch, 501, "create_draft", DRAFT), "APPROVAL_DENIED")
        self.ask(gate, {"n": 1})
        self.ask(gate, {"n": 2})
        self.assertEqual(self.code(gate.dispatch, 501, "create_draft", {"n": 3}), "RATE_LIMITED")

    def test_waits_then_pending(self):
        gate = self.gate(wait=0.5)
        start = time.monotonic()
        self.ask(gate)
        self.assertGreaterEqual(time.monotonic() - start, 0.5)


class Keys(Base):
    def der_b64(self, key):
        return base64.b64encode(pem_to_der(key.pem)).decode()

    def test_register_once_and_load(self):
        path, me = os.path.join(self.dir, "approver.pem"), os.getuid()
        register_key.register(self.der_b64(self.key), path, required_uid=me)
        with self.assertRaises(KeyError_):
            register_key.register(self.der_b64(self.other), path, required_uid=me)
        self.assertEqual(pem_to_der(load_approver_key(path, owner_uid=me)), pem_to_der(self.key.pem))
        self.assertEqual(os.stat(path).st_mode & 0o777, 0o644)
        self.assertEqual([n for n in os.listdir(self.dir) if n.startswith(".")], [])

    def test_production_refuses_user_owned_key_and_non_root(self):
        path = os.path.join(self.dir, "approver.pem")
        with self.assertRaises(KeyError_):
            register_key.register(self.der_b64(self.key), path)  # default: solo root
        Path(path).write_bytes(self.key.pem)
        with self.assertRaises(KeyError_):
            load_approver_key(path)  # default: proprietario root

    def test_symlink_writable_and_garbage_refused(self):
        me, path = os.getuid(), os.path.join(self.dir, "approver.pem")
        Path(path).write_bytes(self.key.pem)
        os.chmod(path, 0o666)
        with self.assertRaises(KeyError_):
            load_approver_key(path, owner_uid=me)
        os.chmod(path, 0o644)
        os.symlink(path, path + ".link")
        with self.assertRaises(KeyError_):
            load_approver_key(path + ".link", owner_uid=me)
        os.chmod(self.dir, 0o777)
        with self.assertRaises(KeyError_):
            load_approver_key(path, owner_uid=me)
        os.chmod(self.dir, 0o700)
        with self.assertRaises(KeyError_):
            der_to_pem(b"\0" * 91)


@unittest.skipUnless(os.environ.get("SIGTOOL"), "serve SIGTOOL (vedi run-tests.sh)")
class Swift(Base):
    def tool(self, *args):
        done = subprocess.run([os.environ["SIGTOOL"], *args], check=True, capture_output=True, timeout=30)
        return json.loads(done.stdout)

    def pending(self):
        gate = self.gate()
        self.code(gate.dispatch, 501, "create_draft", {**DRAFT, "body_text": "è ✓ ‮ riga\n2"})
        return gate, gate.pending()[0]

    def test_swift_message_matches_python(self):
        _, item = self.pending()
        swift = self.tool("message", item["op"], item["details"], item["nonce"], str(item["expires"]))
        self.assertEqual(base64.b64decode(swift["message"]), signed_message(
            item["op"], item["details"].encode(), item["nonce"], item["expires"]))

    def roundtrip(self, mode):
        gate, item = self.pending()
        message = signed_message(item["op"], item["details"].encode(), item["nonce"], item["expires"])
        result = self.tool(mode, base64.b64encode(message).decode())
        self.assertIn("signature", result, result)
        self.key.pem = result["pem"].encode() + b"\n"
        gate.approve(item["nonce"], base64.b64decode(result["signature"]))

    def test_cryptokit_software_signature(self):
        self.roundtrip("software")

    def test_secure_enclave_signature(self):
        self.roundtrip("enclave-nopresence")  # senza presenza: prova solo formato e hardware

    def test_presence_key_cannot_sign_without_interaction(self):
        result = self.tool("enclave-presence", base64.b64encode(b"x").decode())
        self.assertNotIn("signature", result)
        print("\n  firma senza interazione rifiutata:", result["error"])


class DemoProtocol(Base):
    """demo_service.py come lo usa l'app, con una chiave software al posto del Secure Enclave."""

    def test_register_request_approve_replay(self):
        script = str(HERE.parent / "gate" / "demo_service.py")
        process = subprocess.Popen([sys.executable, "-I", "-B", script], text=True,
                                   stdin=subprocess.PIPE, stdout=subprocess.PIPE)
        self.addCleanup(process.wait, 5)
        self.addCleanup(process.stdout.close)
        self.addCleanup(process.stdin.close)

        def send(**command):
            process.stdin.write(json.dumps(command) + "\n")
            process.stdin.flush()

        def events(count):
            return [json.loads(process.stdout.readline()) for _ in range(count)]

        send(cmd="register", pem=self.key.pem.decode().strip())
        send(cmd="request")
        item = events(1)[0]
        self.assertEqual(item["event"], "pending")
        send(cmd="approve", nonce=item["nonce"], signature=base64.b64encode(self.sign(item)).decode())
        self.assertEqual({e["event"] for e in events(2)}, {"approved", "executed"})
        send(cmd="replay")
        self.assertEqual(events(1)[0], {"event": "rejected", "code": "UNKNOWN_REQUEST"})


class RealService(unittest.TestCase):
    """Il gate davanti al MailService esistente (importato, non modificato). Serve Python >= 3.10."""

    @unittest.skipIf(sys.version_info < (3, 10), "il servizio richiede Python >= 3.10")
    def test_gate_in_front_of_mail_service(self):
        sys.path.insert(0, str(HERE.parents[2] / "src"))
        from mailgw.service import MailService
        service = MailService({})
        gate = Gate(service.dispatch, lambda m, s: False, wait=0)
        self.assertEqual(gate.dispatch(501, "list_accounts", {}), {"accounts": []})
        with self.assertRaises(GateError):
            gate.dispatch(501, "create_draft", dict(DRAFT))


if __name__ == "__main__":
    unittest.main()
