import json
import threading
import time

import pytest
from agent_approval import (ApprovalGate, ApprovalDenied, ApprovalTimeout, CallbackBackend, Decision,
                            FileBackend, PolicyBackend)

def make(tmp_path, fn):
    return ApprovalGate(CallbackBackend(fn), audit_path=str(tmp_path / "audit.jsonl"), timeout=2)

def test_approved_runs_and_logs(tmp_path):
    gate = make(tmp_path, lambda r: Decision(True, "ann"))
    @gate.require()
    def refund(order_id, amount):
        return f"refunded {amount} for {order_id}"
    assert refund("A1", 20) == "refunded 20 for A1"
    events = [json.loads(line)["event"] for line in open(tmp_path / "audit.jsonl")]
    assert events == ["requested", "approved"]

def test_denied_does_not_run(tmp_path):
    gate = make(tmp_path, lambda r: Decision(False, "bob", "too high"))
    ran = []
    @gate.require()
    def refund(amount):
        ran.append(amount)
    with pytest.raises(ApprovalDenied):
        refund(500)
    assert ran == []

def test_timeout_does_not_run(tmp_path):
    gate = make(tmp_path, lambda r: None)
    ran = []
    @gate.require()
    def act():
        ran.append(1)
    with pytest.raises(ApprovalTimeout):
        act()
    assert ran == []

def test_when_skips_small_amounts(tmp_path):
    gate = make(tmp_path, lambda r: Decision(False))
    @gate.require(when=lambda amount, **_: amount > 100)
    def refund(amount):
        return "ok"
    assert refund(10) == "ok"
    with pytest.raises(ApprovalDenied):
        refund(1000)

def test_person_can_edit_arguments(tmp_path):
    gate = make(tmp_path, lambda r: Decision(True, "ann", edited_args={"amount": 5}))
    @gate.require()
    def refund(amount):
        return amount
    assert refund(500) == 5

def test_policy_then_person(tmp_path):
    asked = []
    fb = CallbackBackend(lambda r: asked.append(r) or Decision(True, "ann"))
    gate = ApprovalGate(PolicyBackend([(lambda r: r.args["amount"] < 50, True)], fb), timeout=2)
    @gate.require()
    def refund(amount):
        return amount
    refund(10)
    assert asked == []
    refund(500)
    assert len(asked) == 1

def test_file_backend_round_trip(tmp_path):
    gate = ApprovalGate(FileBackend(str(tmp_path), poll=0.05), timeout=3)
    @gate.require()
    def act(x):
        return x * 2
    def answer():
        for _ in range(60):
            files = list((tmp_path / "pending").glob("*.json"))
            if files:
                (tmp_path / "decided" / files[0].name).write_text(json.dumps({"approved": True, "approver": "web"}))
                return
            time.sleep(0.05)
    threading.Thread(target=answer).start()
    assert act(21) == 42


def test_audit_hash_chain_and_tamper_detection(tmp_path):
    from agent_approval import ApprovalGate, CallbackBackend, Decision, verify_audit_log
    audit = tmp_path / "audit.jsonl"
    gate = ApprovalGate(CallbackBackend(lambda r: Decision(True, approver="alice")), audit_path=str(audit))

    @gate.require()
    def send_invoice(amount: int):
        return amount

    assert send_invoice(100) == 100
    valid, count = verify_audit_log(str(audit))
    assert valid and count == 2

    # Tamper with line 1
    lines = audit.read_text(encoding="utf-8").splitlines()
    lines[0] = lines[0].replace("100", "999")
    audit.write_text("\n".join(lines) + "\n", encoding="utf-8")
    valid2, bad_line = verify_audit_log(str(audit))
    assert not valid2 and bad_line == 1


def test_hmac_and_csv_export(tmp_path):
    from agent_approval import ApprovalGate, CallbackBackend, Decision, export_audit_csv, verify_audit_log
    audit = tmp_path / "signed_audit.jsonl"
    out_csv = tmp_path / "audit.csv"
    gate = ApprovalGate(
        CallbackBackend(lambda r: Decision(True, approver="lead")),
        audit_path=str(audit),
        signing_key="super-secret-org-key",
    )

    @gate.require()
    def transfer(amount: float):
        return amount

    assert transfer(500.0) == 500.0
    ok, count = verify_audit_log(str(audit), signing_key="super-secret-org-key")
    assert ok and count == 2
    bad_ok, _ = verify_audit_log(str(audit), signing_key="wrong-key")
    assert not bad_ok
    exported = export_audit_csv(str(audit), str(out_csv))
    assert exported == 2 and out_csv.exists()


def test_emergency_halt_and_resume(tmp_path):
    import pytest
    from agent_approval import ApprovalGate, ApprovalHalted, CallbackBackend, Decision, verify_audit_log
    audit = tmp_path / "halt_audit.jsonl"
    gate = ApprovalGate(CallbackBackend(lambda r: Decision(True, approver="ops")), audit_path=str(audit))

    @gate.require(when=lambda amount, **_: amount > 10)
    def pay(amount: float):
        return amount

    assert pay(5.0) == 5.0
    gate.halt("Anomaly detected by monitoring")
    assert gate.is_halted
    with pytest.raises(ApprovalHalted):
        pay(5.0)  # Even skipped/low-risk calls are blocked while halted!

    gate.resume()
    assert not gate.is_halted
    assert pay(5.0) == 5.0
    ok, count = verify_audit_log(str(audit))
    assert ok and count == 5


def test_keyword_only_and_kwargs_functions(tmp_path):
    gate = make(tmp_path, lambda r: Decision(True, "ann"))
    @gate.require()
    def f(a, *, b=2, **extra):
        return (a, b, extra)
    assert f(1, b=3, z=9) == (1, 3, {"z": 9})
    @gate.require()
    def g(*items):
        return items
    with pytest.raises(TypeError):
        g(1, 2)

def test_edit_with_unknown_parameter_is_denied(tmp_path):
    gate = make(tmp_path, lambda r: Decision(True, "ann", edited_args={"evil": 1}))
    @gate.require()
    def f(amount):
        return amount
    with pytest.raises(ApprovalDenied):
        f(5)

def test_backend_error_fails_closed_and_is_logged(tmp_path):
    def boom(r):
        raise RuntimeError("slack down")
    gate = make(tmp_path, boom)
    ran = []
    @gate.require()
    def act():
        ran.append(1)
    with pytest.raises(RuntimeError):
        act()
    assert ran == []
    events = [json.loads(line)["event"] for line in open(tmp_path / "audit.jsonl")]
    assert events == ["requested", "backend_error"]

def test_truncation_is_detected_with_external_anchor(tmp_path):
    from agent_approval import verify_audit_log
    gate = make(tmp_path, lambda r: Decision(True, "ann"))
    @gate.require()
    def act(x):
        return x
    act(1)
    act(2)
    path = tmp_path / "audit.jsonl"
    last = json.loads(path.read_text().splitlines()[-1])["hash"]
    assert verify_audit_log(str(path), expected_last_hash=last)[0]
    path.write_text("\n".join(path.read_text().splitlines()[:-2]) + "\n")
    assert verify_audit_log(str(path))[0]                      # chain alone looks fine ...
    assert not verify_audit_log(str(path), expected_last_hash=last)[0]  # ... the anchor reveals it

def test_console_csrf_host_and_key(tmp_path):
    import threading
    import urllib.error
    import urllib.request
    from http.server import HTTPServer
    from agent_approval.cli import make_handler
    for d in ("pending", "decided"):
        (tmp_path / d).mkdir()
    (tmp_path / "pending" / "abc123.json").write_text(json.dumps({"id": "abc123", "action": "x", "args": {"n": 1}, "reason": ""}))
    srv = HTTPServer(("127.0.0.1", 0), make_handler(str(tmp_path), None, None, 0))
    port = srv.server_address[1]
    srv.RequestHandlerClass = make_handler(str(tmp_path), None, None, port)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        page = urllib.request.urlopen(f"http://127.0.0.1:{port}/").read().decode()
        token = page.split('name="t" value="')[1].split('"')[0]
        def post(data, host=None):
            req = urllib.request.Request(f"http://127.0.0.1:{port}/", data=data.encode(), method="POST")
            if host:
                req.add_header("Host", host)
            opener = urllib.request.build_opener(type("NoRedirect", (urllib.request.HTTPRedirectHandler,), {"redirect_request": lambda *a, **k: None}))
            try:
                return opener.open(req).status
            except urllib.error.HTTPError as e:
                return e.code
        assert post("id=abc123&a=yes&t=wrong") == 403
        assert post(f"id=abc123&a=yes&t={token}", host="evil.example") == 403
        assert not (tmp_path / "decided" / "abc123.json").exists()
        assert post(f"id=abc123&a=yes&t={token}&edited_args=not-json") == 400
        assert post(f"id=abc123&a=yes&t={token}&edited_args=%5B%5D") == 400
        assert not (tmp_path / "decided" / "abc123.json").exists()
        assert post(f"id=abc123&a=yes&t={token}") == 303
        assert json.loads((tmp_path / "decided" / "abc123.json").read_text())["approved"] is True
    finally:
        srv.shutdown()


def test_quorum_backend_k_of_n(tmp_path):
    from agent_approval import QuorumBackend
    def yes(r):
        return Decision(True, "a")

    def no(r):
        return Decision(False, "b", "no way")

    def wait(r):
        return None
    gate = ApprovalGate(QuorumBackend([CallbackBackend(yes), CallbackBackend(yes), CallbackBackend(wait)], 2), timeout=1)

    @gate.require()
    def act(x):
        return x * 2

    assert act(21) == 42  # 2 of 3 approve, one pending -> quorum reached

    gate2 = ApprovalGate(QuorumBackend([CallbackBackend(yes), CallbackBackend(no)], 2), timeout=1)

    @gate2.require()
    def act2(x):
        return x

    with pytest.raises(ApprovalDenied):
        act2(1)  # any denial blocks

    gate3 = ApprovalGate(QuorumBackend([CallbackBackend(yes), CallbackBackend(wait)], 2), timeout=1)

    @gate3.require()
    def act3(x):
        return x

    with pytest.raises(ApprovalTimeout):
        act3(1)  # only 1 approval < quorum 2 -> no decision -> timeout, not executed


def test_quorum_members_share_the_gate_timeout_budget(monkeypatch):
    from types import SimpleNamespace
    import agent_approval.backends as B
    from agent_approval import QuorumBackend
    from agent_approval.core import Request

    ticks = iter([10.0, 10.2, 10.7])
    monkeypatch.setattr(B, "time", SimpleNamespace(monotonic=lambda: next(ticks)))
    seen = []

    class Recording:
        def __init__(self, name):
            self.name = name

        def decide(self, req, timeout):
            seen.append(timeout)
            return Decision(True, self.name)

    gate = ApprovalGate(QuorumBackend([Recording("a"), Recording("b")], 2), timeout=1.0)
    dec = gate.ask(Request("act", {}))
    assert dec.approved and dec.approver == "a,b"
    assert seen == [pytest.approx(0.8), pytest.approx(0.3)]


def test_async_functions_are_gated(tmp_path):
    import asyncio
    gate = make(tmp_path, lambda r: Decision(True, "ann"))

    @gate.require()
    async def fetch(url):
        return f"got {url}"

    assert asyncio.run(fetch("https://example.com")) == "got https://example.com"

    gate2 = make(tmp_path, lambda r: Decision(False, "bob"))

    @gate2.require()
    async def fetch2(url): return url

    with pytest.raises(ApprovalDenied):
        asyncio.run(fetch2("https://example.com"))


def test_anchor_prints_last_hash_and_detects_truncation(tmp_path, capsys):
    from agent_approval import last_hash, verify_audit_log
    from agent_approval.cli import main
    audit = tmp_path / "a.jsonl"
    gate = make(tmp_path, lambda r: Decision(True, "ann"))
    gate.audit_path = str(audit)
    @gate.require()
    def act(x):
        return x
    act(1)
    assert last_hash(str(audit)) == json.loads(audit.read_text().splitlines()[-1])["hash"]
    assert main(["anchor", str(audit)]) == 0
    anchor = capsys.readouterr().out.strip()
    assert verify_audit_log(str(audit), expected_last_hash=anchor)[0]
    audit.write_text("\n".join(audit.read_text().splitlines()[:-1]) + "\n")
    assert not verify_audit_log(str(audit), expected_last_hash=anchor)[0]
    assert main(["verify", str(audit), "--last-hash", anchor]) == 1


def test_cli_verify_with_hmac_key(tmp_path, capsys, monkeypatch):
    from agent_approval.cli import main
    audit = tmp_path / "a.jsonl"
    gate = ApprovalGate(CallbackBackend(lambda r: Decision(True, "ann")), audit_path=str(audit), signing_key="k1")
    @gate.require()
    def act(x):
        return x
    act(1)
    assert main(["verify", str(audit)]) == 1                       # keyless check must fail on a keyed log
    assert main(["verify", str(audit), "--key", "k1"]) == 0
    monkeypatch.setenv("AGENT_APPROVAL_KEY", "k1")
    assert main(["verify", str(audit)]) == 0
