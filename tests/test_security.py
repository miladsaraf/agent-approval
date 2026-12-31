import csv
import json

import pytest

from agent_approval import (
    ApprovalGate,
    ApprovalHalted,
    CallbackBackend,
    Decision,
    FileBackend,
    QuorumBackend,
    Request,
    export_audit_csv,
    last_hash,
    verify_audit_log,
)
from agent_approval.cli import main as cli_main


def test_halt_during_review_blocks_execution(tmp_path):
    gate = ApprovalGate(CallbackBackend(lambda req: None), audit_path=str(tmp_path / "audit.jsonl"))

    def halt_and_approve(req):
        gate.halt("stop now")
        return Decision(True, approver="reviewer")

    gate.backend = CallbackBackend(halt_and_approve)
    ran = []

    @gate.require()
    def action():
        ran.append(True)

    with pytest.raises(ApprovalHalted, match="stop now"):
        action()
    assert ran == []


def test_non_boolean_decision_is_rejected(tmp_path):
    gate = ApprovalGate(CallbackBackend(lambda req: Decision("false")), audit_path=str(tmp_path / "audit.jsonl"))
    ran = []

    @gate.require()
    def action():
        ran.append(True)

    with pytest.raises(ValueError, match="approved"):
        action()
    assert ran == []


def test_file_backend_rejects_non_boolean_approval(tmp_path):
    backend = FileBackend(str(tmp_path), poll=0.01)
    (tmp_path / "decided" / "abc123.json").write_text(
        json.dumps({"approved": "false", "approver": "reviewer"}),
        encoding="utf-8",
    )
    with pytest.raises(ValueError, match="approved"):
        backend.decide(Request(action="test", args={}, id="abc123"), timeout=0.1)


def test_file_backend_rejects_path_traversal_request_id(tmp_path):
    backend = FileBackend(str(tmp_path), poll=0.01)
    with pytest.raises(ValueError, match="request id"):
        backend.decide(Request(action="test", args={}, id="../escape"), timeout=0)
    assert not (tmp_path / "escape.json").exists()


def test_empty_signing_key_is_rejected(tmp_path):
    with pytest.raises(ValueError, match="signing_key"):
        ApprovalGate(CallbackBackend(lambda req: Decision(True)), signing_key="")


def test_next_append_repairs_missing_trailing_newline(tmp_path):
    audit = tmp_path / "audit.jsonl"
    backend = CallbackBackend(lambda req: Decision(True, approver="ann"))
    gate = ApprovalGate(backend, audit_path=str(audit))

    @gate.require()
    def action(x):
        return x

    action(1)
    # A valid chain saved without its final newline must not be concatenated onto.
    audit.write_text(audit.read_text(encoding="utf-8").rstrip("\n"), encoding="utf-8")
    assert verify_audit_log(str(audit)) == (True, 2)

    reopened = ApprovalGate(backend, audit_path=str(audit))

    @reopened.require()
    def next_action(x):
        return x

    next_action(2)
    ok, count = verify_audit_log(str(audit))
    assert ok and count == 4
    assert all(line.startswith("{") for line in audit.read_text(encoding="utf-8").splitlines())


def test_tampered_existing_log_is_not_extended(tmp_path):
    audit = tmp_path / "audit.jsonl"
    backend = CallbackBackend(lambda req: Decision(True))
    gate = ApprovalGate(backend, audit_path=str(audit))

    @gate.require()
    def action():
        return "done"

    action()
    lines = audit.read_text(encoding="utf-8").splitlines()
    lines[0] = lines[0].replace("requested", "modified")
    audit.write_text("\n".join(lines) + "\n", encoding="utf-8")
    with pytest.raises(ValueError, match="audit log"):
        ApprovalGate(backend, audit_path=str(audit))


def test_verify_audit_log_rejects_non_integer_sequence(tmp_path):
    from agent_approval.core import _row_hash

    audit = tmp_path / "audit.jsonl"
    prev = "0" * 64
    for bad_seq in (True, 1.0, "1", None):
        row = {
            "seq": bad_seq,
            "event": "requested",
            "action": "issue_refund",
            "args": {},
            "prev_hash": prev,
        }
        row["hash"] = _row_hash(row)
        audit.write_text(json.dumps(row) + "\n", encoding="utf-8")
        assert verify_audit_log(str(audit)) == (False, 1)


def test_missing_audit_file_does_not_verify_as_valid(tmp_path, capsys):
    missing = tmp_path / "missing.jsonl"
    with pytest.raises(FileNotFoundError):
        verify_audit_log(str(missing))
    assert cli_main(["verify", str(missing)]) == 2
    assert "not found" in capsys.readouterr().err.lower()


def test_anchor_rejects_missing_audit_file(tmp_path, capsys):
    missing = tmp_path / "missing.jsonl"
    assert cli_main(["anchor", str(missing)]) == 2
    captured = capsys.readouterr()
    assert captured.out == ""
    assert "not found" in captured.err.lower()


def test_anchor_rejects_malformed_log(tmp_path, capsys):
    audit = tmp_path / "audit.jsonl"
    audit.write_text('{"hash":"abc"}\nnot-json\n', encoding="utf-8")
    with pytest.raises(ValueError, match="row 2"):
        last_hash(str(audit))
    assert cli_main(["anchor", str(audit)]) == 2
    assert "row 2" in capsys.readouterr().err


def test_csv_export_neutralizes_spreadsheet_formulas(tmp_path):
    audit = tmp_path / "audit.jsonl"
    output = tmp_path / "audit.csv"
    audit.write_text(
        json.dumps({
            "seq": 1,
            "action": "@command",
            "approver": "+reviewer",
            "comment": "  =HYPERLINK(\"https://invalid.example\")",
            "args": {},
        }) + "\n",
        encoding="utf-8",
    )
    assert export_audit_csv(str(audit), str(output)) == 1
    with output.open(newline="", encoding="utf-8") as handle:
        row = next(csv.DictReader(handle))
    assert row["action"] == "'@command"
    assert row["approver"] == "'+reviewer"
    assert row["comment"].startswith("'  =")


def test_quorum_denial_stops_before_later_backends():
    called = []

    def deny(req):
        called.append("deny")
        return Decision(False, approver="security")

    def should_not_run(req):
        called.append("later")
        return Decision(True, approver="other")

    backend = QuorumBackend([CallbackBackend(deny), CallbackBackend(should_not_run)], quorum=1)
    result = backend.decide(Request(action="test", args={}), timeout=1)
    assert not result.approved
    assert called == ["deny"]


def test_export_audit_csv_rejects_malformed_rows(tmp_path, capsys):
    audit = tmp_path / "audit.jsonl"
    output = tmp_path / "audit.csv"
    for line, detail in (('[]\n', "expected a JSON object"), ("{bad json\n", "Invalid audit log JSON")):
        audit.write_text(line, encoding="utf-8")
        with pytest.raises(ValueError, match=detail):
            export_audit_csv(str(audit), str(output))
        assert not output.exists()
        assert cli_main(["export", str(audit), str(output)]) == 2
        assert "error:" in capsys.readouterr().err


def test_quorum_rejects_malformed_member_decision():
    backend = QuorumBackend([CallbackBackend(lambda req: Decision("false"))], quorum=1)
    with pytest.raises(ValueError, match="approved"):
        backend.decide(Request(action="test", args={}), timeout=1)


def test_quorum_cannot_silently_drop_argument_edits():
    approvals = [
        CallbackBackend(lambda req: Decision(True, approver="one", edited_args={"amount": 5})),
        CallbackBackend(lambda req: Decision(True, approver="two")),
    ]
    backend = QuorumBackend(approvals, quorum=2)
    with pytest.raises(ValueError, match="edited_args"):
        backend.decide(Request(action="test", args={}), timeout=1)

    matching = [
        CallbackBackend(lambda req: Decision(True, approver="one", edited_args={"amount": 5})),
        CallbackBackend(lambda req: Decision(True, approver="two", edited_args={"amount": 5})),
    ]
    result = QuorumBackend(matching, quorum=2).decide(Request(action="test", args={}), timeout=1)
    assert result.approved and result.edited_args == {"amount": 5}


def test_console_rejects_second_decision_for_same_request(tmp_path):
    import threading
    import urllib.error
    import urllib.request
    from http.server import HTTPServer

    from agent_approval.cli import make_handler

    for folder in ("pending", "decided"):
        (tmp_path / folder).mkdir()
    (tmp_path / "pending" / "abc123.json").write_text(
        json.dumps({"id": "abc123", "action": "x", "args": {"n": 1}, "reason": ""}),
        encoding="utf-8",
    )
    srv = HTTPServer(("127.0.0.1", 0), make_handler(str(tmp_path), None, None, 0))
    port = srv.server_address[1]
    srv.RequestHandlerClass = make_handler(str(tmp_path), None, None, port)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        page = urllib.request.urlopen(f"http://127.0.0.1:{port}/").read().decode()
        token = page.split('name="t" value="')[1].split('"')[0]
        opener = urllib.request.build_opener(
            type("NoRedirect", (urllib.request.HTTPRedirectHandler,), {"redirect_request": lambda *a, **k: None})
        )

        def post(data):
            req = urllib.request.Request(f"http://127.0.0.1:{port}/", data=data.encode(), method="POST")
            try:
                return opener.open(req).status
            except urllib.error.HTTPError as exc:
                return exc.code

        base = f"id=abc123&t={token}"
        assert post(f"{base}&a=yes&approver=alice") == 303
        assert post(f"{base}&a=no&approver=mallory") == 409
        decided = json.loads((tmp_path / "decided" / "abc123.json").read_text(encoding="utf-8"))
        assert decided["approved"] is True
        assert decided["approver"] == "alice"
        assert not list((tmp_path / "decided").glob(".*.tmp"))
    finally:
        srv.shutdown()
        srv.server_close()


def test_non_utf8_audit_log_is_reported_without_traceback(tmp_path, capsys):
    from agent_approval.cli import _read_audit_tail

    audit = tmp_path / "audit.jsonl"
    audit.write_bytes(b"\xff\xfe not utf-8\n")
    assert _read_audit_tail(str(audit)) == []
    with pytest.raises(ValueError, match="encoding"):
        last_hash(str(audit))
    assert cli_main(["anchor", str(audit)]) == 2
    assert "error:" in capsys.readouterr().err
    ok, count = verify_audit_log(str(audit))
    assert ok is False and count == 0
    assert cli_main(["verify", str(audit)]) == 1
    assert "TAMPERED" in capsys.readouterr().out


def test_console_renders_with_non_utf8_audit_log(tmp_path):
    import threading
    import urllib.request
    from http.server import HTTPServer

    from agent_approval.cli import make_handler

    for folder in ("pending", "decided"):
        (tmp_path / folder).mkdir()
    audit = tmp_path / "audit.jsonl"
    audit.write_bytes(b"\xff\xfe not utf-8\n")
    srv = HTTPServer(("127.0.0.1", 0), make_handler(str(tmp_path), str(audit), None, 0))
    port = srv.server_address[1]
    srv.RequestHandlerClass = make_handler(str(tmp_path), str(audit), None, port)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    try:
        page = urllib.request.urlopen(f"http://127.0.0.1:{port}/").read().decode()
        assert "Audit chain check FAILED" in page
    finally:
        srv.shutdown()
        srv.server_close()


def test_directory_audit_path_keeps_helpers_safe(tmp_path, capsys):
    from agent_approval.cli import _read_audit_tail

    audit_dir = tmp_path / "audit_dir"
    audit_dir.mkdir()
    assert _read_audit_tail(str(audit_dir)) == []
    assert cli_main(["anchor", str(audit_dir)]) == 2
    assert "error:" in capsys.readouterr().err
    assert cli_main(["verify", str(audit_dir)]) == 2
    assert "not found" in capsys.readouterr().err.lower()


def test_export_refuses_to_overwrite_source_audit_log(tmp_path, capsys):
    audit = tmp_path / "audit.jsonl"
    original = json.dumps({"seq": 1, "event": "requested", "action": "issue_refund", "args": {}}) + "\n"
    audit.write_text(original, encoding="utf-8")
    with pytest.raises(ValueError, match="must not overwrite"):
        export_audit_csv(str(audit), str(audit))
    assert audit.read_text(encoding="utf-8") == original
    assert cli_main(["export", str(audit), str(audit)]) == 2
    assert "must not overwrite" in capsys.readouterr().err
    assert audit.read_text(encoding="utf-8") == original


def test_halt_during_policy_check_blocks_skipped_call(tmp_path):
    audit = tmp_path / "audit.jsonl"
    gate = ApprovalGate(
        CallbackBackend(lambda req: Decision(False, "unused")),
        audit_path=str(audit),
    )
    ran = []

    def halt_and_skip(**kwargs):
        gate.halt("stop during policy")
        return False

    @gate.require(when=halt_and_skip)
    def action():
        ran.append(True)

    with pytest.raises(ApprovalHalted, match="stop during policy"):
        action()
    assert ran == []
    events = [json.loads(line)["event"] for line in audit.read_text(encoding="utf-8").splitlines()]
    assert events == ["halted", "blocked_halted"]


def test_hash_chain_detects_modified_payload(tmp_path):
    """SHA-256 hash chain detects when a payload's 'event' field is modified."""
    from agent_approval.core import _row_hash
    
    audit = tmp_path / "audit.jsonl"
    prev = "0" * 64
    
    # Create a valid entry (without HMAC signing - for simplicity)
    row1 = {"seq": 1, "event": "requested", "action": "test", "args": {}, "prev_hash": prev}
    row1["hash"] = _row_hash(row1)  # Plain SHA256
    audit.write_text(json.dumps(row1) + "\n", encoding="utf-8")
    
    # Create second entry with legitimate prev_hash
    row2 = {"seq": 2, "event": "approved", "action": "test", "args": {}, "prev_hash": row1["hash"]}
    row2["hash"] = _row_hash(row2)
    
    # Tamper: modify the event in row1 without updating hashes
    tampered_row1 = dict(row1)
    tampered_row1["event"] = "tampered"
    # Keep the original hash (which was computed for "requested" not "tampered")
    tampered_row1["hash"] = row1["hash"]
    audit.write_text(json.dumps(tampered_row1) + "\n" + json.dumps(row2) + "\n", encoding="utf-8")
    
    # Verification should fail at row 1 (hash mismatch), count will be 1
    ok, count = verify_audit_log(str(audit))
    assert not ok and count == 1  # Fails at first row


def test_hash_chain_detects_skipped_entry(tmp_path):
    """SHA-256 hash chain detects when the prev_hash is skipped/broken."""
    from agent_approval.core import _row_hash
    
    audit = tmp_path / "audit.jsonl"
    genesis = "0" * 64
    
    # Create entry 1
    row1 = {"seq": 1, "event": "requested", "action": "test1", "args": {}, "prev_hash": genesis}
    row1["hash"] = _row_hash(row1)
    
    # Create entry 2 that incorrectly points to genesis instead of row1's hash
    row2_tampered = {"seq": 2, "event": "approved", "action": "test2", "args": {}, "prev_hash": genesis}
    row2_tampered["hash"] = _row_hash(row2_tampered)
    
    audit.write_text(json.dumps(row1) + "\n" + json.dumps(row2_tampered) + "\n", encoding="utf-8")
    
    ok, count = verify_audit_log(str(audit))
    assert not ok  # prev_hash mismatch at row 2


def test_hash_chain_detects_broken_link(tmp_path):
    """SHA-256 hash chain detects hash mismatch in any entry."""
    from agent_approval.core import _row_hash
    
    audit = tmp_path / "audit.jsonl"
    prev = "0" * 64
    
    row1 = {"seq": 1, "event": "requested", "action": "test", "args": {}, "prev_hash": prev}
    row1["hash"] = _row_hash(row1)
    
    # Row 2 has wrong hash (copy from elsewhere)
    row2 = {"seq": 2, "event": "approved", "action": "test", "args": {}, "prev_hash": row1["hash"]}
    row2["hash"] = "dead" + "0" * 61  # Wrong hash
    
    audit.write_text(json.dumps(row1) + "\n" + json.dumps(row2) + "\n", encoding="utf-8")
    
    ok, count = verify_audit_log(str(audit))
    assert not ok and count == 2


def test_hmac_signed_chain_requires_key_for_verification(tmp_path):
    """HMAC-SHA256 signing requires the same key for verification.
    
    This demonstrates that HMAC signatures are cryptographically tied to the key:
    - A row signed with a key can only be verified with that same key
    - This prevents forgery by entities without the key
    """
    from agent_approval.core import _row_hash
    
    audit = tmp_path / "audit.jsonl"
    key = "secret-signing-key-123"
    prev = "0" * 64
    
    # Create valid entry with HMAC
    row1 = {"seq": 1, "event": "requested", "action": "test", "args": {}, "prev_hash": prev}
    row1["hash"] = _row_hash(row1, signing_key=key)
    audit.write_text(json.dumps(row1) + "\n", encoding="utf-8")
    
    # Verify without key - fails because hash was computed with key
    ok, count = verify_audit_log(str(audit))
    assert not ok, "HMAC-signed row fails verification without key"
    
    # Verify with correct key - passes
    ok2, count2 = verify_audit_log(str(audit), signing_key=key)
    assert ok2 and count2 == 1, "HMAC-signed row verifies with correct key"


def test_sha256_hash_works_without_key(tmp_path):
    """SHA-256 hashed rows work when verifying without a key."""
    from agent_approval.core import _row_hash
    
    audit = tmp_path / "audit.jsonl"
    prev = "0" * 64
    
    # Create entry with plain SHA256 (no signing key used)
    row1 = {"seq": 1, "event": "requested", "action": "test", "args": {}, "prev_hash": prev}
    row1["hash"] = _row_hash(row1, signing_key=None)
    audit.write_text(json.dumps(row1) + "\n", encoding="utf-8")
    
    # Should verify without key
    ok, count = verify_audit_log(str(audit))
    assert ok and count == 1, "Plain SHA256 hash works without key"
