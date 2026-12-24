"""CLI and minimalist local approval console for agent-approval (by Datanito)."""
from __future__ import annotations
import argparse
import html
import json
import os
import re
import secrets
import sys
import time
from http.server import BaseHTTPRequestHandler, HTTPServer
from typing import Optional
from urllib.parse import parse_qs
from .core import Request, export_audit_csv, last_hash, verify_audit_log


_REQUEST_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


def _read_audit_tail(audit_path: Optional[str], limit: int = 12):
    if not audit_path or not os.path.exists(audit_path):
        return []
    rows = []
    try:
        with open(audit_path, "r", encoding="utf-8") as f:
            for line in f:
                if not line.strip():
                    continue
                try:
                    row = json.loads(line)
                except json.JSONDecodeError:
                    continue  # the chain indicator reports the invalid row separately
                if isinstance(row, dict):
                    rows.append(row)
    except (OSError, UnicodeDecodeError):
        return []  # unreadable or non-UTF-8 log: keep the console rendering
    return list(reversed(rows[-limit:])) if rows else []


def make_handler(directory: str, audit_path: Optional[str] = None, signing_key: Optional[str] = None, port: int = 8765):
    token = secrets.token_urlsafe(24)
    allowed_hosts = {f"127.0.0.1:{port}", f"localhost:{port}"}
    pend = os.path.join(directory, "pending")
    dec = os.path.join(directory, "decided")

    class Handler(BaseHTTPRequestHandler):
        def _respond(self, status: int, body: bytes = b"", content_type: str = "text/plain; charset=utf-8", location: Optional[str] = None) -> None:
            self.send_response(status)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Content-Security-Policy", "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'")
            if location is not None:
                self.send_header("Location", location)
            self.end_headers()
            if body:
                self.wfile.write(body)

        def _local_only(self) -> bool:
            # Defends the local console against DNS rebinding and cross-site form posts.
            if self.headers.get("Host", "").lower() not in allowed_hosts:
                self._respond(403, b"Forbidden host")
                return False
            origin = self.headers.get("Origin")
            if origin and origin.split("://", 1)[-1].lower() not in allowed_hosts:
                self._respond(403, b"Cross-origin requests are not allowed")
                return False
            return True

        def _render(self):
            pending_cards = []
            for fn in sorted(os.listdir(pend)):
                request_id = fn[:-5] if fn.endswith(".json") else ""
                if not _REQUEST_ID.fullmatch(request_id):
                    continue
                try:
                    with open(os.path.join(pend, fn), encoding="utf-8") as f:
                        r = json.load(f)
                    if not isinstance(r, dict) or not isinstance(r.get("action"), str) or not isinstance(r.get("args"), dict):
                        continue
                    reason_value = r.get("reason") or "Policy escalated this tool call for human review."
                    if not isinstance(reason_value, str):
                        continue
                    args_json = html.escape(json.dumps(r["args"], indent=2, ensure_ascii=False))
                except (OSError, ValueError, TypeError):
                    continue  # request completed or an invalid file appeared during rendering
                rid = html.escape(request_id)
                action = html.escape(r["action"])
                reason = html.escape(reason_value)
                pending_cards.append(f"""
                <div class="card">
                  <div class="card-head">
                    <span class="badge pending">Pending</span>
                    <span class="action-name">{action}</span>
                    <span class="req-id">#{rid}</span>
                  </div>
                  <p class="reason">{reason}</p>
                  <form method="post">
                    <input type="hidden" name="id" value="{rid}">
                    <input type="hidden" name="t" value="{token}">
                    <label>Arguments (editable JSON)</label>
                    <textarea name="edited_args" rows="4">{args_json}</textarea>
                    <div class="row">
                      <input type="text" name="approver" placeholder="Approver (e.g. milad)" value="reviewer">
                      <input type="text" name="comment" placeholder="Optional note">
                    </div>
                    <div class="actions">
                      <button class="btn approve" name="a" value="yes">Approve & Execute</button>
                      <button class="btn deny" name="a" value="no">Deny</button>
                    </div>
                  </form>
                </div>""")

            audit_rows = []
            if audit_path and os.path.exists(audit_path):
                try:
                    chain_ok, chain_count = verify_audit_log(audit_path, signing_key)
                except OSError:
                    chain_ok, chain_count = False, 0  # unreadable log: show the failure, keep rendering
            else:
                chain_ok, chain_count = True, 0
            for row in _read_audit_tail(audit_path):
                ev = html.escape(str(row.get("event", "")))
                act = html.escape(str(row.get("action", "")))
                who = html.escape(str(row.get("approver", "-")))
                hshort = html.escape(str(row.get("hash", ""))[:12])
                audit_rows.append(
                    f"<tr><td><span class='tag'>{ev}</span></td><td>{act}</td><td>{who}</td><td class='mono'>{hshort}</td></tr>"
                )

            chain_pill = (
                f"<span class='badge ok'>Audit chain verified ({chain_count} entries)</span>"
                if audit_path and chain_ok
                else ("<span class='badge err'>Audit chain check FAILED (tampered, or wrong key)</span>" if audit_path else "<span class='badge muted'>No audit file attached</span>")
            )

            page = f"""<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>agent-approval · Console</title>
<style>
  :root {{ --bg:#0c0f14; --panel:#141922; --line:#232a36; --text:#eef2f7; --muted:#94a3b8; --accent:#22c55e; --danger:#ef4444; }}
  * {{ box-sizing:border-box; }}
  body {{ margin:0; font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Inter,sans-serif; background:var(--bg); color:var(--text); }}
  .wrap {{ max-width:860px; margin:0 auto; padding:32px 20px 64px; }}
  header {{ display:flex; justify-content:space-between; align-items:center; gap:12px; border-bottom:1px solid var(--line); padding-bottom:16px; margin-bottom:24px; flex-wrap:wrap; }}
  h1 {{ font-size:18px; margin:0; letter-spacing:-0.01em; }}
  .sub {{ color:var(--muted); font-size:12px; margin-top:2px; }}
  .card {{ background:var(--panel); border:1px solid var(--line); border-radius:10px; padding:18px; margin-bottom:16px; }}
  .card-head {{ display:flex; align-items:center; gap:10px; margin-bottom:8px; }}
  .action-name {{ font-weight:600; font-size:15px; }}
  .req-id {{ margin-left:auto; color:var(--muted); font-family:ui-monospace,SFMono-Regular,monospace; font-size:12px; }}
  .reason {{ color:var(--muted); margin:0 0 12px; font-size:13px; }}
  label {{ display:block; font-size:11px; text-transform:uppercase; letter-spacing:.05em; color:var(--muted); margin-bottom:6px; }}
  textarea, input {{ width:100%; background:#0a0d12; color:var(--text); border:1px solid var(--line); border-radius:6px; padding:9px 11px; font:13px ui-monospace,SFMono-Regular,monospace; }}
  .row {{ display:grid; grid-template-columns:1fr 1.5fr; gap:10px; margin-top:10px; }}
  .actions {{ display:flex; gap:10px; margin-top:12px; }}
  .btn {{ border:0; border-radius:6px; padding:9px 16px; font-weight:600; cursor:pointer; font-size:13px; }}
  .approve {{ background:var(--accent); color:#06210f; }}
  .deny {{ background:transparent; color:#fca5a5; border:1px solid #7f1d1d; }}
  .badge {{ font-size:11px; padding:3px 8px; border-radius:999px; font-weight:600; }}
  .badge.pending {{ background:#1e293b; color:#facc15; }}
  .badge.ok {{ background:#052e16; color:#86efac; }}
  .badge.err {{ background:#450a0a; color:#fca5a5; }}
  .badge.muted {{ background:#1e293b; color:var(--muted); }}
  .empty {{ color:var(--muted); text-align:center; padding:36px 16px; border:1px dashed var(--line); border-radius:10px; }}
  h2 {{ font-size:14px; text-transform:uppercase; letter-spacing:.05em; color:var(--muted); margin:28px 0 10px; }}
  table {{ width:100%; border-collapse:collapse; background:var(--panel); border:1px solid var(--line); border-radius:10px; overflow:hidden; }}
  th, td {{ text-align:left; padding:10px 12px; border-bottom:1px solid var(--line); font-size:13px; }}
  th {{ color:var(--muted); font-weight:500; font-size:12px; }}
  .mono {{ font-family:ui-monospace,SFMono-Regular,monospace; color:var(--muted); }}
  .tag {{ background:#1e293b; padding:2px 7px; border-radius:5px; font-size:11px; }}
  footer {{ margin-top:32px; color:var(--muted); font-size:12px; }}
  footer a {{ color:var(--muted); }}
</style>
</head>
<body>
<div class="wrap">
  <header>
    <div>
      <h1>agent-approval console</h1>
      <div class="sub">Human-in-the-loop gate for AI tool calls · Built by Milad Saraf (Datanito)</div>
    </div>
    {chain_pill}
  </header>
  {''.join(pending_cards) if pending_cards else '<div class="empty">No pending tool calls. Waiting for agent requests...</div>'}
  {('<h2>Recent Audit Trail</h2><table><thead><tr><th>Event</th><th>Action</th><th>Approver</th><th>SHA-256</th></tr></thead><tbody>' + ''.join(audit_rows) + '</tbody></table>') if audit_rows else ''}
  <footer>Refreshes every 5s unless you are typing · <a href="https://datanito.com" target="_blank" rel="noopener noreferrer">Datanito</a> · <a href="https://miladsaraf.com" target="_blank" rel="noopener noreferrer">miladsaraf.com</a></footer>
</div>
<script>
let dirty=false;document.addEventListener('input',()=>{{dirty=true}});
setInterval(()=>{{const a=document.activeElement;if(dirty||(a&&(a.tagName==='TEXTAREA'||a.tagName==='INPUT')))return;location.reload();}},5000);
</script>
</body>
</html>"""
            self._respond(200, page.encode("utf-8"), "text/html; charset=utf-8")

        def do_GET(self):
            if self._local_only():
                self._render()

        def do_POST(self):
            if not self._local_only():
                return
            if self.headers.get_content_type() != "application/x-www-form-urlencoded":
                self._respond(415, b"Expected application/x-www-form-urlencoded")
                return
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                self._respond(400, b"Invalid Content-Length")
                return
            if length < 0:
                self._respond(400, b"Invalid Content-Length")
                return
            if length > 1_000_000:
                self.close_connection = True
                self._respond(413, b"Request body exceeds 1 MB")
                return
            try:
                raw = self.rfile.read(length).decode("utf-8")
            except UnicodeDecodeError:
                self._respond(400, b"Invalid UTF-8")
                return
            q = parse_qs(raw)
            if not secrets.compare_digest(q.get("t", [""])[0], token):
                self._respond(403, b"Invalid CSRF token")
                return
            rid = q.get("id", [""])[0]
            if not _REQUEST_ID.fullmatch(rid):
                self._respond(400, b"Invalid request id")
                return
            pending_file = os.path.join(pend, rid + ".json")
            if not os.path.isfile(pending_file):
                self._respond(404, b"Request not found")
                return
            try:
                with open(pending_file, encoding="utf-8") as pf:
                    original_request = json.load(pf)
                original = original_request.get("args")
            except (OSError, ValueError, AttributeError):
                self._respond(400, b"Invalid pending request")
                return
            if not isinstance(original, dict):
                self._respond(400, b"Invalid pending arguments")
                return
            edited_args = None
            raw_args = q.get("edited_args", [""])[0].strip()
            if raw_args:
                try:
                    parsed = json.loads(raw_args)
                except json.JSONDecodeError:
                    self._respond(400, b"edited_args must be valid JSON")
                    return
                if not isinstance(parsed, dict):
                    self._respond(400, b"edited_args must be a JSON object")
                    return
                if parsed != original:
                    edited_args = parsed  # record an override only when the reviewer changed something
            ok = q.get("a", ["no"])[0] == "yes"
            approver = q.get("approver", ["web"])[0].strip() or "web"
            comment = q.get("comment", [""])[0].strip()
            decision = {"approved": ok, "approver": approver, "comment": comment, "edited_args": edited_args, "ts": time.time()}
            decision_path = os.path.join(dec, rid + ".json")
            if os.path.exists(decision_path):
                self._respond(409, b"Request already decided")
                return
            tmp = os.path.join(dec, f".{rid}.{secrets.token_hex(8)}.tmp")
            with open(tmp, "x", encoding="utf-8") as f:
                json.dump(decision, f, ensure_ascii=False)
            try:
                os.link(tmp, decision_path)  # atomic create: never overwrite a recorded decision
            except FileExistsError:
                self._respond(409, b"Request already decided")
                return
            finally:
                try:
                    os.remove(tmp)
                except OSError:
                    pass
            self._respond(303, location="/")

        def log_message(self, *args):
            pass

    return Handler


def main(argv=None) -> int:
    parser = argparse.ArgumentParser(prog="agent-approval", description="Human-in-the-loop approval gate for AI agents.")
    sub = parser.add_subparsers(dest="cmd")

    p_serve = sub.add_parser("serve", help="Start the local approval web console")
    p_serve.add_argument("directory", help="Shared approvals directory")
    p_serve.add_argument("--port", type=int, default=8765)
    p_serve.add_argument("--audit", default=None, help="Optional audit.jsonl file to display & verify")
    p_serve.add_argument("--key", default=None, help="HMAC signing key (or set AGENT_APPROVAL_KEY)")

    p_verify = sub.add_parser("verify", help="Verify SHA-256 hash chain of an audit.jsonl log")
    p_verify.add_argument("audit_path")
    p_verify.add_argument("--key", default=None, help="HMAC signing key (or set AGENT_APPROVAL_KEY)")
    p_verify.add_argument("--last-hash", default=None, help="Expected final hash from your external anchor (detects truncation)")

    p_anchor = sub.add_parser("anchor", help="Print the current last hash of an audit log; store it externally, then verify against it later")
    p_anchor.add_argument("audit_path")

    p_demo = sub.add_parser("demo", help="Create a sample pending request in <directory> for UI preview")
    p_demo.add_argument("directory")

    p_exp = sub.add_parser("export", help="Export audit.jsonl to CSV for compliance review")
    p_exp.add_argument("audit_path")
    p_exp.add_argument("out_csv")

    args = parser.parse_args(argv)
    if args.cmd == "serve":
        if not 1 <= args.port <= 65535:
            parser.error("--port must be between 1 and 65535")
        try:
            for folder in ("pending", "decided"):
                os.makedirs(os.path.join(args.directory, folder), mode=0o700, exist_ok=True)
            server = HTTPServer(("127.0.0.1", args.port), make_handler(args.directory, args.audit, args.key or os.environ.get("AGENT_APPROVAL_KEY"), args.port))
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"agent-approval console -> http://127.0.0.1:{args.port}")
        server.serve_forever()
        return 0
    if args.cmd == "verify":
        if not os.path.isfile(args.audit_path):
            print(f"error: audit log not found: {args.audit_path}", file=sys.stderr)
            return 2
        try:
            ok, count = verify_audit_log(args.audit_path, args.key or os.environ.get("AGENT_APPROVAL_KEY"), args.last_hash)
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"{'VALID' if ok else 'TAMPERED'} ({count} entries)")
        return 0 if ok else 1
    if args.cmd == "anchor":
        if not os.path.isfile(args.audit_path):
            print(f"error: audit log not found: {args.audit_path}", file=sys.stderr)
            return 2
        try:
            print(last_hash(args.audit_path))
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        return 0
    if args.cmd == "demo":
        try:
            pend = os.path.join(args.directory, "pending")
            os.makedirs(os.path.join(args.directory, "decided"), mode=0o700, exist_ok=True)
            os.makedirs(pend, mode=0o700, exist_ok=True)
            req = Request(action="issue_refund", args={"order_id": "ORD-4821", "amount": 240.0, "currency": "EUR"}, reason="Amount exceeds EUR 50 auto-approval policy.")
            with open(os.path.join(pend, req.id + ".json"), "x", encoding="utf-8") as f:
                json.dump(req.__dict__, f, ensure_ascii=False)
        except OSError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"Created sample pending request #{req.id} in {pend}")
        return 0
    if args.cmd == "export":
        if not os.path.isfile(args.audit_path):
            print(f"error: audit log not found: {args.audit_path}", file=sys.stderr)
            return 2
        try:
            n = export_audit_csv(args.audit_path, args.out_csv)
        except (OSError, ValueError) as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print(f"Exported {n} audit rows -> {args.out_csv}")
        return 0
    parser.print_help()
    return 2


if __name__ == "__main__":
    sys.exit(main())
