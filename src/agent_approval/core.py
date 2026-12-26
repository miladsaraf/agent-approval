from __future__ import annotations
import csv
import functools
import hashlib
import hmac
import inspect
import json
import math
import os
import threading
import time
import uuid
from dataclasses import dataclass, field
from typing import Any, Callable, Optional, Tuple


class ApprovalDenied(Exception):
    """A person denied the action."""


class ApprovalTimeout(Exception):
    """Nobody answered in time. The action is NOT executed."""


class ApprovalHalted(Exception):
    """Emergency kill-switch is active (halt control for human oversight)."""


@dataclass
class Request:
    action: str
    args: dict
    reason: str = ""
    id: str = field(default_factory=lambda: uuid.uuid4().hex)
    created: float = field(default_factory=time.time)


@dataclass
class Decision:
    approved: bool
    approver: str = "unknown"
    comment: str = ""
    edited_args: Optional[dict] = None


def _row_hash(payload: dict, signing_key: Optional[str] = None) -> str:
    canonical = json.dumps(
        payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False, default=str
    ).encode("utf-8")
    if signing_key:
        return hmac.new(signing_key.encode("utf-8"), canonical, hashlib.sha256).hexdigest()
    return hashlib.sha256(canonical).hexdigest()


def verify_audit_log(audit_path: str, signing_key: Optional[str] = None, expected_last_hash: Optional[str] = None) -> Tuple[bool, int]:
    """Verify the hash chain and monotonic sequence numbers.

    Pass ``expected_last_hash`` (stored somewhere the log writer cannot edit) to also detect
    truncation: removing the newest rows leaves a valid chain, so only an external anchor reveals it.
    """
    if not os.path.exists(audit_path):
        raise FileNotFoundError(audit_path)
    prev = "0" * 64
    count = 0
    with open(audit_path, "rb") as f:
        for raw_line in f:
            try:
                line = raw_line.decode("utf-8").strip()
            except UnicodeDecodeError:
                return False, count  # a non-UTF-8 row breaks the log
            if not line:
                continue
            count += 1
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                return False, count
            if not isinstance(row, dict):
                return False, count
            recorded_hash = row.pop("hash", None)
            if not isinstance(recorded_hash, str):
                return False, count
            seq = row.get("seq")
            if isinstance(seq, bool) or not isinstance(seq, int) or seq != count:
                return False, count
            if not hmac.compare_digest(str(row.get("prev_hash", "")), prev):
                return False, count
            expected = _row_hash(row, signing_key=signing_key)
            if not hmac.compare_digest(recorded_hash, expected):
                return False, count
            prev = recorded_hash
    if expected_last_hash is not None and not hmac.compare_digest(prev, expected_last_hash):
        return False, count
    return True, count


def last_hash(audit_path: str) -> str:
    """Return the hash of the last audit row (or the genesis hash for an empty/missing log).

    Store this value somewhere the log writer cannot edit (ticket, secret store, separate
    system) and pass it to ``verify_audit_log(..., expected_last_hash=...)`` / `verify --last-hash`
    to detect truncation of the newest rows.
    """
    genesis = "0" * 64
    if not os.path.exists(audit_path):
        return genesis
    last = genesis
    with open(audit_path, "rb") as f:
        for row_number, raw_line in enumerate(f, 1):
            try:
                line = raw_line.decode("utf-8")
            except UnicodeDecodeError as exc:
                raise ValueError(f"Invalid audit log encoding at row {row_number}") from exc
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid audit log JSON at row {row_number}") from exc
            if not isinstance(row, dict) or not isinstance(row.get("hash"), str):
                raise ValueError(f"Invalid audit log hash at row {row_number}")
            last = row["hash"]
    return last


def export_audit_csv(audit_path: str, out_csv: str) -> int:
    """Export audit.jsonl into a flat compliance CSV for auditors."""
    if not os.path.exists(audit_path):
        return 0
    if os.path.exists(out_csv) and os.path.samefile(audit_path, out_csv):
        raise ValueError("output CSV must not overwrite the source audit log")
    rows = []
    with open(audit_path, "r", encoding="utf-8") as f:
        for line_number, line in enumerate(f, 1):
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f"Invalid audit log JSON at row {line_number}: {exc.msg}") from exc
            if not isinstance(row, dict):
                raise ValueError(f"Invalid audit log row {line_number}: expected a JSON object")
            rows.append(row)
    fields = [
        "seq", "ts", "event", "id", "action", "approved",
        "approver", "comment", "args", "edited_args", "prev_hash", "hash",
    ]
    with open(out_csv, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, extrasaction="ignore")
        w.writeheader()
        for r in rows:
            r_copy = dict(r)
            for k in ("args", "edited_args"):
                if k in r_copy and r_copy[k] is not None:
                    r_copy[k] = json.dumps(r_copy[k], ensure_ascii=False)
            for key, value in r_copy.items():
                if isinstance(value, str) and value.lstrip().startswith(("=", "+", "-", "@")):
                    r_copy[key] = "'" + value  # neutralize spreadsheet formulas in exported cells
            w.writerow(r_copy)
    return len(rows)


def _accepts_var_kw(sig: inspect.Signature) -> bool:
    return any(p.kind is inspect.Parameter.VAR_KEYWORD for p in sig.parameters.values())


def _flatten(sig: inspect.Signature, bound: inspect.BoundArguments) -> dict:
    """Turn bound arguments into plain keyword arguments (expands **kwargs, rejects *args)."""
    out: dict = {}
    for name, value in bound.arguments.items():
        kind = sig.parameters[name].kind
        if kind is inspect.Parameter.VAR_KEYWORD:
            out.update(value)
        elif kind is inspect.Parameter.VAR_POSITIONAL:
            raise TypeError("agent-approval cannot gate functions that take *args; use keyword parameters")
        elif kind is inspect.Parameter.POSITIONAL_ONLY:
            raise TypeError("agent-approval cannot gate positional-only parameters; make them normal parameters")
        else:
            out[name] = value
    return out


class ApprovalGate:
    """Ask a backend for a decision, write a hash-chained audit log, and fail closed."""

    def __init__(
        self,
        backend,
        audit_path: Optional[str] = None,
        timeout: float = 300.0,
        signing_key: Optional[str] = None,
    ):
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)):
            raise ValueError("timeout must be a finite non-negative number")
        if not math.isfinite(timeout) or timeout < 0:
            raise ValueError("timeout must be a finite non-negative number")
        if signing_key is not None and (not isinstance(signing_key, str) or not signing_key):
            raise ValueError("signing_key must be a non-empty string when provided")
        self.backend = backend
        self.audit_path = audit_path
        self.timeout = float(timeout)
        self.signing_key = signing_key
        self._lock = threading.Lock()
        self._halted_reason: Optional[str] = None
        self._last_hash, self._seq = self._read_tail_state()

    def _read_tail_state(self) -> Tuple[str, int]:
        if not self.audit_path or not os.path.exists(self.audit_path):
            return "0" * 64, 0
        valid, count = verify_audit_log(self.audit_path, signing_key=self.signing_key)
        if not valid:
            raise ValueError(f"Existing audit log failed verification at row {count}")
        return last_hash(self.audit_path), count

    def _log(self, event: str, req: Request, dec: Optional[Decision] = None, extra: Optional[dict] = None):
        if not self.audit_path:
            return
        with self._lock:
            next_seq = self._seq + 1
            row: dict[str, Any] = {
                "seq": next_seq,
                "ts": time.time(),
                "event": event,
                "id": req.id,
                "action": req.action,
                "args": req.args,
                "prev_hash": self._last_hash,
            }
            if dec:
                row.update(
                    approved=dec.approved,
                    approver=dec.approver,
                    comment=dec.comment,
                    edited_args=dec.edited_args,
                )
            if extra:
                row.update(extra)
            row["hash"] = _row_hash(row, signing_key=self.signing_key)
            encoded = (json.dumps(row, ensure_ascii=False, default=str) + "\n").encode("utf-8")
            with open(self.audit_path, "ab+") as f:
                f.seek(0, os.SEEK_END)
                if f.tell() > 0:
                    f.seek(-1, os.SEEK_END)
                    if f.read(1) != b"\n":
                        f.write(b"\n")
                f.write(encoded)
                f.flush()
                os.fsync(f.fileno())
            self._seq = next_seq
            self._last_hash = row["hash"]

    def halt(self, reason: str = "Emergency halt activated by operator") -> None:
        """Immediately block all gated tool executions (halt control for human oversight)."""
        self._halted_reason = reason
        self._log("halted", Request(action="__system__", args={}, reason=reason))

    def resume(self) -> None:
        """Clear emergency halt and resume gated execution."""
        prev = self._halted_reason or ""
        self._halted_reason = None
        self._log("resumed", Request(action="__system__", args={}, reason=prev))

    @property
    def is_halted(self) -> bool:
        return self._halted_reason is not None

    def ask(self, req: Request) -> Decision:
        if self._halted_reason is not None:
            self._log("blocked_halted", req, extra={"halt_reason": self._halted_reason})
            raise ApprovalHalted(self._halted_reason)
        self._log("requested", req)
        try:
            dec = self.backend.decide(req, self.timeout)
        except ApprovalTimeout:
            self._log("timeout", req)
            raise
        except Exception as exc:  # fail closed: a broken backend never approves
            self._log("backend_error", req, extra={"error": type(exc).__name__})
            raise
        if dec is None:
            self._log("timeout", req)
            raise ApprovalTimeout(f"no decision for {req.action}")
        if not isinstance(dec, Decision):
            self._log("backend_error", req, extra={"error": "InvalidDecision"})
            raise TypeError("backend must return Decision or None")
        if not isinstance(dec.approved, bool):
            self._log("backend_error", req, extra={"error": "InvalidDecision"})
            raise ValueError("decision.approved must be a boolean")
        if not isinstance(dec.approver, str) or not isinstance(dec.comment, str):
            self._log("backend_error", req, extra={"error": "InvalidDecision"})
            raise ValueError("decision approver and comment must be strings")
        if dec.edited_args is not None and not isinstance(dec.edited_args, dict):
            self._log("backend_error", req, extra={"error": "InvalidDecision"})
            raise ValueError("decision.edited_args must be a dict or None")
        if self._halted_reason is not None:
            self._log("blocked_halted", req, extra={"halt_reason": self._halted_reason})
            raise ApprovalHalted(self._halted_reason)
        self._log("approved" if dec.approved else "denied", req, dec)
        return dec

    def require(
        self,
        action: Optional[str] = None,
        when: Optional[Callable[..., bool]] = None,
        reason: str = "",
    ):
        """Decorator. `when(**args)` returns True if approval is needed (default: always)."""

        def deco(fn):
            name = action or fn.__name__
            sig = inspect.signature(fn)

            def _check(args, request=None):
                """Shared gate logic: halt check, policy skip, ask, edit handling. Returns (decision_or_None, args)."""
                if self._halted_reason is not None:
                    req = request or Request(name, args)
                    self._log("blocked_halted", req, extra={"halt_reason": self._halted_reason})
                    raise ApprovalHalted(self._halted_reason)
                if when is not None and not when(**args):
                    if self._halted_reason is not None:
                        req = request or Request(name, args)
                        self._log("blocked_halted", req, extra={"halt_reason": self._halted_reason})
                        raise ApprovalHalted(self._halted_reason)
                    self._log("skipped", request or Request(name, args))
                    return None, args
                request = request or Request(name, args, reason)
                dec = self.ask(request)
                if not dec.approved:
                    raise ApprovalDenied(dec.comment or f"{name} denied by {dec.approver}")
                if dec.edited_args:
                    unknown = set(dec.edited_args) - set(args)
                    if unknown and not _accepts_var_kw(sig):
                        self._log("edit_rejected", req=request, extra={"unknown": sorted(unknown)})
                        raise ApprovalDenied(f"edited_args has unknown parameter(s): {sorted(unknown)}")
                    args = dict(args)
                    args.update(dec.edited_args)
                if self._halted_reason is not None:
                    self._log("blocked_halted", request, extra={"halt_reason": self._halted_reason})
                    raise ApprovalHalted(self._halted_reason)
                return dec, args

            if inspect.iscoroutinefunction(fn):
                @functools.wraps(fn)
                async def async_wrapper(*a, **kw):
                    bound = sig.bind(*a, **kw)
                    bound.apply_defaults()
                    args = _flatten(sig, bound)
                    _, args = _check(args)
                    return await fn(**args)

                return async_wrapper

            @functools.wraps(fn)
            def wrapper(*a, **kw):
                bound = sig.bind(*a, **kw)
                bound.apply_defaults()
                args = _flatten(sig, bound)
                _, args = _check(args)
                return fn(**args)

            return wrapper

        return deco


def requires_approval(gate: ApprovalGate, **kw):
    return gate.require(**kw)
