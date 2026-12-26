from __future__ import annotations

import json
import math
import os
import re
import time
from typing import Callable, Optional

from .core import Decision, Request


_REQUEST_ID = re.compile(r"^[A-Za-z0-9_-]{1,64}$")


class CLIBackend:
    """Ask in the terminal. Good for demos and local scripts."""

    def decide(self, req: Request, timeout: float) -> Optional[Decision]:
        print(f"\n[approval needed] {req.action}  {json.dumps(req.args, ensure_ascii=False, default=str)}")
        ans = input("approve? [y/N] ").strip().lower()
        return Decision(ans in ("y", "yes"), approver="cli")


class CallbackBackend:
    """Use your own function (Slack, Telegram, web UI): fn(request) -> Decision | None."""

    def __init__(self, fn: Callable[[Request], Optional[Decision]]):
        self.fn = fn

    def decide(self, req, timeout):
        return self.fn(req)


class PolicyBackend:
    """Rules first, a person only for the rest. rules: list of (predicate, approved_bool)."""

    def __init__(self, rules, fallback):
        self.rules, self.fallback = rules, fallback

    def decide(self, req, timeout):
        for pred, ok in self.rules:
            if pred(req):
                return Decision(ok, approver="policy")
        return self.fallback.decide(req, timeout)


class QuorumBackend:
    """k-of-n approvals: ask several backends, require at least `quorum` approvals.

    Any explicit denial blocks immediately (fail closed). If fewer than `quorum`
    approvals arrive (including timeouts/None), returns None so the gate times out
    and the call is NOT executed."""

    def __init__(self, backends, quorum: int):
        if not backends:
            raise ValueError("QuorumBackend needs at least one backend")
        if isinstance(quorum, bool) or not isinstance(quorum, int) or not 1 <= quorum <= len(backends):
            raise ValueError(f"quorum must be an integer between 1 and {len(backends)}")
        self.backends, self.quorum = list(backends), quorum

    def decide(self, req, timeout):
        # Every member shares the gate's timeout budget, so a slow early
        # backend cannot stretch the total wait to len(backends) * timeout.
        deadline = time.monotonic() + timeout
        approvals = []
        for b in self.backends:
            remaining = max(0.0, deadline - time.monotonic())
            d = b.decide(req, remaining)
            if d is None:
                continue
            if not isinstance(d, Decision):
                raise TypeError("quorum members must return Decision or None")
            if not isinstance(d.approved, bool):
                raise ValueError("quorum member decision.approved must be a boolean")
            if not isinstance(d.approver, str) or not isinstance(d.comment, str):
                raise ValueError("quorum member approver and comment must be strings")
            if d.edited_args is not None and not isinstance(d.edited_args, dict):
                raise ValueError("quorum member edited_args must be a dict or None")
            if not d.approved:
                return Decision(
                    False,
                    approver=d.approver,
                    comment=d.comment or "denied by a quorum member",
                )
            approvals.append(d)
        if len(approvals) < self.quorum:
            return None
        edited = [d.edited_args for d in approvals if d.edited_args is not None]
        if edited and (len(edited) != len(approvals) or any(value != edited[0] for value in edited[1:])):
            raise ValueError("quorum edited_args must be identical from every approving backend")
        return Decision(
            True,
            approver=",".join(d.approver for d in approvals),
            comment="; ".join(d.comment for d in approvals if d.comment),
            edited_args=edited[0] if edited else None,
        )


class FileBackend:
    """Exchange atomic JSON request/decision files through one local directory."""

    def __init__(self, directory: str, poll: float = 0.2):
        if isinstance(poll, bool) or not isinstance(poll, (int, float)) or not math.isfinite(poll) or poll <= 0:
            raise ValueError("poll must be a finite positive number")
        self.dir, self.poll = directory, float(poll)
        os.makedirs(directory, mode=0o700, exist_ok=True)
        for sub in ("pending", "decided"):
            os.makedirs(os.path.join(directory, sub), mode=0o700, exist_ok=True)

    def decide(self, req: Request, timeout: float):
        if not isinstance(req.id, str) or not _REQUEST_ID.fullmatch(req.id):
            raise ValueError("request id must contain only letters, digits, '_' or '-' (1-64 characters)")
        if isinstance(timeout, bool) or not isinstance(timeout, (int, float)) or not math.isfinite(timeout) or timeout < 0:
            raise ValueError("timeout must be a finite non-negative number")
        p = os.path.join(self.dir, "pending", req.id + ".json")
        d = os.path.join(self.dir, "decided", req.id + ".json")
        tmp = p + ".tmp"
        with open(tmp, "x", encoding="utf-8") as f:
            json.dump(req.__dict__, f, ensure_ascii=False, default=str)
        os.replace(tmp, p)  # atomic: a reviewer UI never sees a half-written request
        end = time.monotonic() + timeout
        while time.monotonic() < end:
            if os.path.exists(d):
                try:
                    with open(d, encoding="utf-8") as f:
                        row = json.load(f)
                except (OSError, ValueError):
                    time.sleep(min(self.poll, max(0, end - time.monotonic())))
                    continue  # decision file is absent or still being written
                if not isinstance(row, dict) or not isinstance(row.get("approved"), bool):
                    raise ValueError("decision file must contain a boolean 'approved' field")
                approver = row.get("approver", "web")
                comment = row.get("comment", "")
                edited_args = row.get("edited_args")
                if not isinstance(approver, str) or not isinstance(comment, str):
                    raise ValueError("decision approver and comment must be strings")
                if edited_args is not None and not isinstance(edited_args, dict):
                    raise ValueError("decision edited_args must be an object or null")
                for path in (p, d):
                    try:
                        os.remove(path)
                    except OSError:
                        pass
                return Decision(row["approved"], approver, comment, edited_args)
            time.sleep(min(self.poll, max(0, end - time.monotonic())))
        try:
            os.remove(p)
        except OSError:
            pass
        return None
