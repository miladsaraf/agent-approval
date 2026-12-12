# Changelog

## 0.5.0
- New: `agent-approval anchor audit.jsonl` prints the current last hash; store it externally and verify later with `verify --last-hash` to detect truncation of the newest rows. Also available as `last_hash()`.
- New: `QuorumBackend` for k-of-n approvals across several backends; any denial stops immediately, missing quorum times out, member decisions are type-checked, and edits apply only when every approval is identical (fail closed).
- New: `@gate.require()` now also wraps `async def` tool functions (agent frameworks such as LangGraph use them).
- CI: tests run on Python 3.9-3.14 (ubuntu-24.04, where all these interpreters exist) with least-privilege permissions, plus a package job that builds the wheel, installs it and smoke-tests the CLI.
- Packaging: classifiers, explicit zero runtime dependencies, and a `.[test]` extra.
- Security: strict boolean decisions and path-safe request IDs; malformed reviewer edits are rejected instead of approving the original arguments.
- Security: emergency halt is rechecked after backend return; console responses include anti-clickjacking and no-store headers.
- Security: CSV export neutralizes spreadsheet formulas; empty HMAC keys are rejected.
- Fix: existing logs are verified before append, missing logs do not verify as valid, and malformed logs cannot be anchored.
- Fix: audit in-memory state advances only after a flushed/fsynced write; file polling uses a monotonic deadline.
- Fix: restored Python 3.9 compatibility in CLI type annotations and added clear CLI I/O errors.

## 0.4.0
- Fix: `verify` and the console no longer report "tampered" for HMAC-signed logs; pass `--key` / `AGENT_APPROVAL_KEY`.
- Fix: `fn(**args)` calls now handle `**kwargs`; `*args` and positional-only parameters are rejected with a clear error.
- Fix: edited arguments naming an unknown parameter are denied; `edited_args` is recorded only when changed.
- Fail closed: backend exceptions are logged as `backend_error` and re-raised.
- `verify --last-hash` detects truncation of the log end.
- `FileBackend` writes are atomic and tolerate partially written decision files.
- Console: per-session CSRF token, localhost-only Host/Origin check, no reload while typing.
