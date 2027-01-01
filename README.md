<p align="center"><img src="https://raw.githubusercontent.com/miladsaraf/agent-approval/main/assets/banner.jpg" alt="agent-approval by Datanito — fail-closed human approval for AI agents" width="100%"></p>

<p align="center">
  <a href="https://pypi.org/project/agent-approval/"><img src="https://img.shields.io/pypi/v/agent-approval?color=3776ab&label=pypi" alt="pypi"></a>
  <a href="https://github.com/miladsaraf/agent-approval/actions/workflows/ci.yml"><img src="https://github.com/miladsaraf/agent-approval/actions/workflows/ci.yml/badge.svg" alt="tests"></a>
  <a href="https://huggingface.co/spaces/datanito/agent-approval-playground"><img src="https://img.shields.io/badge/playground-live-ff9d00?style=flat-square" alt="Playground"></a>
  <img src="https://img.shields.io/badge/version-0.5.0-2563eb?style=flat-square" alt="version">
  <img src="https://img.shields.io/badge/python-3.9%2B-3776ab?style=flat-square" alt="Python">
  <img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="MIT">
  <img src="https://img.shields.io/badge/runtime%20dependencies-zero-brightgreen?style=flat-square" alt="Zero runtime dependencies">
  <img src="https://img.shields.io/badge/stack-Datanito%20AI%20Guardrails-111827?style=flat-square" alt="Datanito AI Guardrails">
</p>

<p align="center"><a href="https://github.com/miladsaraf/agent-approval/blob/main/README.md">English</a> | <a href="https://github.com/miladsaraf/agent-approval/blob/main/README.de.md">Deutsch</a></p>

<p align="center"><b>Fail-closed human approval for AI agent tool calls. One decorator, a local approval console, and a hash-chained audit log. No answer means no action. Built for EU, US, and global enterprise AI governance.</b></p>

## Why

An agent that can issue refunds, write to a CRM or send email needs a hard boundary that does not depend on the model behaving. `agent-approval` wraps any Python function (including LangGraph and LangChain tools) so that risky calls wait for a person. Deny, timeout and backend errors all block the call.

<p align="center"><img src="https://raw.githubusercontent.com/miladsaraf/agent-approval/main/docs/agent-approval.gif" alt="Terminal demo with real output — dark themed, monospace font, results shown in terminal style" width="760"></p>

## Controls

| Control | Behaviour |
| :-- | :-- |
| Fail-closed | Deny, timeout or backend error: the wrapped function does not run |
| Edit and approve | Reviewers can change JSON arguments in the console before approving; edits are recorded only when they differ from the original |
| Emergency halt | `gate.halt(reason)` blocks every gated call until `gate.resume()` |
| Policy routing | `PolicyBackend` auto-approves safe cases and escalates the rest |
| Quorum | `QuorumBackend` requires k-of-n approvals; any denial blocks, missing quorum times out, and argument edits must be identical from every approver |
| Async tools | `@gate.require()` also wraps `async def` functions (LangGraph-style agents) |
| Audit log | Append-only JSONL with a sequence number and a SHA-256 hash chain, or HMAC-SHA256 with a key |

## Install

```bash
pip install agent-approval
```

## Quickstart

```python
import os
from agent_approval import ApprovalGate, FileBackend

gate = ApprovalGate(
    FileBackend("./approvals"),
    audit_path="audit.jsonl",
    timeout=300,
    signing_key=os.environ["AGENT_APPROVAL_KEY"],
)

@gate.require(when=lambda amount, **_: amount > 50, reason="Refunds over EUR 50 need a person")
def issue_refund(order_id: str, amount: float) -> str:
    return f"Refunded EUR {amount:.2f} for {order_id}"
```

Provide `AGENT_APPROVAL_KEY` to both the agent and console through your secret manager or environment; avoid putting the key directly in shell history.

```bash
agent-approval serve ./approvals --audit audit.jsonl                             # reads AGENT_APPROVAL_KEY from the environment
agent-approval anchor audit.jsonl > /secure/store/anchor.txt                     # current last hash, store it externally
agent-approval verify audit.jsonl --last-hash "$(cat /secure/store/anchor.txt)" # key also comes from the environment
agent-approval export audit.jsonl audit.csv
```

The console accepts only localhost requests, uses a per-session token against CSRF, and does not reload while you are typing.

## Audit log: what it proves and what it does not

- Without a key, the chain is plain SHA-256. It detects accidental edits, but **someone who can write the file can recompute the whole chain**. Use `signing_key` (HMAC) so edits require the key.
- A chain cannot show that the **end** of the log was cut off. Run `agent-approval anchor audit.jsonl`, store the printed hash somewhere else (a ticket, a secret store, a separate system), and pass it to `verify --last-hash`.
- Locking is per process. Several processes writing the same log need an external lock.

## Limits

- It is an oversight primitive, not a compliance product. It supports human-oversight and logging practices; it does not make a system compliant with the EU AI Act or any other regulation, and it does not replace a risk assessment.
- The gate protects the functions you wrap. It cannot stop an agent from calling something you did not wrap.
- `FileBackend` is meant for a single machine. Use your own backend for anything distributed. Anyone who can write to its directory can approve or alter requests, so keep it owner-only (new directories are created with mode `0700` where supported).
- The local console does not authenticate named users. The `approver` value is a self-declared label, not a verified identity; put an authenticated backend in front of remote or multi-user approvals.
- Audit rows and pending requests include tool arguments and may contain secrets or personal data. Protect them like production logs and redact values before gating when appropriate.
- `halt()` is scoped to one `ApprovalGate` instance. It blocks later gated calls and approvals that return after the halt, but it cannot cancel a function that is already running or interrupt a blocked third-party backend. Coordinate distributed halts separately.

## Part of Datanito

<p align="center"><img src="https://raw.githubusercontent.com/miladsaraf/agent-approval/main/assets/flow.svg" alt="Datanito AI Guardrails" width="100%"></p>

| Layer | Repository | What it does |
| :-- | :-- | :-- |
| 1 · Privacy | [`llm-pii-shield`](https://github.com/miladsaraf/llm-pii-shield) | Redacts PII and API keys before text leaves your server |
| 2 · Grounding | [`rag-eval-gate`](https://github.com/miladsaraf/rag-eval-gate) | Checks RAG answers for citations, numbers and injected instructions |
| 3 · Oversight | [`agent-approval`](https://github.com/miladsaraf/agent-approval) | Human sign-off for agent tool calls, with a tamper-evident log |
| Companion | [`pqc-cbom-scan`](https://github.com/miladsaraf/pqc-cbom-scan) | Finds quantum-vulnerable cryptography, exports a CBOM |
| Companion | [`llm-edge-runtime`](https://github.com/miladsaraf/llm-edge-runtime) | Private local AI workstation — memory, vision, web search, and sandboxed agent tools |
| Preview | [`Datanito-OSS-1-1.5B`](https://huggingface.co/datanito/Datanito-OSS-1-1.5B) | Data pipeline for the planned Datanito-OSS-1-1.5B model |

## License

MIT. Copyright (c) 2026 [Milad Saraf](https://miladsaraf.com), [Datanito](https://datanito.com). See [LICENSE](https://github.com/miladsaraf/agent-approval/blob/main/LICENSE).
Questions and security reports: info@miladsaraf.com (see [SECURITY.md](https://github.com/miladsaraf/agent-approval/blob/main/SECURITY.md)).
