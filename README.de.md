<p align="center"><img src="assets/banner.jpg" alt="agent-approval von Datanito — fail-closed menschliche Freigabe für KI-Agenten" width="100%"></p>

<p align="center">
  <a href="https://github.com/miladsaraf/agent-approval/actions/workflows/ci.yml"><img src="https://github.com/miladsaraf/agent-approval/actions/workflows/ci.yml/badge.svg" alt="tests"></a>
  <img src="https://img.shields.io/badge/version-0.5.0-2563eb?style=flat-square" alt="version">
  <img src="https://img.shields.io/badge/python-3.9%2B-3776ab?style=flat-square" alt="Python">
  <img src="https://img.shields.io/badge/license-MIT-green?style=flat-square" alt="MIT">
  <img src="https://img.shields.io/badge/runtime%20dependencies-zero-brightgreen?style=flat-square" alt="Zero runtime dependencies">
  <img src="https://img.shields.io/badge/stack-Datanito%20AI%20Guardrails-111827?style=flat-square" alt="Datanito AI Guardrails">
</p>

<p align="center"><a href="README.md">English</a> | <b>Deutsch</b></p>

<p align="center"><b>Fehlersichere (fail-closed) menschliche Freigabe für Tool-Aufrufe von KI-Agenten. Ein Decorator, eine lokale Freigabe-Konsole und ein hash-verkettetes Audit-Log. Keine Antwort bedeutet keine Aktion. Gebaut für EU-, US- und globale Enterprise-KI-Governance.</b></p>

## Warum

Ein Agent, der Rückerstattungen auslösen, in ein CRM schreiben oder E-Mails senden kann, braucht eine harte Grenze, die nicht vom Wohlverhalten des Modells abhängt. `agent-approval` umhüllt jede Python-Funktion (einschließlich LangGraph- und LangChain-Tools), sodass riskante Aufrufe auf eine Person warten. Ablehnung, Timeout und Backend-Fehler blockieren den Aufruf in allen Fällen.

<p align="center"><img src="assets/demo.svg" alt="Terminal-Demo mit echter Ausgabe" width="760"></p>

## Kontrollen

| Kontrolle | Verhalten |
| :-- | :-- |
| Fail-closed | Ablehnung, Timeout oder Backend-Fehler: Die umhüllte Funktion läuft nicht |
| Bearbeiten und freigeben | Prüfer können JSON-Argumente in der Konsole vor der Freigabe ändern; Änderungen werden nur aufgezeichnet, wenn sie vom Original abweichen |
| Not-Halt | `gate.halt(reason)` blockiert jeden gated Aufruf, bis `gate.resume()` aufgerufen wird |
| Policy-Routing | `PolicyBackend` gibt sichere Fälle automatisch frei und eskaliert den Rest |
| Quorum | `QuorumBackend` erfordert k-von-n-Freigaben; jede Ablehnung blockiert, ein fehlendes Quorum läuft in ein Timeout, und Argumentänderungen müssen von jedem Prüfer identisch sein |
| Asynchrone Tools | `@gate.require()` umhüllt auch `async def`-Funktionen (Agenten im LangGraph-Stil) |
| Audit-Log | Append-only JSONL mit Sequenznummer und SHA-256-Hash-Kette, oder HMAC-SHA256 mit einem Schlüssel |

## Installation

```bash
pip install git+https://github.com/miladsaraf/agent-approval.git
```

## Schnellstart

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

Stellen Sie `AGENT_APPROVAL_KEY` sowohl dem Agenten als auch der Konsole über Ihren Secret-Manager oder die Umgebung bereit; vermeiden Sie es, den Schlüssel direkt in die Shell-Historie zu schreiben.

```bash
agent-approval serve ./approvals --audit audit.jsonl                             # reads AGENT_APPROVAL_KEY from the environment
agent-approval anchor audit.jsonl > /secure/store/anchor.txt                     # current last hash, store it externally
agent-approval verify audit.jsonl --last-hash "$(cat /secure/store/anchor.txt)" # key also comes from the environment
agent-approval export audit.jsonl audit.csv
```

Die Konsole akzeptiert nur Localhost-Anfragen, verwendet ein Token pro Sitzung gegen CSRF und lädt beim Tippen nicht neu.

## Audit-Log: was es beweist und was nicht

- Ohne Schlüssel ist die Kette bloßes SHA-256. Sie erkennt versehentliche Änderungen, aber **wer die Datei schreiben kann, kann die gesamte Kette neu berechnen**. Verwenden Sie `signing_key` (HMAC), sodass Änderungen den Schlüssel erfordern.
- Eine Kette kann nicht zeigen, dass das **Ende** des Logs abgeschnitten wurde. Führen Sie `agent-approval anchor audit.jsonl` aus, speichern Sie den ausgegebenen Hash an einem anderen Ort (eine Ticket, ein Secret-Store, ein separates System) und übergeben Sie ihn an `verify --last-hash`.
- Locking gilt pro Prozess. Mehrere Prozesse, die dasselbe Log schreiben, brauchen ein externes Lock.

## Grenzen

- Es ist ein Aufsichts-Primitiv, kein Compliance-Produkt. Es unterstützt Praktiken menschlicher Aufsicht und Protokollierung; es macht ein System weder mit dem EU AI Act noch mit einer anderen Regulierung konform und ersetzt keine Risikobewertung.
- Das Gate schützt die Funktionen, die Sie umhüllen. Es kann einen Agenten nicht davon abhalten, etwas aufzurufen, das Sie nicht umhüllt haben.
- `FileBackend` ist für eine einzelne Maschine gedacht. Verwenden Sie Ihr eigenes Backend für alles Verteilte. Jeder, der in dessen Verzeichnis schreiben kann, kann Anfragen freigeben oder ändern — halten Sie es daher nur für den Besitzer zugänglich (neue Verzeichnisse werden unterstützt mit Modus `0700` erstellt).
- Die lokale Konsole authentifiziert keine benannten Benutzer. Der Wert `approver` ist eine selbstdeklarierte Bezeichnung, keine verifizierte Identität; stellen Sie ein authentifiziertes Backend vor Remote- oder Multi-User-Freigaben.
- Audit-Zeilen und ausstehende Anfragen enthalten Tool-Argumente und können Geheimnisse oder personenbezogene Daten enthalten. Schützen Sie sie wie Produktions-Logs und schwärzen Sie Werte vor dem Gating, wo angebracht.
- `halt()` gilt pro `ApprovalGate`-Instanz. Es blockiert spätere gated Aufrufe und Freigaben, die nach dem Halt zurückkehren, kann aber eine bereits laufende Funktion nicht abbrechen oder ein blockiertes Dritt-Backend unterbrechen. Koordinieren Sie verteilte Halts separat.

## Teil von Datanito

<p align="center"><img src="assets/flow.svg" alt="Datanito AI Guardrails" width="100%"></p>

| Schicht | Repository | Was es tut |
| :-- | :-- | :-- |
| 1 · Privatsphäre | [`llm-pii-shield`](https://github.com/miladsaraf/llm-pii-shield) | Schwärzt PII und API-Schlüssel, bevor Text Ihren Server verlässt |
| 2 · Grounding | [`rag-eval-gate`](https://github.com/miladsaraf/rag-eval-gate) | Prüft RAG-Antworten auf Zitate, Zahlen und injizierte Anweisungen |
| 3 · Aufsicht | [`agent-approval`](https://github.com/miladsaraf/agent-approval) | Menschliche Freigabe für Agenten-Tool-Aufrufe mit manipulationssicherem Log |
| Begleiter | [`pqc-cbom-scan`](https://github.com/miladsaraf/pqc-cbom-scan) | Findet quantenverwundbare Kryptografie, exportiert ein CBOM |
| Begleiter | [`llm-edge-runtime`](https://github.com/miladsaraf/llm-edge-runtime) | Private lokale KI-Workstation — Gedächtnis, Vision, Websuche und sandboxed Agenten-Tools |
| Vorschau | [`Datanito-OSS-1-1.5B`](https://huggingface.co/datanito/Datanito-OSS-1-1.5B) | Datenpipeline für das geplante Datanito-OSS-1-1.5B-Modell |

## Lizenz

MIT. Copyright (c) 2026 [Milad Saraf](https://miladsaraf.com), [Datanito](https://datanito.com). Siehe [LICENSE](LICENSE).
Fragen und Sicherheitsmeldungen: info@miladsaraf.com (siehe [SECURITY.md](SECURITY.md)).
