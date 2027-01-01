<p align="center"><img src="https://raw.githubusercontent.com/miladsaraf/agent-approval/main/assets/banner.jpg" alt="agent-approval von Datanito — Fail-closed-Menschengenehmigung für KI-Agenten" width="100%"></p>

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

<p align="center"><b>Fail-closed-Menschengenehmigung für Tool-Aufrufe von KI-Agenten. Ein Decorator, eine lokale Genehmigungskonsole und ein hashverkettetes Audit-Log. Keine Antwort bedeutet keine Aktion. Gebaut für EU-, US- und globale Enterprise-KI-Governance.</b></p>

## Warum

Ein Agent, der Rückerstattungen auslösen, in ein CRM schreiben oder E-Mails versenden kann, braucht eine harte Grenze, die nicht vom Wohlverhalten des Modells abhängt. `agent-approval` umhüllt jede Python-Funktion (einschließlich LangGraph- und LangChain-Tools), sodass risikobehaftete Aufrufe auf eine Person warten. Ablehnung, Timeout und Backend-Fehler blockieren den Aufruf ausnahmslos.

<p align="center"><img src="https://raw.githubusercontent.com/miladsaraf/agent-approval/main/assets/demo.svg" alt="Terminal-Demo mit echter Ausgabe" width="760"></p>

## Steuerungen

| Steuerung | Verhalten |
| :-- | :-- |
| Fail-closed | Ablehnung, Timeout oder Backend-Fehler: Die umhüllte Funktion wird nicht ausgeführt |
| Bearbeiten und freigeben | Prüfer können JSON-Argumente in der Konsole vor der Freigabe ändern; Änderungen werden nur protokolliert, wenn sie vom Original abweichen |
| Not-Halt | `gate.halt(reason)` blockiert jeden gated Aufruf bis `gate.resume()` |
| Richtlinien-Routing | `PolicyBackend` gibt sichere Fälle automatisch frei und eskaliert den Rest |
| Quorum | `QuorumBackend` verlangt k-von-n-Freigaben; jede Ablehnung blockiert, ein fehlendes Quorum läuft in einen Timeout, und Argumentänderungen müssen von jedem Freigebenden identisch sein |
| Async-Tools | `@gate.require()` umhüllt auch `async def`-Funktionen (LangGraph-artige Agenten) |
| Audit-Log | Append-only JSONL mit Sequenznummer und SHA-256-Hashkette oder HMAC-SHA256 mit Schlüssel |

## Installation

```bash
pip install agent-approval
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

Stellen Sie `AGENT_APPROVAL_KEY` Agent und Konsole über Ihren Secret-Manager oder die Umgebung bereit; vermeiden Sie den Schlüssel direkt in der Shell-Historie.

```bash
agent-approval serve ./approvals --audit audit.jsonl                             # reads AGENT_APPROVAL_KEY from the environment
agent-approval anchor audit.jsonl > /secure/store/anchor.txt                     # current last hash, store it externally
agent-approval verify audit.jsonl --last-hash "$(cat /secure/store/anchor.txt)" # key also comes from the environment
agent-approval export audit.jsonl audit.csv
```

Die Konsole akzeptiert nur Localhost-Anfragen, verwendet ein sitzungsbezogenes Token gegen CSRF und lädt nicht neu, während Sie tippen.

## Audit-Log: Was es beweist — und was nicht

- Ohne Schlüssel ist die Kette reines SHA-256. Sie erkennt versehentliche Änderungen, aber **wer die Datei schreiben kann, kann die gesamte Kette neu berechnen**. Verwenden Sie `signing_key` (HMAC), sodass Änderungen den Schlüssel erfordern.
- Eine Kette kann nicht zeigen, dass das **Ende** des Logs abgeschnitten wurde. Führen Sie `agent-approval anchor audit.jsonl` aus, speichern Sie den ausgegebenen Hash andernorts (Ticket, Secret-Store, separates System) und übergeben Sie ihn an `verify --last-hash`.
- Die Sperrung gilt pro Prozess. Schreiben mehrere Prozesse in dasselbe Log, ist eine externe Sperre erforderlich.

## Einschränkungen

- Es ist ein Aufsichts-Primitiv, kein Compliance-Produkt. Es unterstützt Praktiken der menschlichen Aufsicht und Protokollierung; es macht ein System weder mit dem EU AI Act noch mit einer anderen Regulierung konform und ersetzt keine Risikobewertung.
- Das Gate schützt die Funktionen, die Sie umhüllen. Es kann einen Agenten nicht daran hindern, etwas aufzurufen, das Sie nicht umhüllt haben.
- `FileBackend` ist für einen einzelnen Rechner gedacht. Verwenden Sie für alles Verteilte Ihr eigenes Backend. Wer in dessen Verzeichnis schreiben kann, kann Anfragen freigeben oder verändern — halten Sie es daher nur für den Eigentümer zugänglich (neue Verzeichnisse werden, wo unterstützt, mit Modus `0700` erstellt).
- Die lokale Konsole authentifiziert keine benannten Benutzer. Der Wert `approver` ist eine selbstdeklarierte Bezeichnung, keine verifizierte Identität; setzen Sie für entfernte oder Mehrbenutzer-Freigaben ein authentifiziertes Backend davor.
- Audit-Zeilen und ausstehende Anfragen enthalten Tool-Argumente und können Secrets oder personenbezogene Daten enthalten. Schützen Sie sie wie Produktions-Logs und schwärzen Sie Werte vor dem Gating, wo dies angemessen ist.
- `halt()` gilt für eine einzelne `ApprovalGate`-Instanz. Es blockiert spätere gated Aufrufe und Freigaben, die nach dem Halt zurückkehren, kann aber eine bereits laufende Funktion nicht abbrechen und einen blockierten Drittanbieter-Backend nicht unterbrechen. Koordinieren Sie verteilte Halts separat.

## Teil von Datanito

<p align="center"><img src="https://raw.githubusercontent.com/miladsaraf/agent-approval/main/assets/flow.svg" alt="Datanito AI Guardrails" width="100%"></p>

| Schicht | Repository | Was es tut |
| :-- | :-- | :-- |
| 1 · Datenschutz | [`llm-pii-shield`](https://github.com/miladsaraf/llm-pii-shield) | Schwärzt PII und API-Keys, bevor Text Ihren Server verlässt |
| 2 · Erdung | [`rag-eval-gate`](https://github.com/miladsaraf/rag-eval-gate) | Prüft RAG-Antworten auf Zitate, Zahlen und injizierte Anweisungen |
| 3 · Aufsicht | [`agent-approval`](https://github.com/miladsaraf/agent-approval) | Menschliche Freigabe für Agent-Tool-Aufrufe mit manipulationssicherem Log |
| Begleitend | [`pqc-cbom-scan`](https://github.com/miladsaraf/pqc-cbom-scan) | Findet quantenanfällige Kryptografie und exportiert eine CBOM |
| Begleitend | [`llm-edge-runtime`](https://github.com/miladsaraf/llm-edge-runtime) | Private lokale KI-Workstation — Gedächtnis, Vision, Websuche und sandboxed Agent-Tools |
| Vorschau | [`Datanito-OSS-1-1.5B`](https://huggingface.co/datanito/Datanito-OSS-1-1.5B) | Datenpipeline für das geplante Modell Datanito-OSS-1-1.5B |

## Lizenz

MIT. Copyright (c) 2026 [Milad Saraf](https://miladsaraf.com), [Datanito](https://datanito.com). Siehe [LICENSE](https://github.com/miladsaraf/agent-approval/blob/main/LICENSE).
Fragen und Sicherheitsmeldungen: info@miladsaraf.com (siehe [SECURITY.md](https://github.com/miladsaraf/agent-approval/blob/main/SECURITY.md)).
