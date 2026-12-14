# agent-approval — Deutsche Kurzbeschreibung

**Fail-closed-Menschengenehmigung für Tool-Aufrufe von KI-Agenten.** Ein Decorator, eine lokale Genehmigungskonsole und ein hashverkettetes Audit-Log. Keine Antwort bedeutet keine Aktion.

## Kontrollen

| Kontrolle | Verhalten |
| :--- | :--- |
| Fail-closed | Ablehnung, Timeout oder Backend-Fehler: die Funktion wird nicht ausgeführt |
| Bearbeiten & freigeben | JSON-Argumente in der Konsole vor der Freigabe änderbar; Änderungen werden protokolliert |
| Not-Halt | `gate.halt(reason)` blockiert jeden Aufruf bis `gate.resume()` |
| Richtlinien-Routing | `PolicyBackend` gibt sichere Fälle automatisch frei und eskaliert den Rest |
| Quorum | `QuorumBackend` verlangt k-von-n-Freigaben; jede Ablehnung blockiert |
| Async-Tools | `@gate.require()` unterstützt auch `async def`-Funktionen (z. B. LangGraph) |
| Audit-Log | Append-only JSONL mit SHA-256-Hashkette oder HMAC-SHA256 |

```python
import os
from agent_approval import ApprovalGate, FileBackend

gate = ApprovalGate(
    FileBackend("./approvals"),
    audit_path="audit.jsonl",
    timeout=300,
    signing_key=os.environ["AGENT_APPROVAL_KEY"],
)

@gate.require(when=lambda amount, **_: amount > 50, reason="Rückerstattungen über 50 EUR brauchen eine Person")
def refund(order_id: str, amount: float) -> str:
    return f"{amount:.2f} EUR an {order_id} erstattet"
```

Die vollständige Dokumentation (Englisch) finden Sie im [Haupt-README](../README.md).
