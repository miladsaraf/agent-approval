"""Example: Policy + human-in-the-loop approval gate for a LangGraph-style tool."""
from agent_approval import ApprovalGate, CallbackBackend, Decision, PolicyBackend, verify_audit_log

backend = PolicyBackend(
    rules=[(lambda r: r.action == "issue_refund" and r.args.get("amount", 0) <= 50, True)],
    fallback=CallbackBackend(lambda r: Decision(True, approver="ops-lead", comment="Verified in CRM")),
)
gate = ApprovalGate(backend, audit_path="langgraph_audit.jsonl")


@gate.require(when=lambda amount, **_: amount > 20)
def issue_refund(order_id: str, amount: float) -> str:
    return f"Refunded EUR {amount:.2f} for {order_id}"


if __name__ == "__main__":
    print(issue_refund("ORD-101", 15.0))   # skipped (<20)
    print(issue_refund("ORD-102", 40.0))   # auto-approved by policy
    print(issue_refund("ORD-103", 250.0))  # human fallback approved
    print("Audit chain valid:", verify_audit_log("langgraph_audit.jsonl"))
