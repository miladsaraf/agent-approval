"""A pretend support agent. Refunds over 50 need a person. Run `python examples/refund_agent.py`,
and in another terminal `agent-approval serve ./approvals`, then open http://127.0.0.1:8765"""
from agent_approval import ApprovalGate, FileBackend

gate = ApprovalGate(FileBackend("./approvals"), audit_path="./audit.jsonl", timeout=120)

@gate.require(when=lambda amount, **_: amount > 50, reason="Refund above 50")
def refund(order_id: str, amount: float):
    print(f"Refunded {amount} for {order_id}")

for order, amount in [("A-100", 20), ("A-101", 240)]:
    try:
        refund(order, amount)
    except Exception as e:
        print("Not executed:", type(e).__name__, e)
