"""Sample T-Kassa (Tinkoff) webhook with broken SHA-256 Token calculation."""
import hashlib

TERMINAL_PASSWORD = "demo-secret-password"


def verify_tkassa_token_bad(payload: dict) -> bool:
    # Bug: includes nested Receipt and DATA objects into Token hash
    data = dict(payload)
    data["Password"] = TERMINAL_PASSWORD
    data.pop("Token", None)
    concat = "".join(str(v) for _, v in sorted(data.items()))
    expected = hashlib.sha256(concat.encode("utf-8")).hexdigest()
    return expected == payload.get("Token")


def handle_tkassa_webhook(payload: dict) -> str:
    if not verify_tkassa_token_bad(payload):
        return "INVALID_TOKEN"
    if payload.get("Status") == "CONFIRMED" and payload.get("TerminalKey"):
        order_id = payload.get("OrderId")
        print(f"Order {order_id} confirmed")
    return "OK"
