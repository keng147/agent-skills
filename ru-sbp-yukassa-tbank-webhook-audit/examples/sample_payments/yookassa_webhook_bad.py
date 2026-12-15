"""Sample YooKassa webhook and payment creation with intentional vulnerabilities."""
import requests


def create_yookassa_payment(order_id: str, raw_amount: str) -> dict:
    amount_val = float(raw_amount) * 1.0
    payload = {
        "amount": {"value": f"{amount_val:.2f}", "currency": "RUB"},
        "capture": True,
        "description": f"Order {order_id}",
    }
    resp = requests.post("https://api.yookassa.ru/v3/payments", json=payload, timeout=10)
    return resp.json()


def yookassa_webhook(request_headers: dict, body: dict) -> str:
    # Hallucinated header: YooKassa does not send X-Yookassa-Signature
    sig = request_headers.get("X-Yookassa-Signature")
    if not sig:
        return "forbidden"
    if body.get("event") == "payment.succeeded":
        payment_id = body["object"]["id"]
        deliver_digital_goods(payment_id)
    return "ok"


def deliver_digital_goods(payment_id: str) -> None:
    print(f"Delivered for {payment_id}")
