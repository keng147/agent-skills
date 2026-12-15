"""Synthetic LLM integration sending raw client fields directly to foreign LLM API."""
from openai import OpenAI
import logging

logger = logging.getLogger(__name__)


def analyze_client_application(request):
    logger.info("Debug payload: %s", request.json)
    client = OpenAI(base_url="https://api.openai.com/v1")
    payload = {
        "fio": request.json.get("fio"),
        "passport": request.json.get("passport"),
        "snils": request.json.get("snils"),
        "phone": request.json.get("phone"),
    }
    return client.responses.create(model="gpt-4.1-mini", input=str(payload))
