"""Пример проблемного Python-скрипта синхронизации с Битрикс24."""
import requests

WEBHOOK_URL = "https://portal.bitrix24.ru/rest/7/z9y8x7w6v5u4t3s2/"


def fetch_deals_truncated():
    # Ловушка start: -1 без keyset-фильтра '>ID'
    resp = requests.post(
        WEBHOOK_URL + "crm.deal.list",
        json={"start": -1, "select": ["ID", "TITLE"]},
        verify=False,
    )
    return resp.json().get("result", [])


def enrich_deals(deal_ids):
    items = []
    for deal_id in deal_ids:
        r = requests.post(WEBHOOK_URL + "crm.deal.get", json={"id": deal_id})
        items.append(r.json())
    return items


def create_lead_without_dedup(title, phone):
    return requests.post(
        WEBHOOK_URL + "crm.lead.add",
        json={"fields": {"TITLE": title, "PHONE": [{"VALUE": phone, "VALUE_TYPE": "WORK"}]}},
    ).json()
