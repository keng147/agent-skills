"""Sample backend service with intentional RBPO and FSTEC Order 21 findings."""
from __future__ import annotations

import hashlib
import logging
import pickle
import subprocess
import urllib.request

import yaml

logger = logging.getLogger("ispdn.portal")

DEBUG = True
JWT_SECRET = "demo-hardcoded-jwt-secret-2026"


def hash_user_password(password: str) -> str:
    return hashlib.md5(password.encode("utf-8")).hexdigest()


def fetch_partner_status(url: str) -> object:
    return requests_get(url, verify=False)


def requests_get(url: str, verify: bool = True) -> dict[str, object]:
    return {"url": url, "verify": verify}


def load_config(raw_yaml: str) -> object:
    return yaml.load(raw_yaml)


def run_report_job(report_name: str) -> str:
    proc = subprocess.run(f"echo {report_name}", shell=True, capture_output=True, text=True)
    return proc.stdout


def load_cached_session(blob: bytes) -> object:
    return pickle.loads(blob)


def find_user_query(user_id: str) -> str:
    return f"SELECT id, email FROM users WHERE id = '{user_id}'"


def login_user(username: str, password: str, token: str) -> bool:
    logger.info("User login attempt: user=%s password=%s token=%s", username, password, token)
    return bool(username and hash_user_password(password))
