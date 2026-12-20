import json
import sqlite3
import subprocess
from urllib.parse import urlparse

import requests

from services.report_repository import load_report_file

ALLOWED_HOSTS = {"api.example.test"}


def fetch_remote(url):
    parsed = urlparse(url)
    if parsed.hostname not in ALLOWED_HOSTS:
        raise ValueError("blocked")
    return requests.get(url, timeout=5).text


def run_diagnostic(cmd_filter):
    completed = subprocess.run(["echo", cmd_filter], shell=False, check=True)
    return completed.returncode


def read_report(report_path):
    return load_report_file(report_path)


def query_orders(status):
    connection = sqlite3.connect("orders.db")
    cursor = connection.cursor()
    sql = "SELECT * FROM orders WHERE status = ?"
    return cursor.execute(sql, (status,))


def load_payload(payload):
    return json.loads(payload)
