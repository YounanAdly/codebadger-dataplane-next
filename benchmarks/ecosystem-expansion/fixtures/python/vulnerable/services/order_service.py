import pickle
import sqlite3
import subprocess

import requests

from services.report_repository import load_report_file


def fetch_remote(url):
    return requests.get(url, timeout=5).text


def run_diagnostic(cmd_filter):
    completed = subprocess.run(f"echo {cmd_filter}", shell=True)
    return completed.returncode


def read_report(report_path):
    return load_report_file(report_path)


def query_orders(status):
    connection = sqlite3.connect("orders.db")
    cursor = connection.cursor()
    sql = "SELECT * FROM orders WHERE status = '" + status + "'"
    return cursor.execute(sql)


def load_payload(payload):
    return pickle.loads(payload)
