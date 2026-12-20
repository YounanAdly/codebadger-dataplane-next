from flask import Blueprint, request
from flask_login import login_required

from services.order_service import (
    fetch_remote,
    run_diagnostic,
    read_report,
    query_orders,
    load_payload,
)

bp = Blueprint("orders", __name__)


@bp.post("/orders/fetch")
def fetch_order():
    target_url = request.args.get("url")
    return fetch_remote(target_url)


@bp.post("/orders/diagnostic")
def run_order_diagnostic():
    cmd_filter = request.form.get("filter")
    return run_diagnostic(cmd_filter)


@bp.get("/orders/report")
@login_required
def read_order_report():
    report_path = request.args.get("path")
    return read_report(report_path)


@bp.get("/orders/search")
def search_orders():
    status = request.args.get("status")
    return query_orders(status)


@bp.post("/orders/import")
def import_order():
    payload = request.get_json()
    return load_payload(payload)
