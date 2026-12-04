from pathlib import Path

from flask import Blueprint, current_app, jsonify, request, send_file

from backend.core.errors import InvalidInput
from backend.core.safety import SandboxGuard
from backend.reporting.collector import collect_case_report_data
from backend.reporting.service import (
    generate_case_report,
    get_report,
    list_reports,
    resolve_report_download,
    verify_stored_report,
)

reports_bp = Blueprint("reports", __name__, url_prefix="/api/reports")


def _get_db_path() -> Path:
    return current_app.config["DB_PATH"]


def _get_sandbox() -> SandboxGuard:
    return current_app.config["SANDBOX_GUARD"]


@reports_bp.get("/preview/<case_id>")
def preview_case_report_endpoint(case_id: str):
    data = collect_case_report_data(_get_sandbox(), _get_db_path(), case_id)
    return jsonify(data), 200


@reports_bp.post("/generate")
def generate_report_endpoint():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise InvalidInput("Request body must be a JSON object")

    report = generate_case_report(
        sandbox=_get_sandbox(),
        db_path=_get_db_path(),
        case_id=payload.get("case_id"),
        report_format=payload.get("format"),
        keys_dir=current_app.config.get("KEYS_DIR"),
    )
    return jsonify(report), 201


@reports_bp.get("")
def list_reports_endpoint():
    case_id = request.args.get("case_id")
    reports = list_reports(_get_db_path(), case_id=case_id)
    return jsonify({"reports": reports}), 200


@reports_bp.get("/<report_id>")
def get_report_endpoint(report_id: str):
    report = get_report(_get_db_path(), report_id)
    return jsonify(report), 200


@reports_bp.get("/<report_id>/download")
def download_report_endpoint(report_id: str):
    meta, canon_file = resolve_report_download(_get_sandbox(), _get_db_path(), report_id)
    mimetype = "application/pdf" if meta["format"] == "PDF" else "application/json"
    as_attachment = request.args.get("inline", "0") != "1"
    return send_file(
        canon_file,
        mimetype=mimetype,
        as_attachment=as_attachment,
        download_name=meta["filename"],
    )


@reports_bp.get("/<report_id>/verify")
def verify_report_endpoint(report_id: str):
    res = verify_stored_report(_get_sandbox(), _get_db_path(), report_id)
    return jsonify(res), 200

