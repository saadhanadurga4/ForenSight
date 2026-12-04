from pathlib import Path

from flask import Blueprint, current_app, jsonify, request

from backend.core import audit, signing
from backend.core.errors import InvalidInput

audit_bp = Blueprint("audit", __name__, url_prefix="/api/audit")


def _get_db_path() -> Path:
    return current_app.config["DB_PATH"]


def _get_keys_dir() -> Path:
    return current_app.config["KEYS_DIR"]


@audit_bp.get("/cases/<case_id>")
def get_case_audit_logs(case_id: str):
    logs = audit.list_audit_logs_for_case(_get_db_path(), case_id)
    return jsonify({"case_id": case_id, "logs": logs}), 200


@audit_bp.post("/cases/<case_id>/notes")
def add_case_audit_note(case_id: str):
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise InvalidInput("Request body must be a JSON object")
    description = payload.get("description")
    entry = audit.append_audit_entry(
        _get_db_path(),
        case_id=case_id,
        operation_type="INVESTIGATOR_NOTE",
        description=description,
    )
    return jsonify(entry), 201


@audit_bp.get("/verify")
def verify_full_chain():
    case_id = request.args.get("case_id")
    result = audit.verify_audit_chain(_get_db_path(), case_id=case_id)
    return jsonify(result), 200


@audit_bp.get("/cases/<case_id>/verify")
def verify_case_chain(case_id: str):
    result = audit.verify_audit_chain(_get_db_path(), case_id=case_id)
    return jsonify(result), 200


@audit_bp.post("/checkpoints")
def create_checkpoint_endpoint():
    cp = signing.create_audit_checkpoint(_get_db_path(), _get_keys_dir())
    return jsonify(cp), 201


@audit_bp.get("/checkpoints")
def verify_checkpoints_endpoint():
    res = signing.verify_audit_checkpoints(_get_db_path())
    return jsonify(res), 200

