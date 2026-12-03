from pathlib import Path

from flask import Blueprint, current_app, jsonify, request

from backend.core import db
from backend.core.errors import InvalidInput

cases_bp = Blueprint("cases", __name__, url_prefix="/api/cases")


def _get_db_path() -> Path:
    return current_app.config["DB_PATH"]


def _require_json_dict() -> dict:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise InvalidInput("Request body must be a JSON object")
    return payload


@cases_bp.post("")
def create_case_endpoint():
    payload = _require_json_dict()
    created = db.create_case(
        _get_db_path(),
        case_id=payload.get("case_id"),
        title=payload.get("title"),
        description=payload.get("description", ""),
        investigator=payload.get("investigator"),
    )
    return jsonify(created), 201


@cases_bp.get("")
def list_cases_endpoint():
    status_filter = request.args.get("status")
    cases = db.list_cases(_get_db_path(), status_filter=status_filter)
    return jsonify({"cases": cases}), 200


@cases_bp.get("/<case_id>")
def get_case_endpoint(case_id: str):
    case = db.get_case(_get_db_path(), case_id)
    return jsonify(case), 200


@cases_bp.put("/<case_id>")
def update_case_endpoint(case_id: str):
    payload = _require_json_dict()
    updated = db.update_case(
        _get_db_path(),
        case_id=case_id,
        title=payload.get("title"),
        description=payload.get("description", ""),
        investigator=payload.get("investigator"),
    )
    return jsonify(updated), 200


@cases_bp.patch("/<case_id>/close")
def close_case_endpoint(case_id: str):
    closed = db.close_case(_get_db_path(), case_id)
    return jsonify(closed), 200

