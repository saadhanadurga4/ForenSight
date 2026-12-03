from pathlib import Path

from flask import Blueprint, current_app, jsonify, request

from backend.core.errors import InvalidInput
from backend.core.safety import SandboxGuard
from backend.erasure.planner import (
    create_erasure_plan,
    generate_registered_wipe_target,
    list_registered_targets,
)
from backend.erasure.wiper import (
    execute_erasure_plan,
    get_erasure_result,
    list_erasure_results,
)

erasure_bp = Blueprint("erasure", __name__, url_prefix="/api/erasure")


def _get_db_path() -> Path:
    return current_app.config["DB_PATH"]


def _get_sandbox() -> SandboxGuard:
    return current_app.config["SANDBOX_GUARD"]


def _require_json_dict() -> dict:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise InvalidInput("Request body must be a JSON object")
    return payload


@erasure_bp.get("/targets")
def list_targets_endpoint():
    case_id = request.args.get("case_id")
    targets = list_registered_targets(_get_db_path(), case_id=case_id)
    return jsonify({"targets": targets}), 200


@erasure_bp.post("/targets/generate")
def generate_target_endpoint():
    payload = _require_json_dict()
    created = generate_registered_wipe_target(
        sandbox=_get_sandbox(),
        db_path=_get_db_path(),
        case_id=payload.get("case_id"),
        filename=payload.get("filename"),
        size_kb=payload.get("size_kb", 64),
        content_type=payload.get("content_type", "TEXT"),
    )
    return jsonify(created), 201


@erasure_bp.post("/plan")
def create_plan_endpoint():
    payload = _require_json_dict()
    plan = create_erasure_plan(
        sandbox=_get_sandbox(),
        db_path=_get_db_path(),
        case_id=payload.get("case_id"),
        target_path_or_id=payload.get("target"),
        method=payload.get("method"),
    )
    return jsonify(plan), 201


@erasure_bp.post("/execute")
def execute_plan_endpoint():
    payload = _require_json_dict()
    result = execute_erasure_plan(
        sandbox=_get_sandbox(),
        db_path=_get_db_path(),
        plan_id=payload.get("plan_id"),
        confirmed=payload.get("confirmed"),
        confirm_filename=payload.get("confirm_filename"),
    )
    return jsonify(result), 200


@erasure_bp.get("/results")
def list_results_endpoint():
    case_id = request.args.get("case_id")
    results = list_erasure_results(_get_db_path(), case_id=case_id)
    return jsonify({"results": results}), 200


@erasure_bp.get("/results/<operation_id>")
def get_result_endpoint(operation_id: str):
    result = get_erasure_result(_get_db_path(), operation_id)
    return jsonify(result), 200

