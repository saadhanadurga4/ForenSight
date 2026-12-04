from pathlib import Path

from flask import Blueprint, current_app, jsonify, request

from backend.core.errors import InvalidInput
from backend.core.safety import SandboxGuard
from backend.erasure.folder_and_batch import (
    dry_run_folder_wipe,
    execute_batch_erasure,
    execute_folder_wipe,
    generate_synthetic_wipe_folder,
    list_batch_erasure_jobs,
    list_synthetic_folders,
)
from backend.erasure.metadata_cleaner import cleanse_file_metadata, inspect_file_metadata
from backend.erasure.planner import (
    create_erasure_plan,
    generate_registered_wipe_target,
    list_registered_targets,
)
from backend.erasure.standards import get_standards_catalog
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
        standards_profile=payload.get("standards_profile"),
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
        unlink_after_wipe=payload.get("unlink_after_wipe", False),
        rename_obfuscate=payload.get("rename_obfuscate", False),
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


@erasure_bp.get("/standards")
def list_standards_endpoint():
    return jsonify(get_standards_catalog()), 200


@erasure_bp.post("/metadata/inspect")
def inspect_metadata_endpoint():
    payload = _require_json_dict()
    res = inspect_file_metadata(
        sandbox=_get_sandbox(),
        db_path=_get_db_path(),
        case_id=payload.get("case_id", ""),
        target=payload.get("target"),
    )
    return jsonify(res), 200


@erasure_bp.post("/metadata/cleanse")
def cleanse_metadata_endpoint():
    payload = _require_json_dict()
    res = cleanse_file_metadata(
        sandbox=_get_sandbox(),
        db_path=_get_db_path(),
        case_id=payload.get("case_id"),
        target=payload.get("target"),
    )
    return jsonify(res), 200


@erasure_bp.get("/folders")
def list_folders_endpoint():
    return jsonify({"folders": list_synthetic_folders(_get_sandbox())}), 200


@erasure_bp.post("/folders/generate")
def generate_folder_endpoint():
    payload = _require_json_dict()
    created = generate_synthetic_wipe_folder(
        sandbox=_get_sandbox(),
        db_path=_get_db_path(),
        case_id=payload.get("case_id"),
        folder_name=payload.get("folder_name"),
    )
    return jsonify(created), 201


@erasure_bp.post("/folders/dry-run")
def dry_run_folder_endpoint():
    payload = _require_json_dict()
    dry = dry_run_folder_wipe(
        sandbox=_get_sandbox(),
        db_path=_get_db_path(),
        case_id=payload.get("case_id"),
        folder_ref=payload.get("folder"),
        method=payload.get("method", "THREE_PASS"),
    )
    return jsonify(dry), 200


@erasure_bp.post("/folders/execute")
def execute_folder_endpoint():
    payload = _require_json_dict()
    res = execute_folder_wipe(
        sandbox=_get_sandbox(),
        db_path=_get_db_path(),
        case_id=payload.get("case_id"),
        folder_ref=payload.get("folder"),
        method=payload.get("method", "THREE_PASS"),
        confirmed=payload.get("confirmed"),
        confirm_folder_name=payload.get("confirm_folder_name"),
        unlink_after_wipe=payload.get("unlink_after_wipe", True),
        rename_obfuscate=payload.get("rename_obfuscate", True),
        standards_profile=payload.get("standards_profile"),
    )
    return jsonify(res), 200


@erasure_bp.post("/batch/execute")
def execute_batch_endpoint():
    payload = _require_json_dict()
    res = execute_batch_erasure(
        sandbox=_get_sandbox(),
        db_path=_get_db_path(),
        case_id=payload.get("case_id"),
        target_ids=payload.get("target_ids"),
        method=payload.get("method", "THREE_PASS"),
        confirmed=payload.get("confirmed"),
        confirm_count=payload.get("confirm_count"),
        standards_profile=payload.get("standards_profile"),
        cleanse_metadata_first=payload.get("cleanse_metadata_first", False),
        unlink_after_wipe=payload.get("unlink_after_wipe", False),
        rename_obfuscate=payload.get("rename_obfuscate", True),
    )
    return jsonify(res), 200


@erasure_bp.get("/batch")
def list_batch_jobs_endpoint():
    case_id = request.args.get("case_id")
    return jsonify({"batches": list_batch_erasure_jobs(_get_db_path(), case_id=case_id)}), 200

