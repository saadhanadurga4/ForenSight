from pathlib import Path

from flask import Blueprint, current_app, jsonify, request

from backend.core.errors import InvalidInput
from backend.core.safety import SandboxGuard
from backend.devices.drive_eraser import (
    create_virtual_disk_container,
    dry_run_drive_erasure,
    execute_drive_erasure,
    list_drive_erasure_operations,
)
from backend.devices.inventory import detect_storage_devices

devices_bp = Blueprint("devices", __name__, url_prefix="/api/devices")


def _get_db_path() -> Path:
    return current_app.config["DB_PATH"]


def _get_sandbox() -> SandboxGuard:
    return current_app.config["SANDBOX_GUARD"]


def _require_json_dict() -> dict:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise InvalidInput("Request body must be a JSON object")
    return payload


@devices_bp.get("")
def list_devices_endpoint():
    return jsonify(detect_storage_devices(_get_sandbox())), 200


@devices_bp.post("/virtual-disks/create")
def create_virtual_disk_endpoint():
    payload = _require_json_dict()
    created = create_virtual_disk_container(
        sandbox=_get_sandbox(),
        db_path=_get_db_path(),
        case_id=payload.get("case_id"),
        disk_name=payload.get("disk_name"),
        size_kb=payload.get("size_kb", 512),
    )
    return jsonify(created), 201


@devices_bp.post("/erase/dry-run")
def dry_run_drive_endpoint():
    payload = _require_json_dict()
    plan = dry_run_drive_erasure(
        sandbox=_get_sandbox(),
        db_path=_get_db_path(),
        case_id=payload.get("case_id"),
        device_id=payload.get("device_id"),
        method=payload.get("method", "ZERO_FILL"),
    )
    return jsonify(plan), 200


@devices_bp.post("/erase/execute")
def execute_drive_endpoint():
    payload = _require_json_dict()
    res = execute_drive_erasure(
        sandbox=_get_sandbox(),
        db_path=_get_db_path(),
        case_id=payload.get("case_id"),
        device_id=payload.get("device_id"),
        mode=payload.get("mode"),
        method=payload.get("method", "ZERO_FILL"),
        confirmed=payload.get("confirmed"),
        confirm_device_id=payload.get("confirm_device_id"),
        standards_profile=payload.get("standards_profile"),
    )
    return jsonify(res), 200


@devices_bp.get("/operations")
def list_drive_ops_endpoint():
    case_id = request.args.get("case_id")
    ops = list_drive_erasure_operations(_get_db_path(), case_id=case_id)
    return jsonify({"operations": ops}), 200
