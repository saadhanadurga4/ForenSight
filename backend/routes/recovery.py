from pathlib import Path

from flask import Blueprint, current_app, jsonify, request

from backend.core.errors import InvalidInput
from backend.core.jobs import submit_background_job
from backend.core.safety import SandboxGuard
from backend.fixtures.synthetic_image import list_fixtures
from backend.recovery.carver import export_recovery_candidate, list_recovery_history
from backend.recovery.scanner import (
    get_recovery_candidate,
    get_recovery_scan,
    list_recovery_candidates,
    list_recovery_scans,
    run_recovery_scan,
)

recovery_bp = Blueprint("recovery", __name__, url_prefix="/api/recovery")


def _get_db_path() -> Path:
    return current_app.config["DB_PATH"]


def _get_sandbox() -> SandboxGuard:
    return current_app.config["SANDBOX_GUARD"]


def _require_json_dict() -> dict:
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise InvalidInput("Request body must be a JSON object")
    return payload


@recovery_bp.get("/evidence")
def list_registered_evidence_endpoint():
    case_id = request.args.get("case_id")
    fixtures = list_fixtures(_get_db_path(), case_id=case_id)
    return jsonify({"evidence": fixtures}), 200


@recovery_bp.post("/scan")
def start_recovery_scan_endpoint():
    payload = _require_json_dict()
    enable_frag = payload.get("enable_fragment_reassembly", True)
    corrupt_sectors = payload.get("corrupt_sectors")
    background = bool(payload.get("background", False))
    if background:
        sandbox = _get_sandbox()
        db_path = _get_db_path()
        case_id = payload.get("case_id")
        fixture_id = payload.get("fixture_id")

        def _worker(progress_cb):
            progress_cb(15, "Scanning evidence image signatures and sectors...")
            res = run_recovery_scan(
                sandbox=sandbox,
                db_path=db_path,
                case_id=case_id,
                fixture_id=fixture_id,
                enable_fragment_reassembly=bool(enable_frag),
                corrupt_sectors=corrupt_sectors,
            )
            progress_cb(100, f"Scan completed ({res['candidates_found']} candidates)")
            return res

        job = submit_background_job(
            db_path=db_path,
            job_type="RECOVERY_SCAN",
            case_id=case_id,
            worker_fn=_worker,
            initial_message="Recovery scan queued",
        )
        return jsonify(job), 202

    scan = run_recovery_scan(
        sandbox=_get_sandbox(),
        db_path=_get_db_path(),
        case_id=payload.get("case_id"),
        fixture_id=payload.get("fixture_id"),
        enable_fragment_reassembly=bool(enable_frag),
        corrupt_sectors=corrupt_sectors,
    )
    return jsonify(scan), 201


@recovery_bp.get("/candidates")
def list_candidates_endpoint():
    min_conf_raw = request.args.get("min_confidence")
    min_conf = None
    if min_conf_raw is not None and min_conf_raw != "":
        try:
            min_conf = float(min_conf_raw)
        except ValueError as exc:
            raise InvalidInput("min_confidence must be numeric") from exc
    candidates = list_recovery_candidates(
        _get_db_path(),
        case_id=request.args.get("case_id"),
        scan_id=request.args.get("scan_id"),
        file_type=request.args.get("file_type"),
        validation_status=request.args.get("validation_status"),
        min_confidence=min_conf,
        fragmented_only=request.args.get("fragmented_only", "").lower() in ("1", "true", "yes"),
        sort_by=request.args.get("sort_by", "offset"),
    )
    return jsonify({"candidates": candidates}), 200


@recovery_bp.get("/scans")
def list_scans_endpoint():
    case_id = request.args.get("case_id")
    scans = list_recovery_scans(_get_db_path(), case_id=case_id)
    return jsonify({"scans": scans}), 200


@recovery_bp.get("/scans/<scan_id>")
def get_scan_endpoint(scan_id: str):
    scan = get_recovery_scan(_get_db_path(), scan_id)
    return jsonify(scan), 200


@recovery_bp.get("/candidates/<candidate_id>")
def get_candidate_endpoint(candidate_id: str):
    cand = get_recovery_candidate(_get_db_path(), candidate_id)
    return jsonify(cand), 200


@recovery_bp.post("/export")
def export_candidate_endpoint():
    payload = _require_json_dict()
    exported = export_recovery_candidate(
        sandbox=_get_sandbox(),
        db_path=_get_db_path(),
        candidate_id=payload.get("candidate_id"),
        approve_partial=payload.get("approve_partial", False),
        export_subdir=payload.get("export_subdir"),
    )
    return jsonify(exported), 200


@recovery_bp.get("/history")
def list_history_endpoint():
    case_id = request.args.get("case_id")
    history = list_recovery_history(_get_db_path(), case_id=case_id)
    return jsonify({"history": history}), 200

