from flask import Blueprint, current_app, jsonify, request

from backend.core.crypto import sha256_file_readonly
from backend.core.errors import InvalidInput
from backend.core.safety import SandboxGuard, display_path

safety_bp = Blueprint("safety", __name__, url_prefix="/api/safety")


def _get_sandbox() -> SandboxGuard:
    return current_app.config["SANDBOX_GUARD"]


@safety_bp.get("/status")
def get_sandbox_status():
    sandbox = _get_sandbox()
    return jsonify(sandbox.status().to_dict()), 200


@safety_bp.post("/validate-path")
def validate_sandbox_path():
    payload = request.get_json(silent=True) or {}
    candidate_path = payload.get("candidatePath", "")
    mode = payload.get("mode", "")

    if not isinstance(candidate_path, str) or not isinstance(mode, str):
        raise InvalidInput("candidatePath and mode must be strings")

    sandbox = _get_sandbox()
    try:
        if mode == "wipe_target":
            canon = sandbox.resolve_wipe_target_file(candidate_path)
        elif mode == "evidence_readonly":
            canon = sandbox.resolve_evidence_file_readonly(candidate_path)
        elif mode == "export_dest":
            canon = sandbox.resolve_export_destination(candidate_path)
        else:
            raise InvalidInput(f"Unsupported validation mode: {mode}")

        return (
            jsonify(
                {
                    "allowed": True,
                    "normalized_path": display_path(canon),
                    "reason": "Path verified inside allowed sandbox boundary.",
                }
            ),
            200,
        )
    except Exception as exc:
        return (
            jsonify(
                {
                    "allowed": False,
                    "normalized_path": None,
                    "reason": str(exc),
                }
            ),
            200,
        )


@safety_bp.post("/sha256")
def compute_file_sha256():
    payload = request.get_json(silent=True) or {}
    candidate_path = payload.get("candidatePath", "")
    if not isinstance(candidate_path, str):
        raise InvalidInput("candidatePath must be a string")

    sandbox = _get_sandbox()
    canon = sandbox.resolve_any_sandbox_file_readonly(candidate_path)
    size_bytes, digest = sha256_file_readonly(canon)
    return (
        jsonify(
            {
                "path": display_path(canon),
                "size_bytes": size_bytes,
                "sha256": digest,
            }
        ),
        200,
    )


@safety_bp.get("/files")
def list_sandbox_files():
    sandbox = _get_sandbox()
    return jsonify(sandbox.list_sandbox_files()), 200

