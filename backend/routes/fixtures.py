from pathlib import Path

from flask import Blueprint, current_app, jsonify, request

from backend.core.errors import InvalidInput
from backend.core.safety import SandboxGuard
from backend.fixtures.synthetic_image import (
    generate_synthetic_fixture,
    get_fixture_manifest,
    list_fixtures,
)

fixtures_bp = Blueprint("fixtures", __name__, url_prefix="/api/fixtures")


def _get_db_path() -> Path:
    return current_app.config["DB_PATH"]


def _get_sandbox() -> SandboxGuard:
    return current_app.config["SANDBOX_GUARD"]


@fixtures_bp.post("/generate")
def generate_fixture_endpoint():
    payload = request.get_json(silent=True)
    if not isinstance(payload, dict):
        raise InvalidInput("Request body must be a JSON object")

    result = generate_synthetic_fixture(
        sandbox=_get_sandbox(),
        db_path=_get_db_path(),
        case_id=payload.get("case_id"),
        fixture_id=payload.get("fixture_id"),
        image_size_kb=payload.get("image_size_kb", 512),
        file_types=payload.get("file_types", ["JPEG", "PNG", "PDF"]),
        layout=payload.get("layout", "contiguous"),
    )
    return jsonify(result), 201


@fixtures_bp.get("")
def list_fixtures_endpoint():
    case_id = request.args.get("case_id")
    fixtures = list_fixtures(_get_db_path(), case_id=case_id)
    return jsonify({"fixtures": fixtures}), 200


@fixtures_bp.get("/<fixture_id>")
def get_fixture_endpoint(fixture_id: str):
    manifest = get_fixture_manifest(_get_sandbox(), _get_db_path(), fixture_id)
    return jsonify(manifest), 200

