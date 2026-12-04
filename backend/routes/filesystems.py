from pathlib import Path

from flask import Blueprint, current_app, jsonify

from backend.core.db import get_connection
from backend.core.errors import NotFound
from backend.core.safety import SandboxGuard
from backend.filesystems.parsers import inspect_image_filesystems
from backend.fixtures.synthetic_image import validate_fixture_id

filesystems_bp = Blueprint("filesystems", __name__, url_prefix="/api/filesystems")


def _get_db_path() -> Path:
    return current_app.config["DB_PATH"]


def _get_sandbox() -> SandboxGuard:
    return current_app.config["SANDBOX_GUARD"]


@filesystems_bp.get("/inspect/<fixture_id>")
def inspect_fixture_filesystem_endpoint(fixture_id: str):
    clean_id = validate_fixture_id(fixture_id)
    with get_connection(_get_db_path()) as conn:
        row = conn.execute(
            "SELECT image_name FROM fixtures WHERE fixture_id = ?",
            (clean_id,),
        ).fetchone()
    if row is None:
        raise NotFound(f"Fixture '{clean_id}' does not exist")

    canon_img = _get_sandbox().resolve_evidence_file_readonly(f"evidence_images/{row['image_name']}")
    info = inspect_image_filesystems(canon_img)
    return jsonify({"fixture_id": clean_id, **info}), 200
