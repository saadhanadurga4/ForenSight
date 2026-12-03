import json
import os
from pathlib import Path
import uuid

from backend.core.errors import ConflictError


def write_json_report(target_path: Path, report_id: str, report_data: dict) -> None:
    """Atomically writes a structured JSON forensic report without overwriting existing files."""
    if target_path.exists():
        raise ConflictError(f"Report file already exists: {target_path.name}")

    payload = {
        "report_id": report_id,
        "format": "JSON",
        **report_data,
    }
    raw_bytes = json.dumps(payload, indent=2, ensure_ascii=False).encode("utf-8")

    tmp_path = target_path.parent / f".tmp_{uuid.uuid4().hex}_{target_path.name}"
    try:
        with open(tmp_path, "xb") as fh:
            fh.write(raw_bytes)
            fh.flush()
            os.fsync(fh.fileno())
        if target_path.exists():
            raise ConflictError(f"Report file already exists: {target_path.name}")
        os.replace(tmp_path, target_path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise

