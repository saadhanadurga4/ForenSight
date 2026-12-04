from datetime import datetime, timezone
import os
from pathlib import Path
import uuid

from backend.core.audit import append_audit_entry_conn
from backend.core.crypto import sha256_file_readonly
from backend.core.db import get_connection, validate_case_id
from backend.core.errors import ConflictError, InvalidInput, NotFound, SafetyViolation
from backend.core.safety import SandboxGuard, display_path

EXPORT_CHUNK_SIZE = 64 * 1024

_EXTENSION_MAP = {
    "JPEG": "jpg",
    "PNG": "png",
    "PDF": "pdf",
    "GIF": "gif",
    "BMP": "bmp",
    "ZIP": "zip",
    "DOCX": "docx",
    "XLSX": "xlsx",
    "SQLITE": "sqlite",
    "MP4": "mp4",
    "EML": "eml",
    "PE": "exe",
    "ELF": "elf",
}


def export_recovery_candidate(
    sandbox: SandboxGuard,
    db_path: Path,
    candidate_id: object,
    approve_partial: object = False,
    export_subdir: object = None,
) -> dict:
    """Safely exports a validated or approved-partial candidate to sandbox_workspace/exports/."""
    if not isinstance(candidate_id, str) or not candidate_id.strip():
        raise InvalidInput("candidate_id is required")
    clean_cid = candidate_id.strip()

    if not isinstance(approve_partial, bool):
        raise InvalidInput("approve_partial must be a boolean")

    with get_connection(db_path) as conn:
        cand = conn.execute(
            """
            SELECT c.candidate_id, c.scan_id, c.case_id, c.fixture_id, c.file_type,
                   c.start_offset, c.end_offset, c.carved_size, c.candidate_sha256,
                   c.validation_status, c.exported_path,
                   COALESCE(c.is_fragmented, 0) AS is_fragmented,
                   COALESCE(c.fragment_count, 1) AS fragment_count,
                   s.image_name, s.evidence_sha256_before
            FROM recovery_candidates c
            JOIN recovery_scans s ON s.scan_id = c.scan_id
            WHERE c.candidate_id = ?
            """,
            (clean_cid,),
        ).fetchone()

        if cand is None:
            raise NotFound(f"Recovery candidate '{clean_cid}' does not exist")

        frag_rows = conn.execute(
            """
            SELECT seq_index, start_offset, end_offset, length
            FROM recovery_fragments
            WHERE candidate_id = ?
            ORDER BY seq_index ASC
            """,
            (clean_cid,),
        ).fetchall()

        case_row = conn.execute(
            "SELECT status FROM cases WHERE case_id = ?",
            (cand["case_id"],),
        ).fetchone()
        if case_row is None or case_row["status"] == "Closed":
            raise InvalidInput(
                f"Case '{cand['case_id']}' is Closed; exports are blocked"
            )

    if cand["validation_status"] == "INVALID":
        raise InvalidInput("INVALID candidates cannot be exported")
    if cand["validation_status"] == "PARTIAL" and not approve_partial:
        raise InvalidInput(
            "PARTIAL candidate requires explicit approval (approve_partial=true) before export"
        )
    if cand["exported_path"] is not None:
        raise ConflictError(
            f"Candidate '{clean_cid}' was already exported to '{cand['exported_path']}'"
        )

    evidence_rel = f"evidence_images/{cand['image_name']}"
    canon_evidence = sandbox.resolve_evidence_file_readonly(evidence_rel)

    # Determine safe destination directory inside sandbox_workspace/exports/
    if export_subdir is not None:
        if not isinstance(export_subdir, str) or not export_subdir.strip():
            raise InvalidInput("export_subdir must be a non-empty string when provided")
        dest_rel_dir = f"exports/{export_subdir.strip().strip('/\\\\')}"
    else:
        dest_rel_dir = f"exports/{cand['case_id']}/{cand['scan_id']}"

    dest_dir = sandbox.resolve_export_destination(
        dest_rel_dir, evidence_file=str(canon_evidence)
    )
    dest_dir.mkdir(parents=True, exist_ok=True)

    ext = _EXTENSION_MAP.get(cand["file_type"], "bin")
    export_filename = f"{clean_cid}_{cand['file_type'].lower()}_off_{cand['start_offset']}.{ext}"
    export_path = dest_dir / export_filename

    # Never overwrite an existing export file
    if export_path.exists():
        raise ConflictError(f"Export file '{export_filename}' already exists")

    tmp_path = dest_dir / f".tmp_{uuid.uuid4().hex}_{export_filename}"
    try:
        # Read strictly in read-only mode from source evidence image (supports scatter-gather fragments)
        start = int(cand["start_offset"])
        carved_size = int(cand["carved_size"])

        with open(canon_evidence, "rb") as src, open(tmp_path, "xb") as dst:
            if frag_rows:
                for fr in frag_rows:
                    f_start = int(fr["start_offset"])
                    f_rem = int(fr["length"])
                    src.seek(f_start)
                    while f_rem > 0:
                        chunk = src.read(min(EXPORT_CHUNK_SIZE, f_rem))
                        if not chunk:
                            raise IOError("Unexpected EOF reading fragment slice from evidence image")
                        dst.write(chunk)
                        f_rem -= len(chunk)
            else:
                remaining = carved_size
                src.seek(start)
                while remaining > 0:
                    chunk = src.read(min(EXPORT_CHUNK_SIZE, remaining))
                    if not chunk:
                        raise IOError("Unexpected EOF reading candidate slice from evidence image")
                    dst.write(chunk)
                    remaining -= len(chunk)
            dst.flush()
            os.fsync(dst.fileno())

        if export_path.exists():
            raise ConflictError(f"Export file '{export_filename}' already exists")
        os.replace(tmp_path, export_path)

        exported_size, exported_sha = sha256_file_readonly(export_path)
        if exported_size != carved_size or exported_sha != cand["candidate_sha256"]:
            raise IOError(
                "Exported file SHA-256 verification failed against carved candidate digest"
            )

        _, evidence_sha_after = sha256_file_readonly(canon_evidence)
        if evidence_sha_after != cand["evidence_sha256_before"]:
            raise SafetyViolation(
                "Source evidence SHA-256 changed after export (integrity violation)"
            )

    except Exception as exc:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        with get_connection(db_path) as conn:
            append_audit_entry_conn(
                conn,
                case_id=cand["case_id"],
                operation_type="RECOVERY_EXPORT_FAILED",
                description=(
                    f"Export failed for candidate {clean_cid} ({cand['file_type']}): {exc}"
                ),
            )
            conn.commit()
        raise

    exported_at = datetime.now(timezone.utc).isoformat()
    rel_exported = str(export_path.resolve().relative_to(sandbox.sandbox_root)).replace("\\", "/")

    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE recovery_candidates
            SET exported_path = ?, exported_sha256 = ?, export_verified = 1, exported_at = ?
            WHERE candidate_id = ?
            """,
            (rel_exported, exported_sha, exported_at, clean_cid),
        )
        audit_entry = append_audit_entry_conn(
            conn,
            case_id=cand["case_id"],
            operation_type="RECOVERY_EXPORT_COMPLETED",
            description=(
                f"Exported candidate {clean_cid} ({cand['file_type']}, {exported_size} bytes) to "
                f"'{rel_exported}' (SHA-256 verified: {exported_sha[:16]}...)."
            ),
            timestamp=exported_at,
        )
        conn.commit()

    return {
        "candidate_id": clean_cid,
        "scan_id": cand["scan_id"],
        "case_id": cand["case_id"],
        "file_type": cand["file_type"],
        "exported_path": rel_exported,
        "exported_full_path": display_path(export_path.resolve()),
        "exported_size": exported_size,
        "candidate_sha256": cand["candidate_sha256"],
        "exported_sha256": exported_sha,
        "hash_verified": True,
        "evidence_sha256_before": cand["evidence_sha256_before"],
        "evidence_sha256_after": evidence_sha_after,
        "evidence_unchanged": True,
        "is_fragmented": bool(cand["is_fragmented"]),
        "fragment_count": int(cand["fragment_count"]),
        "exported_at": exported_at,
        "audit_log_id": audit_entry["log_id"],
    }


def list_recovery_history(db_path: Path, case_id: str | None = None) -> list[dict]:
    with get_connection(db_path) as conn:
        if case_id:
            clean_case = validate_case_id(case_id)
            rows = conn.execute(
                """
                SELECT candidate_id, scan_id, case_id, fixture_id, file_type,
                       start_offset, end_offset, carved_size, candidate_sha256,
                       validation_status, exported_path, exported_sha256,
                       export_verified, exported_at
                FROM recovery_candidates
                WHERE case_id = ? AND exported_path IS NOT NULL
                ORDER BY exported_at DESC, id DESC
                """,
                (clean_case,),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT candidate_id, scan_id, case_id, fixture_id, file_type,
                       start_offset, end_offset, carved_size, candidate_sha256,
                       validation_status, exported_path, exported_sha256,
                       export_verified, exported_at
                FROM recovery_candidates
                WHERE exported_path IS NOT NULL
                ORDER BY exported_at DESC, id DESC
                """
            ).fetchall()

    return [
        {
            "candidate_id": r["candidate_id"],
            "scan_id": r["scan_id"],
            "case_id": r["case_id"],
            "fixture_id": r["fixture_id"],
            "file_type": r["file_type"],
            "start_offset": r["start_offset"],
            "end_offset": r["end_offset"],
            "carved_size": r["carved_size"],
            "candidate_sha256": r["candidate_sha256"],
            "validation_status": r["validation_status"],
            "exported_path": r["exported_path"],
            "exported_sha256": r["exported_sha256"],
            "export_verified": bool(r["export_verified"]),
            "exported_at": r["exported_at"],
        }
        for r in rows
    ]

