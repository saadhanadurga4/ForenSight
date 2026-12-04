from pathlib import Path
import uuid

from backend.core.crypto import sha256_file_readonly
from backend.core.db import get_connection, validate_case_id
from backend.core.errors import ConflictError, InvalidInput, NotFound
from backend.core.safety import SandboxGuard
from backend.core.signing import compute_merkle_root, sign_report_artifact, verify_report_signature
from backend.reporting.collector import collect_case_report_data
from backend.reporting.json_report import write_json_report
from backend.reporting.pdf_report import write_pdf_report

ALLOWED_REPORT_FORMATS = ("JSON", "PDF")


def generate_case_report(
    sandbox: SandboxGuard,
    db_path: Path,
    case_id: object,
    report_format: object,
    keys_dir: Path | None = None,
) -> dict:
    """Generates a JSON or PDF forensic report from SQLite records without altering audit logs."""
    clean_case_id = validate_case_id(case_id)
    if not isinstance(report_format, str) or report_format.strip().upper() not in ALLOWED_REPORT_FORMATS:
        raise InvalidInput("format must be 'JSON' or 'PDF'")
    clean_format = report_format.strip().upper()

    report_data = collect_case_report_data(sandbox, db_path, clean_case_id)
    report_id = f"RPT-{uuid.uuid4().hex[:10].upper()}"
    ext = clean_format.lower()
    filename = f"{clean_case_id}_{report_id}.{ext}"

    dest_dir = sandbox.resolve_export_destination(f"exports/reports/{clean_case_id}")
    dest_dir.mkdir(parents=True, exist_ok=True)
    target_path = dest_dir / filename

    if target_path.exists():
        raise ConflictError(f"Report file '{filename}' already exists")

    try:
        if clean_format == "JSON":
            write_json_report(target_path, report_id, report_data)
        else:
            write_pdf_report(target_path, report_id, report_data)

        file_size, file_sha256 = sha256_file_readonly(target_path)
        rel_path = str(target_path.resolve().relative_to(sandbox.sandbox_root)).replace("\\", "/")
        integrity_status = report_data["audit"]["integrity_status"]
        generated_at = report_data["generated_at"]

        resolved_keys = keys_dir if keys_dir is not None else (db_path.parent / "keys")
        merkle_root = compute_merkle_root(
            [e["entry_hash"] for e in report_data["audit"]["entries"]]
        )
        sig_meta_input = {
            "report_id": report_id,
            "case_id": clean_case_id,
            "format": clean_format,
            "filename": filename,
            "file_size": file_size,
            "file_sha256": file_sha256,
            "audit_integrity_status": integrity_status,
            "generated_at": generated_at,
        }
        sig_path, sig_envelope = sign_report_artifact(
            sig_meta_input, target_path, merkle_root, resolved_keys
        )

        with get_connection(db_path) as conn:
            conn.execute(
                """
                INSERT INTO reports (
                    report_id, case_id, format, filename, relative_path,
                    file_size, file_sha256, audit_integrity_status, generated_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    report_id,
                    clean_case_id,
                    clean_format,
                    filename,
                    rel_path,
                    file_size,
                    file_sha256,
                    integrity_status,
                    generated_at,
                ),
            )
            conn.commit()
    except Exception:
        if target_path.exists():
            try:
                target_path.unlink()
            except OSError:
                pass
        sig_candidate = target_path.with_name(f"{target_path.name}.sig.json")
        if sig_candidate.exists():
            try:
                sig_candidate.unlink()
            except OSError:
                pass
        raise

    return {
        "report_id": report_id,
        "case_id": clean_case_id,
        "format": clean_format,
        "filename": filename,
        "relative_path": rel_path,
        "file_size": file_size,
        "file_sha256": file_sha256,
        "audit_integrity_status": integrity_status,
        "generated_at": generated_at,
        "signature_file": sig_path.name,
        "signature_key_id": sig_envelope["key_id"],
        "signature_algorithm": sig_envelope["algorithm"],
        "audit_merkle_root": merkle_root,
    }


def list_reports(db_path: Path, case_id: str | None = None) -> list[dict]:
    with get_connection(db_path) as conn:
        if case_id:
            clean_case_id = validate_case_id(case_id)
            rows = conn.execute(
                """
                SELECT report_id, case_id, format, filename, relative_path,
                       file_size, file_sha256, audit_integrity_status, generated_at
                FROM reports
                WHERE case_id = ?
                ORDER BY generated_at DESC, id DESC
                """,
                (clean_case_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT report_id, case_id, format, filename, relative_path,
                       file_size, file_sha256, audit_integrity_status, generated_at
                FROM reports
                ORDER BY generated_at DESC, id DESC
                """
            ).fetchall()

    return [_row_to_report(r) for r in rows]


def get_report(db_path: Path, report_id: str) -> dict:
    if not isinstance(report_id, str) or not report_id.strip():
        raise InvalidInput("report_id is required")
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT report_id, case_id, format, filename, relative_path,
                   file_size, file_sha256, audit_integrity_status, generated_at
            FROM reports
            WHERE report_id = ?
            """,
            (report_id.strip(),),
        ).fetchone()
    if row is None:
        raise NotFound(f"Report '{report_id}' does not exist")
    return _row_to_report(row)


def resolve_report_download(sandbox: SandboxGuard, db_path: Path, report_id: str) -> tuple[dict, Path]:
    meta = get_report(db_path, report_id)
    canon_file = sandbox.resolve_evidence_file_readonly(meta["relative_path"])
    if not canon_file.is_relative_to(sandbox.exports_dir):
        raise InvalidInput("Report path is outside sandbox exports directory")
    return meta, canon_file


def verify_stored_report(sandbox: SandboxGuard, db_path: Path, report_id: str) -> dict:
    meta, canon_file = resolve_report_download(sandbox, db_path, report_id)
    sig_file = canon_file.with_name(f"{canon_file.name}.sig.json")
    return verify_report_signature(canon_file, sig_file)


def _row_to_report(r) -> dict:
    return {
        "report_id": r["report_id"],
        "case_id": r["case_id"],
        "format": r["format"],
        "filename": r["filename"],
        "relative_path": r["relative_path"],
        "file_size": r["file_size"],
        "file_sha256": r["file_sha256"],
        "audit_integrity_status": r["audit_integrity_status"],
        "generated_at": r["generated_at"],
    }

