from datetime import datetime, timezone
import json
from pathlib import Path
import uuid

from backend.core.audit import append_audit_entry_conn
from backend.core.crypto import sha256_file_readonly
from backend.core.db import get_connection, validate_case_id
from backend.core.errors import InvalidInput, NotFound, SafetyViolation
from backend.core.safety import SandboxGuard
from backend.fixtures.synthetic_image import validate_fixture_id
from backend.recovery.validator import (
    DEFAULT_MAX_CARVE_BYTES,
    carve_and_validate_jpeg,
    carve_and_validate_pdf,
    carve_and_validate_png,
)

DEFAULT_SCAN_CHUNK_SIZE = 64 * 1024

_SIGNATURES: list[tuple[str, bytes]] = [
    ("JPEG", b"\xFF\xD8\xFF"),
    ("PNG", b"\x89PNG\r\n\x1a\n"),
    ("PDF", b"%PDF-"),
]

RECOVERY_SCOPE_DISCLOSURE = (
    "Controlled signature-based carving over synthetic raw evidence images inside "
    "sandbox_workspace/evidence_images/. Does NOT perform full NTFS/FAT32/exFAT filesystem "
    "recovery, physical drive access, or guarantee recovery of all deleted/fragmented files."
)


def scan_for_signatures_readonly(
    evidence_path: Path, chunk_size: int = DEFAULT_SCAN_CHUNK_SIZE
) -> list[tuple[str, int]]:
    """
    Streams an evidence image in read-only chunks with an overlap window so signatures
    crossing chunk boundaries are reliably detected without loading the image into memory.
    """
    max_sig_len = max(len(sig) for _, sig in _SIGNATURES)
    overlap = max_sig_len - 1
    seen: set[tuple[str, int]] = set()
    hits: list[tuple[str, int]] = []

    with open(evidence_path, "rb") as fh:
        tail = b""
        global_pos = 0
        while True:
            chunk = fh.read(chunk_size)
            if not chunk:
                break
            window = tail + chunk
            window_base = global_pos - len(tail)

            for ftype, sig in _SIGNATURES:
                start_idx = 0
                while True:
                    idx = window.find(sig, start_idx)
                    if idx == -1:
                        break
                    abs_offset = window_base + idx
                    key = (ftype, abs_offset)
                    if key not in seen:
                        seen.add(key)
                        hits.append(key)
                    start_idx = idx + 1

            tail = window[-overlap:] if overlap > 0 else b""
            global_pos += len(chunk)

    hits.sort(key=lambda item: item[1])
    return hits


def run_recovery_scan(
    sandbox: SandboxGuard,
    db_path: Path,
    case_id: object,
    fixture_id: object,
    scan_chunk_size: int = DEFAULT_SCAN_CHUNK_SIZE,
    max_carve_bytes: int = DEFAULT_MAX_CARVE_BYTES,
) -> dict:
    """Executes a strictly read-only signature scan and structural validation on a registered evidence fixture."""
    clean_case_id = validate_case_id(case_id)
    clean_fixture_id = validate_fixture_id(fixture_id)

    with get_connection(db_path) as conn:
        case_row = conn.execute(
            "SELECT case_id, status FROM cases WHERE case_id = ?",
            (clean_case_id,),
        ).fetchone()
        if case_row is None:
            raise NotFound(f"Case '{clean_case_id}' does not exist")
        if case_row["status"] == "Closed":
            raise InvalidInput(f"Case '{clean_case_id}' is Closed; scans are blocked")

        fix_row = conn.execute(
            "SELECT fixture_id, image_name FROM fixtures WHERE fixture_id = ?",
            (clean_fixture_id,),
        ).fetchone()

    if fix_row is None:
        # Ensure arbitrary/dangerous paths are rejected with clear SafetyViolation
        if "/" in str(fixture_id) or "\\" in str(fixture_id) or ".." in str(fixture_id):
            raise SafetyViolation("Arbitrary file paths are not allowed for recovery scanning")
        raise SafetyViolation(
            f"Fixture '{clean_fixture_id}' is not in the registered synthetic evidence registry"
        )

    evidence_rel = f"evidence_images/{fix_row['image_name']}"
    canon_evidence = sandbox.resolve_evidence_file_readonly(evidence_rel)

    scan_id = f"SCAN-{uuid.uuid4().hex[:10].upper()}"
    started_at = datetime.now(timezone.utc).isoformat()
    image_size_bytes, sha_before = sha256_file_readonly(canon_evidence)

    with get_connection(db_path) as conn:
        append_audit_entry_conn(
            conn,
            case_id=clean_case_id,
            operation_type="RECOVERY_SCAN_STARTED",
            description=(
                f"Started read-only recovery scan {scan_id} on synthetic fixture "
                f"'{fix_row['image_name']}' ({image_size_bytes} bytes, SHA-256 {sha_before[:16]}...)."
            ),
            timestamp=started_at,
        )
        conn.commit()

    candidates_records: list[dict] = []
    sha_after = sha_before

    try:
        raw_hits = scan_for_signatures_readonly(canon_evidence, chunk_size=scan_chunk_size)

        validated_ranges: list[tuple[int, int, str]] = []
        with open(canon_evidence, "rb") as fh:
            for ftype, offset in raw_hits:
                if ftype == "JPEG":
                    carved = carve_and_validate_jpeg(
                        fh, offset, image_size_bytes, max_carve_bytes=max_carve_bytes
                    )
                elif ftype == "PNG":
                    carved = carve_and_validate_png(
                        fh, offset, image_size_bytes, max_carve_bytes=max_carve_bytes
                    )
                elif ftype == "PDF":
                    carved = carve_and_validate_pdf(
                        fh, offset, image_size_bytes, max_carve_bytes=max_carve_bytes
                    )
                else:
                    continue

                cand_id = f"CAND-{uuid.uuid4().hex[:10].upper()}"
                overlaps_parent: str | None = None
                for v_start, v_end, v_id in validated_ranges:
                    if v_start < carved.start_offset < v_end:
                        overlaps_parent = v_id
                        break

                meta = dict(carved.metadata)
                if overlaps_parent is not None:
                    meta["overlaps_validated_candidate"] = overlaps_parent

                if carved.validation_status == "VALIDATED":
                    validated_ranges.append((carved.start_offset, carved.end_offset, cand_id))

                candidates_records.append(
                    {
                        "candidate_id": cand_id,
                        "scan_id": scan_id,
                        "case_id": clean_case_id,
                        "fixture_id": clean_fixture_id,
                        "file_type": carved.file_type,
                        "start_offset": carved.start_offset,
                        "end_offset": carved.end_offset,
                        "carved_size": carved.carved_size,
                        "candidate_sha256": carved.candidate_sha256,
                        "validation_status": carved.validation_status,
                        "validation_detail": carved.validation_detail,
                        "metadata": meta,
                        "exported_path": None,
                        "exported_sha256": None,
                        "export_verified": False,
                        "exported_at": None,
                    }
                )

        _, sha_after = sha256_file_readonly(canon_evidence)
        if sha_after != sha_before:
            raise SafetyViolation(
                "Source evidence SHA-256 changed during read-only scan (integrity violation)"
            )

    except Exception as exc:
        completed_at = datetime.now(timezone.utc).isoformat()
        with get_connection(db_path) as conn:
            conn.execute(
                """
                INSERT INTO recovery_scans (
                    scan_id, case_id, fixture_id, image_name, image_size_bytes,
                    evidence_sha256_before, evidence_sha256_after,
                    candidates_found, validated_count, partial_count, invalid_count,
                    status, error_message, started_at, completed_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, 0, 0, 0, 0, 'FAILED', ?, ?, ?)
                """,
                (
                    scan_id,
                    clean_case_id,
                    clean_fixture_id,
                    fix_row["image_name"],
                    image_size_bytes,
                    sha_before,
                    sha_after,
                    str(exc),
                    started_at,
                    completed_at,
                ),
            )
            append_audit_entry_conn(
                conn,
                case_id=clean_case_id,
                operation_type="RECOVERY_SCAN_FAILED",
                description=f"Recovery scan {scan_id} failed: {exc}",
                timestamp=completed_at,
            )
            conn.commit()
        raise

    validated_count = sum(1 for c in candidates_records if c["validation_status"] == "VALIDATED")
    partial_count = sum(1 for c in candidates_records if c["validation_status"] == "PARTIAL")
    invalid_count = sum(1 for c in candidates_records if c["validation_status"] == "INVALID")
    completed_at = datetime.now(timezone.utc).isoformat()

    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO recovery_scans (
                scan_id, case_id, fixture_id, image_name, image_size_bytes,
                evidence_sha256_before, evidence_sha256_after,
                candidates_found, validated_count, partial_count, invalid_count,
                status, error_message, started_at, completed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'COMPLETED', NULL, ?, ?)
            """,
            (
                scan_id,
                clean_case_id,
                clean_fixture_id,
                fix_row["image_name"],
                image_size_bytes,
                sha_before,
                sha_after,
                len(candidates_records),
                validated_count,
                partial_count,
                invalid_count,
                started_at,
                completed_at,
            ),
        )

        for cand in candidates_records:
            conn.execute(
                """
                INSERT INTO recovery_candidates (
                    candidate_id, scan_id, case_id, fixture_id, file_type,
                    start_offset, end_offset, carved_size, candidate_sha256,
                    validation_status, validation_detail, metadata_json
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    cand["candidate_id"],
                    scan_id,
                    clean_case_id,
                    clean_fixture_id,
                    cand["file_type"],
                    cand["start_offset"],
                    cand["end_offset"],
                    cand["carved_size"],
                    cand["candidate_sha256"],
                    cand["validation_status"],
                    cand["validation_detail"],
                    json.dumps(cand["metadata"]),
                ),
            )
            append_audit_entry_conn(
                conn,
                case_id=clean_case_id,
                operation_type="RECOVERY_CANDIDATE_FOUND",
                description=(
                    f"Scan {scan_id} found {cand['file_type']} candidate {cand['candidate_id']} "
                    f"at offset {cand['start_offset']}..{cand['end_offset']} "
                    f"[{cand['validation_status']}] (SHA-256 {cand['candidate_sha256'][:16]}...)."
                ),
                timestamp=completed_at,
            )

        completed_entry = append_audit_entry_conn(
            conn,
            case_id=clean_case_id,
            operation_type="RECOVERY_SCAN_COMPLETED",
            description=(
                f"Completed scan {scan_id} on '{fix_row['image_name']}': "
                f"{len(candidates_records)} candidate(s) "
                f"({validated_count} VALIDATED, {partial_count} PARTIAL, {invalid_count} INVALID). "
                f"Source SHA-256 unchanged."
            ),
            timestamp=completed_at,
        )
        conn.commit()

    return {
        "scan_id": scan_id,
        "case_id": clean_case_id,
        "fixture_id": clean_fixture_id,
        "image_name": fix_row["image_name"],
        "image_size_bytes": image_size_bytes,
        "evidence_sha256_before": sha_before,
        "evidence_sha256_after": sha_after,
        "evidence_unchanged": sha_before == sha_after,
        "candidates_found": len(candidates_records),
        "validated_count": validated_count,
        "partial_count": partial_count,
        "invalid_count": invalid_count,
        "status": "COMPLETED",
        "started_at": started_at,
        "completed_at": completed_at,
        "audit_log_id": completed_entry["log_id"],
        "disclosure": RECOVERY_SCOPE_DISCLOSURE,
        "candidates": candidates_records,
    }


def list_recovery_scans(db_path: Path, case_id: str | None = None) -> list[dict]:
    with get_connection(db_path) as conn:
        if case_id:
            clean_case = validate_case_id(case_id)
            rows = conn.execute(
                """
                SELECT scan_id, case_id, fixture_id, image_name, image_size_bytes,
                       evidence_sha256_before, evidence_sha256_after,
                       candidates_found, validated_count, partial_count, invalid_count,
                       status, error_message, started_at, completed_at
                FROM recovery_scans
                WHERE case_id = ?
                ORDER BY completed_at DESC, id DESC
                """,
                (clean_case,),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT scan_id, case_id, fixture_id, image_name, image_size_bytes,
                       evidence_sha256_before, evidence_sha256_after,
                       candidates_found, validated_count, partial_count, invalid_count,
                       status, error_message, started_at, completed_at
                FROM recovery_scans
                ORDER BY completed_at DESC, id DESC
                """
            ).fetchall()
    return [_row_to_scan(r) for r in rows]


def get_recovery_scan(db_path: Path, scan_id: str) -> dict:
    if not isinstance(scan_id, str) or not scan_id.strip():
        raise InvalidInput("scan_id is required")
    clean_scan_id = scan_id.strip()

    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT scan_id, case_id, fixture_id, image_name, image_size_bytes,
                   evidence_sha256_before, evidence_sha256_after,
                   candidates_found, validated_count, partial_count, invalid_count,
                   status, error_message, started_at, completed_at
            FROM recovery_scans
            WHERE scan_id = ?
            """,
            (clean_scan_id,),
        ).fetchone()
        if row is None:
            raise NotFound(f"Recovery scan '{clean_scan_id}' does not exist")

        cand_rows = conn.execute(
            """
            SELECT candidate_id, scan_id, case_id, fixture_id, file_type,
                   start_offset, end_offset, carved_size, candidate_sha256,
                   validation_status, validation_detail, metadata_json,
                   exported_path, exported_sha256, export_verified, exported_at
            FROM recovery_candidates
            WHERE scan_id = ?
            ORDER BY start_offset ASC, id ASC
            """,
            (clean_scan_id,),
        ).fetchall()

    scan = _row_to_scan(row)
    scan["candidates"] = [_row_to_candidate(c) for c in cand_rows]
    return scan


def get_recovery_candidate(db_path: Path, candidate_id: str) -> dict:
    if not isinstance(candidate_id, str) or not candidate_id.strip():
        raise InvalidInput("candidate_id is required")
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT candidate_id, scan_id, case_id, fixture_id, file_type,
                   start_offset, end_offset, carved_size, candidate_sha256,
                   validation_status, validation_detail, metadata_json,
                   exported_path, exported_sha256, export_verified, exported_at
            FROM recovery_candidates
            WHERE candidate_id = ?
            """,
            (candidate_id.strip(),),
        ).fetchone()
    if row is None:
        raise NotFound(f"Recovery candidate '{candidate_id}' does not exist")
    return _row_to_candidate(row)


def _row_to_scan(r) -> dict:
    return {
        "scan_id": r["scan_id"],
        "case_id": r["case_id"],
        "fixture_id": r["fixture_id"],
        "image_name": r["image_name"],
        "image_size_bytes": r["image_size_bytes"],
        "evidence_sha256_before": r["evidence_sha256_before"],
        "evidence_sha256_after": r["evidence_sha256_after"],
        "evidence_unchanged": r["evidence_sha256_before"] == r["evidence_sha256_after"],
        "candidates_found": r["candidates_found"],
        "validated_count": r["validated_count"],
        "partial_count": r["partial_count"],
        "invalid_count": r["invalid_count"],
        "status": r["status"],
        "error_message": r["error_message"],
        "started_at": r["started_at"],
        "completed_at": r["completed_at"],
        "disclosure": RECOVERY_SCOPE_DISCLOSURE,
    }


def _row_to_candidate(c) -> dict:
    return {
        "candidate_id": c["candidate_id"],
        "scan_id": c["scan_id"],
        "case_id": c["case_id"],
        "fixture_id": c["fixture_id"],
        "file_type": c["file_type"],
        "start_offset": c["start_offset"],
        "end_offset": c["end_offset"],
        "carved_size": c["carved_size"],
        "candidate_sha256": c["candidate_sha256"],
        "validation_status": c["validation_status"],
        "validation_detail": c["validation_detail"],
        "metadata": json.loads(c["metadata_json"]),
        "exported_path": c["exported_path"],
        "exported_sha256": c["exported_sha256"],
        "export_verified": bool(c["export_verified"]),
        "exported_at": c["exported_at"],
    }

