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
from backend.recovery.classifier import classify_block_profile, score_candidate_confidence
from backend.recovery.reader import ResilientSectorReader
from backend.recovery.reassembler import (
    reconstruct_fragmented_jpeg,
    reconstruct_fragmented_pdf,
    reconstruct_fragmented_png,
)
from backend.recovery.signatures import FILE_SIGNATURES, MAX_SIGNATURE_WINDOW
from backend.recovery.validator import DEFAULT_MAX_CARVE_BYTES, carve_by_type

DEFAULT_SCAN_CHUNK_SIZE = 64 * 1024

RECOVERY_SCOPE_DISCLOSURE = (
    "Read-only signature carving, structural validation, and blind fragment reconstruction "
    "(PNG/JPEG/PDF) over controlled evidence images inside sandbox_workspace/evidence_images/. "
    "Supports 11+ formats, explainable confidence scoring, and bad-sector resilient reads. "
    "Does NOT access physical drives directly or recover encrypted/severely overwritten multi-extent streams."
)


class _SectorBackedBinaryIO:
    """Read-only seekable file-like wrapper backed by ResilientSectorReader."""

    def __init__(self, reader: ResilientSectorReader) -> None:
        self._reader = reader
        self._pos = 0

    def seek(self, offset: int, whence: int = 0) -> int:
        if whence == 0:
            self._pos = max(0, offset)
        elif whence == 1:
            self._pos = max(0, self._pos + offset)
        elif whence == 2:
            self._pos = max(0, self._reader.image_size + offset)
        return self._pos

    def read(self, size: int = -1) -> bytes:
        if self._pos >= self._reader.image_size:
            return b""
        to_read = (self._reader.image_size - self._pos) if (size is None or size < 0) else size
        data = self._reader.read_range(self._pos, to_read)
        self._pos += len(data)
        return data


def scan_with_resilient_reader(
    evidence_path: Path,
    chunk_size: int = DEFAULT_SCAN_CHUNK_SIZE,
    corrupt_sectors: set[int] | None = None,
) -> tuple[list[tuple[str, int]], list[int]]:
    """
    Streams an evidence image via ResilientSectorReader with an overlap window so
    signatures crossing chunk boundaries (and non-zero offsets like MP4 ftyp) are detected
    without loading the image into memory. Returns (hits, bad_sectors).
    """
    overlap = max(0, MAX_SIGNATURE_WINDOW - 1)
    seen: set[tuple[str, int]] = set()
    hits: list[tuple[str, int]] = []

    reader = ResilientSectorReader(evidence_path, fault_inject_sectors=corrupt_sectors)
    chunk_sectors = max(1, chunk_size // reader.sector_size)
    tail = b""

    for global_pos, chunk in reader.stream_sectors(chunk_sectors=chunk_sectors):
        window = tail + chunk
        window_base = global_pos - len(tail)

        for ftype, sig, rel_off in FILE_SIGNATURES:
            start_idx = 0
            while True:
                idx = window.find(sig, start_idx)
                if idx == -1:
                    break
                abs_offset = window_base + idx - rel_off
                if abs_offset >= 0:
                    key = (ftype, abs_offset)
                    if key not in seen:
                        seen.add(key)
                        hits.append(key)
                start_idx = idx + 1

        tail = window[-overlap:] if overlap > 0 else b""

    hits.sort(key=lambda item: item[1])
    return hits, list(reader.bad_sectors)


def scan_for_signatures_readonly(
    evidence_path: Path,
    chunk_size: int = DEFAULT_SCAN_CHUNK_SIZE,
    corrupt_sectors: set[int] | None = None,
) -> list[tuple[str, int]]:
    """Streams an evidence image in read-only mode and returns sorted (file_type, offset) hits."""
    hits, _ = scan_with_resilient_reader(
        evidence_path, chunk_size=chunk_size, corrupt_sectors=corrupt_sectors
    )
    return hits


def run_recovery_scan(
    sandbox: SandboxGuard,
    db_path: Path,
    case_id: object,
    fixture_id: object,
    scan_chunk_size: int = DEFAULT_SCAN_CHUNK_SIZE,
    max_carve_bytes: int = DEFAULT_MAX_CARVE_BYTES,
    enable_fragment_reassembly: bool = True,
    corrupt_sectors: list[int] | set[int] | None = None,
) -> dict:
    """Executes a strictly read-only signature scan, validation, confidence scoring, and blind fragment reconstruction."""
    clean_case_id = validate_case_id(case_id)
    clean_fixture_id = validate_fixture_id(fixture_id)

    fault_sectors: set[int] = set()
    if corrupt_sectors is not None:
        if not isinstance(corrupt_sectors, (list, set, tuple)):
            raise InvalidInput("corrupt_sectors must be a list of non-negative sector integers")
        for s in corrupt_sectors:
            if not isinstance(s, int) or isinstance(s, bool) or s < 0:
                raise InvalidInput("corrupt_sectors entries must be non-negative integers")
            fault_sectors.add(s)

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
    bad_sectors: list[int] = []
    sha_after = sha_before

    try:
        if fault_sectors:
            raw_hits, bad_sectors = scan_with_resilient_reader(
                canon_evidence,
                chunk_size=scan_chunk_size,
                corrupt_sectors=fault_sectors,
            )
        else:
            raw_hits = scan_for_signatures_readonly(
                canon_evidence,
                chunk_size=scan_chunk_size,
            )
            bad_sectors = []

        validated_ranges: list[tuple[int, int, str]] = []
        sector_reader = ResilientSectorReader(
            canon_evidence,
            fault_inject_sectors=fault_sectors if fault_sectors else None,
        )
        with open(canon_evidence, "rb") as raw_fh:
            fh = _SectorBackedBinaryIO(sector_reader) if fault_sectors else raw_fh
            for ftype, offset in raw_hits:
                carved = carve_by_type(
                    ftype, fh, offset, image_size_bytes, max_carve_bytes=max_carve_bytes
                )
                if carved is None:
                    continue

                overlaps_parent: str | None = None
                for v_start, v_end, v_id in validated_ranges:
                    if v_start < carved.start_offset < v_end:
                        overlaps_parent = v_id
                        break

                # Suppress 2-byte random magic false-positives (BM / MZ) whose structural fields are invalid
                if carved.file_type in ("BMP", "PE") and carved.validation_status == "INVALID":
                    continue

                cand_id = f"CAND-{uuid.uuid4().hex[:10].upper()}"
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
                        "confidence_score": None,
                        "confidence_factors": None,
                        "is_fragmented": False,
                        "fragment_count": 1,
                        "reconstruction_method": "CONTIGUOUS",
                        "fragments": [],
                        "exported_path": None,
                        "exported_sha256": None,
                        "export_verified": False,
                        "exported_at": None,
                    }
                )

            # Blind fragment reassembly pass for fragmented PNG, JPEG, PDF headers
            if enable_fragment_reassembly:
                claimed: list[tuple[int, int]] = [
                    (c["start_offset"], c["end_offset"])
                    for c in candidates_records
                    if c["validation_status"] == "VALIDATED"
                ]
                for cand in candidates_records:
                    if (
                        cand["file_type"] in ("PNG", "JPEG", "PDF")
                        and cand["validation_status"] in ("PARTIAL", "INVALID")
                        and "overlaps_validated_candidate" not in cand["metadata"]
                    ):
                        rebuilt = None
                        if cand["file_type"] == "PNG":
                            rebuilt = reconstruct_fragmented_png(
                                fh, cand["start_offset"], image_size_bytes, claimed
                            )
                        elif cand["file_type"] == "JPEG":
                            rebuilt = reconstruct_fragmented_jpeg(
                                fh, cand["start_offset"], image_size_bytes, claimed
                            )
                        elif cand["file_type"] == "PDF":
                            rebuilt = reconstruct_fragmented_pdf(
                                fh, cand["start_offset"], image_size_bytes, claimed
                            )
                        if rebuilt is not None:
                            cand["start_offset"] = rebuilt["start_offset"]
                            cand["end_offset"] = rebuilt["end_offset"]
                            cand["carved_size"] = rebuilt["carved_size"]
                            cand["candidate_sha256"] = rebuilt["candidate_sha256"]
                            cand["validation_status"] = rebuilt["validation_status"]
                            cand["validation_detail"] = rebuilt["validation_detail"]
                            cand["metadata"] = dict(rebuilt["metadata"])
                            cand["confidence_score"] = rebuilt["confidence_score"]
                            cand["confidence_factors"] = rebuilt["confidence_factors"]
                            cand["is_fragmented"] = True
                            cand["fragment_count"] = rebuilt["fragment_count"]
                            cand["reconstruction_method"] = rebuilt["reconstruction_method"]
                            cand["fragments"] = list(rebuilt["fragments"])
                            for fitem in cand["fragments"]:
                                claimed.append((fitem["start_offset"], fitem["end_offset"]))

            # Compute confidence scores & duplicate detection for all candidates
            seen_sha: dict[str, str] = {}
            for cand in candidates_records:
                if cand["confidence_score"] is None:
                    fh.seek(cand["start_offset"])
                    sample_data = fh.read(min(cand["carved_size"], 262144))
                    conf, factors = score_candidate_confidence(
                        cand["file_type"],
                        cand["validation_status"],
                        sample_data,
                        cand["metadata"],
                        is_fragmented=False,
                        fragment_count=1,
                        ambiguity_detected=False,
                    )
                    cand["confidence_score"] = conf
                    cand["confidence_factors"] = factors
                    cand["metadata"]["entropy_profile"] = classify_block_profile(sample_data[:65536])

                if cand["validation_status"] != "INVALID":
                    sha_hex = cand["candidate_sha256"]
                    if sha_hex in seen_sha:
                        cand["metadata"]["is_duplicate"] = True
                        cand["metadata"]["duplicate_of"] = seen_sha[sha_hex]
                    else:
                        seen_sha[sha_hex] = cand["candidate_id"]
                        cand["metadata"]["is_duplicate"] = False

        if sector_reader.bad_sectors:
            for s_idx in sector_reader.bad_sectors:
                if s_idx not in bad_sectors:
                    bad_sectors.append(s_idx)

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
                    validation_status, validation_detail, metadata_json,
                    confidence_score, confidence_factors_json,
                    is_fragmented, fragment_count, reconstruction_method
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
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
                    cand["confidence_score"],
                    json.dumps(cand["confidence_factors"]),
                    1 if cand["is_fragmented"] else 0,
                    cand["fragment_count"],
                    cand["reconstruction_method"],
                ),
            )
            for frag in cand["fragments"]:
                conn.execute(
                    """
                    INSERT INTO recovery_fragments (
                        candidate_id, seq_index, start_offset, end_offset,
                        length, fragment_sha256, confidence_note
                    )
                    VALUES (?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        cand["candidate_id"],
                        frag["seq_index"],
                        frag["start_offset"],
                        frag["end_offset"],
                        frag["length"],
                        frag["fragment_sha256"],
                        frag.get("confidence_note"),
                    ),
                )
            append_audit_entry_conn(
                conn,
                case_id=clean_case_id,
                operation_type="RECOVERY_CANDIDATE_FOUND",
                description=(
                    f"Scan {scan_id} found {cand['file_type']} candidate {cand['candidate_id']} "
                    f"at offset {cand['start_offset']}..{cand['end_offset']} "
                    f"[{cand['validation_status']}, conf={cand['confidence_score']}%"
                    + (f", fragmented={cand['fragment_count']} parts" if cand["is_fragmented"] else "")
                    + f"] (SHA-256 {cand['candidate_sha256'][:16]}...)."
                ),
                timestamp=completed_at,
            )

        bad_sec_note = f" Bad sectors skipped/zero-filled: {bad_sectors}." if bad_sectors else ""
        completed_entry = append_audit_entry_conn(
            conn,
            case_id=clean_case_id,
            operation_type="RECOVERY_SCAN_COMPLETED",
            description=(
                f"Completed scan {scan_id} on '{fix_row['image_name']}': "
                f"{len(candidates_records)} candidate(s) "
                f"({validated_count} VALIDATED, {partial_count} PARTIAL, {invalid_count} INVALID). "
                f"Source SHA-256 unchanged.{bad_sec_note}"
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
        "bad_sectors": bad_sectors,
        "bad_sector_count": len(bad_sectors),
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
                   confidence_score, confidence_factors_json,
                   is_fragmented, fragment_count, reconstruction_method,
                   exported_path, exported_sha256, export_verified, exported_at
            FROM recovery_candidates
            WHERE scan_id = ?
            ORDER BY start_offset ASC, id ASC
            """,
            (clean_scan_id,),
        ).fetchall()

        frag_map: dict[str, list[dict]] = {}
        if cand_rows:
            frag_rows = conn.execute(
                """
                SELECT candidate_id, seq_index, start_offset, end_offset, length, fragment_sha256, confidence_note
                FROM recovery_fragments
                WHERE candidate_id IN (SELECT candidate_id FROM recovery_candidates WHERE scan_id = ?)
                ORDER BY candidate_id ASC, seq_index ASC
                """,
                (clean_scan_id,),
            ).fetchall()
            for fr in frag_rows:
                frag_map.setdefault(fr["candidate_id"], []).append(
                    {
                        "seq_index": fr["seq_index"],
                        "start_offset": fr["start_offset"],
                        "end_offset": fr["end_offset"],
                        "length": fr["length"],
                        "fragment_sha256": fr["fragment_sha256"],
                        "confidence_note": fr["confidence_note"],
                    }
                )

    scan = _row_to_scan(row)
    scan["candidates"] = [_row_to_candidate(c, frag_map.get(c["candidate_id"], [])) for c in cand_rows]
    return scan


def list_recovery_candidates(
    db_path: Path,
    case_id: str | None = None,
    scan_id: str | None = None,
    file_type: str | None = None,
    validation_status: str | None = None,
    min_confidence: float | None = None,
    fragmented_only: bool = False,
    sort_by: str = "offset",
) -> list[dict]:
    clauses = ["1=1"]
    params: list[object] = []
    if case_id:
        clauses.append("case_id = ?")
        params.append(validate_case_id(case_id))
    if scan_id:
        clauses.append("scan_id = ?")
        params.append(scan_id.strip())
    if file_type:
        clauses.append("file_type = ?")
        params.append(file_type.strip().upper())
    if validation_status:
        clauses.append("validation_status = ?")
        params.append(validation_status.strip().upper())
    if min_confidence is not None:
        clauses.append("COALESCE(confidence_score, 0) >= ?")
        params.append(float(min_confidence))
    if fragmented_only:
        clauses.append("COALESCE(is_fragmented, 0) = 1")

    order_sql = {
        "offset": "start_offset ASC, id ASC",
        "confidence_desc": "COALESCE(confidence_score, 0) DESC, start_offset ASC",
        "size_desc": "carved_size DESC, start_offset ASC",
    }.get(sort_by or "offset", "start_offset ASC, id ASC")

    with get_connection(db_path) as conn:
        rows = conn.execute(
            f"""
            SELECT candidate_id, scan_id, case_id, fixture_id, file_type,
                   start_offset, end_offset, carved_size, candidate_sha256,
                   validation_status, validation_detail, metadata_json,
                   confidence_score, confidence_factors_json,
                   is_fragmented, fragment_count, reconstruction_method,
                   exported_path, exported_sha256, export_verified, exported_at
            FROM recovery_candidates
            WHERE {' AND '.join(clauses)}
            ORDER BY {order_sql}
            """,
            params,
        ).fetchall()
    return [_row_to_candidate(r) for r in rows]


def get_recovery_candidate(db_path: Path, candidate_id: str) -> dict:
    if not isinstance(candidate_id, str) or not candidate_id.strip():
        raise InvalidInput("candidate_id is required")
    clean_cid = candidate_id.strip()
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT candidate_id, scan_id, case_id, fixture_id, file_type,
                   start_offset, end_offset, carved_size, candidate_sha256,
                   validation_status, validation_detail, metadata_json,
                   confidence_score, confidence_factors_json,
                   is_fragmented, fragment_count, reconstruction_method,
                   exported_path, exported_sha256, export_verified, exported_at
            FROM recovery_candidates
            WHERE candidate_id = ?
            """,
            (clean_cid,),
        ).fetchone()
        if row is None:
            raise NotFound(f"Recovery candidate '{candidate_id}' does not exist")
        frag_rows = conn.execute(
            """
            SELECT seq_index, start_offset, end_offset, length, fragment_sha256, confidence_note
            FROM recovery_fragments
            WHERE candidate_id = ?
            ORDER BY seq_index ASC
            """,
            (clean_cid,),
        ).fetchall()
    frags = [
        {
            "seq_index": fr["seq_index"],
            "start_offset": fr["start_offset"],
            "end_offset": fr["end_offset"],
            "length": fr["length"],
            "fragment_sha256": fr["fragment_sha256"],
            "confidence_note": fr["confidence_note"],
        }
        for fr in frag_rows
    ]
    return _row_to_candidate(row, frags)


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


def _row_to_candidate(c, fragments: list[dict] | None = None) -> dict:
    keys = c.keys() if hasattr(c, "keys") else ()
    cf_raw = c["confidence_factors_json"] if "confidence_factors_json" in keys else None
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
        "confidence_score": c["confidence_score"] if "confidence_score" in keys else None,
        "confidence_factors": json.loads(cf_raw) if cf_raw else None,
        "is_fragmented": bool(c["is_fragmented"]) if "is_fragmented" in keys else False,
        "fragment_count": c["fragment_count"] if "fragment_count" in keys and c["fragment_count"] is not None else 1,
        "reconstruction_method": c["reconstruction_method"] if "reconstruction_method" in keys else None,
        "fragments": fragments if fragments is not None else [],
        "exported_path": c["exported_path"],
        "exported_sha256": c["exported_sha256"],
        "export_verified": bool(c["export_verified"]),
        "exported_at": c["exported_at"],
    }

