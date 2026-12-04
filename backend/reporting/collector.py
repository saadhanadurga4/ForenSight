from datetime import datetime, timezone
import json
from pathlib import Path

from backend.core.audit import list_audit_logs_for_case, verify_audit_chain
from backend.core.db import get_case, get_connection
from backend.core.safety import SandboxGuard
from backend.devices.drive_eraser import list_drive_erasure_operations
from backend.erasure.folder_and_batch import list_batch_erasure_jobs
from backend.erasure.planner import list_registered_targets
from backend.erasure.wiper import list_erasure_results
from backend.fixtures.synthetic_image import list_fixtures
from backend.recovery.scanner import list_recovery_scans

REPORT_SCHEMA_VERSION = "1.0.0"

MANDATORY_DISCLOSURES = {
    "synthetic_vs_real_evidence": (
        "All evidence images analyzed in this workflow are synthetic raw byte containers "
        "generated inside sandbox_workspace/evidence_images/ for controlled demonstration. "
        "They are NOT physical disks, live partitions, or real user data."
    ),
    "logical_overwrite_vs_physical_sanitization": (
        "Secure erasure operations perform controlled logical file overwriting and read-back "
        "verification on application-registered test files inside sandbox_workspace/wipe_targets/. "
        "Software overwriting does NOT guarantee physical block erasure on SSDs/NVMe drives with "
        "wear-leveling, FTL remapping, or TRIM, and is NOT NIST SP 800-88 certified."
    ),
    "signature_carving_vs_filesystem_recovery": (
        "File recovery performs read-only multi-format signature carving (JPEG, PNG, PDF, GIF, BMP, "
        "ZIP/DOCX/XLSX, SQLite, MP4, EML, PE, ELF), blind fragmented reconstruction (PNG/JPEG/PDF), "
        "explainable confidence scoring, and read-only MBR/GPT/FAT32/NTFS/ext4 structure inspection. "
        "Severely overwritten or encrypted multi-extent clusters may not be recoverable."
    ),
    "tamper_evident_vs_immutable_logging": (
        "Audit records use deterministic SHA-256 hash chaining to detect unauthorized edits, "
        "deletions, or reordering. Hash chaining provides tamper-evidence, NOT absolute physical "
        "immutability against an attacker with full host write access."
    ),
}


def collect_case_report_data(
    sandbox: SandboxGuard, db_path: Path, case_id: str
) -> dict:
    """
    Aggregates all case-linked records strictly from SQLite (plus read-only manifests)
    without altering audit logs, evidence images, or erasure records.
    """
    case = get_case(db_path, case_id)
    clean_case_id = case["case_id"]
    generated_at = datetime.now(timezone.utc).isoformat()

    fixtures = list_fixtures(db_path, case_id=clean_case_id)
    enriched_fixtures: list[dict] = []
    for fix in fixtures:
        embedded_files: list[dict] = []
        manifest_rel = f"evidence_images/{fix['manifest_name']}"
        try:
            canon_man = sandbox.resolve_evidence_file_readonly(manifest_rel)
            with open(canon_man, "r", encoding="utf-8") as fh:
                manifest_data = json.load(fh)
                embedded_files = manifest_data.get("embedded_files", [])
        except Exception:
            embedded_files = []

        enriched_fixtures.append(
            {
                **fix,
                "embedded_types": sorted({e.get("file_type", "") for e in embedded_files if e.get("file_type")}),
                "embedded_files": embedded_files,
            }
        )

    scans = list_recovery_scans(db_path, case_id=clean_case_id)

    with get_connection(db_path) as conn:
        cand_rows = conn.execute(
            """
            SELECT candidate_id, scan_id, case_id, fixture_id, file_type,
                   start_offset, end_offset, carved_size, candidate_sha256,
                   validation_status, validation_detail, metadata_json,
                   COALESCE(confidence_score, 100.0) AS confidence_score,
                   COALESCE(is_fragmented, 0) AS is_fragmented,
                   COALESCE(fragment_count, 1) AS fragment_count,
                   COALESCE(reconstruction_method, 'CONTIGUOUS') AS reconstruction_method,
                   exported_path, exported_sha256, export_verified, exported_at
            FROM recovery_candidates
            WHERE case_id = ?
            ORDER BY scan_id ASC, start_offset ASC, id ASC
            """,
            (clean_case_id,),
        ).fetchall()

        ckpt_rows = conn.execute(
            """
            SELECT checkpoint_id, total_entries, head_sequence, head_hash, merkle_root, key_id, created_at
            FROM audit_checkpoints
            ORDER BY id DESC
            LIMIT 5
            """
        ).fetchall()

    candidates = [
        {
            "candidate_id": r["candidate_id"],
            "scan_id": r["scan_id"],
            "fixture_id": r["fixture_id"],
            "file_type": r["file_type"],
            "start_offset": r["start_offset"],
            "end_offset": r["end_offset"],
            "carved_size": r["carved_size"],
            "candidate_sha256": r["candidate_sha256"],
            "validation_status": r["validation_status"],
            "validation_detail": r["validation_detail"],
            "metadata": json.loads(r["metadata_json"]),
            "confidence_score": r["confidence_score"],
            "is_fragmented": bool(r["is_fragmented"]),
            "fragment_count": r["fragment_count"],
            "reconstruction_method": r["reconstruction_method"],
            "exported_path": r["exported_path"],
            "exported_sha256": r["exported_sha256"],
            "export_verified": bool(r["export_verified"]),
            "exported_at": r["exported_at"],
        }
        for r in cand_rows
    ]

    wipe_targets = list_registered_targets(db_path, case_id=clean_case_id)
    erasure_ops = list_erasure_results(db_path, case_id=clean_case_id)
    batch_jobs = list_batch_erasure_jobs(db_path, case_id=clean_case_id)
    drive_ops = list_drive_erasure_operations(db_path, case_id=clean_case_id)
    audit_checkpoints = [
        {
            "checkpoint_id": r["checkpoint_id"],
            "total_entries": r["total_entries"],
            "head_sequence": r["head_sequence"],
            "head_hash": r["head_hash"],
            "merkle_root": r["merkle_root"],
            "key_id": r["key_id"],
            "created_at": r["created_at"],
        }
        for r in ckpt_rows
    ]

    audit_entries = list_audit_logs_for_case(db_path, clean_case_id)
    audit_verification = verify_audit_chain(db_path, case_id=clean_case_id)
    integrity_status = "VALID" if audit_verification["valid"] else "TAMPERED"

    failed_operations: list[dict] = []
    for s in scans:
        if s["status"] == "FAILED":
            failed_operations.append(
                {
                    "module": "FILE_RECOVERY",
                    "operation_id": s["scan_id"],
                    "target": s["image_name"],
                    "error_message": s["error_message"] or "Scan failed",
                    "timestamp": s["completed_at"],
                }
            )
    for e in erasure_ops:
        if e["status"] == "FAILED":
            failed_operations.append(
                {
                    "module": "SECURE_ERASURE",
                    "operation_id": e["operation_id"],
                    "target": e["relative_path"],
                    "error_message": e["error_message"] or "Erasure failed",
                    "timestamp": e["completed_at"],
                }
            )

    return {
        "report_schema_version": REPORT_SCHEMA_VERSION,
        "generated_at": generated_at,
        "case": case,
        "summary": {
            "evidence_image_count": len(enriched_fixtures),
            "recovery_scan_count": len(scans),
            "recovered_candidate_count": len(candidates),
            "exported_candidate_count": sum(1 for c in candidates if c["exported_path"]),
            "wipe_target_count": len(wipe_targets),
            "erasure_operation_count": len(erasure_ops),
            "batch_erasure_count": len(batch_jobs),
            "drive_erasure_count": len(drive_ops),
            "failed_operation_count": len(failed_operations),
            "audit_entry_count": len(audit_entries),
            "audit_checkpoint_count": len(audit_checkpoints),
            "audit_integrity_status": integrity_status,
        },
        "evidence_fixtures": enriched_fixtures,
        "recovery_scans": scans,
        "recovered_candidates": candidates,
        "wipe_targets": wipe_targets,
        "erasure_operations": erasure_ops,
        "batch_erasure_jobs": batch_jobs,
        "drive_erasure_operations": drive_ops,
        "failed_operations": failed_operations,
        "audit": {
            "integrity_status": integrity_status,
            "verification": audit_verification,
            "checkpoints": audit_checkpoints,
            "entries": audit_entries,
        },
        "disclosures": MANDATORY_DISCLOSURES,
    }

