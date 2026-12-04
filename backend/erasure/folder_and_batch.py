from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import stat
import uuid

from backend.core.audit import append_audit_entry_conn
from backend.core.crypto import sha256_bytes, sha256_file_readonly
from backend.core.db import get_connection, validate_case_id
from backend.core.errors import ConflictError, InvalidInput, NotFound, SafetyViolation
from backend.core.safety import SandboxGuard
from backend.erasure.metadata_cleaner import cleanse_file_metadata
from backend.erasure.planner import (
    ERASURE_METHODS,
    NON_CERTIFICATION_DISCLOSURE,
    _validate_method,
    create_erasure_plan,
)
from backend.erasure.standards import resolve_standards_profile
from backend.erasure.wiper import _pass_sequence, _readback_verify, _write_chunked_pass, execute_erasure_plan
from backend.fixtures.sample_builders import build_valid_docx, build_valid_jpeg, build_valid_pdf, build_valid_png

FOLDER_NAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{2,64}$")


def _validate_folder_name(folder_name: object) -> str:
    if not isinstance(folder_name, str) or not FOLDER_NAME_PATTERN.match(folder_name.strip()) or ".." in folder_name:
        raise InvalidInput("folder_name must be 2-64 characters using letters, digits, '.', '_', '-'")
    return folder_name.strip()


def generate_synthetic_wipe_folder(
    sandbox: SandboxGuard,
    db_path: Path,
    case_id: object,
    folder_name: object,
) -> dict:
    """Creates a nested synthetic folder tree strictly inside sandbox_workspace/wipe_targets/folders/<name>/."""
    clean_case = validate_case_id(case_id)
    clean_folder = _validate_folder_name(folder_name)

    with get_connection(db_path) as conn:
        case_row = conn.execute("SELECT status FROM cases WHERE case_id = ?", (clean_case,)).fetchone()
        if case_row is None:
            raise NotFound(f"Case '{clean_case}' does not exist")
        if case_row["status"] == "Closed":
            raise InvalidInput(f"Case '{clean_case}' is Closed")

    folders_base = sandbox.wipe_targets_dir / "folders"
    folders_base.mkdir(parents=True, exist_ok=True)
    target_dir = folders_base / clean_folder
    if target_dir.exists():
        raise ConflictError(f"Synthetic folder '{clean_folder}' already exists in wipe_targets/folders")

    (target_dir / "docs").mkdir(parents=True, exist_ok=True)
    (target_dir / "images").mkdir(parents=True, exist_ok=True)
    (target_dir / "logs").mkdir(parents=True, exist_ok=True)

    files_spec = [
        ("docs/briefing.docx", build_valid_docx("STRIVE Folder Briefing", clean_folder)),
        ("docs/exhibit_notes.pdf", build_valid_pdf("STRIVE Folder Exhibit", clean_folder)),
        ("images/evidence_thumb.png", build_valid_png(seed=13, width=24, height=24)),
        ("images/capture.jpg", build_valid_jpeg(seed=4, blocks_per_side=8)),
        ("logs/session_trace.log", f"SYNTHETIC TRACE LOG FOR {clean_folder}\n".encode("ascii") * 64),
    ]
    created_files: list[dict] = []
    for rel, payload in files_spec:
        fpath = target_dir / rel
        with open(fpath, "xb") as wf:
            wf.write(payload)
            wf.flush()
            os.fsync(wf.fileno())
        created_files.append(
            {
                "relative_path": f"wipe_targets/folders/{clean_folder}/{rel}",
                "size_bytes": len(payload),
                "sha256": sha256_bytes(payload),
            }
        )

    ts = datetime.now(timezone.utc).isoformat()
    with get_connection(db_path) as conn:
        entry = append_audit_entry_conn(
            conn,
            case_id=clean_case,
            operation_type="WIPE_FOLDER_GENERATED",
            description=(
                f"Generated synthetic sandbox folder 'wipe_targets/folders/{clean_folder}' "
                f"with {len(created_files)} files across docs/, images/, logs/."
            ),
            timestamp=ts,
        )
        conn.commit()

    return {
        "case_id": clean_case,
        "folder_name": clean_folder,
        "relative_folder": f"wipe_targets/folders/{clean_folder}",
        "file_count": len(created_files),
        "total_bytes": sum(f["size_bytes"] for f in created_files),
        "files": created_files,
        "audit_log_id": entry["log_id"],
    }


def list_synthetic_folders(sandbox: SandboxGuard) -> list[dict]:
    folders_base = sandbox.wipe_targets_dir / "folders"
    if not folders_base.exists():
        return []
    out: list[dict] = []
    for item in sorted(folders_base.iterdir(), key=lambda p: p.name):
        if item.is_dir() and not item.is_symlink():
            files = [p for p in item.rglob("*") if p.is_file() and not p.is_symlink()]
            out.append(
                {
                    "folder_name": item.name,
                    "relative_folder": f"wipe_targets/folders/{item.name}",
                    "file_count": len(files),
                    "total_bytes": sum(p.stat().st_size for p in files),
                }
            )
    return out


def dry_run_folder_wipe(
    sandbox: SandboxGuard,
    db_path: Path,
    case_id: object,
    folder_ref: object,
    method: object,
) -> dict:
    """Recursively enumerates files inside sandbox_workspace/wipe_targets/<folder> in read-only mode."""
    clean_case = validate_case_id(case_id)
    clean_method = _validate_method(method)
    if not isinstance(folder_ref, str) or not folder_ref.strip():
        raise InvalidInput("folder is required")
    raw_ref = folder_ref.strip()
    if ".." in raw_ref or ":" in raw_ref or raw_ref.startswith(("/", "\\")):
        canon_dir = sandbox.resolve_wipe_target_dir(raw_ref)
    else:
        ref = raw_ref.replace("\\", "/")
        if not ref.startswith("wipe_targets/"):
            ref = f"wipe_targets/folders/{ref.lstrip('/')}"
        canon_dir = sandbox.resolve_wipe_target_dir(ref)

    with get_connection(db_path) as conn:
        case_row = conn.execute("SELECT status FROM cases WHERE case_id = ?", (clean_case,)).fetchone()
        if case_row is None:
            raise NotFound(f"Case '{clean_case}' does not exist")
        if case_row["status"] == "Closed":
            raise InvalidInput(f"Case '{clean_case}' is Closed")

    files_plan: list[dict] = []
    for p in sorted(canon_dir.rglob("*"), key=lambda x: str(x)):
        if p.is_symlink():
            raise SafetyViolation("Symlink encountered inside target folder; aborting")
        if p.is_file():
            sz, digest = sha256_file_readonly(p)
            rel = str(p.resolve().relative_to(sandbox.sandbox_root)).replace("\\", "/")
            files_plan.append(
                {
                    "relative_path": rel,
                    "filename": p.name,
                    "size_bytes": sz,
                    "sha256": digest,
                }
            )

    profile = resolve_standards_profile(clean_method)
    rel_dir = str(canon_dir.relative_to(sandbox.sandbox_root)).replace("\\", "/")
    return {
        "case_id": clean_case,
        "folder_name": canon_dir.name,
        "relative_folder": rel_dir,
        "method": clean_method,
        "standards_profile": profile,
        "passes": ERASURE_METHODS[clean_method]["passes"],
        "file_count": len(files_plan),
        "total_bytes": sum(f["size_bytes"] for f in files_plan),
        "files": files_plan,
        "disclosure": NON_CERTIFICATION_DISCLOSURE,
    }


def execute_folder_wipe(
    sandbox: SandboxGuard,
    db_path: Path,
    case_id: object,
    folder_ref: object,
    method: object,
    confirmed: object,
    confirm_folder_name: object,
    unlink_after_wipe: object = True,
    rename_obfuscate: object = True,
    standards_profile: object = None,
) -> dict:
    """Recursively overwrites every file in a sandbox wipe_targets folder with read-back verification and optional unlink."""
    if confirmed is not True:
        raise InvalidInput("Explicit confirmation (confirmed=true) is required before recursive folder wipe")

    dry = dry_run_folder_wipe(sandbox, db_path, case_id, folder_ref, method)
    clean_case = dry["case_id"]
    clean_method = dry["method"]
    canon_dir = sandbox.resolve_wipe_target_dir(dry["relative_folder"])

    if not isinstance(confirm_folder_name, str) or confirm_folder_name.strip() != canon_dir.name:
        raise InvalidInput(
            f"Confirmation folder name mismatch: type '{canon_dir.name}' to execute recursive wipe"
        )

    profile = resolve_standards_profile(
        clean_method, standards_profile if isinstance(standards_profile, str) else None
    )
    passes = _pass_sequence(clean_method)
    batch_id = f"FLDW-{uuid.uuid4().hex[:10].upper()}"
    started_at = datetime.now(timezone.utc).isoformat()

    results: list[dict] = []
    failed_count = 0

    for item in dry["files"]:
        canon_file = sandbox.resolve_wipe_target_file(item["relative_path"])
        try:
            pre_stat = os.lstat(canon_file)
            if stat.S_ISLNK(pre_stat.st_mode):
                raise SafetyViolation("Symlink detected inside folder during wipe")
            with open(canon_file, "r+b") as fh:
                last_digest = ""
                for pk in passes:
                    last_digest = _write_chunked_pass(fh, int(item["size_bytes"]), pk)
            ok, _, final_sha, detail = _readback_verify(
                canon_file,
                expected_size=int(item["size_bytes"]),
                expected_final_sha256=last_digest,
                final_pass_kind=passes[-1],
                original_sha256=item["sha256"],
            )
            if not ok:
                raise IOError(detail)

            did_unlink = False
            if bool(unlink_after_wipe):
                cur = canon_file
                if bool(rename_obfuscate):
                    obf = canon_file.parent / f".wiped_{uuid.uuid4().hex[:12]}"
                    os.replace(cur, obf)
                    cur = obf
                with open(cur, "r+b") as tfh:
                    tfh.truncate(0)
                    tfh.flush()
                    os.fsync(tfh.fileno())
                cur.unlink()
                did_unlink = True

            results.append(
                {
                    "relative_path": item["relative_path"],
                    "size_bytes": item["size_bytes"],
                    "original_sha256": item["sha256"],
                    "final_sha256": final_sha,
                    "readback_verified": True,
                    "unlinked": did_unlink,
                    "status": "COMPLETED",
                }
            )
        except Exception as exc:
            failed_count += 1
            results.append(
                {
                    "relative_path": item["relative_path"],
                    "size_bytes": item["size_bytes"],
                    "original_sha256": item["sha256"],
                    "readback_verified": False,
                    "unlinked": False,
                    "status": "FAILED",
                    "error_message": str(exc),
                }
            )

    folder_removed = False
    if bool(unlink_after_wipe) and failed_count == 0:
        shutil.rmtree(canon_dir, ignore_errors=False)
        folder_removed = not canon_dir.exists()

    completed_at = datetime.now(timezone.utc).isoformat()
    completed_count = len(results) - failed_count
    status = "COMPLETED" if failed_count == 0 else ("PARTIAL" if completed_count > 0 else "FAILED")
    summary = {
        "batch_id": batch_id,
        "target_kind": "FOLDER",
        "relative_folder": dry["relative_folder"],
        "folder_removed": folder_removed,
        "rename_obfuscated": bool(rename_obfuscate),
        "unlinked": bool(unlink_after_wipe),
        "results": results,
    }

    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO batch_erasure_jobs (
                batch_id, case_id, method, standards_profile,
                target_count, completed_count, failed_count, status,
                summary_json, created_at, completed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                batch_id,
                clean_case,
                clean_method,
                profile,
                len(results),
                completed_count,
                failed_count,
                status,
                json.dumps(summary),
                started_at,
                completed_at,
            ),
        )
        audit_entry = append_audit_entry_conn(
            conn,
            case_id=clean_case,
            operation_type="FOLDER_ERASURE_COMPLETED",
            description=(
                f"Recursive folder wipe {batch_id} on '{dry['relative_folder']}' "
                f"({completed_count}/{len(results)} files wiped & read-back verified, "
                f"folder_removed={folder_removed}, profile={profile})."
            ),
            timestamp=completed_at,
        )
        conn.commit()

    return {
        "batch_id": batch_id,
        "case_id": clean_case,
        "relative_folder": dry["relative_folder"],
        "method": clean_method,
        "standards_profile": profile,
        "target_count": len(results),
        "completed_count": completed_count,
        "failed_count": failed_count,
        "folder_removed": folder_removed,
        "status": status,
        "results": results,
        "audit_log_id": audit_entry["log_id"],
        "completed_at": completed_at,
        "disclosure": NON_CERTIFICATION_DISCLOSURE,
    }


def execute_batch_erasure(
    sandbox: SandboxGuard,
    db_path: Path,
    case_id: object,
    target_ids: object,
    method: object,
    confirmed: object,
    confirm_count: object = None,
    standards_profile: object = None,
    cleanse_metadata_first: object = False,
    unlink_after_wipe: object = False,
    rename_obfuscate: object = True,
) -> dict:
    """Executes coordinated dry-run plans + wipes + read-back verification across multiple registered targets."""
    clean_case = validate_case_id(case_id)
    clean_method = _validate_method(method)
    if confirmed is not True:
        raise InvalidInput("Explicit confirmation (confirmed=true) is required for batch erasure")
    if not isinstance(target_ids, list) or not target_ids:
        raise InvalidInput("target_ids must be a non-empty list of registered target IDs")
    if confirm_count is not None and int(confirm_count) != len(target_ids):
        raise InvalidInput(
            f"Confirmation count mismatch: confirm_count must equal {len(target_ids)}"
        )

    profile = resolve_standards_profile(
        clean_method, standards_profile if isinstance(standards_profile, str) else None
    )
    batch_id = f"BATCH-{uuid.uuid4().hex[:10].upper()}"
    created_at = datetime.now(timezone.utc).isoformat()
    item_results: list[dict] = []
    failed_count = 0

    for tid in target_ids:
        try:
            with get_connection(db_path) as conn:
                trow = conn.execute(
                    "SELECT target_id, filename FROM registered_wipe_targets WHERE target_id = ?",
                    (str(tid).strip(),),
                ).fetchone()
            if trow is None:
                raise NotFound(f"Target '{tid}' not found")

            meta_cleaned = None
            if bool(cleanse_metadata_first):
                try:
                    meta_cleaned = cleanse_file_metadata(sandbox, db_path, clean_case, trow["target_id"])
                except InvalidInput:
                    meta_cleaned = {"skipped": True, "reason": "Non-metadata container format"}

            plan = create_erasure_plan(
                sandbox=sandbox,
                db_path=db_path,
                case_id=clean_case,
                target_path_or_id=trow["target_id"],
                method=clean_method,
                standards_profile=profile,
            )
            op = execute_erasure_plan(
                sandbox=sandbox,
                db_path=db_path,
                plan_id=plan["plan_id"],
                confirmed=True,
                confirm_filename=trow["filename"],
                unlink_after_wipe=bool(unlink_after_wipe),
                rename_obfuscate=bool(rename_obfuscate),
            )
            item_results.append(
                {
                    "target_id": trow["target_id"],
                    "filename": trow["filename"],
                    "status": "COMPLETED",
                    "operation_id": op["operation_id"],
                    "final_sha256": op["final_sha256"],
                    "readback_verified": op["readback_verified"],
                    "unlinked": op["unlinked"],
                    "metadata_cleansed": meta_cleaned,
                }
            )
        except Exception as exc:
            failed_count += 1
            item_results.append(
                {
                    "target_id": str(tid),
                    "status": "FAILED",
                    "error_message": str(exc),
                }
            )

    completed_at = datetime.now(timezone.utc).isoformat()
    completed_count = len(item_results) - failed_count
    status = "COMPLETED" if failed_count == 0 else ("PARTIAL" if completed_count > 0 else "FAILED")
    summary = {"batch_id": batch_id, "target_kind": "BATCH", "results": item_results}

    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO batch_erasure_jobs (
                batch_id, case_id, method, standards_profile,
                target_count, completed_count, failed_count, status,
                summary_json, created_at, completed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """,
            (
                batch_id,
                clean_case,
                clean_method,
                profile,
                len(item_results),
                completed_count,
                failed_count,
                status,
                json.dumps(summary),
                created_at,
                completed_at,
            ),
        )
        audit_entry = append_audit_entry_conn(
            conn,
            case_id=clean_case,
            operation_type="BATCH_ERASURE_COMPLETED",
            description=(
                f"Batch erasure {batch_id} ({profile}, method={clean_method}): "
                f"{completed_count}/{len(item_results)} targets wiped & verified."
            ),
            timestamp=completed_at,
        )
        conn.commit()

    return {
        "batch_id": batch_id,
        "case_id": clean_case,
        "method": clean_method,
        "standards_profile": profile,
        "target_count": len(item_results),
        "completed_count": completed_count,
        "failed_count": failed_count,
        "status": status,
        "results": item_results,
        "audit_log_id": audit_entry["log_id"],
        "completed_at": completed_at,
        "disclosure": NON_CERTIFICATION_DISCLOSURE,
    }


def list_batch_erasure_jobs(db_path: Path, case_id: str | None = None) -> list[dict]:
    with get_connection(db_path) as conn:
        if case_id:
            clean_case = validate_case_id(case_id)
            rows = conn.execute(
                """
                SELECT batch_id, case_id, method, standards_profile, target_count,
                       completed_count, failed_count, status, summary_json, created_at, completed_at
                FROM batch_erasure_jobs
                WHERE case_id = ?
                ORDER BY completed_at DESC, id DESC
                """,
                (clean_case,),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT batch_id, case_id, method, standards_profile, target_count,
                       completed_count, failed_count, status, summary_json, created_at, completed_at
                FROM batch_erasure_jobs
                ORDER BY completed_at DESC, id DESC
                """
            ).fetchall()
    return [
        {
            "batch_id": r["batch_id"],
            "case_id": r["case_id"],
            "method": r["method"],
            "standards_profile": r["standards_profile"],
            "target_count": r["target_count"],
            "completed_count": r["completed_count"],
            "failed_count": r["failed_count"],
            "status": r["status"],
            "summary": json.loads(r["summary_json"]),
            "created_at": r["created_at"],
            "completed_at": r["completed_at"],
        }
        for r in rows
    ]
