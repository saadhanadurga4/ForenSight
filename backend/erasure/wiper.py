from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import secrets
import stat
import uuid

from backend.core.audit import append_audit_entry_conn
from backend.core.db import get_connection, validate_case_id
from backend.core.errors import ConflictError, InvalidInput, NotFound, SafetyViolation
from backend.core.safety import SandboxGuard
from backend.erasure.planner import NON_CERTIFICATION_DISCLOSURE

WIPE_CHUNK_SIZE = 64 * 1024


def _pass_sequence(method: str) -> list[str]:
    if method in ("ZERO_FILL", "NIST_CLEAR"):
        return ["ZERO"]
    if method == "CSPRNG_FILL":
        return ["CSPRNG"]
    if method in ("THREE_PASS", "DOD_3PASS"):
        return ["ZERO", "ONE", "CSPRNG"]
    if method == "GUTMANN_7PASS":
        return ["FILL_55", "FILL_AA", "FILL_92", "FILL_49", "FILL_24", "ZERO", "CSPRNG"]
    raise InvalidInput(f"Unsupported erasure method: {method}")


_FIXED_BYTE_PASSES = {
    "ZERO": 0x00,
    "ONE": 0xFF,
    "FILL_55": 0x55,
    "FILL_AA": 0xAA,
    "FILL_92": 0x92,
    "FILL_49": 0x49,
    "FILL_24": 0x24,
}


def _write_chunked_pass(fh, total_size: int, pass_kind: str) -> str:
    """Overwrites an open file handle from offset 0 in 64 KB chunks and returns pass SHA-256."""
    fh.seek(0)
    hasher = hashlib.sha256()
    remaining = total_size

    fill_byte = _FIXED_BYTE_PASSES.get(pass_kind)
    fixed_block = (
        bytes([fill_byte]) * min(WIPE_CHUNK_SIZE, max(1, total_size))
        if fill_byte is not None
        else None
    )

    while remaining > 0:
        chunk_len = min(WIPE_CHUNK_SIZE, remaining)
        if fixed_block is not None:
            chunk = fixed_block[:chunk_len]
        elif pass_kind == "CSPRNG":
            chunk = secrets.token_bytes(chunk_len)
        else:
            raise InvalidInput(f"Unknown pass kind: {pass_kind}")

        written = fh.write(chunk)
        if written != len(chunk):
            raise IOError(f"Short write: expected {len(chunk)} bytes, wrote {written}")
        hasher.update(chunk)
        remaining -= chunk_len

    fh.flush()
    os.fsync(fh.fileno())
    return hasher.hexdigest()


def _readback_verify(
    path: Path, expected_size: int, expected_final_sha256: str, final_pass_kind: str, original_sha256: str
) -> tuple[bool, int, str, str]:
    """Performs an independent read-only verification pass over the overwritten file."""
    hasher = hashlib.sha256()
    read_size = 0
    all_zero = True

    with open(path, "rb") as rf:
        while True:
            chunk = rf.read(WIPE_CHUNK_SIZE)
            if not chunk:
                break
            read_size += len(chunk)
            hasher.update(chunk)
            if all_zero and any(b != 0 for b in chunk):
                all_zero = False

    final_sha256 = hasher.hexdigest()

    if read_size != expected_size:
        return (
            False,
            read_size,
            final_sha256,
            f"Size mismatch during read-back: expected {expected_size} bytes, read {read_size}.",
        )

    if final_sha256 != expected_final_sha256:
        return (
            False,
            read_size,
            final_sha256,
            "Read-back SHA-256 did not match the final overwrite pass digest.",
        )

    if final_pass_kind == "ZERO" and not all_zero:
        return (
            False,
            read_size,
            final_sha256,
            "Non-zero bytes detected during ZERO_FILL read-back verification.",
        )

    if expected_size > 0 and final_sha256 == original_sha256:
        return (
            False,
            read_size,
            final_sha256,
            "Final SHA-256 unexpectedly matched original pre-wipe SHA-256.",
        )

    if expected_size == 0:
        detail = (
            "Logical read-back verified 0-byte empty file and SHA-256. "
            "Note: logical overwrite verification only; not physical media sanitization."
        )
    elif final_pass_kind == "ZERO":
        detail = (
            f"Logical read-back verified all {read_size} bytes are 0x00 and SHA-256 matches. "
            "Note: logical overwrite verification only; not physical SSD sanitization."
        )
    else:
        detail = (
            f"Logical read-back verified {read_size} bytes match final CSPRNG pass SHA-256 "
            "and differ from original digest. Note: logical overwrite verification only; not physical SSD sanitization."
        )

    return True, read_size, final_sha256, detail


def execute_erasure_plan(
    sandbox: SandboxGuard,
    db_path: Path,
    plan_id: object,
    confirmed: object,
    confirm_filename: object,
    unlink_after_wipe: object = False,
    rename_obfuscate: object = False,
) -> dict:
    """Executes an approved dry-run plan with TOCTOU guards, fsync, read-back verification, and audit logging."""
    if not isinstance(plan_id, str) or not plan_id.strip():
        raise InvalidInput("plan_id is required")
    clean_plan_id = plan_id.strip()

    if confirmed is not True:
        raise InvalidInput("Explicit confirmation (confirmed=true) is required before erasure")

    with get_connection(db_path) as conn:
        plan = conn.execute(
            """
            SELECT p.plan_id, p.case_id, p.target_id, p.relative_path, p.method,
                   p.file_size, p.original_sha256, p.status,
                   COALESCE(p.standards_profile, 'CONTROLLED_OVERWRITE') AS standards_profile,
                   COALESCE(p.target_kind, 'FILE') AS target_kind,
                   t.filename
            FROM erasure_plans p
            JOIN registered_wipe_targets t ON t.target_id = p.target_id
            WHERE p.plan_id = ?
            """,
            (clean_plan_id,),
        ).fetchone()

        if plan is None:
            raise NotFound(f"Erasure plan '{clean_plan_id}' does not exist")

        case_row = conn.execute(
            "SELECT status FROM cases WHERE case_id = ?",
            (plan["case_id"],),
        ).fetchone()
        if case_row is None or case_row["status"] == "Closed":
            raise InvalidInput(f"Case '{plan['case_id']}' is Closed or unavailable")

    if plan["status"] == "COMPLETED":
        raise ConflictError(f"Erasure plan '{clean_plan_id}' has already been executed")
    if plan["status"] == "FAILED":
        raise ConflictError(f"Erasure plan '{clean_plan_id}' previously failed; create a new plan")

    if not isinstance(confirm_filename, str) or confirm_filename.strip() != plan["filename"]:
        raise InvalidInput(
            f"Confirmation filename mismatch: type '{plan['filename']}' to confirm erasure"
        )

    # Re-validate sandbox boundary before opening for write
    canon_path = sandbox.resolve_wipe_target_file(plan["relative_path"])

    operation_id = f"OP-{uuid.uuid4().hex[:10].upper()}"
    started_at = datetime.now(timezone.utc).isoformat()
    passes = _pass_sequence(plan["method"])

    with get_connection(db_path) as conn:
        append_audit_entry_conn(
            conn,
            case_id=plan["case_id"],
            operation_type="ERASURE_STARTED",
            description=(
                f"Started controlled logical overwrite {operation_id} (plan {clean_plan_id}) "
                f"on '{plan['relative_path']}' using {plan['method']}."
            ),
            timestamp=started_at,
        )
        conn.commit()

    passes_completed = 0
    final_sha256: str | None = None
    readback_ok = False
    verification_detail = ""
    error_message: str | None = None

    try:
        # TOCTOU / race-condition defense: compare lstat before open against fstat on open descriptor
        pre_stat = os.lstat(canon_path)
        if stat.S_ISLNK(pre_stat.st_mode):
            raise SafetyViolation("Symlink detected before write open")

        with open(canon_path, "r+b") as fh:
            fd_stat = os.fstat(fh.fileno())
            if fd_stat.st_ino != pre_stat.st_ino or fd_stat.st_dev != pre_stat.st_dev:
                raise SafetyViolation("Target file identity changed between validation and open")
            if fd_stat.st_size != int(plan["file_size"]):
                raise ConflictError(
                    "Target file size changed after dry-run plan; create a fresh plan"
                )

            # Verify pre-wipe digest still matches plan before overwriting
            fh.seek(0)
            pre_hasher = hashlib.sha256()
            while True:
                buf = fh.read(WIPE_CHUNK_SIZE)
                if not buf:
                    break
                pre_hasher.update(buf)
            if pre_hasher.hexdigest() != plan["original_sha256"]:
                raise ConflictError(
                    "Target file contents changed after dry-run plan; create a fresh plan"
                )

            last_written_digest = ""
            for pass_kind in passes:
                last_written_digest = _write_chunked_pass(fh, int(plan["file_size"]), pass_kind)
                passes_completed += 1

        # Independent read-back verification after closing write descriptor
        readback_ok, _, final_sha256, verification_detail = _readback_verify(
            canon_path,
            expected_size=int(plan["file_size"]),
            expected_final_sha256=last_written_digest,
            final_pass_kind=passes[-1],
            original_sha256=plan["original_sha256"],
        )
        if not readback_ok:
            raise IOError(verification_detail)

        did_unlink = False
        if bool(unlink_after_wipe):
            cur_path = canon_path
            if bool(rename_obfuscate):
                obf_name = f".wiped_{uuid.uuid4().hex[:12]}"
                obf_path = canon_path.parent / obf_name
                os.replace(cur_path, obf_path)
                cur_path = obf_path
            with open(cur_path, "r+b") as tfh:
                tfh.truncate(0)
                tfh.flush()
                os.fsync(tfh.fileno())
            cur_path.unlink()
            did_unlink = True
            verification_detail += " Optional rename+truncate+unlink completed."

    except Exception as exc:
        error_message = str(exc)
        completed_at = datetime.now(timezone.utc).isoformat()
        with get_connection(db_path) as conn:
            conn.execute(
                "UPDATE erasure_plans SET status = 'FAILED' WHERE plan_id = ?",
                (clean_plan_id,),
            )
            conn.execute(
                "UPDATE registered_wipe_targets SET status = 'FAILED' WHERE target_id = ?",
                (plan["target_id"],),
            )
            conn.execute(
                """
                INSERT INTO erasure_results (
                    operation_id, plan_id, case_id, target_id, relative_path,
                    method, file_size, original_sha256, final_sha256,
                    passes_completed, readback_verified, verification_detail,
                    status, error_message, started_at, completed_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 0, ?, 'FAILED', ?, ?, ?)
                """,
                (
                    operation_id,
                    clean_plan_id,
                    plan["case_id"],
                    plan["target_id"],
                    plan["relative_path"],
                    plan["method"],
                    plan["file_size"],
                    plan["original_sha256"],
                    final_sha256,
                    passes_completed,
                    verification_detail or error_message,
                    error_message,
                    started_at,
                    completed_at,
                ),
            )
            append_audit_entry_conn(
                conn,
                case_id=plan["case_id"],
                operation_type="ERASURE_FAILED",
                description=(
                    f"Erasure {operation_id} on '{plan['relative_path']}' failed after "
                    f"{passes_completed} pass(es): {error_message}"
                ),
                timestamp=completed_at,
            )
            conn.commit()
        raise

    completed_at = datetime.now(timezone.utc).isoformat()
    with get_connection(db_path) as conn:
        conn.execute(
            "UPDATE erasure_plans SET status = 'COMPLETED' WHERE plan_id = ?",
            (clean_plan_id,),
        )
        conn.execute(
            "UPDATE registered_wipe_targets SET status = 'WIPED' WHERE target_id = ?",
            (plan["target_id"],),
        )
        conn.execute(
            """
            INSERT INTO erasure_results (
                operation_id, plan_id, case_id, target_id, relative_path,
                method, file_size, original_sha256, final_sha256,
                passes_completed, readback_verified, verification_detail,
                status, error_message, standards_profile, target_kind, unlinked,
                started_at, completed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, 'COMPLETED', NULL, ?, ?, ?, ?, ?)
            """,
            (
                operation_id,
                clean_plan_id,
                plan["case_id"],
                plan["target_id"],
                plan["relative_path"],
                plan["method"],
                plan["file_size"],
                plan["original_sha256"],
                final_sha256,
                passes_completed,
                verification_detail,
                plan["standards_profile"],
                plan["target_kind"],
                1 if did_unlink else 0,
                started_at,
                completed_at,
            ),
        )
        append_audit_entry_conn(
            conn,
            case_id=plan["case_id"],
            operation_type="ERASURE_COMPLETED",
            description=(
                f"Erasure {operation_id} completed {passes_completed}/{len(passes)} pass(es) "
                f"on '{plan['relative_path']}' using {plan['method']}."
            ),
            timestamp=completed_at,
        )
        verified_entry = append_audit_entry_conn(
            conn,
            case_id=plan["case_id"],
            operation_type="ERASURE_VERIFIED",
            description=(
                f"Read-back verified for {operation_id} on '{plan['relative_path']}': "
                f"final SHA-256 {final_sha256[:16]}... (logical overwrite verified)."
            ),
            timestamp=completed_at,
        )
        conn.commit()

    return {
        "operation_id": operation_id,
        "plan_id": clean_plan_id,
        "case_id": plan["case_id"],
        "target_id": plan["target_id"],
        "relative_path": plan["relative_path"],
        "method": plan["method"],
        "file_size": int(plan["file_size"]),
        "original_sha256": plan["original_sha256"],
        "final_sha256": final_sha256,
        "passes_completed": passes_completed,
        "readback_verified": True,
        "standards_profile": plan["standards_profile"],
        "target_kind": plan["target_kind"],
        "unlinked": did_unlink,
        "verification_detail": verification_detail,
        "status": "COMPLETED",
        "started_at": started_at,
        "completed_at": completed_at,
        "audit_log_id": verified_entry["log_id"],
        "disclosure": NON_CERTIFICATION_DISCLOSURE,
    }


def list_erasure_results(db_path: Path, case_id: str | None = None) -> list[dict]:
    with get_connection(db_path) as conn:
        if case_id:
            clean_case_id = validate_case_id(case_id)
            rows = conn.execute(
                """
                SELECT operation_id, plan_id, case_id, target_id, relative_path,
                       method, file_size, original_sha256, final_sha256,
                       passes_completed, readback_verified, verification_detail,
                       status, error_message,
                       COALESCE(standards_profile, 'CONTROLLED_OVERWRITE') AS standards_profile,
                       COALESCE(target_kind, 'FILE') AS target_kind,
                       COALESCE(unlinked, 0) AS unlinked,
                       started_at, completed_at
                FROM erasure_results
                WHERE case_id = ?
                ORDER BY completed_at DESC, id DESC
                """,
                (clean_case_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT operation_id, plan_id, case_id, target_id, relative_path,
                       method, file_size, original_sha256, final_sha256,
                       passes_completed, readback_verified, verification_detail,
                       status, error_message,
                       COALESCE(standards_profile, 'CONTROLLED_OVERWRITE') AS standards_profile,
                       COALESCE(target_kind, 'FILE') AS target_kind,
                       COALESCE(unlinked, 0) AS unlinked,
                       started_at, completed_at
                FROM erasure_results
                ORDER BY completed_at DESC, id DESC
                """
            ).fetchall()

    return [_row_to_result(r) for r in rows]


def get_erasure_result(db_path: Path, operation_id: str) -> dict:
    if not isinstance(operation_id, str) or not operation_id.strip():
        raise InvalidInput("operation_id is required")
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT operation_id, plan_id, case_id, target_id, relative_path,
                   method, file_size, original_sha256, final_sha256,
                   passes_completed, readback_verified, verification_detail,
                   status, error_message,
                   COALESCE(standards_profile, 'CONTROLLED_OVERWRITE') AS standards_profile,
                   COALESCE(target_kind, 'FILE') AS target_kind,
                   COALESCE(unlinked, 0) AS unlinked,
                   started_at, completed_at
            FROM erasure_results
            WHERE operation_id = ?
            """,
            (operation_id.strip(),),
        ).fetchone()
    if row is None:
        raise NotFound(f"Erasure operation '{operation_id}' does not exist")
    return _row_to_result(row)


def _row_to_result(r) -> dict:
    keys = r.keys() if hasattr(r, "keys") else ()
    return {
        "operation_id": r["operation_id"],
        "plan_id": r["plan_id"],
        "case_id": r["case_id"],
        "target_id": r["target_id"],
        "relative_path": r["relative_path"],
        "method": r["method"],
        "standards_profile": r["standards_profile"] if "standards_profile" in keys else "CONTROLLED_OVERWRITE",
        "target_kind": r["target_kind"] if "target_kind" in keys else "FILE",
        "unlinked": bool(r["unlinked"]) if "unlinked" in keys else False,
        "file_size": r["file_size"],
        "original_sha256": r["original_sha256"],
        "final_sha256": r["final_sha256"],
        "passes_completed": r["passes_completed"],
        "readback_verified": bool(r["readback_verified"]),
        "verification_detail": r["verification_detail"],
        "status": r["status"],
        "error_message": r["error_message"],
        "started_at": r["started_at"],
        "completed_at": r["completed_at"],
        "disclosure": NON_CERTIFICATION_DISCLOSURE,
    }

