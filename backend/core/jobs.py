from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
import json
from pathlib import Path
from typing import Any, Callable
import uuid

from backend.core.db import get_connection, validate_case_id
from backend.core.errors import InvalidInput, NotFound

_EXECUTOR = ThreadPoolExecutor(max_workers=2, thread_name_prefix="strive-job")


def _utc_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def update_job_progress(
    db_path: Path,
    job_id: str,
    progress_pct: int,
    message: str,
    status: str = "RUNNING",
) -> None:
    clamped = max(0, min(100, int(progress_pct)))
    with get_connection(db_path) as conn:
        conn.execute(
            """
            UPDATE background_jobs
            SET status = ?, progress_pct = ?, message = ?, updated_at = ?
            WHERE job_id = ?
            """,
            (status, clamped, message[:500], _utc_iso(), job_id),
        )
        conn.commit()


def submit_background_job(
    db_path: Path,
    job_type: str,
    case_id: str | None,
    worker_fn: Callable[[Callable[[int, str], None]], Any],
    initial_message: str = "Queued",
) -> dict:
    clean_case = validate_case_id(case_id) if case_id else None
    job_id = f"JOB-{uuid.uuid4().hex[:10].upper()}"
    now_iso = _utc_iso()

    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO background_jobs (
                job_id, job_type, case_id, status, progress_pct, message,
                result_json, error_message, created_at, updated_at
            )
            VALUES (?, ?, ?, 'QUEUED', 0, ?, NULL, NULL, ?, ?)
            """,
            (job_id, job_type, clean_case, initial_message, now_iso, now_iso),
        )
        conn.commit()

    def _run() -> None:
        update_job_progress(db_path, job_id, 5, "Starting operation...", status="RUNNING")

        def progress_cb(pct: int, msg: str) -> None:
            update_job_progress(db_path, job_id, pct, msg, status="RUNNING")

        try:
            result = worker_fn(progress_cb)
            with get_connection(db_path) as conn:
                conn.execute(
                    """
                    UPDATE background_jobs
                    SET status = 'COMPLETED', progress_pct = 100,
                        message = 'Completed successfully', result_json = ?,
                        error_message = NULL, updated_at = ?
                    WHERE job_id = ?
                    """,
                    (json.dumps(result, default=str), _utc_iso(), job_id),
                )
                conn.commit()
        except Exception as exc:
            with get_connection(db_path) as conn:
                conn.execute(
                    """
                    UPDATE background_jobs
                    SET status = 'FAILED', message = ?,
                        error_message = ?, updated_at = ?
                    WHERE job_id = ?
                    """,
                    (f"Failed: {exc}"[:500], str(exc)[:2000], _utc_iso(), job_id),
                )
                conn.commit()

    _EXECUTOR.submit(_run)
    return get_job(db_path, job_id)


def get_job(db_path: Path, job_id: str) -> dict:
    if not isinstance(job_id, str) or not job_id.strip():
        raise InvalidInput("job_id is required")
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT job_id, job_type, case_id, status, progress_pct, message,
                   result_json, error_message, created_at, updated_at
            FROM background_jobs
            WHERE job_id = ?
            """,
            (job_id.strip(),),
        ).fetchone()
    if row is None:
        raise NotFound(f"Background job '{job_id}' does not exist")
    return _row_to_job(row)


def list_jobs(db_path: Path, case_id: str | None = None, limit: int = 50) -> list[dict]:
    with get_connection(db_path) as conn:
        if case_id:
            clean_case = validate_case_id(case_id)
            rows = conn.execute(
                """
                SELECT job_id, job_type, case_id, status, progress_pct, message,
                       result_json, error_message, created_at, updated_at
                FROM background_jobs
                WHERE case_id = ?
                ORDER BY id DESC
                LIMIT ?
                """,
                (clean_case, limit),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT job_id, job_type, case_id, status, progress_pct, message,
                       result_json, error_message, created_at, updated_at
                FROM background_jobs
                ORDER BY id DESC
                LIMIT ?
                """,
                (limit,),
            ).fetchall()
    return [_row_to_job(r) for r in rows]


def _row_to_job(r) -> dict:
    return {
        "job_id": r["job_id"],
        "job_type": r["job_type"],
        "case_id": r["case_id"],
        "status": r["status"],
        "progress_pct": int(r["progress_pct"]),
        "message": r["message"],
        "result": json.loads(r["result_json"]) if r["result_json"] else None,
        "error_message": r["error_message"],
        "created_at": r["created_at"],
        "updated_at": r["updated_at"],
    }
