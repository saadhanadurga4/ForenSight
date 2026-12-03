from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
import re
import sqlite3
from typing import Iterator

from backend.core.audit import append_audit_entry_conn
from backend.core.errors import ConflictError, InvalidInput, NotFound

CASE_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{2,64}$")
VALID_STATUSES = ("Open", "Closed")


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def init_db(db_path: Path) -> None:
    """Initializes the SQLite database directory and creates required schema tables."""
    db_path.parent.mkdir(parents=True, exist_ok=True)
    with get_connection(db_path) as conn:
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS cases (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                case_id TEXT NOT NULL UNIQUE,
                title TEXT NOT NULL,
                description TEXT NOT NULL DEFAULT '',
                investigator TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('Open', 'Closed')),
                created_at TEXT NOT NULL,
                updated_at TEXT NOT NULL
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_logs (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                sequence_num INTEGER NOT NULL UNIQUE,
                log_id TEXT NOT NULL UNIQUE,
                case_id TEXT NOT NULL,
                operation_type TEXT NOT NULL,
                description TEXT NOT NULL,
                timestamp TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL,
                FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE RESTRICT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS fixtures (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                fixture_id TEXT NOT NULL UNIQUE,
                case_id TEXT NOT NULL,
                image_name TEXT NOT NULL,
                manifest_name TEXT NOT NULL,
                image_size_bytes INTEGER NOT NULL,
                image_sha256 TEXT NOT NULL,
                embedded_count INTEGER NOT NULL,
                created_at TEXT NOT NULL,
                FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE RESTRICT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS registered_wipe_targets (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                target_id TEXT NOT NULL UNIQUE,
                case_id TEXT NOT NULL,
                filename TEXT NOT NULL UNIQUE,
                relative_path TEXT NOT NULL,
                size_bytes INTEGER NOT NULL,
                initial_sha256 TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('READY', 'PLANNED', 'WIPED', 'FAILED')),
                created_at TEXT NOT NULL,
                FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE RESTRICT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS erasure_plans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                plan_id TEXT NOT NULL UNIQUE,
                case_id TEXT NOT NULL,
                target_id TEXT NOT NULL,
                relative_path TEXT NOT NULL,
                method TEXT NOT NULL CHECK (method IN ('ZERO_FILL', 'CSPRNG_FILL', 'THREE_PASS')),
                file_size INTEGER NOT NULL,
                original_sha256 TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('PENDING', 'COMPLETED', 'FAILED')),
                created_at TEXT NOT NULL,
                FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE RESTRICT,
                FOREIGN KEY (target_id) REFERENCES registered_wipe_targets(target_id) ON DELETE RESTRICT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS erasure_results (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                operation_id TEXT NOT NULL UNIQUE,
                plan_id TEXT NOT NULL UNIQUE,
                case_id TEXT NOT NULL,
                target_id TEXT NOT NULL,
                relative_path TEXT NOT NULL,
                method TEXT NOT NULL,
                file_size INTEGER NOT NULL,
                original_sha256 TEXT NOT NULL,
                final_sha256 TEXT,
                passes_completed INTEGER NOT NULL,
                readback_verified INTEGER NOT NULL CHECK (readback_verified IN (0, 1)),
                verification_detail TEXT NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('COMPLETED', 'FAILED')),
                error_message TEXT,
                started_at TEXT NOT NULL,
                completed_at TEXT NOT NULL,
                FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE RESTRICT,
                FOREIGN KEY (plan_id) REFERENCES erasure_plans(plan_id) ON DELETE RESTRICT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS recovery_scans (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                scan_id TEXT NOT NULL UNIQUE,
                case_id TEXT NOT NULL,
                fixture_id TEXT NOT NULL,
                image_name TEXT NOT NULL,
                image_size_bytes INTEGER NOT NULL,
                evidence_sha256_before TEXT NOT NULL,
                evidence_sha256_after TEXT NOT NULL,
                candidates_found INTEGER NOT NULL,
                validated_count INTEGER NOT NULL,
                partial_count INTEGER NOT NULL,
                invalid_count INTEGER NOT NULL,
                status TEXT NOT NULL CHECK (status IN ('COMPLETED', 'FAILED')),
                error_message TEXT,
                started_at TEXT NOT NULL,
                completed_at TEXT NOT NULL,
                FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE RESTRICT,
                FOREIGN KEY (fixture_id) REFERENCES fixtures(fixture_id) ON DELETE RESTRICT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS recovery_candidates (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                candidate_id TEXT NOT NULL UNIQUE,
                scan_id TEXT NOT NULL,
                case_id TEXT NOT NULL,
                fixture_id TEXT NOT NULL,
                file_type TEXT NOT NULL CHECK (file_type IN ('JPEG', 'PNG', 'PDF')),
                start_offset INTEGER NOT NULL,
                end_offset INTEGER NOT NULL,
                carved_size INTEGER NOT NULL,
                candidate_sha256 TEXT NOT NULL,
                validation_status TEXT NOT NULL CHECK (validation_status IN ('VALIDATED', 'PARTIAL', 'INVALID')),
                validation_detail TEXT NOT NULL,
                metadata_json TEXT NOT NULL,
                exported_path TEXT,
                exported_sha256 TEXT,
                export_verified INTEGER NOT NULL DEFAULT 0 CHECK (export_verified IN (0, 1)),
                exported_at TEXT,
                FOREIGN KEY (scan_id) REFERENCES recovery_scans(scan_id) ON DELETE RESTRICT,
                FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE RESTRICT,
                FOREIGN KEY (fixture_id) REFERENCES fixtures(fixture_id) ON DELETE RESTRICT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS reports (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                report_id TEXT NOT NULL UNIQUE,
                case_id TEXT NOT NULL,
                format TEXT NOT NULL CHECK (format IN ('JSON', 'PDF')),
                filename TEXT NOT NULL,
                relative_path TEXT NOT NULL UNIQUE,
                file_size INTEGER NOT NULL,
                file_sha256 TEXT NOT NULL,
                audit_integrity_status TEXT NOT NULL CHECK (audit_integrity_status IN ('VALID', 'TAMPERED')),
                generated_at TEXT NOT NULL,
                FOREIGN KEY (case_id) REFERENCES cases(case_id) ON DELETE RESTRICT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id TEXT NOT NULL UNIQUE,
                username TEXT NOT NULL UNIQUE,
                display_name TEXT NOT NULL,
                role TEXT NOT NULL CHECK (role = 'EXAMINER'),
                password_hash TEXT NOT NULL,
                is_active INTEGER NOT NULL DEFAULT 1 CHECK (is_active IN (0, 1)),
                created_at TEXT NOT NULL,
                last_login_at TEXT
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS user_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                session_id TEXT NOT NULL UNIQUE,
                token_hash TEXT NOT NULL UNIQUE,
                user_id TEXT NOT NULL,
                created_at TEXT NOT NULL,
                expires_at TEXT NOT NULL,
                revoked INTEGER NOT NULL DEFAULT 0 CHECK (revoked IN (0, 1)),
                revoked_at TEXT,
                FOREIGN KEY (user_id) REFERENCES users(user_id) ON DELETE CASCADE
            )
            """
        )
        conn.execute(
            """
            CREATE TABLE IF NOT EXISTS auth_events (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                event_id TEXT NOT NULL UNIQUE,
                username TEXT NOT NULL,
                event_type TEXT NOT NULL,
                detail TEXT NOT NULL,
                timestamp TEXT NOT NULL
            )
            """
        )
        conn.commit()


@contextmanager
def get_connection(db_path: Path) -> Iterator[sqlite3.Connection]:
    conn = sqlite3.connect(str(db_path), timeout=10.0)
    conn.row_factory = sqlite3.Row
    try:
        conn.execute("PRAGMA journal_mode = WAL;")
        conn.execute("PRAGMA foreign_keys = ON;")
        yield conn
    finally:
        conn.close()


def _row_to_case(row: sqlite3.Row) -> dict:
    return {
        "case_id": row["case_id"],
        "title": row["title"],
        "description": row["description"],
        "investigator": row["investigator"],
        "status": row["status"],
        "created_at": row["created_at"],
        "updated_at": row["updated_at"],
    }


def validate_case_id(case_id: object) -> str:
    if not isinstance(case_id, str):
        raise InvalidInput("case_id must be a string")
    cleaned = case_id.strip()
    if not CASE_ID_PATTERN.match(cleaned):
        raise InvalidInput(
            "case_id must be 2–64 characters using only letters, digits, hyphens, or underscores"
        )
    return cleaned


def validate_case_fields(
    title: object, description: object, investigator: object
) -> tuple[str, str, str]:
    if not isinstance(title, str) or not title.strip():
        raise InvalidInput("title is required")
    clean_title = title.strip()
    if len(clean_title) < 2 or len(clean_title) > 150:
        raise InvalidInput("title must be between 2 and 150 characters")

    if not isinstance(investigator, str) or not investigator.strip():
        raise InvalidInput("investigator is required")
    clean_investigator = investigator.strip()
    if len(clean_investigator) < 2 or len(clean_investigator) > 100:
        raise InvalidInput("investigator must be between 2 and 100 characters")

    if description is None:
        clean_desc = ""
    elif isinstance(description, str):
        clean_desc = description.strip()
        if len(clean_desc) > 2000:
            raise InvalidInput("description cannot exceed 2000 characters")
    else:
        raise InvalidInput("description must be a string")

    return clean_title, clean_desc, clean_investigator


def create_case(
    db_path: Path,
    case_id: object,
    title: object,
    description: object,
    investigator: object,
) -> dict:
    clean_id = validate_case_id(case_id)
    clean_title, clean_desc, clean_investigator = validate_case_fields(
        title, description, investigator
    )
    now = utc_now_iso()

    with get_connection(db_path) as conn:
        try:
            conn.execute(
                """
                INSERT INTO cases (case_id, title, description, investigator, status, created_at, updated_at)
                VALUES (?, ?, ?, ?, 'Open', ?, ?)
                """,
                (clean_id, clean_title, clean_desc, clean_investigator, now, now),
            )
            append_audit_entry_conn(
                conn,
                case_id=clean_id,
                operation_type="CASE_CREATED",
                description=f"Case '{clean_title}' created by investigator '{clean_investigator}'.",
                timestamp=now,
            )
            conn.commit()
        except sqlite3.IntegrityError as exc:
            raise ConflictError(f"Case ID '{clean_id}' already exists") from exc

        row = conn.execute(
            """
            SELECT case_id, title, description, investigator, status, created_at, updated_at
            FROM cases WHERE case_id = ?
            """,
            (clean_id,),
        ).fetchone()

    if row is None:
        raise RuntimeError("Failed to read newly created case")
    return _row_to_case(row)


def list_cases(db_path: Path, status_filter: str | None = None) -> list[dict]:
    with get_connection(db_path) as conn:
        if status_filter is not None and status_filter != "":
            if status_filter not in VALID_STATUSES:
                raise InvalidInput("status filter must be 'Open' or 'Closed'")
            rows = conn.execute(
                """
                SELECT case_id, title, description, investigator, status, created_at, updated_at
                FROM cases
                WHERE status = ?
                ORDER BY created_at DESC, id DESC
                """,
                (status_filter,),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT case_id, title, description, investigator, status, created_at, updated_at
                FROM cases
                ORDER BY created_at DESC, id DESC
                """
            ).fetchall()
    return [_row_to_case(r) for r in rows]


def get_case(db_path: Path, case_id: str) -> dict:
    clean_id = validate_case_id(case_id)
    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT case_id, title, description, investigator, status, created_at, updated_at
            FROM cases WHERE case_id = ?
            """,
            (clean_id,),
        ).fetchone()
    if row is None:
        raise NotFound(f"Case '{clean_id}' does not exist")
    return _row_to_case(row)


def update_case(
    db_path: Path,
    case_id: str,
    title: object,
    description: object,
    investigator: object,
) -> dict:
    clean_id = validate_case_id(case_id)
    clean_title, clean_desc, clean_investigator = validate_case_fields(
        title, description, investigator
    )
    now = utc_now_iso()

    with get_connection(db_path) as conn:
        existing = conn.execute(
            "SELECT status FROM cases WHERE case_id = ?",
            (clean_id,),
        ).fetchone()
        if existing is None:
            raise NotFound(f"Case '{clean_id}' does not exist")
        if existing["status"] == "Closed":
            raise InvalidInput(f"Case '{clean_id}' is Closed and cannot be edited")

        conn.execute(
            """
            UPDATE cases
            SET title = ?, description = ?, investigator = ?, updated_at = ?
            WHERE case_id = ?
            """,
            (clean_title, clean_desc, clean_investigator, now, clean_id),
        )
        append_audit_entry_conn(
            conn,
            case_id=clean_id,
            operation_type="CASE_UPDATED",
            description=f"Case updated: title='{clean_title}', investigator='{clean_investigator}'.",
            timestamp=now,
        )
        conn.commit()

        row = conn.execute(
            """
            SELECT case_id, title, description, investigator, status, created_at, updated_at
            FROM cases WHERE case_id = ?
            """,
            (clean_id,),
        ).fetchone()

    if row is None:
        raise NotFound(f"Case '{clean_id}' does not exist")
    return _row_to_case(row)


def close_case(db_path: Path, case_id: str) -> dict:
    clean_id = validate_case_id(case_id)
    now = utc_now_iso()

    with get_connection(db_path) as conn:
        existing = conn.execute(
            "SELECT status FROM cases WHERE case_id = ?",
            (clean_id,),
        ).fetchone()
        if existing is None:
            raise NotFound(f"Case '{clean_id}' does not exist")
        if existing["status"] == "Closed":
            raise ConflictError(f"Case '{clean_id}' is already Closed")

        conn.execute(
            """
            UPDATE cases
            SET status = 'Closed', updated_at = ?
            WHERE case_id = ?
            """,
            (now, clean_id),
        )
        append_audit_entry_conn(
            conn,
            case_id=clean_id,
            operation_type="CASE_CLOSED",
            description=f"Case '{clean_id}' closed and locked against edits.",
            timestamp=now,
        )
        conn.commit()

        row = conn.execute(
            """
            SELECT case_id, title, description, investigator, status, created_at, updated_at
            FROM cases WHERE case_id = ?
            """,
            (clean_id,),
        ).fetchone()

    if row is None:
        raise NotFound(f"Case '{clean_id}' does not exist")
    return _row_to_case(row)

