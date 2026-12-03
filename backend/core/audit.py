from datetime import datetime, timezone
import json
from pathlib import Path
import sqlite3
import uuid

from backend.core.crypto import sha256_bytes
from backend.core.errors import InvalidInput, NotFound

GENESIS_PREV_HASH = "0" * 64

AUDIT_DISCLOSURE_TEXT = (
    "Tamper-evident SHA-256 hash chaining detects unauthorized edits, deletions, reordering, "
    "or broken links within stored audit records. It does not make an unprotected database "
    "file physically impossible to alter if an attacker has direct write access to the host."
)


def compute_audit_hash(
    sequence_num: int,
    log_id: str,
    case_id: str,
    operation_type: str,
    description: str,
    timestamp: str,
    prev_hash: str,
) -> str:
    """Computes deterministic SHA-256 over canonical JSON representation of an audit entry."""
    payload = {
        "sequence_num": sequence_num,
        "log_id": log_id,
        "case_id": case_id,
        "operation_type": operation_type,
        "description": description,
        "timestamp": timestamp,
        "prev_hash": prev_hash,
    }
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return sha256_bytes(canonical.encode("utf-8"))


def _validate_operation_fields(operation_type: object, description: object) -> tuple[str, str]:
    if not isinstance(operation_type, str) or not operation_type.strip():
        raise InvalidInput("operation_type is required")
    clean_op = operation_type.strip().upper()
    if len(clean_op) < 2 or len(clean_op) > 64:
        raise InvalidInput("operation_type must be between 2 and 64 characters")

    if not isinstance(description, str) or not description.strip():
        raise InvalidInput("description is required")
    clean_desc = description.strip()
    if len(clean_desc) > 2000:
        raise InvalidInput("description cannot exceed 2000 characters")

    return clean_op, clean_desc


def _row_to_audit(row: sqlite3.Row) -> dict:
    return {
        "id": row["id"],
        "sequence_num": row["sequence_num"],
        "log_id": row["log_id"],
        "case_id": row["case_id"],
        "operation_type": row["operation_type"],
        "description": row["description"],
        "timestamp": row["timestamp"],
        "prev_hash": row["prev_hash"],
        "entry_hash": row["entry_hash"],
    }


def append_audit_entry_conn(
    conn: sqlite3.Connection,
    case_id: str,
    operation_type: str,
    description: str,
    timestamp: str | None = None,
) -> dict:
    """Appends a hash-chained audit entry using an active SQLite connection/transaction."""
    clean_op, clean_desc = _validate_operation_fields(operation_type, description)

    case_row = conn.execute(
        "SELECT case_id FROM cases WHERE case_id = ?",
        (case_id,),
    ).fetchone()
    if case_row is None:
        raise NotFound(f"Cannot record audit entry: case '{case_id}' does not exist")

    last_row = conn.execute(
        """
        SELECT sequence_num, entry_hash, timestamp
        FROM audit_logs
        ORDER BY id DESC
        LIMIT 1
        """
    ).fetchone()

    if last_row is None:
        sequence_num = 1
        prev_hash = GENESIS_PREV_HASH
    else:
        sequence_num = int(last_row["sequence_num"]) + 1
        prev_hash = last_row["entry_hash"]

    ts = timestamp if timestamp is not None else datetime.now(timezone.utc).isoformat()
    if last_row is not None and ts < last_row["timestamp"]:
        # Guard against clock skew breaking monotonic timestamp ordering
        ts = last_row["timestamp"]

    log_id = f"LOG-{uuid.uuid4().hex[:12].upper()}"
    entry_hash = compute_audit_hash(
        sequence_num=sequence_num,
        log_id=log_id,
        case_id=case_id,
        operation_type=clean_op,
        description=clean_desc,
        timestamp=ts,
        prev_hash=prev_hash,
    )

    conn.execute(
        """
        INSERT INTO audit_logs (
            sequence_num, log_id, case_id, operation_type, description,
            timestamp, prev_hash, entry_hash
        )
        VALUES (?, ?, ?, ?, ?, ?, ?, ?)
        """,
        (sequence_num, log_id, case_id, clean_op, clean_desc, ts, prev_hash, entry_hash),
    )

    inserted = conn.execute(
        """
        SELECT id, sequence_num, log_id, case_id, operation_type, description,
               timestamp, prev_hash, entry_hash
        FROM audit_logs
        WHERE log_id = ?
        """,
        (log_id,),
    ).fetchone()
    if inserted is None:
        raise RuntimeError("Failed to retrieve newly inserted audit log entry")
    return _row_to_audit(inserted)


def append_audit_entry(
    db_path: Path,
    case_id: str,
    operation_type: str,
    description: str,
) -> dict:
    """Appends a hash-chained audit entry in an atomic transaction."""
    from backend.core.db import get_connection, validate_case_id

    clean_case_id = validate_case_id(case_id)
    with get_connection(db_path) as conn:
        entry = append_audit_entry_conn(conn, clean_case_id, operation_type, description)
        conn.commit()
    return entry


def list_audit_logs_for_case(db_path: Path, case_id: str) -> list[dict]:
    from backend.core.db import get_connection, validate_case_id

    clean_case_id = validate_case_id(case_id)
    with get_connection(db_path) as conn:
        exists = conn.execute(
            "SELECT 1 FROM cases WHERE case_id = ?",
            (clean_case_id,),
        ).fetchone()
        if exists is None:
            raise NotFound(f"Case '{clean_case_id}' does not exist")

        rows = conn.execute(
            """
            SELECT id, sequence_num, log_id, case_id, operation_type, description,
                   timestamp, prev_hash, entry_hash
            FROM audit_logs
            WHERE case_id = ?
            ORDER BY id ASC
            """,
            (clean_case_id,),
        ).fetchall()

    return [_row_to_audit(r) for r in rows]


def verify_audit_chain(db_path: Path, case_id: str | None = None) -> dict:
    """Verifies the entire audit_logs hash chain for tampering, deletions, and reordering."""
    from backend.core.db import get_connection, validate_case_id

    clean_case_id: str | None = None
    if case_id is not None:
        clean_case_id = validate_case_id(case_id)

    with get_connection(db_path) as conn:
        if clean_case_id is not None:
            exists = conn.execute(
                "SELECT 1 FROM cases WHERE case_id = ?",
                (clean_case_id,),
            ).fetchone()
            if exists is None:
                raise NotFound(f"Case '{clean_case_id}' does not exist")

        rows = conn.execute(
            """
            SELECT id, sequence_num, log_id, case_id, operation_type, description,
                   timestamp, prev_hash, entry_hash
            FROM audit_logs
            ORDER BY id ASC
            """
        ).fetchall()

        seq_row = conn.execute(
            "SELECT seq FROM sqlite_sequence WHERE name = 'audit_logs'"
        ).fetchone()
        max_issued_id = int(seq_row["seq"]) if seq_row is not None else 0

    issues: list[dict] = []
    total_entries = len(rows)
    case_entry_count = (
        sum(1 for r in rows if r["case_id"] == clean_case_id)
        if clean_case_id is not None
        else total_entries
    )

    if total_entries == 0:
        if max_issued_id > 0:
            issues.append(
                {
                    "issue_type": "DELETED_ENTRY",
                    "sequence_num": 1,
                    "log_id": None,
                    "case_id": clean_case_id,
                    "detail": (
                        f"Audit table is empty, but sqlite_sequence indicates {max_issued_id} "
                        "entries were previously recorded (all entries deleted)."
                    ),
                }
            )
    else:
        expected_prev_hash = GENESIS_PREV_HASH
        prev_timestamp: str | None = None
        last_id = 0

        for idx, row in enumerate(rows, start=1):
            row_id = int(row["id"])
            seq_num = int(row["sequence_num"])
            log_id = row["log_id"]
            row_case_id = row["case_id"]
            op_type = row["operation_type"]
            desc = row["description"]
            ts = row["timestamp"]
            prev_hash = row["prev_hash"]
            stored_hash = row["entry_hash"]

            # Detect deleted entries via id gaps or sequence_num gaps
            if row_id != last_id + 1:
                issues.append(
                    {
                        "issue_type": "DELETED_ENTRY",
                        "sequence_num": seq_num,
                        "log_id": log_id,
                        "case_id": row_case_id,
                        "detail": (
                            f"Row ID gap before row id={row_id} (expected id={last_id + 1}); "
                            "one or more preceding entries may have been deleted."
                        ),
                    }
                )
            last_id = row_id

            if seq_num != idx:
                issue_type = "REORDERED_ENTRY" if seq_num < idx else "DELETED_ENTRY"
                issues.append(
                    {
                        "issue_type": issue_type,
                        "sequence_num": seq_num,
                        "log_id": log_id,
                        "case_id": row_case_id,
                        "detail": (
                            f"Expected sequence_num={idx} at position {idx}, found sequence_num={seq_num}."
                        ),
                    }
                )

            # Detect reordered timestamps
            if prev_timestamp is not None and ts < prev_timestamp:
                issues.append(
                    {
                        "issue_type": "REORDERED_ENTRY",
                        "sequence_num": seq_num,
                        "log_id": log_id,
                        "case_id": row_case_id,
                        "detail": (
                            f"Timestamp regression at sequence_num={seq_num}: "
                            f"{ts} precedes previous entry timestamp {prev_timestamp}."
                        ),
                    }
                )
            prev_timestamp = ts

            # Detect broken prev_hash link
            if prev_hash != expected_prev_hash:
                issues.append(
                    {
                        "issue_type": "BROKEN_HASH_LINK",
                        "sequence_num": seq_num,
                        "log_id": log_id,
                        "case_id": row_case_id,
                        "detail": (
                            f"Broken chain link at sequence_num={seq_num} ({log_id}): "
                            f"prev_hash does not match expected predecessor hash."
                        ),
                    }
                )

            # Detect modified entry payload via SHA-256 recomputation
            recomputed = compute_audit_hash(
                sequence_num=seq_num,
                log_id=log_id,
                case_id=row_case_id,
                operation_type=op_type,
                description=desc,
                timestamp=ts,
                prev_hash=prev_hash,
            )
            if recomputed != stored_hash:
                issues.append(
                    {
                        "issue_type": "MODIFIED_ENTRY",
                        "sequence_num": seq_num,
                        "log_id": log_id,
                        "case_id": row_case_id,
                        "detail": (
                            f"Hash mismatch at sequence_num={seq_num} ({log_id}): "
                            "stored entry_hash does not match recomputed SHA-256."
                        ),
                    }
                )

            expected_prev_hash = stored_hash

        # Detect tail deletion (last row removed after insertion)
        if last_id < max_issued_id:
            issues.append(
                {
                    "issue_type": "DELETED_ENTRY",
                    "sequence_num": total_entries + 1,
                    "log_id": None,
                    "case_id": clean_case_id,
                    "detail": (
                        f"Tail deletion detected: highest present id is {last_id}, "
                        f"but sqlite_sequence recorded id={max_issued_id}."
                    ),
                }
            )

    return {
        "valid": len(issues) == 0,
        "total_entries": total_entries,
        "case_entry_count": case_entry_count,
        "checked_case_id": clean_case_id,
        "checked_at": datetime.now(timezone.utc).isoformat(),
        "issues": issues,
        "disclosure": AUDIT_DISCLOSURE_TEXT,
    }

