from datetime import datetime, timezone
import os
from pathlib import Path
import re
import secrets
import uuid

from backend.core.audit import append_audit_entry_conn
from backend.core.crypto import sha256_bytes, sha256_file_readonly
from backend.core.db import get_connection, validate_case_id
from backend.core.errors import ConflictError, InvalidInput, NotFound, SafetyViolation
from backend.core.safety import SSD_DISCLOSURE_TEXT, SandboxGuard
from backend.erasure.standards import resolve_standards_profile
from backend.fixtures.sample_builders import (
    build_fragmentable_pdf,
    build_valid_docx,
    build_valid_jpeg,
    build_valid_pdf,
    build_valid_png,
)

TARGET_FILENAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{3,80}$")
ALLOWED_CONTENT_TYPES = ("TEXT", "PNG", "PDF", "BINARY", "JPEG", "DOCX")

ERASURE_METHODS: dict[str, dict] = {
    "ZERO_FILL": {
        "label": "Zero Fill (1-Pass 0x00 / NIST Clear)",
        "passes": 1,
        "pass_descriptions": ["Pass 1: Overwrite all bytes with 0x00, flush & fsync"],
    },
    "NIST_CLEAR": {
        "label": "NIST SP 800-88 Clear (1-Pass 0x00 + Verify)",
        "passes": 1,
        "pass_descriptions": ["Pass 1: Clear addressable bytes with 0x00, flush, fsync & 100% read-back verify"],
    },
    "CSPRNG_FILL": {
        "label": "CSPRNG Fill (1-Pass Secure Random)",
        "passes": 1,
        "pass_descriptions": [
            "Pass 1: Overwrite all bytes with cryptographically secure random bytes (secrets.token_bytes), flush & fsync"
        ],
    },
    "THREE_PASS": {
        "label": "3-Pass Controlled Overwrite (0x00 -> 0xFF -> CSPRNG)",
        "passes": 3,
        "pass_descriptions": [
            "Pass 1: Overwrite all bytes with 0x00, flush & fsync",
            "Pass 2: Overwrite all bytes with 0xFF, flush & fsync",
            "Pass 3: Overwrite all bytes with CSPRNG bytes, flush & fsync",
        ],
    },
    "DOD_3PASS": {
        "label": "DoD 5220.22-M (3-Pass: 0x00 -> 0xFF -> CSPRNG)",
        "passes": 3,
        "pass_descriptions": [
            "Pass 1: Overwrite all bytes with fixed character 0x00, flush & fsync",
            "Pass 2: Overwrite all bytes with complement 0xFF, flush & fsync",
            "Pass 3: Overwrite all bytes with CSPRNG random bytes, flush, fsync & verify",
        ],
    },
    "GUTMANN_7PASS": {
        "label": "Extended 7-Pass Deterministic + CSPRNG",
        "passes": 7,
        "pass_descriptions": [
            "Pass 1: 0x55 pattern",
            "Pass 2: 0xAA pattern",
            "Pass 3: 0x92 pattern",
            "Pass 4: 0x49 pattern",
            "Pass 5: 0x24 pattern",
            "Pass 6: 0x00 clear",
            "Pass 7: CSPRNG random + read-back verification",
        ],
    },
}

NON_CERTIFICATION_DISCLOSURE = (
    f"{SSD_DISCLOSURE_TEXT} Logical read-back verification confirms host-visible file bytes only "
    "and does NOT constitute NIST SP 800-88 compliance or certified physical media sanitization."
)


def _validate_target_filename(filename: object) -> str:
    if not isinstance(filename, str):
        raise InvalidInput("filename must be a string")
    cleaned = filename.strip()
    if (
        not TARGET_FILENAME_PATTERN.match(cleaned)
        or ".." in cleaned
        or cleaned.startswith(".")
    ):
        raise InvalidInput(
            "filename must be 3–80 safe characters (letters, digits, '.', '_', '-') with no traversal"
        )
    return cleaned


def _validate_method(method: object) -> str:
    if not isinstance(method, str):
        raise InvalidInput("method must be a string")
    upper = method.strip().upper()
    if upper not in ERASURE_METHODS:
        raise InvalidInput(
            f"Unsupported erasure method '{method}'. Allowed: {', '.join(ERASURE_METHODS.keys())}"
        )
    return upper


def generate_registered_wipe_target(
    sandbox: SandboxGuard,
    db_path: Path,
    case_id: object,
    filename: object,
    size_kb: object = 64,
    content_type: object = "TEXT",
) -> dict:
    """Creates a synthetic test file strictly inside wipe_targets/ and registers it for safe erasure."""
    clean_case_id = validate_case_id(case_id)
    clean_name = _validate_target_filename(filename)

    if isinstance(size_kb, bool) or not isinstance(size_kb, int):
        raise InvalidInput("size_kb must be an integer")
    if size_kb < 0 or size_kb > 8192:
        raise InvalidInput("size_kb must be between 0 and 8192 KB")

    if not isinstance(content_type, str) or content_type.strip().upper() not in ALLOWED_CONTENT_TYPES:
        raise InvalidInput(
            f"content_type must be one of {', '.join(ALLOWED_CONTENT_TYPES)}"
        )
    clean_ctype = content_type.strip().upper()

    with get_connection(db_path) as conn:
        case_row = conn.execute(
            "SELECT case_id, status FROM cases WHERE case_id = ?",
            (clean_case_id,),
        ).fetchone()
        if case_row is None:
            raise NotFound(f"Case '{clean_case_id}' does not exist")
        if case_row["status"] == "Closed":
            raise InvalidInput(f"Case '{clean_case_id}' is Closed")

        dup = conn.execute(
            "SELECT target_id FROM registered_wipe_targets WHERE filename = ?",
            (clean_name,),
        ).fetchone()
        if dup is not None:
            raise ConflictError(f"Registered wipe target '{clean_name}' already exists")

    target_path = sandbox.wipe_targets_dir / clean_name
    if target_path.exists():
        raise ConflictError(f"File '{clean_name}' already exists in wipe_targets")

    target_id = f"TGT-{uuid.uuid4().hex[:10].upper()}"
    target_bytes = size_kb * 1024

    if target_bytes == 0:
        payload = b""
    elif clean_ctype == "PNG":
        import struct as _st
        import zlib as _zl

        base = build_valid_png(seed=7, width=32, height=32)
        # Inject synthetic tEXt metadata chunk right before IEND so metadata scrubbing can clean it
        txt_data = b"Author\x00Examiner Alex Rivera - STRIVE Lab Confidential"
        txt_chunk = _st.pack(">I", len(txt_data)) + b"tEXt" + txt_data + _st.pack(">I", _zl.crc32(b"tEXt" + txt_data) & 0xFFFFFFFF)
        iend_pos = base.rfind(b"\x00\x00\x00\x00IEND")
        enriched = (base[:iend_pos] + txt_chunk + base[iend_pos:]) if iend_pos != -1 else base
        payload = enriched if len(enriched) >= target_bytes else enriched + (b"\x00" * (target_bytes - len(enriched)))
    elif clean_ctype == "JPEG":
        import struct as _st

        base = build_valid_jpeg(seed=9, blocks_per_side=12)
        exif_payload = b"Exif\x00\x00MM\x00*\x00\x00\x00\x08\x00\x00\x00\x00STRIVE-CAMERA-GPS-EXIF-SAMPLE"
        app1 = b"\xFF\xE1" + _st.pack(">H", len(exif_payload) + 2) + exif_payload
        enriched = base[:2] + app1 + base[2:]
        payload = enriched if len(enriched) >= target_bytes else enriched + (b"\x00" * (target_bytes - len(enriched)))
    elif clean_ctype == "DOCX":
        base = build_valid_docx("STRIVE Synthetic Wipe Document", target_id)
        payload = base if len(base) >= target_bytes else base + (b"\x00" * (target_bytes - len(base)))
    elif clean_ctype == "PDF":
        base = build_fragmentable_pdf("STRIVE Synthetic Wipe Target", target_id, line_count=8)
        payload = base if len(base) >= target_bytes else base + (b"\n%PADDING\n" * ((target_bytes - len(base)) // 10 + 1))[: target_bytes - len(base)]
    elif clean_ctype == "BINARY":
        payload = secrets.token_bytes(target_bytes)
    else:
        line = f"STRIVE-SYNTHETIC-WIPE-TARGET {target_id} CONFIDENTIAL TEST PAYLOAD\n".encode("ascii")
        repeats = (target_bytes // len(line)) + 1
        payload = (line * repeats)[:target_bytes]

    tmp_path = sandbox.wipe_targets_dir / f".tmp_{uuid.uuid4().hex}_{clean_name}"
    try:
        with open(tmp_path, "xb") as fh:
            fh.write(payload)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp_path, target_path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise

    rel_path = f"wipe_targets/{clean_name}"
    digest = sha256_bytes(payload)
    now = datetime.now(timezone.utc).isoformat()

    try:
        with get_connection(db_path) as conn:
            conn.execute(
                """
                INSERT INTO registered_wipe_targets (
                    target_id, case_id, filename, relative_path,
                    size_bytes, initial_sha256, status, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, 'READY', ?)
                """,
                (target_id, clean_case_id, clean_name, rel_path, len(payload), digest, now),
            )
            append_audit_entry_conn(
                conn,
                case_id=clean_case_id,
                operation_type="WIPE_TARGET_REGISTERED",
                description=(
                    f"Registered synthetic wipe target '{rel_path}' "
                    f"({len(payload)} bytes, SHA-256 {digest[:16]}...)."
                ),
                timestamp=now,
            )
            conn.commit()
    except Exception:
        if target_path.exists():
            try:
                target_path.unlink()
            except OSError:
                pass
        raise

    return {
        "target_id": target_id,
        "case_id": clean_case_id,
        "filename": clean_name,
        "relative_path": rel_path,
        "size_bytes": len(payload),
        "initial_sha256": digest,
        "status": "READY",
        "created_at": now,
    }


def list_registered_targets(db_path: Path, case_id: str | None = None) -> list[dict]:
    with get_connection(db_path) as conn:
        if case_id:
            clean_case_id = validate_case_id(case_id)
            rows = conn.execute(
                """
                SELECT target_id, case_id, filename, relative_path,
                       size_bytes, initial_sha256, status, created_at
                FROM registered_wipe_targets
                WHERE case_id = ?
                ORDER BY created_at DESC, id DESC
                """,
                (clean_case_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT target_id, case_id, filename, relative_path,
                       size_bytes, initial_sha256, status, created_at
                FROM registered_wipe_targets
                ORDER BY created_at DESC, id DESC
                """
            ).fetchall()

    return [
        {
            "target_id": r["target_id"],
            "case_id": r["case_id"],
            "filename": r["filename"],
            "relative_path": r["relative_path"],
            "size_bytes": r["size_bytes"],
            "initial_sha256": r["initial_sha256"],
            "status": r["status"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def create_erasure_plan(
    sandbox: SandboxGuard,
    db_path: Path,
    case_id: object,
    target_path_or_id: object,
    method: object,
    standards_profile: object = None,
) -> dict:
    """Creates a non-destructive dry-run erasure plan for an approved registered wipe target."""
    clean_case_id = validate_case_id(case_id)
    clean_method = _validate_method(method)
    profile = resolve_standards_profile(
        clean_method, standards_profile if isinstance(standards_profile, str) else None
    )

    if not isinstance(target_path_or_id, str) or not target_path_or_id.strip():
        raise InvalidInput("target is required")
    target_ref = target_path_or_id.strip()

    with get_connection(db_path) as conn:
        case_row = conn.execute(
            "SELECT case_id, status FROM cases WHERE case_id = ?",
            (clean_case_id,),
        ).fetchone()
        if case_row is None:
            raise NotFound(f"Case '{clean_case_id}' does not exist")
        if case_row["status"] == "Closed":
            raise InvalidInput(f"Case '{clean_case_id}' is Closed")

        # Lookup strictly in registered_wipe_targets; reject unregistered paths!
        reg_row = conn.execute(
            """
            SELECT target_id, case_id, filename, relative_path, status
            FROM registered_wipe_targets
            WHERE target_id = ? OR relative_path = ? OR filename = ?
            """,
            (target_ref, target_ref.replace("\\", "/"), target_ref),
        ).fetchone()

    if reg_row is None:
        # Validate path safety first so dangerous paths still yield SafetyViolation
        sandbox.resolve_wipe_target_file(target_ref)
        raise SafetyViolation(
            "Target file is not in the approved generated-file registry. "
            "Only synthetic test files created by this application inside wipe_targets/ may be erased."
        )

    # Enforce SandboxGuard containment and reject symlinks/junctions/dirs
    canon_path = sandbox.resolve_wipe_target_file(reg_row["relative_path"])

    # Read-only inspection for dry-run (never modifies target)
    file_size, original_sha256 = sha256_file_readonly(canon_path)
    plan_id = f"PLAN-{uuid.uuid4().hex[:10].upper()}"
    now = datetime.now(timezone.utc).isoformat()
    method_meta = ERASURE_METHODS[clean_method]

    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO erasure_plans (
                plan_id, case_id, target_id, relative_path,
                method, file_size, original_sha256, status, standards_profile, created_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, 'PENDING', ?, ?)
            """,
            (
                plan_id,
                clean_case_id,
                reg_row["target_id"],
                reg_row["relative_path"],
                clean_method,
                file_size,
                original_sha256,
                profile,
                now,
            ),
        )
        conn.execute(
            "UPDATE registered_wipe_targets SET status = 'PLANNED' WHERE target_id = ? AND status = 'READY'",
            (reg_row["target_id"],),
        )
        audit_entry = append_audit_entry_conn(
            conn,
            case_id=clean_case_id,
            operation_type="ERASURE_PLANNED",
            description=(
                f"Dry-run plan {plan_id} for '{reg_row['relative_path']}' "
                f"({file_size} bytes, SHA-256 {original_sha256[:16]}...) using {clean_method}."
            ),
            timestamp=now,
        )
        conn.commit()

    return {
        "plan_id": plan_id,
        "case_id": clean_case_id,
        "target_id": reg_row["target_id"],
        "filename": reg_row["filename"],
        "relative_path": reg_row["relative_path"],
        "method": clean_method,
        "standards_profile": profile,
        "method_label": method_meta["label"],
        "passes": method_meta["passes"],
        "pass_descriptions": method_meta["pass_descriptions"],
        "file_size": file_size,
        "original_sha256": original_sha256,
        "status": "PENDING",
        "created_at": now,
        "audit_log_id": audit_entry["log_id"],
        "disclosure": NON_CERTIFICATION_DISCLOSURE,
    }

