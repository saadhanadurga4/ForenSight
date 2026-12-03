from datetime import datetime, timezone
import json
import os
from pathlib import Path
import re
import secrets
import uuid

from backend.core.audit import append_audit_entry_conn
from backend.core.crypto import sha256_bytes
from backend.core.db import get_connection, validate_case_id
from backend.core.errors import ConflictError, InvalidInput, NotFound
from backend.core.safety import SandboxGuard
from backend.fixtures.sample_builders import (
    build_valid_jpeg,
    build_valid_pdf,
    build_valid_png,
)

FIXTURE_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{2,64}$")
ALLOWED_FILE_TYPES = ("JPEG", "PNG", "PDF")
MIN_IMAGE_SIZE_KB = 64
MAX_IMAGE_SIZE_KB = 32768

SYNTHETIC_IMAGE_DISCLAIMER = (
    "Synthetic raw byte-container evidence generated strictly inside sandbox_workspace "
    "for controlled testing. This is NOT a physical disk image."
)

_FORBIDDEN_GAP_SIGNATURES = (
    b"\xFF\xD8\xFF",
    b"\x89PNG\r\n\x1a\n",
    b"%PDF-",
)


def validate_fixture_id(fixture_id: object) -> str:
    if not isinstance(fixture_id, str):
        raise InvalidInput("fixture_id must be a string")
    cleaned = fixture_id.strip()
    if not FIXTURE_ID_PATTERN.match(cleaned):
        raise InvalidInput(
            "fixture_id must be 2–64 characters using only letters, digits, hyphens, or underscores"
        )
    return cleaned


def validate_file_types(file_types: object) -> list[str]:
    if not isinstance(file_types, list) or not file_types:
        raise InvalidInput("file_types must be a non-empty list of JPEG, PNG, or PDF")
    normalized: list[str] = []
    for item in file_types:
        if not isinstance(item, str):
            raise InvalidInput("file_types entries must be strings")
        upper = item.strip().upper()
        if upper not in ALLOWED_FILE_TYPES:
            raise InvalidInput(
                f"Unsupported fixture sample type '{item}'. Allowed: JPEG, PNG, PDF"
            )
        if upper not in normalized:
            normalized.append(upper)
    return normalized


def validate_image_size_kb(size_kb: object) -> int:
    if isinstance(size_kb, bool) or not isinstance(size_kb, int):
        raise InvalidInput("image_size_kb must be an integer")
    if size_kb < MIN_IMAGE_SIZE_KB or size_kb > MAX_IMAGE_SIZE_KB:
        raise InvalidInput(
            f"image_size_kb must be between {MIN_IMAGE_SIZE_KB} and {MAX_IMAGE_SIZE_KB} KB"
        )
    return size_kb


def _make_sanitized_noise(length: int) -> bytearray:
    """Creates PRNG filler bytes guaranteed not to contain accidental target magic signatures."""
    buf = bytearray(secrets.token_bytes(length))
    for sig in _FORBIDDEN_GAP_SIGNATURES:
        start = 0
        while True:
            idx = buf.find(sig, start)
            if idx == -1:
                break
            buf[idx] ^= 0x5A
            start = idx + 1
    return buf


def _atomic_write_new_file(target_path: Path, data: bytes) -> None:
    """Atomically writes data to a new file without overwriting any existing target."""
    if target_path.exists():
        raise ConflictError(f"Target file already exists: {target_path.name}")

    tmp_path = target_path.parent / f".tmp_{uuid.uuid4().hex}_{target_path.name}"
    try:
        with open(tmp_path, "xb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        if target_path.exists():
            raise ConflictError(f"Target file already exists: {target_path.name}")
        os.replace(tmp_path, target_path)
    except Exception:
        if tmp_path.exists():
            try:
                tmp_path.unlink()
            except OSError:
                pass
        raise


def _build_samples(fixture_id: str, file_types: list[str]) -> list[tuple[str, str, bytes]]:
    samples: list[tuple[str, str, bytes]] = []
    for idx, ftype in enumerate(file_types, start=1):
        if ftype == "JPEG":
            payload = build_valid_jpeg(seed=idx + 3, blocks_per_side=8)
            samples.append(("JPEG", f"{fixture_id}_sample_{idx}.jpg", payload))
        elif ftype == "PNG":
            payload = build_valid_png(seed=idx + 5, width=32, height=32)
            samples.append(("PNG", f"{fixture_id}_sample_{idx}.png", payload))
        elif ftype == "PDF":
            payload = build_valid_pdf(
                title_text="STRIVE Synthetic Forensic Evidence",
                fixture_id=fixture_id,
            )
            samples.append(("PDF", f"{fixture_id}_sample_{idx}.pdf", payload))
    return samples


def generate_synthetic_fixture(
    sandbox: SandboxGuard,
    db_path: Path,
    case_id: object,
    fixture_id: object,
    image_size_kb: object = 512,
    file_types: object = None,
) -> dict:
    clean_case_id = validate_case_id(case_id)
    clean_fixture_id = validate_fixture_id(fixture_id)
    clean_size_kb = validate_image_size_kb(image_size_kb)
    clean_types = validate_file_types(
        file_types if file_types is not None else ["JPEG", "PNG", "PDF"]
    )

    with get_connection(db_path) as conn:
        case_row = conn.execute(
            "SELECT case_id, status FROM cases WHERE case_id = ?",
            (clean_case_id,),
        ).fetchone()
        if case_row is None:
            raise NotFound(f"Case '{clean_case_id}' does not exist")
        if case_row["status"] == "Closed":
            raise InvalidInput(
                f"Case '{clean_case_id}' is Closed; cannot generate new evidence"
            )

        dup_row = conn.execute(
            "SELECT fixture_id FROM fixtures WHERE fixture_id = ?",
            (clean_fixture_id,),
        ).fetchone()
        if dup_row is not None:
            raise ConflictError(f"Fixture ID '{clean_fixture_id}' already exists")

    evidence_dir = sandbox.evidence_images_dir
    img_name = f"{clean_fixture_id}.img"
    manifest_name = f"{clean_fixture_id}.manifest.json"
    img_path = evidence_dir / img_name
    manifest_path = evidence_dir / manifest_name

    # Double-check canonical paths remain strictly inside evidence_images_dir
    if img_path.parent.resolve() != evidence_dir or manifest_path.parent.resolve() != evidence_dir:
        raise InvalidInput("Resolved fixture path escapes evidence_images directory")

    if img_path.exists() or manifest_path.exists():
        raise ConflictError(
            f"Fixture files for '{clean_fixture_id}' already exist inside evidence_images"
        )

    samples = _build_samples(clean_fixture_id, clean_types)
    total_payload_bytes = sum(len(s[2]) for s in samples)
    target_bytes = clean_size_kb * 1024
    # Ensure room for header + sector-aligned gaps around payloads
    min_required = 4096 + total_payload_bytes + (len(samples) * 4096)
    image_size_bytes = max(target_bytes, ((min_required + 511) // 512) * 512)

    image_buf = _make_sanitized_noise(image_size_bytes)

    # Write synthetic non-physical header at offset 0
    header_banner = (
        f"STRIVE-SYNTHETIC-EVIDENCE-V1|FIXTURE={clean_fixture_id}|NOT_A_PHYSICAL_DISK\n"
    ).encode("ascii")
    image_buf[0 : len(header_banner)] = header_banner

    # Insert deliberate zero-filled sector block near start (realistic empty slack)
    zero_block_start = 512
    zero_block_len = min(1536, image_size_bytes - zero_block_start)
    image_buf[zero_block_start : zero_block_start + zero_block_len] = b"\x00" * zero_block_len

    # Distribute samples across distinct 512-byte-aligned offsets with varied gaps
    usable_start = 4096
    usable_span = image_size_bytes - usable_start - total_payload_bytes - 1024
    slot_gap = max(2048, usable_span // (len(samples) + 1))

    cursor = usable_start
    embedded_entries: list[dict] = []
    for idx, (ftype, orig_name, payload) in enumerate(samples):
        # Add realistic varied sector padding + zero padding directly before sample
        extra_sectors = ((idx + 1) * 512) % 2048
        aligned_offset = ((cursor + extra_sectors + 511) // 512) * 512
        if aligned_offset + len(payload) > image_size_bytes:
            aligned_offset = image_size_bytes - len(payload) - 512
            aligned_offset = (aligned_offset // 512) * 512

        # Zero-pad 64 bytes immediately preceding the sample to vary gap structure
        if aligned_offset >= 64:
            image_buf[aligned_offset - 64 : aligned_offset] = b"\x00" * 64

        end_offset = aligned_offset + len(payload)
        image_buf[aligned_offset:end_offset] = payload

        embedded_entries.append(
            {
                "file_type": ftype,
                "original_filename": orig_name,
                "start_offset": aligned_offset,
                "end_offset": end_offset,
                "file_size": len(payload),
                "sha256": sha256_bytes(payload),
            }
        )
        cursor = end_offset + slot_gap

    raw_bytes = bytes(image_buf)
    image_sha256 = sha256_bytes(raw_bytes)
    created_at = datetime.now(timezone.utc).isoformat()

    manifest = {
        "fixture_id": clean_fixture_id,
        "case_id": clean_case_id,
        "image_name": img_name,
        "manifest_name": manifest_name,
        "image_relative_path": f"evidence_images/{img_name}",
        "manifest_relative_path": f"evidence_images/{manifest_name}",
        "image_size_bytes": len(raw_bytes),
        "image_sha256": image_sha256,
        "created_at": created_at,
        "is_synthetic": True,
        "disclaimer": SYNTHETIC_IMAGE_DISCLAIMER,
        "embedded_files": embedded_entries,
    }

    manifest_bytes = json.dumps(manifest, indent=2).encode("utf-8")

    # Atomically write .img and .manifest.json; clean up .img if manifest or DB fails
    _atomic_write_new_file(img_path, raw_bytes)
    try:
        _atomic_write_new_file(manifest_path, manifest_bytes)
        with get_connection(db_path) as conn:
            conn.execute(
                """
                INSERT INTO fixtures (
                    fixture_id, case_id, image_name, manifest_name,
                    image_size_bytes, image_sha256, embedded_count, created_at
                )
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    clean_fixture_id,
                    clean_case_id,
                    img_name,
                    manifest_name,
                    len(raw_bytes),
                    image_sha256,
                    len(embedded_entries),
                    created_at,
                ),
            )
            audit_entry = append_audit_entry_conn(
                conn,
                case_id=clean_case_id,
                operation_type="EVIDENCE_GENERATED",
                description=(
                    f"Generated synthetic evidence '{img_name}' ({len(raw_bytes)} bytes, "
                    f"SHA-256 {image_sha256[:16]}...) containing {len(embedded_entries)} sample(s): "
                    f"{', '.join(clean_types)}."
                ),
                timestamp=created_at,
            )
            conn.commit()
    except Exception:
        for artifact in (manifest_path, img_path):
            if artifact.exists():
                try:
                    artifact.unlink()
                except OSError:
                    pass
        raise

    return {
        "manifest": manifest,
        "audit_log_id": audit_entry["log_id"],
    }


def list_fixtures(db_path: Path, case_id: str | None = None) -> list[dict]:
    with get_connection(db_path) as conn:
        if case_id:
            clean_case_id = validate_case_id(case_id)
            rows = conn.execute(
                """
                SELECT fixture_id, case_id, image_name, manifest_name,
                       image_size_bytes, image_sha256, embedded_count, created_at
                FROM fixtures
                WHERE case_id = ?
                ORDER BY created_at DESC, id DESC
                """,
                (clean_case_id,),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT fixture_id, case_id, image_name, manifest_name,
                       image_size_bytes, image_sha256, embedded_count, created_at
                FROM fixtures
                ORDER BY created_at DESC, id DESC
                """
            ).fetchall()

    return [
        {
            "fixture_id": r["fixture_id"],
            "case_id": r["case_id"],
            "image_name": r["image_name"],
            "manifest_name": r["manifest_name"],
            "image_relative_path": f"evidence_images/{r['image_name']}",
            "image_size_bytes": r["image_size_bytes"],
            "image_sha256": r["image_sha256"],
            "embedded_count": r["embedded_count"],
            "created_at": r["created_at"],
        }
        for r in rows
    ]


def get_fixture_manifest(sandbox: SandboxGuard, db_path: Path, fixture_id: str) -> dict:
    clean_id = validate_fixture_id(fixture_id)
    with get_connection(db_path) as conn:
        row = conn.execute(
            "SELECT manifest_name FROM fixtures WHERE fixture_id = ?",
            (clean_id,),
        ).fetchone()
    if row is None:
        raise NotFound(f"Fixture '{clean_id}' does not exist")

    manifest_rel = f"evidence_images/{row['manifest_name']}"
    canon_manifest = sandbox.resolve_evidence_file_readonly(manifest_rel)
    with open(canon_manifest, "r", encoding="utf-8") as fh:
        return json.load(fh)

