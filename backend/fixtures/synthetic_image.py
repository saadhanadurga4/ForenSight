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
from backend.filesystems.builder import build_synthetic_fat32_disk_image
from backend.fixtures.sample_builders import (
    build_fragmentable_jpeg,
    build_fragmentable_pdf,
    build_fragmentable_png,
    build_valid_bmp,
    build_valid_docx,
    build_valid_eml,
    build_valid_gif,
    build_valid_jpeg,
    build_valid_mp4,
    build_valid_pdf,
    build_valid_pe,
    build_valid_png,
    build_valid_sqlite,
    build_valid_zip,
)

FIXTURE_ID_PATTERN = re.compile(r"^[A-Za-z0-9_-]{2,64}$")
ALLOWED_FILE_TYPES = (
    "JPEG",
    "PNG",
    "PDF",
    "GIF",
    "BMP",
    "ZIP",
    "DOCX",
    "SQLITE",
    "MP4",
    "EML",
    "PE",
)
ALLOWED_LAYOUTS = (
    "contiguous",
    "fragmented",
    "fragmented_shuffled",
    "fat32",
    "fat32_quick_format",
)
MIN_IMAGE_SIZE_KB = 64
MAX_IMAGE_SIZE_KB = 32768

SYNTHETIC_IMAGE_DISCLAIMER = (
    "Synthetic raw/filesystem disk-image evidence generated strictly inside sandbox_workspace "
    "for controlled testing. This is NOT a physical disk image."
)

_FORBIDDEN_GAP_SIGNATURES = (
    b"\xFF\xD8\xFF",
    b"\x89PNG\r\n\x1a\n",
    b"%PDF-",
    b"GIF87a",
    b"GIF89a",
    b"PK\x03\x04",
    b"SQLite format 3\x00",
    b"ftyp",
    b"From: ",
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


def _build_samples(
    fixture_id: str, file_types: list[str], fragmentable: bool = False
) -> list[tuple[str, str, bytes]]:
    samples: list[tuple[str, str, bytes]] = []
    for idx, ftype in enumerate(file_types, start=1):
        if ftype == "JPEG":
            payload = (
                build_fragmentable_jpeg(seed=idx + 3)
                if fragmentable
                else build_valid_jpeg(seed=idx + 3, blocks_per_side=8)
            )
            samples.append(("JPEG", f"{fixture_id}_sample_{idx}.jpg", payload))
        elif ftype == "PNG":
            payload = (
                build_fragmentable_png(seed=idx + 5)
                if fragmentable
                else build_valid_png(seed=idx + 5, width=32, height=32)
            )
            samples.append(("PNG", f"{fixture_id}_sample_{idx}.png", payload))
        elif ftype == "PDF":
            payload = (
                build_fragmentable_pdf("STRIVE Fragmented Forensic Evidence", fixture_id)
                if fragmentable
                else build_valid_pdf(title_text="STRIVE Synthetic Forensic Evidence", fixture_id=fixture_id)
            )
            samples.append(("PDF", f"{fixture_id}_sample_{idx}.pdf", payload))
        elif ftype == "GIF":
            samples.append(("GIF", f"{fixture_id}_sample_{idx}.gif", build_valid_gif(seed=idx + 1)))
        elif ftype == "BMP":
            samples.append(("BMP", f"{fixture_id}_sample_{idx}.bmp", build_valid_bmp(seed=idx + 2)))
        elif ftype == "ZIP":
            samples.append(("ZIP", f"{fixture_id}_sample_{idx}.zip", build_valid_zip(fixture_id)))
        elif ftype == "DOCX":
            samples.append(
                ("DOCX", f"{fixture_id}_sample_{idx}.docx", build_valid_docx("STRIVE Synthetic Exhibit", fixture_id))
            )
        elif ftype == "SQLITE":
            samples.append(("SQLITE", f"{fixture_id}_sample_{idx}.db", build_valid_sqlite(fixture_id)))
        elif ftype == "MP4":
            samples.append(("MP4", f"{fixture_id}_sample_{idx}.mp4", build_valid_mp4(fixture_id)))
        elif ftype == "EML":
            samples.append(("EML", f"{fixture_id}_sample_{idx}.eml", build_valid_eml(fixture_id)))
        elif ftype == "PE":
            samples.append(("PE", f"{fixture_id}_sample_{idx}.exe.bin", build_valid_pe()))
    return samples


def _split_payload_for_fragmentation(ftype: str, payload: bytes) -> list[bytes]:
    """Splits a payload into 2-3 clean fragments at format-aligned or sector-aligned points."""
    if len(payload) < 1024:
        mid = len(payload) // 2
        return [payload[:mid], payload[mid:]]

    if ftype == "PNG":
        # Split cleanly at IDAT chunk boundaries so chunks remain structurally intact across clusters
        pos = 8
        chunk_spans: list[tuple[int, int, bytes]] = []
        while pos + 12 <= len(payload):
            ln = int.from_bytes(payload[pos : pos + 4], "big")
            ctype = payload[pos + 4 : pos + 8]
            end = pos + 12 + ln
            chunk_spans.append((pos, end, ctype))
            pos = end
        if len(chunk_spans) >= 4:
            split1 = chunk_spans[len(chunk_spans) // 2][0]
            if len(chunk_spans) >= 6:
                split1 = chunk_spans[2][0]
                split2 = chunk_spans[len(chunk_spans) - 2][0]
                return [payload[:split1], payload[split1:split2], payload[split2:]]
            return [payload[:split1], payload[split1:]]

    if ftype == "JPEG":
        # Split strictly on 512-byte sector boundaries (realistic cluster fragmentation)
        if len(payload) >= 2560:
            return [payload[:1024], payload[1024:2048], payload[2048:]]
        if len(payload) >= 1280:
            return [payload[:1024], payload[1024:]]
        mid = len(payload) // 2
        return [payload[:mid], payload[mid:]]

    if ftype == "PDF":
        # Split cleanly between objects and xref/trailer
        xref_idx = payload.find(b"xref\n")
        mid_obj = payload.find(b"4 0 obj")
        if mid_obj > 128 and xref_idx > mid_obj + 128:
            return [payload[:mid_obj], payload[mid_obj:xref_idx], payload[xref_idx:]]

    third = max(256, len(payload) // 3)
    if len(payload) >= 1536:
        return [payload[:third], payload[third : third * 2], payload[third * 2 :]]
    half = len(payload) // 2
    return [payload[:half], payload[half:]]


def generate_synthetic_fixture(
    sandbox: SandboxGuard,
    db_path: Path,
    case_id: object,
    fixture_id: object,
    image_size_kb: object = 512,
    file_types: object = None,
    layout: object = "contiguous",
) -> dict:
    clean_case_id = validate_case_id(case_id)
    clean_fixture_id = validate_fixture_id(fixture_id)
    clean_size_kb = validate_image_size_kb(image_size_kb)
    clean_types = validate_file_types(
        file_types if file_types is not None else ["JPEG", "PNG", "PDF"]
    )
    if not isinstance(layout, str) or layout.strip().lower() not in ALLOWED_LAYOUTS:
        raise InvalidInput(f"Unsupported fixture layout '{layout}'. Allowed: {', '.join(ALLOWED_LAYOUTS)}")
    clean_layout = layout.strip().lower()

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

    is_fragmented_layout = clean_layout in ("fragmented", "fragmented_shuffled")
    if clean_layout in ("fat32", "fat32_quick_format"):
        raw_bytes, fs_embedded = build_synthetic_fat32_disk_image(
            clean_fixture_id,
            size_kb=clean_size_kb,
            quick_formatted=(clean_layout == "fat32_quick_format"),
        )
        embedded_entries = []
        for entry in fs_embedded:
            slice_bytes = raw_bytes[entry["start_offset"] : entry["end_offset"]]
            embedded_entries.append(
                {
                    **entry,
                    "is_fragmented": False,
                    "fragments": [
                        {
                            "seq_index": 0,
                            "start_offset": entry["start_offset"],
                            "end_offset": entry["end_offset"],
                            "length": entry["file_size"],
                            "sha256": sha256_bytes(slice_bytes),
                        }
                    ],
                    "sha256": sha256_bytes(slice_bytes),
                }
            )
    else:
        samples = _build_samples(clean_fixture_id, clean_types, fragmentable=is_fragmented_layout)
        total_payload_bytes = sum(len(s[2]) for s in samples)
        target_bytes = clean_size_kb * 1024
        min_required = 4096 + total_payload_bytes + (len(samples) * (12288 if is_fragmented_layout else 4096))
        image_size_bytes = max(target_bytes, ((min_required + 511) // 512) * 512)

        image_buf = _make_sanitized_noise(image_size_bytes)

        header_banner = (
            f"STRIVE-SYNTHETIC-EVIDENCE-V1|FIXTURE={clean_fixture_id}|LAYOUT={clean_layout}|NOT_A_PHYSICAL_DISK\n"
        ).encode("ascii")
        image_buf[0 : len(header_banner)] = header_banner

        zero_block_start = 512
        zero_block_len = min(1536, image_size_bytes - zero_block_start)
        image_buf[zero_block_start : zero_block_start + zero_block_len] = b"\x00" * zero_block_len

        embedded_entries = []
        if not is_fragmented_layout:
            usable_start = 4096
            usable_span = image_size_bytes - usable_start - total_payload_bytes - 1024
            slot_gap = max(2048, usable_span // (len(samples) + 1))
            cursor = usable_start
            for idx, (ftype, orig_name, payload) in enumerate(samples):
                extra_sectors = ((idx + 1) * 512) % 2048
                aligned_offset = ((cursor + extra_sectors + 511) // 512) * 512
                if aligned_offset + len(payload) > image_size_bytes:
                    aligned_offset = image_size_bytes - len(payload) - 512
                    aligned_offset = (aligned_offset // 512) * 512

                if aligned_offset >= 64:
                    image_buf[aligned_offset - 64 : aligned_offset] = b"\x00" * 64

                end_offset = aligned_offset + len(payload)
                image_buf[aligned_offset:end_offset] = payload
                slack_end = min(image_size_bytes, end_offset + 64)
                image_buf[end_offset:slack_end] = b"\x00" * (slack_end - end_offset)
                p_hash = sha256_bytes(payload)
                embedded_entries.append(
                    {
                        "file_type": ftype,
                        "original_filename": orig_name,
                        "start_offset": aligned_offset,
                        "end_offset": end_offset,
                        "file_size": len(payload),
                        "is_fragmented": False,
                        "fragments": [
                            {
                                "seq_index": 0,
                                "start_offset": aligned_offset,
                                "end_offset": end_offset,
                                "length": len(payload),
                                "sha256": p_hash,
                            }
                        ],
                        "sha256": p_hash,
                    }
                )
                cursor = end_offset + slot_gap
        else:
            # Split every sample into 2-3 non-contiguous fragments separated by noise gaps;
            # in 'fragmented_shuffled' layout, interleave/reorder continuation fragments across disk!
            split_samples = [
                (ftype, orig_name, payload, _split_payload_for_fragmentation(ftype, payload))
                for ftype, orig_name, payload in samples
            ]
            placement_queue: list[tuple[int, int, bytes]] = []
            if clean_layout == "fragmented_shuffled":
                # Emit headers first, then reverse-order middle chunks, then tails to test out-of-order reconstruction
                for s_idx, (_, _, _, frags) in enumerate(split_samples):
                    placement_queue.append((s_idx, 0, frags[0]))
                for s_idx in reversed(range(len(split_samples))):
                    frags = split_samples[s_idx][3]
                    if len(frags) >= 3:
                        placement_queue.append((s_idx, 1, frags[1]))
                for s_idx, (_, _, _, frags) in enumerate(split_samples):
                    if len(frags) == 2:
                        placement_queue.append((s_idx, 1, frags[1]))
                    elif len(frags) >= 3:
                        placement_queue.append((s_idx, 2, frags[2]))
            else:
                # Interleave File A Frag0, File B Frag0, File A Frag1... (in-order non-contiguous)
                max_f = max(len(x[3]) for x in split_samples)
                for f_seq in range(max_f):
                    for s_idx, (_, _, _, frags) in enumerate(split_samples):
                        if f_seq < len(frags):
                            placement_queue.append((s_idx, f_seq, frags[f_seq]))

            total_frag_bytes = sum(len(x[2]) for x in placement_queue)
            usable_start = 4096
            avail_gap = max(2048, (image_size_bytes - usable_start - total_frag_bytes - 1024) // max(1, len(placement_queue) + 1))
            cursor = usable_start
            frag_records_by_sample: dict[int, list[dict]] = {i: [] for i in range(len(split_samples))}

            for s_idx, f_seq, frag_bytes in placement_queue:
                aligned = ((cursor + 511) // 512) * 512
                if aligned + len(frag_bytes) > image_size_bytes:
                    raise InvalidInput("Fragmented image size too small for requested payloads; increase image_size_kb")
                end_off = aligned + len(frag_bytes)
                image_buf[aligned:end_off] = frag_bytes
                frag_records_by_sample[s_idx].append(
                    {
                        "seq_index": f_seq,
                        "start_offset": aligned,
                        "end_offset": end_off,
                        "length": len(frag_bytes),
                        "sha256": sha256_bytes(frag_bytes),
                    }
                )
                cursor = end_off + max(1536, (avail_gap // 512) * 512)

            for s_idx, (ftype, orig_name, payload, _) in enumerate(split_samples):
                f_recs = sorted(frag_records_by_sample[s_idx], key=lambda r: r["seq_index"])
                embedded_entries.append(
                    {
                        "file_type": ftype,
                        "original_filename": orig_name,
                        "start_offset": f_recs[0]["start_offset"],
                        "end_offset": f_recs[-1]["end_offset"],
                        "file_size": len(payload),
                        "is_fragmented": len(f_recs) > 1,
                        "fragments": f_recs,
                        "sha256": sha256_bytes(payload),
                    }
                )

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
        "layout": clean_layout,
        "is_fragmented": is_fragmented_layout,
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

