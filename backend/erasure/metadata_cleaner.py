from datetime import datetime, timezone
import io
import os
from pathlib import Path
import struct
import xml.etree.ElementTree as ET
import zipfile
import zlib

from PIL import Image
from pypdf import PdfReader, PdfWriter

from backend.core.audit import append_audit_entry_conn
from backend.core.crypto import sha256_bytes, sha256_file_readonly
from backend.core.db import get_connection, validate_case_id
from backend.core.errors import InvalidInput, NotFound
from backend.core.safety import SandboxGuard


def _resolve_target_path(sandbox: SandboxGuard, db_path: Path, case_id: str, target_id_or_path: object) -> tuple[str, str, Path]:
    if not isinstance(target_id_or_path, str) or not target_id_or_path.strip():
        raise InvalidInput("target is required (target_id or wipe_targets/... relative path)")
    cleaned = target_id_or_path.strip()
    clean_case = validate_case_id(case_id)

    with get_connection(db_path) as conn:
        row = conn.execute(
            """
            SELECT target_id, case_id, relative_path, status
            FROM registered_wipe_targets
            WHERE target_id = ? OR relative_path = ?
            """,
            (cleaned, cleaned.replace("\\", "/")),
        ).fetchone()

    if row is not None:
        if row["case_id"] != clean_case:
            raise InvalidInput(f"Target '{row['target_id']}' belongs to case '{row['case_id']}', not '{clean_case}'")
        canon = sandbox.resolve_wipe_target_file(row["relative_path"])
        return row["target_id"], row["relative_path"], canon

    rel = cleaned.replace("\\", "/")
    if not rel.startswith("wipe_targets/"):
        rel = f"wipe_targets/{rel.lstrip('/')}"
    canon = sandbox.resolve_wipe_target_file(rel)
    rel_clean = str(canon.relative_to(sandbox.sandbox_root)).replace("\\", "/")
    return f"DIRECT-{sha256_bytes(rel_clean.encode())[:8].upper()}", rel_clean, canon


def inspect_file_metadata(sandbox: SandboxGuard, db_path: Path, case_id: str, target: object) -> dict:
    """Reads embedded metadata (JPEG APP/COM, PNG tEXt/eXIf, PDF /Info, DOCX docProps) safely without mutating."""
    target_id, rel_path, canon = _resolve_target_path(sandbox, db_path, case_id, target)
    raw = canon.read_bytes()
    meta_found: dict[str, object] = {}
    ftype = "UNKNOWN"

    if raw.startswith(b"\xFF\xD8\xFF"):
        ftype = "JPEG"
        markers = []
        pos = 2
        while pos + 4 <= len(raw):
            if raw[pos] != 0xFF:
                break
            m = raw[pos + 1]
            if m == 0xDA or m == 0xD9:
                break
            if (0xE1 <= m <= 0xEF) or m == 0xFE:
                slen = struct.unpack(">H", raw[pos + 2 : pos + 4])[0]
                markers.append(f"0xFF{m:02X} ({slen}B)")
                pos += 2 + slen
            else:
                slen = struct.unpack(">H", raw[pos + 2 : pos + 4])[0]
                pos += 2 + max(2, slen)
        meta_found["jpeg_app_com_markers"] = markers
    elif raw.startswith(b"\x89PNG\r\n\x1a\n"):
        ftype = "PNG"
        ancillary = []
        pos = 8
        while pos + 12 <= len(raw):
            ln = struct.unpack(">I", raw[pos : pos + 4])[0]
            ctype = raw[pos + 4 : pos + 8].decode("ascii", "replace")
            if ctype in ("tEXt", "zTXt", "iTXt", "eXIf", "tIME", "pHYs"):
                ancillary.append(f"{ctype} ({ln}B)")
            pos += 12 + ln
        meta_found["png_metadata_chunks"] = ancillary
    elif raw.startswith(b"%PDF-"):
        ftype = "PDF"
        reader = PdfReader(io.BytesIO(raw))
        info = dict(reader.metadata or {})
        meta_found["pdf_info"] = {str(k): str(v) for k, v in info.items()}
    elif raw.startswith(b"PK\x03\x04"):
        ftype = "DOCX"
        docx_fields: dict[str, str] = {}
        doc_props: list[str] = []
        with zipfile.ZipFile(io.BytesIO(raw), "r") as zf:
            for name in zf.namelist():
                if name.startswith("docProps/"):
                    doc_props.append(name)
                    if name.endswith(".xml"):
                        try:
                            root = ET.fromstring(zf.read(name))
                            for elem in root.iter():
                                text = (elem.text or "").strip()
                                if text:
                                    local = elem.tag.split("}", 1)[-1]
                                    docx_fields[f"{name}:{local}"] = text
                        except ET.ParseError:
                            pass
        meta_found["docx_metadata_fields"] = docx_fields
        meta_found["docx_prop_entries"] = doc_props

    metadata_present = (
        bool(meta_found.get("docx_metadata_fields"))
        if ftype == "DOCX"
        else any(bool(v) for v in meta_found.values())
    )

    return {
        "target_id": target_id,
        "relative_path": rel_path,
        "file_type": ftype,
        "file_size": len(raw),
        "sha256": sha256_bytes(raw),
        "metadata_present": metadata_present,
        "metadata": meta_found,
    }


def _strip_jpeg_metadata(raw: bytes) -> tuple[bytes, list[str]]:
    if not raw.startswith(b"\xFF\xD8"):
        raise InvalidInput("Not a JPEG stream")
    out = bytearray(b"\xFF\xD8")
    stripped: list[str] = []
    pos = 2
    while pos + 2 <= len(raw):
        if raw[pos] != 0xFF:
            out.extend(raw[pos:])
            break
        m = raw[pos + 1]
        if m == 0xD9:
            out.extend(raw[pos : pos + 2])
            break
        if m == 0xDA:
            out.extend(raw[pos:])
            break
        if m == 0xD8 or (0xD0 <= m <= 0xD7) or m == 0x01:
            out.extend(raw[pos : pos + 2])
            pos += 2
            continue
        slen = struct.unpack(">H", raw[pos + 2 : pos + 4])[0]
        seg_end = min(len(raw), pos + 2 + slen)
        if (0xE1 <= m <= 0xEF) or m == 0xFE:
            stripped.append(f"JPEG_0xFF{m:02X}")
        else:
            out.extend(raw[pos:seg_end])
        pos = seg_end
    cleaned = bytes(out)
    with Image.open(io.BytesIO(cleaned)) as im:
        im.load()
    return cleaned, stripped


def _strip_png_metadata(raw: bytes) -> tuple[bytes, list[str]]:
    sig = b"\x89PNG\r\n\x1a\n"
    if not raw.startswith(sig):
        raise InvalidInput("Not a PNG stream")
    out = bytearray(sig)
    stripped: list[str] = []
    pos = 8
    strip_types = {b"tEXt", b"zTXt", b"iTXt", b"eXIf", b"tIME", b"pHYs"}
    while pos + 12 <= len(raw):
        ln = struct.unpack(">I", raw[pos : pos + 4])[0]
        ctype = raw[pos + 4 : pos + 8]
        chunk_total = 12 + ln
        chunk_bytes = raw[pos : pos + chunk_total]
        if ctype in strip_types:
            stripped.append(f"PNG_{ctype.decode('ascii', 'replace')}")
        else:
            out.extend(chunk_bytes)
        pos += chunk_total
        if ctype == b"IEND":
            break
    cleaned = bytes(out)
    with Image.open(io.BytesIO(cleaned)) as im:
        im.load()
    return cleaned, stripped


def _strip_pdf_metadata(raw: bytes) -> tuple[bytes, list[str]]:
    reader = PdfReader(io.BytesIO(raw))
    stripped = [str(k) for k in (reader.metadata or {}).keys()]
    writer = PdfWriter()
    for page in reader.pages:
        writer.add_page(page)
    writer.add_metadata({})
    writer._info = None
    out = io.BytesIO()
    writer.write(out)
    return out.getvalue(), stripped


def _strip_docx_metadata(raw: bytes) -> tuple[bytes, list[str]]:
    stripped: list[str] = []
    out = io.BytesIO()
    with zipfile.ZipFile(io.BytesIO(raw), "r") as zin, zipfile.ZipFile(
        out, "w", compression=zipfile.ZIP_DEFLATED
    ) as zout:
        for item in zin.infolist():
            if item.filename in ("docProps/core.xml", "docProps/app.xml", "docProps/custom.xml"):
                stripped.append(item.filename)
                if item.filename == "docProps/core.xml":
                    clean_xml = (
                        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
                        '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties"></cp:coreProperties>'
                    )
                    zout.writestr("docProps/core.xml", clean_xml)
                continue
            zout.writestr(item, zin.read(item.filename))
    return out.getvalue(), stripped


def cleanse_file_metadata(
    sandbox: SandboxGuard,
    db_path: Path,
    case_id: object,
    target: object,
) -> dict:
    """
    Strips forensic metadata (EXIF/APPn/COM in JPEG, tEXt/eXIf/iTXt/tIME in PNG,
    /Info dictionary in PDF, docProps/* in DOCX) cleanly inside sandbox_workspace/wipe_targets/.
    """
    clean_case = validate_case_id(case_id)
    with get_connection(db_path) as conn:
        case_row = conn.execute("SELECT status FROM cases WHERE case_id = ?", (clean_case,)).fetchone()
        if case_row is None:
            raise NotFound(f"Case '{clean_case}' does not exist")
        if case_row["status"] == "Closed":
            raise InvalidInput(f"Case '{clean_case}' is Closed; metadata cleansing blocked")

    target_id, rel_path, canon = _resolve_target_path(sandbox, db_path, clean_case, target)
    size_before, sha_before = sha256_file_readonly(canon)
    raw = canon.read_bytes()

    if raw.startswith(b"\xFF\xD8"):
        ftype = "JPEG"
        cleaned_bytes, stripped_fields = _strip_jpeg_metadata(raw)
    elif raw.startswith(b"\x89PNG\r\n\x1a\n"):
        ftype = "PNG"
        cleaned_bytes, stripped_fields = _strip_png_metadata(raw)
    elif raw.startswith(b"%PDF-"):
        ftype = "PDF"
        cleaned_bytes, stripped_fields = _strip_pdf_metadata(raw)
    elif raw.startswith(b"PK\x03\x04"):
        ftype = "DOCX"
        cleaned_bytes, stripped_fields = _strip_docx_metadata(raw)
    else:
        raise InvalidInput("Unsupported file type for metadata cleansing (supported: JPEG, PNG, PDF, DOCX)")

    # Write cleansed buffer atomically via temporary sibling inside wipe_targets
    tmp_path = canon.parent / f".tmp_meta_{canon.name}"
    with open(tmp_path, "wb") as wf:
        wf.write(cleaned_bytes)
        wf.flush()
        os.fsync(wf.fileno())
    os.replace(tmp_path, canon)

    size_after, sha_after = sha256_file_readonly(canon)
    ts = datetime.now(timezone.utc).isoformat()

    with get_connection(db_path) as conn:
        conn.execute(
            "UPDATE registered_wipe_targets SET size_bytes = ?, initial_sha256 = ? WHERE target_id = ?",
            (size_after, sha_after, target_id),
        )
        entry = append_audit_entry_conn(
            conn,
            case_id=clean_case,
            operation_type="METADATA_CLEANSED",
            description=(
                f"Cleansed {ftype} metadata on '{rel_path}' ({len(stripped_fields)} field/marker(s) removed: "
                f"{', '.join(stripped_fields[:8]) or 'none present'}). "
                f"SHA-256 {sha_before[:12]}... -> {sha_after[:12]}..."
            ),
            timestamp=ts,
        )
        conn.commit()

    return {
        "target_id": target_id,
        "case_id": clean_case,
        "relative_path": rel_path,
        "file_type": ftype,
        "stripped_fields": stripped_fields,
        "fields_removed_count": len(stripped_fields),
        "bytes_before": size_before,
        "bytes_after": size_after,
        "sha256_before": sha_before,
        "sha256_after": sha_after,
        "audit_log_id": entry["log_id"],
        "cleansed_at": ts,
    }
