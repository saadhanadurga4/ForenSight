from dataclasses import dataclass
import hashlib
import io
import os
import re
import sqlite3
import struct
import tempfile
from typing import BinaryIO
import zipfile
import zlib

DEFAULT_MAX_CARVE_BYTES = 16 * 1024 * 1024  # 16 MB per candidate cap
_STREAM_BUF = 8192

_PDF_HEADER_RE = re.compile(rb"^%PDF-([12]\.\d)")
_PDF_STARTXREF_RE = re.compile(rb"startxref\s+(\d+)\s*%%EOF")


@dataclass
class CarvedCandidate:
    file_type: str
    start_offset: int
    end_offset: int
    carved_size: int
    candidate_sha256: str
    validation_status: str  # VALIDATED | PARTIAL | INVALID
    validation_detail: str
    metadata: dict


def _hash_slice_readonly(fh: BinaryIO, start_offset: int, length: int) -> str:
    fh.seek(start_offset)
    hasher = hashlib.sha256()
    remaining = length
    while remaining > 0:
        buf = fh.read(min(65536, remaining))
        if not buf:
            break
        hasher.update(buf)
        remaining -= len(buf)
    return hasher.hexdigest()


def carve_and_validate_png(
    fh: BinaryIO,
    start_offset: int,
    image_size: int,
    max_carve_bytes: int = DEFAULT_MAX_CARVE_BYTES,
) -> CarvedCandidate:
    """Carves and structurally validates a PNG candidate via chunk lengths and CRC32."""
    fh.seek(start_offset)
    sig = fh.read(8)
    if sig != b"\x89PNG\r\n\x1a\n":
        return CarvedCandidate(
            file_type="PNG",
            start_offset=start_offset,
            end_offset=start_offset + len(sig),
            carved_size=len(sig),
            candidate_sha256=_hash_slice_readonly(fh, start_offset, len(sig)),
            validation_status="INVALID",
            validation_detail="PNG magic signature mismatch.",
            metadata={},
        )

    pos = start_offset + 8
    limit = min(image_size, start_offset + max_carve_bytes)
    hasher = hashlib.sha256()
    hasher.update(sig)

    ihdr_seen = False
    idat_seen = False
    iend_seen = False
    chunk_count = 0
    width = None
    height = None
    bit_depth = None
    color_type = None
    failure_reason: str | None = None

    while pos + 12 <= limit:
        fh.seek(pos)
        header = fh.read(8)
        if len(header) < 8:
            failure_reason = "Truncated PNG chunk header."
            break

        length = struct.unpack(">I", header[:4])[0]
        ctype = header[4:8]
        if not all((65 <= b <= 90) or (97 <= b <= 122) for b in ctype):
            failure_reason = "Invalid non-ASCII PNG chunk type."
            break

        if pos + 12 + length > limit:
            failure_reason = f"PNG chunk {ctype.decode('ascii', 'replace')} exceeds image/carve bounds."
            break

        # First chunk in a valid PNG must be IHDR (13 bytes)
        if chunk_count == 0 and (ctype != b"IHDR" or length != 13):
            failure_reason = "Missing or malformed IHDR as first PNG chunk."
            break

        data = fh.read(length)
        crc_bytes = fh.read(4)
        if len(data) != length or len(crc_bytes) != 4:
            failure_reason = "Unexpected EOF reading PNG chunk payload or CRC."
            break

        stored_crc = struct.unpack(">I", crc_bytes)[0]
        computed_crc = zlib.crc32(ctype + data) & 0xFFFFFFFF
        if stored_crc != computed_crc:
            failure_reason = (
                f"PNG CRC32 mismatch in {ctype.decode('ascii', 'replace')} chunk "
                f"(expected {computed_crc:#010x}, found {stored_crc:#010x})."
            )
            break

        hasher.update(header)
        hasher.update(data)
        hasher.update(crc_bytes)
        pos += 12 + length
        chunk_count += 1

        if ctype == b"IHDR":
            ihdr_seen = True
            width, height, bit_depth, color_type = struct.unpack(">IIBB", data[:10])
        elif ctype == b"IDAT":
            idat_seen = True
        elif ctype == b"IEND":
            if length != 0:
                failure_reason = "PNG IEND chunk has non-zero payload length."
                break
            iend_seen = True
            break

    carved_size = pos - start_offset
    digest = hasher.hexdigest()
    meta = {
        "chunks_validated": chunk_count,
        "ihdr_seen": ihdr_seen,
        "idat_seen": idat_seen,
        "iend_seen": iend_seen,
    }
    if width is not None and height is not None:
        meta["width"] = width
        meta["height"] = height
        meta["bit_depth"] = bit_depth
        meta["color_type"] = color_type

    if iend_seen and ihdr_seen and idat_seen and failure_reason is None:
        status = "VALIDATED"
        detail = f"Validated {chunk_count} PNG chunks (IHDR, IDAT, IEND) with matching CRC32 checksums."
    elif ihdr_seen and chunk_count >= 1:
        status = "PARTIAL"
        detail = failure_reason or "PNG terminated before valid IEND chunk."
    else:
        status = "INVALID"
        detail = failure_reason or "Malformed PNG header or missing valid IHDR chunk."

    return CarvedCandidate(
        file_type="PNG",
        start_offset=start_offset,
        end_offset=pos,
        carved_size=carved_size,
        candidate_sha256=digest,
        validation_status=status,
        validation_detail=detail,
        metadata=meta,
    )


def carve_and_validate_jpeg(
    fh: BinaryIO,
    start_offset: int,
    image_size: int,
    max_carve_bytes: int = DEFAULT_MAX_CARVE_BYTES,
) -> CarvedCandidate:
    """Carves and validates a JPEG candidate by walking JFIF/EXIF markers and SOS byte-stuffing to EOI."""
    fh.seek(start_offset)
    soi = fh.read(3)
    if soi != b"\xFF\xD8\xFF":
        return CarvedCandidate(
            file_type="JPEG",
            start_offset=start_offset,
            end_offset=start_offset + len(soi),
            carved_size=len(soi),
            candidate_sha256=_hash_slice_readonly(fh, start_offset, len(soi)),
            validation_status="INVALID",
            validation_detail="JPEG SOI+marker prefix mismatch.",
            metadata={},
        )

    limit = min(image_size, start_offset + max_carve_bytes)
    pos = start_offset + 2  # points to first 0xFF marker after SOI
    sof_seen = False
    dqt_seen = False
    dht_seen = False
    sos_seen = False
    eoi_seen = False
    width = None
    height = None
    dri = None
    sos_data_offset = None
    markers_seen: list[str] = []
    failure_reason: str | None = None

    while pos + 2 <= limit:
        fh.seek(pos)
        b0 = fh.read(1)
        if not b0 or b0[0] != 0xFF:
            failure_reason = "Expected JPEG marker 0xFF prefix."
            break
        # Consume fill 0xFF bytes
        marker_byte = fh.read(1)
        pos += 2
        while marker_byte and marker_byte[0] == 0xFF and pos < limit:
            marker_byte = fh.read(1)
            pos += 1
        if not marker_byte:
            failure_reason = "Truncated JPEG marker."
            break
        m = marker_byte[0]
        if m == 0x00:
            failure_reason = "Unexpected stuffed zero byte outside entropy scan."
            break

        markers_seen.append(f"0xFF{m:02X}")

        if m == 0xD9:  # EOI
            eoi_seen = True
            break
        if m == 0xD8 or (0xD0 <= m <= 0xD7) or m == 0x01:
            continue

        # Segment with 2-byte length
        if pos + 2 > limit:
            failure_reason = "Truncated JPEG segment length."
            break
        fh.seek(pos)
        seg_len_raw = fh.read(2)
        if len(seg_len_raw) < 2:
            failure_reason = "Unexpected EOF in JPEG segment length."
            break
        seg_len = struct.unpack(">H", seg_len_raw)[0]
        if seg_len < 2 or pos + seg_len > limit:
            failure_reason = f"Invalid JPEG segment length ({seg_len}) at marker 0xFF{m:02X}."
            break

        if m == 0xDB:
            dqt_seen = True
        elif m == 0xC4:
            dht_seen = True
        elif m == 0xDD and seg_len >= 4:
            fh.seek(pos + 2)
            dri_data = fh.read(2)
            if len(dri_data) == 2:
                dri = struct.unpack(">H", dri_data)[0]
        elif m in (0xC0, 0xC1, 0xC2):
            sof_seen = True
            if seg_len >= 7:
                fh.seek(pos + 2)
                sof_data = fh.read(5)
                if len(sof_data) == 5:
                    _, height, width = struct.unpack(">BHH", sof_data)

        pos += seg_len

        if m == 0xDA:  # SOS -> scan entropy-coded data until non-stuffed non-RST marker
            sos_seen = True
            if sos_data_offset is None:
                sos_data_offset = pos
            scan_pos = pos
            prev_ff = False
            found_next_marker = False
            while scan_pos < limit:
                fh.seek(scan_pos)
                chunk = fh.read(min(_STREAM_BUF, limit - scan_pos))
                if not chunk:
                    break
                for idx, byte_val in enumerate(chunk):
                    if prev_ff:
                        prev_ff = False
                        if byte_val == 0x00:
                            continue  # stuffed byte
                        if byte_val == 0xFF:
                            prev_ff = True
                            continue
                        if 0xD0 <= byte_val <= 0xD7:
                            continue  # RSTn
                        if byte_val == 0xD9:  # EOI
                            pos = scan_pos + idx + 1
                            eoi_seen = True
                            found_next_marker = True
                            break
                        # Another marker (e.g. progressive DHT/SOS) -> rewind to 0xFF
                        pos = scan_pos + idx - 1
                        found_next_marker = True
                        break
                    elif byte_val == 0xFF:
                        prev_ff = True
                if eoi_seen or found_next_marker:
                    break
                scan_pos += len(chunk)

            if eoi_seen:
                break
            if not found_next_marker:
                pos = scan_pos
                failure_reason = "JPEG entropy stream reached EOF/limit without EOI (0xFFD9)."
                break

    carved_size = max(3, pos - start_offset)
    end_offset = start_offset + carved_size
    digest = _hash_slice_readonly(fh, start_offset, carved_size)

    meta = {
        "markers_count": len(markers_seen),
        "sof_seen": sof_seen,
        "dqt_seen": dqt_seen,
        "dht_seen": dht_seen,
        "sos_seen": sos_seen,
        "eoi_seen": eoi_seen,
    }
    if width is not None and height is not None:
        meta["width"] = width
        meta["height"] = height

    if eoi_seen and sof_seen and sos_seen and failure_reason is None:
        if dri and dri > 0 and width and height and sos_data_offset is not None and carved_size <= 512 * 1024:
            from backend.recovery.reassembler import _count_valid_jpeg_rsts

            fh.seek(sos_data_offset)
            ent_slice = fh.read(max(0, end_offset - sos_data_offset))
            rst_cnt, rst_ok = _count_valid_jpeg_rsts(ent_slice)
            expected_rst = max(0, (((width + 7) // 8) * ((height + 7) // 8) - 1) // dri)
            if (not rst_ok) or (rst_cnt != expected_rst):
                eoi_seen = False
                failure_reason = (
                    f"JPEG DRI restart interval mismatch (found {rst_cnt} RST markers, expected {expected_rst}; stream fragmented)."
                )

    if eoi_seen and sof_seen and sos_seen and failure_reason is None:
        status = "VALIDATED"
        detail = (
            f"Validated JPEG marker sequence ({len(markers_seen)} markers), "
            "SOF/SOS headers, and clean EOI (0xFFD9)."
        )
    elif (sof_seen or dqt_seen) and len(markers_seen) >= 2:
        status = "PARTIAL"
        detail = failure_reason or "JPEG headers partially valid, but EOI marker was not reached cleanly."
    else:
        status = "INVALID"
        detail = failure_reason or "Malformed JPEG marker structure after 0xFFD8FF."

    return CarvedCandidate(
        file_type="JPEG",
        start_offset=start_offset,
        end_offset=end_offset,
        carved_size=carved_size,
        candidate_sha256=digest,
        validation_status=status,
        validation_detail=detail,
        metadata=meta,
    )


def carve_and_validate_pdf(
    fh: BinaryIO,
    start_offset: int,
    image_size: int,
    max_carve_bytes: int = DEFAULT_MAX_CARVE_BYTES,
) -> CarvedCandidate:
    """Carves and structurally validates a PDF candidate using version header, obj/xref, and %%EOF."""
    fh.seek(start_offset)
    head = fh.read(16)
    hdr_match = _PDF_HEADER_RE.match(head)
    if hdr_match is None:
        return CarvedCandidate(
            file_type="PDF",
            start_offset=start_offset,
            end_offset=start_offset + len(head),
            carved_size=len(head),
            candidate_sha256=_hash_slice_readonly(fh, start_offset, len(head)),
            validation_status="INVALID",
            validation_detail="PDF header version (%PDF-1.x / %PDF-2.x) invalid or missing.",
            metadata={},
        )

    pdf_version = hdr_match.group(1).decode("ascii")
    limit = min(image_size, start_offset + max_carve_bytes)

    # Scan in bounded overlapping windows for %%EOF
    overlap = 16
    pos = start_offset
    eof_rel_end: int | None = None
    tail = b""

    while pos < limit:
        fh.seek(pos)
        chunk = fh.read(min(_STREAM_BUF, limit - pos))
        if not chunk:
            break
        window = tail + chunk
        idx = window.find(b"%%EOF")
        if idx != -1:
            eof_abs = (pos - len(tail)) + idx + len(b"%%EOF")
            # Include trailing standard newline (\r\n or \n) if present inside image
            fh.seek(eof_abs)
            after = fh.read(min(2, limit - eof_abs))
            if after.startswith(b"\r\n"):
                eof_abs += 2
            elif after.startswith(b"\n") or after.startswith(b"\r"):
                eof_abs += 1
            eof_rel_end = eof_abs - start_offset
            break
        tail = window[-overlap:]
        pos += len(chunk)

    carved_size = eof_rel_end if eof_rel_end is not None else min(limit - start_offset, 4096)
    end_offset = start_offset + carved_size

    # Inspect structural markers in bounded slice (max 16 MB)
    fh.seek(start_offset)
    pdf_bytes = fh.read(carved_size)
    digest = hashlib.sha256(pdf_bytes).hexdigest()

    has_obj = b" obj" in pdf_bytes and b"endobj" in pdf_bytes
    has_trailer = b"trailer" in pdf_bytes or b"/Root" in pdf_bytes
    has_xref_keyword = b"xref" in pdf_bytes or b"/XRef" in pdf_bytes
    xref_offset_valid = False

    sx_match = _PDF_STARTXREF_RE.search(pdf_bytes)
    if sx_match:
        xref_off = int(sx_match.group(1).decode("ascii"))
        if 0 <= xref_off < len(pdf_bytes) and pdf_bytes[xref_off : xref_off + 4] == b"xref":
            xref_offset_valid = True

    meta = {
        "pdf_version": pdf_version,
        "has_eof": eof_rel_end is not None,
        "has_obj_blocks": has_obj,
        "has_trailer": has_trailer,
        "has_xref": has_xref_keyword,
        "xref_offset_valid": xref_offset_valid,
        "limitation_note": (
            "Carving validates PDF header, object blocks, xref/startxref, and %%EOF; "
            "it does not parse encrypted streams or incremental multi-revision overlays."
        ),
    }

    if eof_rel_end is not None and has_obj and (xref_offset_valid or (not sx_match and has_xref_keyword and has_trailer)):
        status = "VALIDATED"
        detail = (
            f"Validated PDF {pdf_version} header, object blocks, "
            f"{'exact startxref/xref table' if xref_offset_valid else 'xref/trailer'}, and %%EOF."
        )
    elif has_obj or eof_rel_end is not None:
        status = "PARTIAL"
        detail = (
            f"PDF {pdf_version} header found with partial structure, "
            "but missing valid startxref/xref alignment or %%EOF."
        )
    else:
        status = "INVALID"
        detail = "PDF header lacks valid object blocks, xref, and %%EOF marker."

    return CarvedCandidate(
        file_type="PDF",
        start_offset=start_offset,
        end_offset=end_offset,
        carved_size=carved_size,
        candidate_sha256=digest,
        validation_status=status,
        validation_detail=detail,
        metadata=meta,
    )


def carve_and_validate_gif(
    fh: BinaryIO,
    start_offset: int,
    image_size: int,
    max_carve_bytes: int = DEFAULT_MAX_CARVE_BYTES,
) -> CarvedCandidate:
    """Carves and structurally validates a GIF87a/GIF89a candidate via Pillow decode & trailer 0x3B."""
    fh.seek(start_offset)
    hdr = fh.read(13)
    if len(hdr) < 13 or hdr[:6] not in (b"GIF87a", b"GIF89a"):
        return CarvedCandidate(
            file_type="GIF",
            start_offset=start_offset,
            end_offset=start_offset + len(hdr),
            carved_size=len(hdr),
            candidate_sha256=hashlib.sha256(hdr).hexdigest(),
            validation_status="INVALID",
            validation_detail="Truncated or invalid GIF logical screen descriptor.",
            metadata={},
        )

    width, height = struct.unpack("<HH", hdr[6:10])
    limit = min(image_size, start_offset + max_carve_bytes)
    fh.seek(start_offset)
    buf = fh.read(min(2 * 1024 * 1024, limit - start_offset))

    # Locate first valid GIF trailer where Pillow decodes completely
    trailer_end = None
    search_from = 13
    from PIL import Image

    while True:
        idx = buf.find(b";", search_from)
        if idx == -1:
            break
        candidate_slice = buf[: idx + 1]
        try:
            with Image.open(io.BytesIO(candidate_slice)) as im:
                im.load()
            trailer_end = idx + 1
            break
        except Exception:
            search_from = idx + 1
            if search_from - 13 > 524288:
                break

    if trailer_end is None:
        return CarvedCandidate(
            file_type="GIF",
            start_offset=start_offset,
            end_offset=start_offset + min(len(buf), 512),
            carved_size=min(len(buf), 512),
            candidate_sha256=hashlib.sha256(buf[: min(len(buf), 512)]).hexdigest(),
            validation_status="PARTIAL",
            validation_detail="GIF header found but complete LZW frame + 0x3B trailer could not decode.",
            metadata={"width": width, "height": height, "pillow_decoded": False},
        )

    gif_bytes = buf[:trailer_end]
    return CarvedCandidate(
        file_type="GIF",
        start_offset=start_offset,
        end_offset=start_offset + trailer_end,
        carved_size=trailer_end,
        candidate_sha256=hashlib.sha256(gif_bytes).hexdigest(),
        validation_status="VALIDATED",
        validation_detail=f"Validated {hdr[:6].decode('ascii')} ({width}x{height}) via trailer 0x3B and Pillow decode.",
        metadata={"width": width, "height": height, "pillow_decoded": True, "version": hdr[:6].decode("ascii")},
    )


def carve_and_validate_bmp(
    fh: BinaryIO,
    start_offset: int,
    image_size: int,
    max_carve_bytes: int = DEFAULT_MAX_CARVE_BYTES,
) -> CarvedCandidate:
    """Carves and validates a Windows BMP file via BITMAPFILEHEADER + DIB header + Pillow."""
    fh.seek(start_offset)
    hdr = fh.read(54)
    if len(hdr) < 26 or hdr[:2] != b"BM":
        return CarvedCandidate(
            file_type="BMP",
            start_offset=start_offset,
            end_offset=start_offset + len(hdr),
            carved_size=len(hdr),
            candidate_sha256=hashlib.sha256(hdr).hexdigest(),
            validation_status="INVALID",
            validation_detail="Truncated BMP file header.",
            metadata={},
        )

    bf_size, res1, res2, bf_off = struct.unpack("<IHHI", hdr[2:14])
    dib_size = struct.unpack("<I", hdr[14:18])[0]
    if res1 != 0 or res2 != 0 or dib_size not in (12, 40, 52, 56, 64, 108, 124) or bf_off >= bf_size or bf_size < 26:
        return CarvedCandidate(
            file_type="BMP",
            start_offset=start_offset,
            end_offset=start_offset + min(54, len(hdr)),
            carved_size=min(54, len(hdr)),
            candidate_sha256=hashlib.sha256(hdr[: min(54, len(hdr))]).hexdigest(),
            validation_status="INVALID",
            validation_detail="Invalid BMP BITMAPFILEHEADER or DIB header dimensions.",
            metadata={"dib_size": dib_size, "bf_size": bf_size},
        )

    limit = min(image_size, start_offset + max_carve_bytes)
    if start_offset + bf_size > limit:
        trunc = hdr[: min(len(hdr), 54)]
        return CarvedCandidate(
            file_type="BMP",
            start_offset=start_offset,
            end_offset=start_offset + len(trunc),
            carved_size=len(trunc),
            candidate_sha256=hashlib.sha256(trunc).hexdigest(),
            validation_status="PARTIAL",
            validation_detail="BMP header valid but declared bfSize exceeds evidence image bounds.",
            metadata={"dib_size": dib_size, "declared_size": bf_size},
        )

    fh.seek(start_offset)
    bmp_bytes = fh.read(bf_size)
    from PIL import Image

    try:
        with Image.open(io.BytesIO(bmp_bytes)) as im:
            im.load()
            w, h = im.size
        return CarvedCandidate(
            file_type="BMP",
            start_offset=start_offset,
            end_offset=start_offset + bf_size,
            carved_size=bf_size,
            candidate_sha256=hashlib.sha256(bmp_bytes).hexdigest(),
            validation_status="VALIDATED",
            validation_detail=f"Validated BMP ({w}x{h}, {bf_size} bytes) via DIB header and Pillow decode.",
            metadata={"width": w, "height": h, "dib_size": dib_size, "pillow_decoded": True},
        )
    except Exception:
        return CarvedCandidate(
            file_type="BMP",
            start_offset=start_offset,
            end_offset=start_offset + bf_size,
            carved_size=bf_size,
            candidate_sha256=hashlib.sha256(bmp_bytes).hexdigest(),
            validation_status="PARTIAL",
            validation_detail="BMP header sizes present but pixel buffer failed Pillow decode.",
            metadata={"dib_size": dib_size, "pillow_decoded": False},
        )


def carve_and_validate_zip_or_ooxml(
    fh: BinaryIO,
    start_offset: int,
    image_size: int,
    max_carve_bytes: int = DEFAULT_MAX_CARVE_BYTES,
) -> CarvedCandidate:
    """Carves a ZIP/DOCX/XLSX archive by locating EOCD PK\\x05\\x06 and running ZipFile CRC check."""
    limit = min(image_size, start_offset + min(max_carve_bytes, 8 * 1024 * 1024))
    fh.seek(start_offset)
    buf = fh.read(limit - start_offset)
    if not buf.startswith(b"PK\x03\x04"):
        return CarvedCandidate(
            file_type="ZIP",
            start_offset=start_offset,
            end_offset=start_offset + min(4, len(buf)),
            carved_size=min(4, len(buf)),
            candidate_sha256=hashlib.sha256(buf[:4]).hexdigest(),
            validation_status="INVALID",
            validation_detail="ZIP local file header mismatch.",
            metadata={},
        )

    pos = 4
    while pos < len(buf):
        eocd_idx = buf.find(b"PK\x05\x06", pos)
        if eocd_idx == -1 or eocd_idx + 22 > len(buf):
            break
        comment_len = struct.unpack("<H", buf[eocd_idx + 20 : eocd_idx + 22])[0]
        cd_size, cd_offset = struct.unpack("<II", buf[eocd_idx + 12 : eocd_idx + 20])
        total_len = eocd_idx + 22 + comment_len
        if total_len <= len(buf) and (cd_offset + cd_size == eocd_idx):
            cand_bytes = buf[:total_len]
            try:
                with zipfile.ZipFile(io.BytesIO(cand_bytes), "r") as zf:
                    bad = zf.testzip()
                    names = zf.namelist()
                detected_type = "ZIP"
                if "[Content_Types].xml" in names:
                    if any(n.startswith("word/") for n in names):
                        detected_type = "DOCX"
                    elif any(n.startswith("xl/") for n in names):
                        detected_type = "XLSX"
                status = "VALIDATED" if bad is None and len(names) > 0 else "PARTIAL"
                detail = (
                    f"Validated {detected_type} archive ({len(names)} entries, EOCD verified, CRC check OK)."
                    if status == "VALIDATED"
                    else f"{detected_type} archive EOCD parsed but CRC error detected on '{bad}'."
                )
                return CarvedCandidate(
                    file_type=detected_type,
                    start_offset=start_offset,
                    end_offset=start_offset + total_len,
                    carved_size=total_len,
                    candidate_sha256=hashlib.sha256(cand_bytes).hexdigest(),
                    validation_status=status,
                    validation_detail=detail,
                    metadata={"entry_count": len(names), "entries_sample": names[:12], "crc_ok": bad is None},
                )
            except Exception:
                pass
        pos = eocd_idx + 4

    sample = buf[: min(len(buf), 1024)]
    return CarvedCandidate(
        file_type="ZIP",
        start_offset=start_offset,
        end_offset=start_offset + len(sample),
        carved_size=len(sample),
        candidate_sha256=hashlib.sha256(sample).hexdigest(),
        validation_status="PARTIAL",
        validation_detail="ZIP local header found but valid EOCD central directory could not be verified.",
        metadata={},
    )


def carve_and_validate_sqlite(
    fh: BinaryIO,
    start_offset: int,
    image_size: int,
    max_carve_bytes: int = DEFAULT_MAX_CARVE_BYTES,
) -> CarvedCandidate:
    """Carves and validates a SQLite 3 database via page-size * page-count and PRAGMA integrity_check."""
    fh.seek(start_offset)
    hdr = fh.read(100)
    if len(hdr) < 100 or not hdr.startswith(b"SQLite format 3\x00"):
        return CarvedCandidate(
            file_type="SQLITE",
            start_offset=start_offset,
            end_offset=start_offset + len(hdr),
            carved_size=len(hdr),
            candidate_sha256=hashlib.sha256(hdr).hexdigest(),
            validation_status="INVALID",
            validation_detail="Truncated SQLite 3 file header.",
            metadata={},
        )

    raw_ps = struct.unpack(">H", hdr[16:18])[0]
    page_size = 65536 if raw_ps == 1 else raw_ps
    page_count = struct.unpack(">I", hdr[28:32])[0]
    if page_size < 512 or (page_size & (page_size - 1)) != 0 or page_count <= 0:
        return CarvedCandidate(
            file_type="SQLITE",
            start_offset=start_offset,
            end_offset=start_offset + 100,
            carved_size=100,
            candidate_sha256=hashlib.sha256(hdr).hexdigest(),
            validation_status="INVALID",
            validation_detail="Invalid SQLite page_size or page_count header field.",
            metadata={"page_size": page_size, "page_count": page_count},
        )

    total_size = page_size * page_count
    limit = min(image_size, start_offset + max_carve_bytes)
    if start_offset + total_size > limit:
        return CarvedCandidate(
            file_type="SQLITE",
            start_offset=start_offset,
            end_offset=start_offset + 100,
            carved_size=100,
            candidate_sha256=hashlib.sha256(hdr).hexdigest(),
            validation_status="PARTIAL",
            validation_detail="SQLite header valid but declared database pages exceed carve/image bounds.",
            metadata={"page_size": page_size, "page_count": page_count},
        )

    fh.seek(start_offset)
    db_bytes = fh.read(total_size)
    integrity_ok = False
    table_names: list[str] = []
    tmp_path = None
    try:
        with tempfile.NamedTemporaryFile(suffix=".db", delete=False) as tf:
            tf.write(db_bytes)
            tmp_path = tf.name
        conn = sqlite3.connect(tmp_path)
        try:
            chk = conn.execute("PRAGMA integrity_check").fetchone()
            integrity_ok = bool(chk and chk[0] == "ok")
            table_names = [
                r[0]
                for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()
            ]
        finally:
            conn.close()
    except Exception:
        integrity_ok = False
    finally:
        if tmp_path and os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    status = "VALIDATED" if integrity_ok else "PARTIAL"
    return CarvedCandidate(
        file_type="SQLITE",
        start_offset=start_offset,
        end_offset=start_offset + total_size,
        carved_size=total_size,
        candidate_sha256=hashlib.sha256(db_bytes).hexdigest(),
        validation_status=status,
        validation_detail=(
            f"Validated SQLite 3 database ({page_count} pages x {page_size} B, tables={table_names}) via PRAGMA integrity_check."
            if integrity_ok
            else "SQLite 3 header parsed but PRAGMA integrity_check failed."
        ),
        metadata={"page_size": page_size, "page_count": page_count, "tables": table_names, "integrity_ok": integrity_ok},
    )


def carve_and_validate_mp4(
    fh: BinaryIO,
    start_offset: int,
    image_size: int,
    max_carve_bytes: int = DEFAULT_MAX_CARVE_BYTES,
) -> CarvedCandidate:
    """Carves an ISO Base Media (MP4) stream by walking length-prefixed BMFF boxes starting with ftyp."""
    limit = min(image_size, start_offset + max_carve_bytes)
    pos = start_offset
    boxes: list[str] = []
    valid_box_types = {b"ftyp", b"free", b"skip", b"wide", b"moov", b"mdat", b"meta", b"uuid", b"pdin"}

    while pos + 8 <= limit:
        fh.seek(pos)
        bhdr = fh.read(8)
        if len(bhdr) < 8:
            break
        bsize = struct.unpack(">I", bhdr[:4])[0]
        btype = bhdr[4:8]
        if btype not in valid_box_types or bsize < 8 or pos + bsize > limit:
            break
        boxes.append(btype.decode("ascii", "replace"))
        pos += bsize

    carved_size = max(16, pos - start_offset)
    fh.seek(start_offset)
    mp4_bytes = fh.read(carved_size)
    if "ftyp" in boxes and ("moov" in boxes or "mdat" in boxes):
        status = "VALIDATED"
        detail = f"Validated ISO BMFF/MP4 boxes: {' -> '.join(boxes)} ({carved_size} bytes)."
    elif "ftyp" in boxes:
        status = "PARTIAL"
        detail = "MP4 ftyp header present but moov/mdat boxes are incomplete."
    else:
        status = "INVALID"
        detail = "MP4 ftyp box size/header structure invalid."

    return CarvedCandidate(
        file_type="MP4",
        start_offset=start_offset,
        end_offset=start_offset + carved_size,
        carved_size=carved_size,
        candidate_sha256=hashlib.sha256(mp4_bytes).hexdigest(),
        validation_status=status,
        validation_detail=detail,
        metadata={"boxes": boxes},
    )


def carve_and_validate_eml(
    fh: BinaryIO,
    start_offset: int,
    image_size: int,
    max_carve_bytes: int = DEFAULT_MAX_CARVE_BYTES,
) -> CarvedCandidate:
    """Carves an RFC-5322 plain-text email artifact up to null-byte slack or sector padding."""
    limit = min(image_size, start_offset + min(max_carve_bytes, 256 * 1024))
    fh.seek(start_offset)
    buf = fh.read(limit - start_offset)
    null_idx = buf.find(b"\x00")
    raw = buf[:null_idx] if null_idx != -1 else buf
    if len(raw) < 16 or not raw.startswith(b"From: "):
        return CarvedCandidate(
            file_type="EML",
            start_offset=start_offset,
            end_offset=start_offset + len(raw),
            carved_size=len(raw),
            candidate_sha256=hashlib.sha256(raw).hexdigest(),
            validation_status="INVALID",
            validation_detail="EML header incomplete.",
            metadata={},
        )

    has_sep = (b"\r\n\r\n" in raw) or (b"\n\n" in raw)
    has_fields = (b"Subject:" in raw or b"To:" in raw or b"Date:" in raw)
    # Trim trailing partial non-printable garbage if any
    valid_bytes = bytearray()
    for byte_val in raw:
        if byte_val in (9, 10, 13) or (32 <= byte_val <= 126):
            valid_bytes.append(byte_val)
        else:
            break
    eml_bytes = bytes(valid_bytes)
    status = "VALIDATED" if (has_sep and has_fields and len(eml_bytes) >= 40) else "PARTIAL"
    return CarvedCandidate(
        file_type="EML",
        start_offset=start_offset,
        end_offset=start_offset + len(eml_bytes),
        carved_size=len(eml_bytes),
        candidate_sha256=hashlib.sha256(eml_bytes).hexdigest(),
        validation_status=status,
        validation_detail=(
            f"Validated RFC-5322 email headers and body ({len(eml_bytes)} bytes)."
            if status == "VALIDATED"
            else "Found 'From: ' line but MIME separator/headers are incomplete."
        ),
        metadata={"has_mime_separator": has_sep, "has_standard_headers": has_fields},
    )


def carve_and_validate_pe(
    fh: BinaryIO,
    start_offset: int,
    image_size: int,
    max_carve_bytes: int = DEFAULT_MAX_CARVE_BYTES,
) -> CarvedCandidate:
    """Validates DOS MZ + PE\\x00\\x00 COFF header & section extents without execution."""
    fh.seek(start_offset)
    dos_hdr = fh.read(0x40)
    if len(dos_hdr) < 0x40 or dos_hdr[:2] != b"MZ":
        return CarvedCandidate(
            file_type="PE",
            start_offset=start_offset,
            end_offset=start_offset + len(dos_hdr),
            carved_size=len(dos_hdr),
            candidate_sha256=hashlib.sha256(dos_hdr).hexdigest(),
            validation_status="INVALID",
            validation_detail="Truncated DOS MZ header.",
            metadata={},
        )

    e_lfanew = struct.unpack("<I", dos_hdr[0x3C:0x40])[0]
    if not (0x40 <= e_lfanew <= 4096) or start_offset + e_lfanew + 24 > image_size:
        return CarvedCandidate(
            file_type="PE",
            start_offset=start_offset,
            end_offset=start_offset + 64,
            carved_size=64,
            candidate_sha256=hashlib.sha256(dos_hdr).hexdigest(),
            validation_status="INVALID",
            validation_detail="MZ header does not point to a valid PE\\0\\0 offset.",
            metadata={"e_lfanew": e_lfanew},
        )

    fh.seek(start_offset + e_lfanew)
    pe_hdr = fh.read(24)
    if len(pe_hdr) < 24 or pe_hdr[:4] != b"PE\x00\x00":
        return CarvedCandidate(
            file_type="PE",
            start_offset=start_offset,
            end_offset=start_offset + 64,
            carved_size=64,
            candidate_sha256=hashlib.sha256(dos_hdr).hexdigest(),
            validation_status="INVALID",
            validation_detail="Missing PE\\x00\\x00 COFF signature at e_lfanew.",
            metadata={"e_lfanew": e_lfanew},
        )

    machine, num_sections, _, _, _, opt_hdr_size, _ = struct.unpack("<HHIIIHH", pe_hdr[4:24])
    carved_size = min(max(512, e_lfanew + 24 + opt_hdr_size + num_sections * 40), image_size - start_offset, max_carve_bytes)
    # Also inspect section headers if non-zero raw data extents exist
    sec_off = start_offset + e_lfanew + 24 + opt_hdr_size
    if 0 < num_sections <= 32 and sec_off + num_sections * 40 <= image_size:
        fh.seek(sec_off)
        sec_tbl = fh.read(num_sections * 40)
        for i in range(num_sections):
            s_raw_size, s_raw_ptr = struct.unpack("<II", sec_tbl[i * 40 + 16 : i * 40 + 24])
            if s_raw_ptr > 0 and s_raw_size > 0 and start_offset + s_raw_ptr + s_raw_size <= min(image_size, start_offset + max_carve_bytes):
                carved_size = max(carved_size, s_raw_ptr + s_raw_size)

    fh.seek(start_offset)
    pe_bytes = fh.read(carved_size)
    return CarvedCandidate(
        file_type="PE",
        start_offset=start_offset,
        end_offset=start_offset + carved_size,
        carved_size=carved_size,
        candidate_sha256=hashlib.sha256(pe_bytes).hexdigest(),
        validation_status="VALIDATED",
        validation_detail=f"Validated PE/COFF header (machine=0x{machine:04X}, sections={num_sections}).",
        metadata={"machine": hex(machine), "sections": num_sections, "e_lfanew": e_lfanew},
    )


def carve_and_validate_elf(
    fh: BinaryIO,
    start_offset: int,
    image_size: int,
    max_carve_bytes: int = DEFAULT_MAX_CARVE_BYTES,
) -> CarvedCandidate:
    """Validates an ELF32/ELF64 binary header safely without executing it."""
    fh.seek(start_offset)
    hdr = fh.read(64)
    if len(hdr) < 52 or hdr[:4] != b"\x7fELF":
        return CarvedCandidate(
            file_type="ELF",
            start_offset=start_offset,
            end_offset=start_offset + len(hdr),
            carved_size=len(hdr),
            candidate_sha256=hashlib.sha256(hdr).hexdigest(),
            validation_status="INVALID",
            validation_detail="Truncated ELF header.",
            metadata={},
        )
    elf_class = hdr[4]
    endian = "<" if hdr[5] == 1 else ">"
    if elf_class == 2 and len(hdr) >= 64:
        e_shoff = struct.unpack(f"{endian}Q", hdr[40:48])[0]
        e_shentsize, e_shnum = struct.unpack(f"{endian}HH", hdr[58:62])
        carved_size = max(64, e_shoff + e_shentsize * e_shnum) if e_shoff > 0 and e_shnum > 0 else 512
    elif elf_class == 1:
        e_shoff = struct.unpack(f"{endian}I", hdr[32:36])[0]
        e_shentsize, e_shnum = struct.unpack(f"{endian}HH", hdr[46:50])
        carved_size = max(52, e_shoff + e_shentsize * e_shnum) if e_shoff > 0 and e_shnum > 0 else 512
    else:
        return CarvedCandidate(
            file_type="ELF",
            start_offset=start_offset,
            end_offset=start_offset + len(hdr),
            carved_size=len(hdr),
            candidate_sha256=hashlib.sha256(hdr).hexdigest(),
            validation_status="INVALID",
            validation_detail="Unsupported ELF class identifier.",
            metadata={"elf_class": elf_class},
        )
    carved_size = min(carved_size, image_size - start_offset, max_carve_bytes)
    fh.seek(start_offset)
    elf_bytes = fh.read(carved_size)
    return CarvedCandidate(
        file_type="ELF",
        start_offset=start_offset,
        end_offset=start_offset + carved_size,
        carved_size=carved_size,
        candidate_sha256=hashlib.sha256(elf_bytes).hexdigest(),
        validation_status="VALIDATED",
        validation_detail=f"Validated {'64-bit' if elf_class == 2 else '32-bit'} ELF header ({carved_size} bytes).",
        metadata={"elf_class": elf_class},
    )


def carve_by_type(
    file_type: str,
    fh: BinaryIO,
    start_offset: int,
    image_size: int,
    max_carve_bytes: int = DEFAULT_MAX_CARVE_BYTES,
) -> CarvedCandidate | None:
    dispatch = {
        "JPEG": carve_and_validate_jpeg,
        "PNG": carve_and_validate_png,
        "PDF": carve_and_validate_pdf,
        "GIF": carve_and_validate_gif,
        "BMP": carve_and_validate_bmp,
        "ZIP": carve_and_validate_zip_or_ooxml,
        "SQLITE": carve_and_validate_sqlite,
        "MP4": carve_and_validate_mp4,
        "EML": carve_and_validate_eml,
        "PE": carve_and_validate_pe,
        "ELF": carve_and_validate_elf,
    }
    fn = dispatch.get(file_type)
    if fn is None:
        return None
    return fn(fh, start_offset, image_size, max_carve_bytes=max_carve_bytes)


