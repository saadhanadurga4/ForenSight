from dataclasses import dataclass
import hashlib
import re
import struct
from typing import BinaryIO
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

    if eof_rel_end is not None and has_obj and (xref_offset_valid or (has_xref_keyword and has_trailer)):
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

