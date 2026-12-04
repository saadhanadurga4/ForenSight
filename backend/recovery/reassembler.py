import hashlib
import io
import re
import struct
from typing import BinaryIO
import zlib

from PIL import Image

from backend.recovery.classifier import classify_block_profile, score_candidate_confidence


def _read_slice(fh: BinaryIO, start: int, length: int) -> bytes:
    fh.seek(start)
    return fh.read(length)


def _overlaps_any(offset: int, claimed: list[tuple[int, int]]) -> bool:
    for s, e in claimed:
        if s <= offset < e:
            return True
    return False


def _scan_unclaimed_sectors(
    fh: BinaryIO,
    image_size: int,
    claimed: list[tuple[int, int]],
    sector_size: int = 512,
) -> list[tuple[int, bytes]]:
    """Collects 512-byte-aligned candidate start positions outside already validated contiguous files."""
    sectors: list[tuple[int, bytes]] = []
    pos = 0
    while pos < image_size:
        if not _overlaps_any(pos, claimed):
            chunk = _read_slice(fh, pos, min(sector_size, image_size - pos))
            sectors.append((pos, chunk))
        pos += sector_size
    return sectors


def reconstruct_fragmented_png(
    fh: BinaryIO,
    start_offset: int,
    image_size: int,
    claimed_ranges: list[tuple[int, int]],
) -> dict | None:
    """
    Blindly reconstructs a fragmented PNG without reading manifests by:
    1. Walking intact initial PNG chunks starting at `start_offset`.
    2. Scanning unclaimed sectors across the entire image (both forward and backward for
       out-of-order/shuffled layouts) for CRC32-verified PNG IDAT and IEND chunks.
    3. Ordering continuation IDAT blocks via incremental zlib stream decompression until IEND.
    """
    # Collect valid prefix chunks from start_offset
    fh.seek(start_offset)
    if fh.read(8) != b"\x89PNG\r\n\x1a\n":
        return None

    prefix_frags: list[tuple[int, int]] = []
    pos = start_offset + 8
    prefix_start = start_offset
    decomp = zlib.decompressobj()
    ihdr_seen = False
    width = height = None
    prefix_idat_bytes = bytearray()

    while pos + 12 <= image_size:
        fh.seek(pos)
        hdr = fh.read(8)
        if len(hdr) < 8:
            break
        ln = struct.unpack(">I", hdr[:4])[0]
        ctype = hdr[4:8]
        if not all((65 <= b <= 90) or (97 <= b <= 122) for b in ctype) or ln > 256 * 1024 or pos + 12 + ln > image_size:
            break
        data = fh.read(ln)
        crc_raw = fh.read(4)
        if len(data) != ln or len(crc_raw) != 4:
            break
        if (zlib.crc32(ctype + data) & 0xFFFFFFFF) != struct.unpack(">I", crc_raw)[0]:
            break
        if ctype == b"IHDR" and ln == 13:
            ihdr_seen = True
            width, height = struct.unpack(">II", data[:8])
        elif ctype == b"IDAT":
            try:
                decomp.decompress(data)
                prefix_idat_bytes.extend(data)
            except zlib.error:
                break
        elif ctype == b"IEND":
            # Already contiguous!
            return None
        pos += 12 + ln

    if not ihdr_seen or pos <= prefix_start + 8:
        return None

    prefix_frags.append((prefix_start, pos))

    # Scan unclaimed sectors for orphan CRC32-valid PNG chunk runs (IDAT / IEND)
    orphan_runs: list[dict] = []
    sector_pos = 0
    while sector_pos + 12 <= image_size:
        if _overlaps_any(sector_pos, claimed_ranges) or (prefix_start <= sector_pos < pos):
            sector_pos += 512
            continue

        # Check if a valid PNG chunk starts at this sector boundary
        fh.seek(sector_pos)
        hdr = fh.read(8)
        if len(hdr) == 8:
            ln = struct.unpack(">I", hdr[:4])[0]
            ctype = hdr[4:8]
            if ctype in (b"IDAT", b"IEND") and ln <= 256 * 1024 and sector_pos + 12 + ln <= image_size:
                # Walk consecutive valid chunks inside this fragment run
                cur = sector_pos
                chunks_in_run = []
                has_iend = False
                while cur + 12 <= image_size:
                    fh.seek(cur)
                    chdr = fh.read(8)
                    if len(chdr) < 8:
                        break
                    cln = struct.unpack(">I", chdr[:4])[0]
                    cctype = chdr[4:8]
                    if cctype not in (b"IDAT", b"IEND") or cln > 256 * 1024 or cur + 12 + cln > image_size:
                        break
                    cdata = fh.read(cln)
                    ccrc = fh.read(4)
                    if len(cdata) != cln or len(ccrc) != 4:
                        break
                    if (zlib.crc32(cctype + cdata) & 0xFFFFFFFF) != struct.unpack(">I", ccrc)[0]:
                        break
                    chunks_in_run.append((cctype, cdata))
                    cur += 12 + cln
                    if cctype == b"IEND":
                        has_iend = True
                        break
                if chunks_in_run:
                    orphan_runs.append(
                        {
                            "start": sector_pos,
                            "end": cur,
                            "raw": _read_slice(fh, sector_pos, cur - sector_pos),
                            "chunks": chunks_in_run,
                            "has_iend": has_iend,
                        }
                    )
                    sector_pos = ((cur + 511) // 512) * 512
                    continue
        sector_pos += 512

    if not orphan_runs:
        return None

    # Search ordered chains of orphan_runs (bounded DFS up to 4 fragments) that decompress cleanly & terminate at IEND
    matches: list[list[dict]] = []

    def dfs(current_decomp: zlib.decompressobj, used_indices: set[int], chosen: list[dict]):
        if len(matches) >= 2:
            return
        if chosen and chosen[-1]["has_iend"]:
            if current_decomp.eof and len(current_decomp.unused_data) == 0:
                matches.append(list(chosen))
            return
        if len(chosen) >= 4:
            return
        for idx, run in enumerate(orphan_runs):
            if idx in used_indices:
                continue
            d_copy = current_decomp.copy()
            ok = True
            for ctype, cdata in run["chunks"]:
                if ctype == b"IDAT":
                    try:
                        d_copy.decompress(cdata)
                    except zlib.error:
                        ok = False
                        break
                elif ctype == b"IEND":
                    try:
                        d_copy.flush()
                    except zlib.error:
                        ok = False
                        break
            if ok:
                used_indices.add(idx)
                chosen.append(run)
                dfs(d_copy, used_indices, chosen)
                chosen.pop()
                used_indices.remove(idx)

    dfs(decomp, set(), [])
    if not matches:
        return None

    ambiguity = len(matches) > 1
    chosen_runs = matches[0]
    frags: list[tuple[int, int]] = [(prefix_start, pos)] + [(r["start"], r["end"]) for r in chosen_runs]
    assembled = bytearray(_read_slice(fh, prefix_start, pos - prefix_start))
    for r in chosen_runs:
        assembled.extend(r["raw"])
    assembled_bytes = bytes(assembled)

    # Full Pillow verification of reconstructed PNG
    pil_ok = False
    try:
        img = Image.open(io.BytesIO(assembled_bytes))
        img.load()
        pil_ok = True
    except Exception:
        pil_ok = False

    if not pil_ok:
        return None

    frag_records = [
        {
            "seq_index": idx,
            "start_offset": s,
            "end_offset": e,
            "length": e - s,
            "fragment_sha256": hashlib.sha256(_read_slice(fh, s, e - s)).hexdigest(),
            "confidence_note": "PNG CRC32 + zlib continuity verified",
        }
        for idx, (s, e) in enumerate(frags)
    ]
    meta = {
        "width": width,
        "height": height,
        "ihdr_seen": True,
        "iend_seen": True,
        "zlib_eof_verified": True,
        "pillow_decoded": True,
        "fragment_offsets": [[s, e] for s, e in frags],
        "ambiguity_detected": ambiguity,
    }
    status = "PARTIAL" if ambiguity else "VALIDATED"
    conf, factors = score_candidate_confidence(
        "PNG",
        status,
        assembled_bytes,
        meta,
        is_fragmented=True,
        fragment_count=len(frags),
        ambiguity_detected=ambiguity,
    )
    return {
        "file_type": "PNG",
        "start_offset": frags[0][0],
        "end_offset": frags[-1][1],
        "carved_size": len(assembled_bytes),
        "candidate_sha256": hashlib.sha256(assembled_bytes).hexdigest(),
        "validation_status": status,
        "validation_detail": (
            f"Reconstructed {len(frags)}-fragment PNG via CRC32 + zlib decompression continuity"
            + (" (multiple valid chains detected: AMBIGUOUS)." if ambiguity else ".")
        ),
        "metadata": meta,
        "confidence_score": conf,
        "confidence_factors": factors,
        "is_fragmented": True,
        "fragment_count": len(frags),
        "reconstruction_method": "PNG_CHUNK_ZLIB_REASSEMBLY",
        "fragments": frag_records,
    }


def _jpeg_prefix_until_rst_or_corruption(fh: BinaryIO, start_offset: int, image_size: int) -> tuple[int, bool] | None:
    """Finds SOS start and walks valid restart markers until stream corruption or non-JPEG sector gap."""
    fh.seek(start_offset)
    if fh.read(3) != b"\xFF\xD8\xFF":
        return None
    pos = start_offset + 2
    sos_seen = False
    while pos + 2 <= image_size:
        fh.seek(pos)
        b = fh.read(2)
        if len(b) < 2 or b[0] != 0xFF:
            return None
        m = b[1]
        pos += 2
        if m == 0xD9:
            return None  # contiguous
        if m == 0xD8 or (0xD0 <= m <= 0xD7) or m == 0x01:
            continue
        fh.seek(pos)
        slen_raw = fh.read(2)
        if len(slen_raw) < 2:
            return None
        slen = struct.unpack(">H", slen_raw)[0]
        if slen < 2 or pos + slen > image_size:
            return None
        pos += slen
        if m == 0xDA:
            sos_seen = True
            break
    if not sos_seen:
        return None

    # Walk forward to locate restart markers (RSTn) up to the next 512-byte sector boundary before gap
    # Find the furthest 512-byte-aligned clean RST boundary or sector boundary within first 16 KB
    chunk = _read_slice(fh, start_offset, min(16384, image_size - start_offset))
    # Heuristic: locate first sector boundary after SOS where entropy/padding shifts or RST occurs
    rel_sos = pos - start_offset
    candidate_cuts: list[int] = []
    # Check 512-byte aligned boundaries after SOS
    first_aligned = ((start_offset + rel_sos + 511) // 512) * 512
    for off in range(first_aligned, min(image_size, start_offset + 16384), 512):
        # Stop if next sector looks like known other file header or all zero
        peek = _read_slice(fh, off, min(16, image_size - off))
        if peek.startswith((b"\x89PNG", b"%PDF-", b"\xFF\xD8\xFF", b"GIF8", b"PK\x03\x04", b"\x00\x00\x00\x00")):
            candidate_cuts.append(off)
            break
        candidate_cuts.append(off)
    if not candidate_cuts:
        return None
    # Also note exact RST positions near sector end
    return candidate_cuts[0], True


def _extract_jpeg_scan_params(header_bytes: bytes) -> tuple[int | None, int | None, int | None, int | None]:
    """Returns (sos_data_offset, width, height, dri_interval) from a JPEG header prefix."""
    pos = 2
    width = height = dri = None
    while pos + 2 <= len(header_bytes):
        if header_bytes[pos] != 0xFF:
            return None, None, None, None
        m = header_bytes[pos + 1]
        pos += 2
        if m in (0xD8, 0xD9, 0x01) or (0xD0 <= m <= 0xD7):
            continue
        if pos + 2 > len(header_bytes):
            return None, None, None, None
        slen = struct.unpack(">H", header_bytes[pos : pos + 2])[0]
        if slen < 2 or pos + slen > len(header_bytes):
            return None, None, None, None
        if m in (0xC0, 0xC1, 0xC2) and slen >= 7:
            _, height, width = struct.unpack(">BHH", header_bytes[pos + 2 : pos + 7])
        elif m == 0xDD and slen >= 4:
            dri = struct.unpack(">H", header_bytes[pos + 2 : pos + 4])[0]
        pos += slen
        if m == 0xDA:
            return pos, width, height, dri
    return None, None, None, None


def _count_valid_jpeg_rsts(buf: bytes) -> tuple[int, bool]:
    """Checks an entropy slice for sequential 0xFFD0..D7 restart markers and zero invalid 0xFF markers."""
    rsts = []
    i = 0
    while i < len(buf) - 1:
        if buf[i] == 0xFF:
            nxt = buf[i + 1]
            if nxt == 0x00:
                i += 2
                continue
            if 0xD0 <= nxt <= 0xD7:
                rsts.append(nxt - 0xD0)
                i += 2
                continue
            if nxt == 0xD9:
                break
            return 0, False
        i += 1
    if len(rsts) >= 2:
        for a, b in zip(rsts, rsts[1:]):
            if (a + 1) % 8 != b:
                return 0, False
    return len(rsts), True


def reconstruct_fragmented_jpeg(
    fh: BinaryIO,
    start_offset: int,
    image_size: int,
    claimed_ranges: list[tuple[int, int]],
) -> dict | None:
    """
    Blindly reconstructs a fragmented JPEG without manifests by combining the JPEG header+prefix,
    unclaimed continuation sectors containing sequential RSTn markers & clean entropy, and a tail sector ending at EOI (0xFFD9),
    validated via strict RST modulo-8 continuity and Pillow decode.
    """
    hdr_probe = _read_slice(fh, start_offset, min(2048, image_size - start_offset))
    if not hdr_probe.startswith(b"\xFF\xD8\xFF"):
        return None
    sos_off, width, height, dri = _extract_jpeg_scan_params(hdr_probe)
    if sos_off is None:
        return None

    expected_rst_total: int | None = None
    if width and height and dri and dri > 0:
        mcus = ((width + 7) // 8) * ((height + 7) // 8)
        expected_rst_total = max(0, (mcus - 1) // dri)

    # Gather candidate 512-byte-aligned prefix slices from start_offset
    prefix_candidates: list[tuple[int, bytes]] = []
    for end_off in range(start_offset + 512, min(image_size + 1, start_offset + 8192), 512):
        if _overlaps_any(end_off - 512, claimed_ranges):
            break
        buf = _read_slice(fh, start_offset, end_off - start_offset)
        _, clean_ent = _count_valid_jpeg_rsts(buf[sos_off:])
        if not clean_ent:
            break
        prefix_candidates.append((end_off, buf))
        if end_off < image_size:
            nxt = _read_slice(fh, end_off, min(16, image_size - end_off))
            if nxt.startswith((b"\x89PNG", b"%PDF-", b"\xFF\xD8\xFF", b"GIF8", b"PK\x03\x04", b"\x00" * 8)):
                break

    if not prefix_candidates:
        return None

    # Find orphan continuation runs (sectors with clean JPEG entropy + >=2 sequential RSTn) and EOI tail runs
    orphan_mids: list[tuple[int, int, bytes]] = []
    orphan_tails: list[tuple[int, int, bytes]] = []

    sec = 0
    while sec < image_size:
        if _overlaps_any(sec, claimed_ranges) or (start_offset <= sec < prefix_candidates[0][0]):
            sec += 512
            continue
        block = _read_slice(fh, sec, min(4096, image_size - sec))
        if block.startswith((b"\x89PNG", b"%PDF-", b"\xFF\xD8\xFF", b"STRIVE-SYNTHETIC", b"GIF8", b"PK\x03\x04", b"\x00" * 8)):
            sec += 512
            continue

        eoi_idx = block.find(b"\xFF\xD9")
        if eoi_idx != -1 and eoi_idx <= 4094:
            tail_bytes = block[: eoi_idx + 2]
            first_rsts, first_clean = _count_valid_jpeg_rsts(tail_bytes[: min(512, len(tail_bytes))])
            rst_cnt, clean_t = _count_valid_jpeg_rsts(tail_bytes)
            if clean_t and rst_cnt >= 2 and first_clean and (len(tail_bytes) <= 512 or first_rsts >= 2):
                orphan_tails.append((sec, sec + len(tail_bytes), tail_bytes))

        # Check multi-sector middle entropy fragments (512B, 1024B, 1536B, 2048B) independently
        first_sec = block[:512]
        rst_cnt1, clean1 = _count_valid_jpeg_rsts(first_sec)
        if clean1 and rst_cnt1 >= 2:
            # Grow up to consecutive clean sectors with rich sequential RST density
            best_len = 512
            for probe_len in (1024, 1536, 2048):
                if sec + probe_len > image_size:
                    break
                sub = block[:probe_len]
                rst_n, clean_n = _count_valid_jpeg_rsts(sub)
                if clean_n and rst_n >= rst_cnt1 + 3:
                    best_len = probe_len
                    rst_cnt1 = rst_n
                else:
                    break
            orphan_mids.append((sec, sec + best_len, block[:best_len]))

        sec += 512

    if not orphan_tails:
        return None

    valid_solutions: list[tuple[list[tuple[int, int]], bytes]] = []
    seen_frag_starts: set[tuple[int, ...]] = set()

    def try_jpeg(frags: list[tuple[int, int]], raw: bytes) -> bool:
        starts_key = tuple(s for s, _ in frags)
        if starts_key in seen_frag_starts:
            return False
        rst_cnt, clean_ent = _count_valid_jpeg_rsts(raw[sos_off:])
        if not clean_ent:
            return False
        if expected_rst_total is not None and rst_cnt != expected_rst_total:
            return False
        try:
            im = Image.open(io.BytesIO(raw))
            im.load()
            if im.width > 0 and im.height > 0:
                seen_frag_starts.add(starts_key)
                valid_solutions.append((frags, raw))
                return True
        except Exception:
            return False
        return False

    # Test 2-fragment (prefix + tail) then 3-fragment (prefix + mid + tail), shortest-first
    for p_end, p_bytes in prefix_candidates:
        for t_start, t_end, tb in orphan_tails[:10]:
            if _overlaps_any(t_start, [(start_offset, p_end)]):
                continue
            try_jpeg([(start_offset, p_end), (t_start, t_end)], p_bytes + tb)
            if len(valid_solutions) >= 2:
                break
        if valid_solutions:
            break

    if not valid_solutions and orphan_mids:
        for p_end, p_bytes in prefix_candidates:
            for m_start, m_end, mb in orphan_mids[:10]:
                if _overlaps_any(m_start, [(start_offset, p_end)]):
                    continue
                for t_start, t_end, tb in orphan_tails[:10]:
                    if _overlaps_any(t_start, [(start_offset, p_end), (m_start, m_end)]):
                        continue
                    try_jpeg(
                        [(start_offset, p_end), (m_start, m_end), (t_start, t_end)],
                        p_bytes + mb + tb,
                    )
                    if len(valid_solutions) >= 2:
                        break
                if len(valid_solutions) >= 2:
                    break
            if len(valid_solutions) >= 2:
                break

    if not valid_solutions:
        return None

    frags, assembled = valid_solutions[0]
    ambiguity = len(valid_solutions) > 1
    status = "PARTIAL" if ambiguity else "VALIDATED"
    im = Image.open(io.BytesIO(assembled))
    meta = {
        "width": im.width,
        "height": im.height,
        "pillow_decoded": True,
        "fragment_offsets": [[s, e] for s, e in frags],
        "ambiguity_detected": ambiguity,
    }
    conf, factors = score_candidate_confidence(
        "JPEG",
        status,
        assembled,
        meta,
        is_fragmented=True,
        fragment_count=len(frags),
        ambiguity_detected=ambiguity,
    )
    frag_records = [
        {
            "seq_index": idx,
            "start_offset": s,
            "end_offset": e,
            "length": e - s,
            "fragment_sha256": hashlib.sha256(_read_slice(fh, s, e - s)).hexdigest(),
            "confidence_note": "JPEG RST/EOI Pillow decode verified",
        }
        for idx, (s, e) in enumerate(frags)
    ]
    return {
        "file_type": "JPEG",
        "start_offset": frags[0][0],
        "end_offset": frags[-1][1],
        "carved_size": len(assembled),
        "candidate_sha256": hashlib.sha256(assembled).hexdigest(),
        "validation_status": status,
        "validation_detail": (
            f"Reconstructed {len(frags)}-fragment JPEG via Restart Marker alignment + Pillow full decode"
            + (" (multiple candidate paths matched: AMBIGUOUS)." if ambiguity else ".")
        ),
        "metadata": meta,
        "confidence_score": conf,
        "confidence_factors": factors,
        "is_fragmented": True,
        "fragment_count": len(frags),
        "reconstruction_method": "JPEG_RST_ENTROPY_REASSEMBLY",
        "fragments": frag_records,
    }


_OBJ_START_RE = re.compile(rb"^(\d+)\s+0\s+obj\b")


def reconstruct_fragmented_pdf(
    fh: BinaryIO,
    start_offset: int,
    image_size: int,
    claimed_ranges: list[tuple[int, int]],
) -> dict | None:
    """
    Blindly reconstructs a fragmented PDF by locating header prefix, orphan `<N> 0 obj` blocks,
    and an `xref ... startxref ... %%EOF` trailer block across unclaimed sectors, verifying xref alignment.
    """
    head = _read_slice(fh, start_offset, min(4096, image_size - start_offset))
    if not head.startswith(b"%PDF-"):
        return None

    # Find where contiguous valid PDF objects end inside prefix (scan to last 'endobj\n')
    last_endobj = head.rfind(b"endobj\n")
    if last_endobj == -1:
        return None
    p1_end = start_offset + last_endobj + len(b"endobj\n")
    p1_bytes = _read_slice(fh, start_offset, p1_end - start_offset)

    # Scan unclaimed sectors for orphan PDF object segments and xref/EOF tails
    mid_blocks: list[tuple[int, int, int, bytes]] = []  # (min_obj_id, start, end, bytes)
    tail_blocks: list[tuple[int, int, bytes]] = []

    sec = 0
    while sec < image_size:
        if _overlaps_any(sec, claimed_ranges) or (start_offset <= sec < p1_end):
            sec += 512
            continue
        peek = _read_slice(fh, sec, min(4096, image_size - sec))
        m_obj = _OBJ_START_RE.match(peek)
        if m_obj:
            le = peek.rfind(b"endobj\n")
            if le != -1:
                frag_bytes = peek[: le + len(b"endobj\n")]
                mid_blocks.append((int(m_obj.group(1)), sec, sec + len(frag_bytes), frag_bytes))
                sec = ((sec + len(frag_bytes) + 511) // 512) * 512
                continue
        if peek.startswith(b"xref\n") or (b"\nxref\n" in peek and b"%%EOF" in peek):
            eof_idx = peek.find(b"%%EOF")
            if eof_idx != -1:
                eof_end = eof_idx + len(b"%%EOF")
                if peek[eof_end : eof_end + 1] == b"\n":
                    eof_end += 1
                tail_bytes = peek[:eof_end]
                tail_blocks.append((sec, sec + len(tail_bytes), tail_bytes))
                sec = ((sec + len(tail_bytes) + 511) // 512) * 512
                continue
        sec += 512

    if not tail_blocks:
        return None

    # Sort middle object blocks by PDF object number (reconstructs shuffled fragments cleanly!)
    mid_blocks.sort(key=lambda x: x[0])

    # Try p1 + tail, or p1 + sorted mid_blocks + tail, verifying exact startxref offset match!
    candidates_to_try: list[tuple[list[tuple[int, int]], bytes]] = [
        ([(start_offset, p1_end), (t_s, t_e)], p1_bytes + t_b)
        for t_s, t_e, t_b in tail_blocks
    ]
    if mid_blocks:
        ordered_mids = [(s, e) for _, s, e, _ in mid_blocks]
        mid_joined = b"".join(mb for _, _, _, mb in mid_blocks)
        for t_s, t_e, t_b in tail_blocks:
            candidates_to_try.insert(0, ([(start_offset, p1_end)] + ordered_mids + [(t_s, t_e)], p1_bytes + mid_joined + t_b))

    for frags, assembled in candidates_to_try:
        m = re.search(rb"startxref\s+(\d+)\s*%%EOF", assembled)
        if m:
            xref_off = int(m.group(1).decode("ascii"))
            if 0 <= xref_off < len(assembled) and assembled[xref_off : xref_off + 4] == b"xref":
                meta = {
                    "pdf_version": head[5:8].decode("ascii", "replace"),
                    "xref_offset_valid": True,
                    "has_eof": True,
                    "fragment_offsets": [[s, e] for s, e in frags],
                    "ambiguity_detected": False,
                }
                conf, factors = score_candidate_confidence(
                    "PDF",
                    "VALIDATED",
                    assembled,
                    meta,
                    is_fragmented=True,
                    fragment_count=len(frags),
                    ambiguity_detected=False,
                )
                frag_records = [
                    {
                        "seq_index": idx,
                        "start_offset": s,
                        "end_offset": e,
                        "length": e - s,
                        "fragment_sha256": hashlib.sha256(_read_slice(fh, s, e - s)).hexdigest(),
                        "confidence_note": "PDF object sequence + startxref alignment verified",
                    }
                    for idx, (s, e) in enumerate(frags)
                ]
                return {
                    "file_type": "PDF",
                    "start_offset": frags[0][0],
                    "end_offset": frags[-1][1],
                    "carved_size": len(assembled),
                    "candidate_sha256": hashlib.sha256(assembled).hexdigest(),
                    "validation_status": "VALIDATED",
                    "validation_detail": f"Reconstructed {len(frags)}-fragment PDF via object numbering + startxref/xref alignment.",
                    "metadata": meta,
                    "confidence_score": conf,
                    "confidence_factors": factors,
                    "is_fragmented": True,
                    "fragment_count": len(frags),
                    "reconstruction_method": "PDF_OBJ_XREF_REASSEMBLY",
                    "fragments": frag_records,
                }

    return None
