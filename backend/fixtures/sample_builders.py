import io
import sqlite3
import struct
import tempfile
from pathlib import Path
import zipfile
import zlib

# Standard JPEG Annex K Luminance Quantization Table (zig-zag order)
_STD_LUMINANCE_QTABLE = bytes(
    [
        16, 11, 10, 16, 24, 40, 51, 61,
        12, 12, 14, 19, 26, 58, 60, 55,
        14, 13, 16, 24, 40, 57, 69, 56,
        14, 17, 22, 29, 51, 87, 80, 62,
        18, 22, 37, 56, 68, 109, 103, 77,
        24, 35, 55, 64, 81, 104, 113, 92,
        49, 64, 78, 87, 103, 121, 120, 101,
        72, 92, 95, 98, 112, 100, 103, 99,
    ]
)

# Standard JPEG Annex K Luminance DC Huffman table
_DC_COUNTS = bytes([0, 1, 5, 1, 1, 1, 1, 1, 1, 0, 0, 0, 0, 0, 0, 0])
_DC_VALS = bytes([0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11])

# Standard JPEG Annex K Luminance AC Huffman table
_AC_COUNTS = bytes([0, 2, 1, 3, 3, 2, 4, 3, 5, 5, 4, 4, 0, 0, 1, 125])
_AC_VALS = bytes(
    [
        0x01, 0x02, 0x03, 0x00, 0x04, 0x11, 0x05, 0x12,
        0x21, 0x31, 0x41, 0x06, 0x13, 0x51, 0x61, 0x07,
        0x22, 0x71, 0x14, 0x32, 0x81, 0x91, 0xA1, 0x08,
        0x23, 0x42, 0xB1, 0xC1, 0x15, 0x52, 0xD1, 0xF0,
        0x24, 0x33, 0x62, 0x72, 0x82, 0x09, 0x0A, 0x16,
        0x17, 0x18, 0x19, 0x1A, 0x25, 0x26, 0x27, 0x28,
        0x29, 0x2A, 0x34, 0x35, 0x36, 0x37, 0x38, 0x39,
        0x3A, 0x43, 0x44, 0x45, 0x46, 0x47, 0x48, 0x49,
        0x4A, 0x53, 0x54, 0x55, 0x56, 0x57, 0x58, 0x59,
        0x5A, 0x63, 0x64, 0x65, 0x66, 0x67, 0x68, 0x69,
        0x6A, 0x73, 0x74, 0x75, 0x76, 0x77, 0x78, 0x79,
        0x7A, 0x83, 0x84, 0x85, 0x86, 0x87, 0x88, 0x89,
        0x8A, 0x92, 0x93, 0x94, 0x95, 0x96, 0x97, 0x98,
        0x99, 0x9A, 0xA2, 0xA3, 0xA4, 0xA5, 0xA6, 0xA7,
        0xA8, 0xA9, 0xAA, 0xB2, 0xB3, 0xB4, 0xB5, 0xB6,
        0xB7, 0xB8, 0xB9, 0xBA, 0xC2, 0xC3, 0xC4, 0xC5,
        0xC6, 0xC7, 0xC8, 0xC9, 0xCA, 0xD2, 0xD3, 0xD4,
        0xD5, 0xD6, 0xD7, 0xD8, 0xD9, 0xDA, 0xE1, 0xE2,
        0xE3, 0xE4, 0xE5, 0xE6, 0xE7, 0xE8, 0xE9, 0xEA,
        0xF1, 0xF2, 0xF3, 0xF4, 0xF5, 0xF6, 0xF7, 0xF8,
        0xF9, 0xFA,
    ]
)


def _build_huffman_codes(counts: bytes, vals: bytes) -> dict[int, tuple[int, int]]:
    codes: dict[int, tuple[int, int]] = {}
    code = 0
    idx = 0
    for bit_len in range(1, 17):
        for _ in range(counts[bit_len - 1]):
            sym = vals[idx]
            codes[sym] = (code, bit_len)
            code += 1
            idx += 1
        code <<= 1
    return codes


_DC_CODES = _build_huffman_codes(_DC_COUNTS, _DC_VALS)
_AC_CODES = _build_huffman_codes(_AC_COUNTS, _AC_VALS)


class _JpegBitWriter:
    def __init__(self) -> None:
        self._buf = bytearray()
        self._acc = 0
        self._bits = 0

    def write_bits(self, value: int, length: int) -> None:
        for i in range(length - 1, -1, -1):
            bit = (value >> i) & 1
            self._acc = (self._acc << 1) | bit
            self._bits += 1
            if self._bits == 8:
                self._buf.append(self._acc)
                if self._acc == 0xFF:
                    self._buf.append(0x00)  # JPEG byte stuffing
                self._acc = 0
                self._bits = 0

    def flush(self) -> bytes:
        if self._bits > 0:
            pad_len = 8 - self._bits
            self.write_bits((1 << pad_len) - 1, pad_len)
        return bytes(self._buf)


def build_valid_jpeg(seed: int = 1, blocks_per_side: int = 8) -> bytes:
    """Builds a valid JFIF baseline grayscale JPEG with byte-stuffed scan data."""
    width = blocks_per_side * 8
    height = blocks_per_side * 8

    out = bytearray()
    # SOI
    out.extend(b"\xFF\xD8")
    # APP0 JFIF
    out.extend(
        b"\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00"
    )
    # DQT (table 0)
    out.extend(b"\xFF\xDB\x00\x43\x00")
    out.extend(_STD_LUMINANCE_QTABLE)
    # SOF0 (8-bit, height, width, 1 component)
    out.extend(b"\xFF\xC0")
    out.extend(struct.pack(">HBHHBBBB", 11, 8, height, width, 1, 1, 0x11, 0))
    # DHT DC table 0
    out.extend(b"\xFF\xC4")
    out.extend(struct.pack(">HB", 3 + 16 + len(_DC_VALS), 0x00))
    out.extend(_DC_COUNTS)
    out.extend(_DC_VALS)
    # DHT AC table 0
    out.extend(b"\xFF\xC4")
    out.extend(struct.pack(">HB", 3 + 16 + len(_AC_VALS), 0x10))
    out.extend(_AC_COUNTS)
    out.extend(_AC_VALS)
    # SOS (1 component: id=1, DC=0/AC=0)
    out.extend(b"\xFF\xDA\x00\x08\x01\x01\x00\x00\x3F\x00")

    writer = _JpegBitWriter()
    eob_code, eob_len = _AC_CODES[0x00]
    total_blocks = blocks_per_side * blocks_per_side
    for blk_idx in range(total_blocks):
        # Deterministic DC delta across blocks (-2..+2)
        diff = ((blk_idx + seed) % 5) - 2
        if diff == 0:
            dc_code, dc_len = _DC_CODES[0]
            writer.write_bits(dc_code, dc_len)
        else:
            mag = abs(diff)
            cat = mag.bit_length()
            dc_code, dc_len = _DC_CODES[cat]
            writer.write_bits(dc_code, dc_len)
            bits = diff if diff > 0 else ((1 << cat) - 1 + diff)
            writer.write_bits(bits, cat)
        # End-of-block for AC coefficients
        writer.write_bits(eob_code, eob_len)

    out.extend(writer.flush())
    # EOI
    out.extend(b"\xFF\xD9")
    return bytes(out)


def _png_chunk(chunk_type: bytes, data: bytes) -> bytes:
    crc = zlib.crc32(chunk_type + data) & 0xFFFFFFFF
    return struct.pack(">I", len(data)) + chunk_type + data + struct.pack(">I", crc)


def build_valid_png(seed: int = 1, width: int = 32, height: int = 32) -> bytes:
    """Builds a valid RGB PNG image with genuine zlib IDAT stream and CRC32 chunks."""
    signature = b"\x89PNG\r\n\x1a\n"
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)

    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)  # Filter type 0 (None)
        for x in range(width):
            r = (x * 7 + seed * 31) % 256
            g = (y * 9 + seed * 17) % 256
            b = ((x + y) * 5 + seed * 43) % 256
            raw_rows.extend((r, g, b))

    compressed = zlib.compress(bytes(raw_rows), level=6)
    return (
        signature
        + _png_chunk(b"IHDR", ihdr_data)
        + _png_chunk(b"IDAT", compressed)
        + _png_chunk(b"IEND", b"")
    )


def build_valid_pdf(title_text: str, fixture_id: str) -> bytes:
    """Builds a valid PDF 1.4 document with exact byte offsets in its xref table."""
    safe_text = (
        title_text.replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
    )
    safe_fixture = (
        fixture_id.replace("\\", "\\\\")
        .replace("(", "\\(")
        .replace(")", "\\)")
    )
    stream_body = (
        f"BT /F1 14 Tf 50 740 Td ({safe_text}) Tj "
        f"0 -24 Td (Fixture ID: {safe_fixture}) Tj ET\n"
    ).encode("ascii")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n"
        ),
        (
            f"4 0 obj\n<< /Length {len(stream_body)} >>\nstream\n".encode("ascii")
            + stream_body
            + b"endstream\nendobj\n"
        ),
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
    ]

    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = []
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)

    xref_offset = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    buf.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(buf)


def build_fragmentable_png(
    seed: int = 11, width: int = 128, height: int = 128, idat_chunk_size: int = 1024
) -> bytes:
    """Builds a multi-IDAT RGB PNG suitable for multi-cluster fragmentation tests."""
    signature = b"\x89PNG\r\n\x1a\n"
    ihdr_data = struct.pack(">IIBBBBB", width, height, 8, 2, 0, 0, 0)
    raw_rows = bytearray()
    for y in range(height):
        raw_rows.append(0)
        for x in range(width):
            raw_rows.append((x * 11 + y * 3 + seed * 29) % 256)
            raw_rows.append((y * 13 + x * 5 + seed * 17) % 256)
            raw_rows.append(((x ^ y) * 7 + seed * 41) % 256)

    compressed = zlib.compress(bytes(raw_rows), level=6)
    idat_chunks = bytearray()
    for off in range(0, len(compressed), idat_chunk_size):
        idat_chunks.extend(_png_chunk(b"IDAT", compressed[off : off + idat_chunk_size]))

    return signature + _png_chunk(b"IHDR", ihdr_data) + bytes(idat_chunks) + _png_chunk(b"IEND", b"")


def build_fragmentable_jpeg(
    seed: int = 7, blocks_per_side: int = 40, restart_interval: int = 16
) -> bytes:
    """Builds a JFIF JPEG with DRI/RSTn restart markers spanning multiple 512B/1KB blocks."""
    width = blocks_per_side * 8
    height = blocks_per_side * 8

    out = bytearray(b"\xFF\xD8")
    out.extend(b"\xFF\xE0\x00\x10JFIF\x00\x01\x01\x00\x00\x01\x00\x01\x00\x00")
    out.extend(b"\xFF\xDB\x00\x43\x00")
    out.extend(_STD_LUMINANCE_QTABLE)
    out.extend(b"\xFF\xC0")
    out.extend(struct.pack(">HBHHBBBB", 11, 8, height, width, 1, 1, 0x11, 0))
    # DRI marker (restart interval)
    out.extend(b"\xFF\xDD\x00\x04")
    out.extend(struct.pack(">H", restart_interval))
    # DHT DC + AC
    out.extend(b"\xFF\xC4")
    out.extend(struct.pack(">HB", 3 + 16 + len(_DC_VALS), 0x00))
    out.extend(_DC_COUNTS)
    out.extend(_DC_VALS)
    out.extend(b"\xFF\xC4")
    out.extend(struct.pack(">HB", 3 + 16 + len(_AC_VALS), 0x10))
    out.extend(_AC_COUNTS)
    out.extend(_AC_VALS)
    # SOS
    out.extend(b"\xFF\xDA\x00\x08\x01\x01\x00\x00\x3F\x00")

    writer = _JpegBitWriter()
    eob_code, eob_len = _AC_CODES[0x00]
    ac_nonzero_code, ac_nonzero_len = _AC_CODES[0x11]
    total_blocks = blocks_per_side * blocks_per_side
    rst_idx = 0

    for blk_idx in range(total_blocks):
        if blk_idx > 0 and (blk_idx % restart_interval) == 0:
            out.extend(writer.flush())
            out.extend(bytes([0xFF, 0xD0 + (rst_idx % 8)]))
            rst_idx += 1
            writer = _JpegBitWriter()
        diff = ((blk_idx * 3 + seed) % 7) - 3
        if diff == 0:
            dc_code, dc_len = _DC_CODES[0]
            writer.write_bits(dc_code, dc_len)
        else:
            mag = abs(diff)
            cat = mag.bit_length()
            dc_code, dc_len = _DC_CODES[cat]
            writer.write_bits(dc_code, dc_len)
            bits = diff if diff > 0 else ((1 << cat) - 1 + diff)
            writer.write_bits(bits, cat)
        writer.write_bits(ac_nonzero_code, ac_nonzero_len)
        writer.write_bits(1, 1)
        writer.write_bits(eob_code, eob_len)

    out.extend(writer.flush())
    out.extend(b"\xFF\xD9")
    return bytes(out)


def build_fragmentable_pdf(
    title_text: str, fixture_id: str, line_count: int = 36
) -> bytes:
    """Builds a multi-object PDF 1.4 with /Info metadata spanning multiple sectors."""
    safe_title = title_text.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")
    safe_fix = fixture_id.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    lines = [
        f"BT /F1 12 Tf 50 740 Td ({safe_title} - {safe_fix}) Tj",
    ]
    for idx in range(1, line_count + 1):
        lines.append(
            f"0 -16 Td (Forensic Exhibit Record #{idx:02d} - Controlled Sector Block Payload {idx * 173}) Tj"
        )
    lines.append("ET\n")
    stream_body = "\n".join(lines).encode("ascii")

    objects = [
        b"1 0 obj\n<< /Type /Catalog /Pages 2 0 R >>\nendobj\n",
        b"2 0 obj\n<< /Type /Pages /Kids [3 0 R] /Count 1 >>\nendobj\n",
        (
            b"3 0 obj\n<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] "
            b"/Contents 4 0 R /Resources << /Font << /F1 5 0 R >> >> >>\nendobj\n"
        ),
        (
            f"4 0 obj\n<< /Length {len(stream_body)} >>\nstream\n".encode("ascii")
            + stream_body
            + b"endstream\nendobj\n"
        ),
        b"5 0 obj\n<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica >>\nendobj\n",
        (
            f"6 0 obj\n<< /Title ({safe_title}) /Author (Examiner Alex Rivera) "
            f"/Creator (STRIVE Forensics Fixture Generator) >>\nendobj\n"
        ).encode("ascii"),
    ]

    buf = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
    offsets: list[int] = []
    for obj in objects:
        offsets.append(len(buf))
        buf.extend(obj)

    xref_offset = len(buf)
    buf.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
    buf.extend(b"0000000000 65535 f \n")
    for off in offsets:
        buf.extend(f"{off:010d} 00000 n \n".encode("ascii"))

    buf.extend(
        (
            f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R /Info 6 0 R >>\n"
            f"startxref\n{xref_offset}\n%%EOF\n"
        ).encode("ascii")
    )
    return bytes(buf)


def build_valid_gif(seed: int = 1, width: int = 16, height: int = 16) -> bytes:
    """Builds a minimal valid GIF89a image via Pillow in memory."""
    from PIL import Image

    img = Image.new("RGB", (width, height))
    px = img.load()
    for y in range(height):
        for x in range(width):
            px[x, y] = ((x * 15 + seed * 23) % 256, (y * 15 + seed * 11) % 256, 180)
    out = io.BytesIO()
    img.convert("P").save(out, format="GIF")
    return out.getvalue()


def build_valid_bmp(seed: int = 1, width: int = 16, height: int = 16) -> bytes:
    """Builds a minimal valid uncompressed 24-bit BMP image."""
    from PIL import Image

    img = Image.new("RGB", (width, height))
    px = img.load()
    for y in range(height):
        for x in range(width):
            px[x, y] = ((x * 13 + seed * 19) % 256, (y * 13 + seed * 7) % 256, 120)
    out = io.BytesIO()
    img.save(out, format="BMP")
    return out.getvalue()


def build_valid_zip(fixture_id: str) -> bytes:
    """Builds a valid ZIP archive containing synthetic text & metadata entries."""
    out = io.BytesIO()
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("manifest.txt", f"STRIVE Synthetic ZIP Archive {fixture_id}\n")
        zf.writestr("notes/case_summary.txt", f"Synthetic payload data for {fixture_id}.\n")
    return out.getvalue()


def build_valid_docx(title_text: str, fixture_id: str) -> bytes:
    """Builds a valid minimal OOXML .docx container with docProps/core.xml metadata."""
    out = io.BytesIO()
    content_types = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
        '<Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/>'
        '<Default Extension="xml" ContentType="application/xml"/>'
        '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
        '<Override PartName="/docProps/core.xml" ContentType="application/vnd.openxmlformats-package.core-properties+xml"/>'
        "</Types>"
    )
    rels = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<Relationships xmlns="http://schemas.openxmlformats.org/package/2006/relationships">'
        '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
        '<Relationship Id="rId2" Type="http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties" Target="docProps/core.xml"/>'
        "</Relationships>"
    )
    document_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main">'
        f"<w:body><w:p><w:r><w:t>{title_text} ({fixture_id})</w:t></w:r></w:p></w:body>"
        "</w:document>"
    )
    core_xml = (
        '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
        '<cp:coreProperties xmlns:cp="http://schemas.openxmlformats.org/package/2006/metadata/core-properties" '
        'xmlns:dc="http://purl.org/dc/elements/1.1/">'
        f"<dc:title>{title_text}</dc:title>"
        "<dc:creator>Examiner Alex Rivera</dc:creator>"
        "</cp:coreProperties>"
    )
    with zipfile.ZipFile(out, "w", compression=zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("[Content_Types].xml", content_types)
        zf.writestr("_rels/.rels", rels)
        zf.writestr("word/document.xml", document_xml)
        zf.writestr("docProps/core.xml", core_xml)
    return out.getvalue()


def build_valid_sqlite(fixture_id: str) -> bytes:
    """Builds a valid SQLite 3 database binary buffer."""
    with tempfile.TemporaryDirectory() as tmp:
        dbp = Path(tmp) / "sample.db"
        conn = sqlite3.connect(str(dbp))
        try:
            conn.execute("CREATE TABLE evidence_notes (id INTEGER PRIMARY KEY, label TEXT, value TEXT)")
            for i in range(1, 6):
                conn.execute("INSERT INTO evidence_notes (label, value) VALUES (?, ?)", (fixture_id, f"Record {i}"))
            conn.commit()
        finally:
            conn.close()
        return dbp.read_bytes()


def build_valid_mp4(fixture_id: str) -> bytes:
    """Builds a minimal valid ISO Base Media (MP4) box container (ftyp + free + moov + mdat)."""
    def box(btype: bytes, body: bytes) -> bytes:
        return struct.pack(">I4s", 8 + len(body), btype) + body

    ftyp = box(b"ftyp", b"isom" + struct.pack(">I", 0x200) + b"isomiso2mp41")
    mvhd_body = struct.pack(">I", 0) + (b"\x00" * 92) + struct.pack(">I", 2)
    mvhd = box(b"mvhd", mvhd_body)
    moov = box(b"moov", mvhd)
    mdat = box(b"mdat", f"STRIVE-SYNTHETIC-MEDIA-{fixture_id}".encode("ascii").ljust(256, b"\x00"))
    return ftyp + moov + mdat


def build_valid_eml(fixture_id: str) -> bytes:
    """Builds a synthetic RFC-5322 MIME email artifact."""
    return (
        f"From: examiner@strive-forensics.local\r\n"
        f"To: forensics-lab@strive-forensics.local\r\n"
        f"Subject: Synthetic Evidence Item {fixture_id}\r\n"
        f"Date: Thu, 03 Dec 2026 12:00:00 +0000\r\n"
        f"Message-ID: <{fixture_id}@strive-forensics.local>\r\n"
        f"MIME-Version: 1.0\r\n"
        f"Content-Type: text/plain; charset=utf-8\r\n\r\n"
        f"Controlled synthetic email artifact for {fixture_id}.\r\n"
    ).encode("utf-8")


def build_valid_pe() -> bytes:
    """Builds a minimal valid DOS MZ + PE\\x00\\x00 COFF header stub (non-executable data)."""
    buf = bytearray(512)
    buf[0:2] = b"MZ"
    e_lfanew = 0x80
    struct.pack_into("<I", buf, 0x3C, e_lfanew)
    buf[e_lfanew : e_lfanew + 4] = b"PE\x00\x00"
    struct.pack_into("<HHIIIHH", buf, e_lfanew + 4, 0x8664, 1, 0, 0, 0, 0xF0, 0x2022)
    return bytes(buf)
