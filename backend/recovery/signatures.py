"""Modular signature registry for overlapping read-only file carving."""

# (file_type, magic_bytes, offset_within_header)
FILE_SIGNATURES: list[tuple[str, bytes, int]] = [
    ("JPEG", b"\xFF\xD8\xFF", 0),
    ("PNG", b"\x89PNG\r\n\x1a\n", 0),
    ("PDF", b"%PDF-", 0),
    ("GIF", b"GIF87a", 0),
    ("GIF", b"GIF89a", 0),
    ("BMP", b"BM", 0),
    ("ZIP", b"PK\x03\x04", 0),
    ("SQLITE", b"SQLite format 3\x00", 0),
    ("MP4", b"ftyp", 4),
    ("EML", b"From: ", 0),
    ("PE", b"MZ", 0),
    ("ELF", b"\x7fELF", 0),
]

MAX_SIGNATURE_WINDOW = max(len(sig) + rel_off for _, sig, rel_off in FILE_SIGNATURES)
