import struct

from backend.fixtures.sample_builders import (
    build_valid_docx,
    build_valid_jpeg,
    build_valid_pdf,
    build_valid_png,
)


def _fat32_83_name(name: str) -> bytes:
    stem, _, ext = name.partition(".")
    s = stem.upper().ljust(8, " ")[:8]
    e = ext.upper().ljust(3, " ")[:3]
    return (s + e).encode("ascii", "replace")


def build_synthetic_fat32_disk_image(
    fixture_id: str,
    size_kb: int = 512,
    quick_formatted: bool = False,
) -> tuple[bytes, list[dict]]:
    """
    Constructs a realistic MBR + FAT32 synthetic disk image (.img) with genuine
    boot sector, FAT tables, root directory entries, and embedded files.
    When quick_formatted=True, FAT & root directory entries are zeroed/deleted
    while file payload clusters remain intact for metadata-independent carving tests.
    """
    total_size = max(512, size_kb) * 1024
    buf = bytearray(total_size)

    part_lba = 2
    part_offset = part_lba * 512
    part_sectors = (total_size - part_offset) // 512

    # 1. MBR at sector 0 pointing Partition 1 (0x0C FAT32 LBA) to LBA 2
    struct.pack_into("<B3xB3xII", buf, 446, 0x80, 0x0C, part_lba, part_sectors)
    buf[510:512] = b"\x55\xAA"

    # 2. FAT32 VBR at LBA 2
    bytes_per_sector = 512
    sectors_per_cluster = 2  # 1024-byte clusters
    cluster_size = bytes_per_sector * sectors_per_cluster
    reserved_sectors = 4
    num_fats = 2
    fat_sectors = 16
    root_cluster = 2

    buf[part_offset : part_offset + 3] = b"\xEB\x58\x90"
    buf[part_offset + 3 : part_offset + 11] = b"MSDOS5.0"
    struct.pack_into("<HBHB", buf, part_offset + 11, bytes_per_sector, sectors_per_cluster, reserved_sectors, num_fats)
    buf[part_offset + 21] = 0xF8
    struct.pack_into("<II", buf, part_offset + 32, part_sectors, fat_sectors)
    struct.pack_into("<IHH", buf, part_offset + 44, root_cluster, 1, 6)
    buf[part_offset + 66] = 0x29
    buf[part_offset + 71 : part_offset + 82] = b"STRIVEFAT32"
    buf[part_offset + 82 : part_offset + 90] = b"FAT32   "
    buf[part_offset + 510 : part_offset + 512] = b"\x55\xAA"

    fat1_off = part_offset + reserved_sectors * bytes_per_sector
    fat2_off = fat1_off + fat_sectors * bytes_per_sector
    data_off = fat2_off + fat_sectors * bytes_per_sector

    # Reserve cluster 0, 1, and root cluster 2 EOC
    for foff in (fat1_off, fat2_off):
        struct.pack_into("<III", buf, foff, 0x0FFFFFF8, 0x0FFFFFFF, 0x0FFFFFFF)

    samples = [
        ("JPEG", "IMG001.JPG", build_valid_jpeg(seed=9, blocks_per_side=8)),
        ("PNG", "PIC002.PNG", build_valid_png(seed=14, width=32, height=32)),
        ("PDF", "DOC003.PDF", build_valid_pdf("STRIVE FAT32 Forensic Exhibit", fixture_id)),
        ("DOCX", "REP004.DOC", build_valid_docx("STRIVE Formatted Volume Exhibit", fixture_id)),
    ]

    next_cluster = 4
    embedded: list[dict] = []
    dir_base = data_off  # root_cluster = 2 maps to data_off

    for idx, (ftype, short_name, payload) in enumerate(samples):
        clusters_needed = max(1, (len(payload) + cluster_size - 1) // cluster_size)
        first_c = next_cluster
        start_byte = data_off + (first_c - 2) * cluster_size
        end_byte = start_byte + len(payload)
        buf[start_byte:end_byte] = payload

        # Write FAT chain
        for c in range(first_c, first_c + clusters_needed):
            val = 0x0FFFFFFF if c == first_c + clusters_needed - 1 else c + 1
            for foff in (fat1_off, fat2_off):
                struct.pack_into("<I", buf, foff + c * 4, val)

        # Write 32-byte FAT directory entry in root cluster (mark last entry 0xE5 if deleted test)
        rec_off = dir_base + idx * 32
        raw_83 = _fat32_83_name(short_name)
        if quick_formatted:
            # Quick-format zeroes directory + FAT entries, leaving raw payload clusters untouched
            buf[rec_off : rec_off + 32] = b"\x00" * 32
        else:
            if idx == len(samples) - 1:
                raw_83 = b"\xE5" + raw_83[1:]  # Simulate 1 deleted directory entry alongside live entries
            buf[rec_off : rec_off + 11] = raw_83
            buf[rec_off + 11] = 0x20
            struct.pack_into("<H4xHI", buf, rec_off + 20, (first_c >> 16) & 0xFFFF, first_c & 0xFFFF, len(payload))

        embedded.append(
            {
                "file_type": ftype,
                "original_filename": short_name,
                "start_offset": start_byte,
                "end_offset": end_byte,
                "file_size": len(payload),
                "first_cluster": first_c,
                "clusters": clusters_needed,
            }
        )
        next_cluster += clusters_needed + 2  # Leave unallocated gap between files

    if quick_formatted:
        # Clear FAT entries >= cluster 3 while preserving boot sector so partition still parses as FAT32
        for foff in (fat1_off, fat2_off):
            buf[foff + 12 : foff + fat_sectors * bytes_per_sector] = b"\x00" * (fat_sectors * bytes_per_sector - 12)

    return bytes(buf), embedded


def build_synthetic_ntfs_test_image(size_kb: int = 256) -> bytes:
    """Constructs a minimal valid NTFS partition + 2 $MFT records for filesystem parser tests."""
    buf = bytearray(size_kb * 1024)
    part_lba = 2
    part_off = part_lba * 512
    part_sectors = (len(buf) - part_off) // 512
    struct.pack_into("<B3xB3xII", buf, 446, 0x80, 0x07, part_lba, part_sectors)
    buf[510:512] = b"\x55\xAA"

    buf[part_off + 3 : part_off + 11] = b"NTFS    "
    struct.pack_into("<HB", buf, part_off + 11, 512, 2)  # 1024B clusters
    struct.pack_into("<Q", buf, part_off + 48, 4)  # MFT at cluster 4
    buf[part_off + 510 : part_off + 512] = b"\x55\xAA"

    mft_off = part_off + 4 * 1024
    for idx, (fname, flags) in enumerate([("$MFT", 0x01), ("DELETED_EXHIBIT.PDF", 0x00)]):
        rec_off = mft_off + idx * 1024
        buf[rec_off : rec_off + 4] = b"FILE"
        struct.pack_into("<HH", buf, rec_off + 20, 56, flags)
        fn_utf16 = fname.encode("utf-16-le")
        attr_len = 24 + 66 + len(fn_utf16)
        struct.pack_into("<II", buf, rec_off + 56, 0x30, attr_len)
        struct.pack_into("<H", buf, rec_off + 56 + 20, 24)
        buf[rec_off + 56 + 24 + 64] = len(fname)
        buf[rec_off + 56 + 24 + 66 : rec_off + 56 + 24 + 66 + len(fn_utf16)] = fn_utf16
        struct.pack_into("<I", buf, rec_off + 56 + attr_len, 0xFFFFFFFF)

    return bytes(buf)


def build_synthetic_ext4_test_image(volume_name: str = "STRIVE_EXT4", size_kb: int = 128) -> bytes:
    """Constructs a minimal valid ext4 superblock container at offset 1024."""
    buf = bytearray(size_kb * 1024)
    sb_off = 1024
    struct.pack_into("<II", buf, sb_off, 256, (size_kb * 1024) // 4096)
    struct.pack_into("<I", buf, sb_off + 24, 2)  # 4096B blocks
    struct.pack_into("<H", buf, sb_off + 56, 0xEF53)
    raw_name = volume_name.encode("utf-8")[:16]
    buf[sb_off + 120 : sb_off + 120 + len(raw_name)] = raw_name
    return bytes(buf)
