import struct
from typing import BinaryIO

_MBR_TYPE_NAMES = {
    0x00: "Empty",
    0x04: "FAT16 <32M",
    0x06: "FAT16",
    0x07: "NTFS / exFAT",
    0x0B: "FAT32 (CHS)",
    0x0C: "FAT32 (LBA)",
    0x82: "Linux Swap",
    0x83: "Linux Native (ext2/3/4)",
    0xEE: "GPT Protective MBR",
}


def parse_partition_table(fh: BinaryIO, image_size: int) -> dict:
    """Parses MBR or GPT partition layout from a read-only binary stream."""
    if image_size < 512:
        return {"scheme": "RAW_NO_PARTITIONS", "partitions": []}

    fh.seek(0)
    sector0 = fh.read(512)
    if len(sector0) < 512 or sector0[510:512] != b"\x55\xAA":
        return {"scheme": "RAW_NO_PARTITIONS", "partitions": []}

    # Check if sector 0 is actually a VBR (e.g., FAT32/NTFS superfloppy with no MBR)
    oem = sector0[3:11]
    if oem in (b"NTFS    ", b"EXFAT   ") or b"FAT32" in sector0[82:90]:
        return {
            "scheme": "SUPERFLOPPY_VBR",
            "partitions": [
                {
                    "index": 1,
                    "type_code": "VBR",
                    "type_name": oem.decode("ascii", "replace").strip() or "FAT32",
                    "bootable": True,
                    "start_lba": 0,
                    "sector_count": image_size // 512,
                    "byte_offset": 0,
                    "byte_size": image_size,
                }
            ],
        }

    partitions: list[dict] = []
    has_gpt_protective = False

    for i in range(4):
        entry = sector0[446 + i * 16 : 462 + i * 16]
        boot_flag, ptype, start_lba, sector_cnt = struct.unpack("<B3xB3xII", entry)
        if ptype == 0x00 or sector_cnt == 0:
            continue
        if ptype == 0xEE:
            has_gpt_protective = True
        partitions.append(
            {
                "index": len(partitions) + 1,
                "type_code": f"0x{ptype:02X}",
                "type_name": _MBR_TYPE_NAMES.get(ptype, f"Type 0x{ptype:02X}"),
                "bootable": boot_flag == 0x80,
                "start_lba": start_lba,
                "sector_count": sector_cnt,
                "byte_offset": start_lba * 512,
                "byte_size": sector_cnt * 512,
            }
        )

    # Check GPT header at LBA 1 if protective MBR exists
    if has_gpt_protective and image_size >= 1024:
        fh.seek(512)
        lba1 = fh.read(512)
        if lba1[:8] == b"EFI PART":
            part_entry_lba, num_entries, entry_size = struct.unpack("<QII", lba1[72:88])
            gpt_parts: list[dict] = []
            entry_base = part_entry_lba * 512
            max_read = min(num_entries, 128)
            if entry_base + max_read * entry_size <= image_size:
                fh.seek(entry_base)
                raw_entries = fh.read(max_read * entry_size)
                for idx in range(max_read):
                    chunk = raw_entries[idx * entry_size : (idx + 1) * entry_size]
                    if len(chunk) < 128:
                        break
                    type_guid = chunk[0:16]
                    if type_guid == b"\x00" * 16:
                        continue
                    first_lba, last_lba = struct.unpack("<QQ", chunk[32:48])
                    name_raw = chunk[56:128].decode("utf-16-le", "replace").rstrip("\x00")
                    sec_cnt = max(0, last_lba - first_lba + 1)
                    gpt_parts.append(
                        {
                            "index": len(gpt_parts) + 1,
                            "type_code": type_guid.hex()[:16],
                            "type_name": name_raw or "GPT Partition",
                            "bootable": False,
                            "start_lba": first_lba,
                            "sector_count": sec_cnt,
                            "byte_offset": first_lba * 512,
                            "byte_size": sec_cnt * 512,
                        }
                    )
            if gpt_parts:
                return {"scheme": "GPT", "partitions": gpt_parts}

    return {
        "scheme": "MBR" if partitions else "RAW_NO_PARTITIONS",
        "partitions": partitions,
    }
