import struct
from pathlib import Path
from typing import BinaryIO

from backend.filesystems.partitions import parse_partition_table


def _parse_fat32(fh: BinaryIO, part_offset: int, part_size: int) -> dict:
    fh.seek(part_offset)
    bpb = fh.read(512)
    bytes_per_sector, sectors_per_cluster, reserved_sectors, num_fats = struct.unpack(
        "<HBHB", bpb[11:17]
    )
    fat_size_sectors = struct.unpack("<I", bpb[36:40])[0]
    root_cluster = struct.unpack("<I", bpb[44:48])[0]
    volume_label = bpb[71:82].decode("ascii", "replace").strip()

    cluster_size = bytes_per_sector * sectors_per_cluster
    fat_offset = part_offset + reserved_sectors * bytes_per_sector
    data_offset = fat_offset + num_fats * fat_size_sectors * bytes_per_sector

    entries: list[dict] = []
    if root_cluster >= 2 and cluster_size > 0:
        root_off = data_offset + (root_cluster - 2) * cluster_size
        if root_off + cluster_size <= part_offset + part_size:
            fh.seek(root_off)
            raw_dir = fh.read(cluster_size)
            for off in range(0, len(raw_dir), 32):
                rec = raw_dir[off : off + 32]
                if len(rec) < 32 or rec[0] == 0x00:
                    break
                attr = rec[11]
                if attr == 0x0F or (attr & 0x08):  # LFN or Volume ID
                    continue
                deleted = rec[0] == 0xE5
                name_part = (b"_" + rec[1:8] if deleted else rec[0:8]).decode("ascii", "replace").strip()
                ext_part = rec[8:11].decode("ascii", "replace").strip()
                fname = f"{name_part}.{ext_part}" if ext_part else name_part
                hi_clus, lo_clus, fsize = struct.unpack("<H4xHI", rec[20:32])
                first_cluster = (hi_clus << 16) | lo_clus
                cluster_byte_offset = (
                    data_offset + (first_cluster - 2) * cluster_size
                    if first_cluster >= 2
                    else None
                )
                entries.append(
                    {
                        "name": fname,
                        "deleted": deleted,
                        "is_directory": bool(attr & 0x10),
                        "size_bytes": fsize,
                        "first_cluster": first_cluster,
                        "data_offset": cluster_byte_offset,
                    }
                )

    return {
        "filesystem": "FAT32",
        "volume_label": volume_label or "NO NAME",
        "bytes_per_sector": bytes_per_sector,
        "sectors_per_cluster": sectors_per_cluster,
        "cluster_size": cluster_size,
        "data_offset": data_offset,
        "entries": entries,
    }


def _parse_ntfs(fh: BinaryIO, part_offset: int, part_size: int) -> dict:
    fh.seek(part_offset)
    vbr = fh.read(512)
    bytes_per_sector, sectors_per_cluster = struct.unpack("<HB", vbr[11:14])
    mft_lcn = struct.unpack("<Q", vbr[48:56])[0]
    cluster_size = bytes_per_sector * sectors_per_cluster
    mft_offset = part_offset + mft_lcn * cluster_size

    mft_records = 0
    entries: list[dict] = []
    if 0 < mft_offset + 1024 <= part_offset + part_size:
        fh.seek(mft_offset)
        scan_buf = fh.read(min(16 * 1024, part_offset + part_size - mft_offset))
        for rec_idx in range(len(scan_buf) // 1024):
            rec = scan_buf[rec_idx * 1024 : (rec_idx + 1) * 1024]
            if rec[:4] != b"FILE":
                continue
            mft_records += 1
            flags = struct.unpack("<H", rec[22:24])[0]
            in_use = bool(flags & 0x01)
            is_dir = bool(flags & 0x02)
            # Extract ASCII/UTF-16 $FILE_NAME hint if present
            attr_off = struct.unpack("<H", rec[20:22])[0]
            fname = f"MFT#{rec_idx}"
            if 20 <= attr_off < 900:
                pos = attr_off
                while pos + 8 <= 1024:
                    atype, alen = struct.unpack("<II", rec[pos : pos + 8])
                    if atype == 0xFFFFFFFF or alen < 8 or pos + alen > 1024:
                        break
                    if atype == 0x30 and pos + 90 <= 1024:  # $FILE_NAME
                        val_off = struct.unpack("<H", rec[pos + 20 : pos + 22])[0]
                        fn_base = pos + val_off
                        if fn_base + 66 <= 1024:
                            nlen = rec[fn_base + 64]
                            raw_name = rec[fn_base + 66 : fn_base + 66 + nlen * 2]
                            fname = raw_name.decode("utf-16-le", "replace") or fname
                    pos += alen
            entries.append(
                {
                    "name": fname,
                    "deleted": not in_use,
                    "is_directory": is_dir,
                    "size_bytes": None,
                    "first_cluster": rec_idx,
                    "data_offset": mft_offset + rec_idx * 1024,
                }
            )

    return {
        "filesystem": "NTFS",
        "volume_label": "NTFS Volume",
        "bytes_per_sector": bytes_per_sector,
        "sectors_per_cluster": sectors_per_cluster,
        "cluster_size": cluster_size,
        "mft_offset": mft_offset,
        "mft_records_parsed": mft_records,
        "entries": entries,
    }


def _parse_ext4(fh: BinaryIO, part_offset: int, part_size: int) -> dict:
    sb_off = part_offset + 1024
    fh.seek(sb_off)
    sb = fh.read(256)
    s_inodes_count, s_blocks_count = struct.unpack("<II", sb[0:8])
    s_log_block_size = struct.unpack("<I", sb[24:28])[0]
    block_size = 1024 << s_log_block_size if s_log_block_size < 8 else 4096
    vol_name = sb[120:136].split(b"\x00", 1)[0].decode("utf-8", "replace")
    return {
        "filesystem": "ext4",
        "volume_label": vol_name or "ext4",
        "block_size": block_size,
        "blocks_count": s_blocks_count,
        "inodes_count": s_inodes_count,
        "entries": [],
    }


def inspect_image_filesystems(image_path: Path) -> dict:
    """Inspects partition tables and filesystems (FAT32, exFAT, NTFS, ext4) in strict read-only mode."""
    image_size = image_path.stat().st_size
    with open(image_path, "rb") as fh:
        ptable = parse_partition_table(fh, image_size)
        candidates = ptable["partitions"] or [
            {"index": 0, "byte_offset": 0, "byte_size": image_size, "type_name": "Raw Container"}
        ]
        fs_details: list[dict] = []
        for part in candidates:
            p_off = int(part["byte_offset"])
            p_sz = int(part["byte_size"])
            if p_off + 512 > image_size:
                continue
            fh.seek(p_off)
            boot = fh.read(512)
            oem = boot[3:11]
            if oem == b"NTFS    ":
                fs_info = _parse_ntfs(fh, p_off, p_sz)
            elif oem == b"EXFAT   ":
                fs_info = {
                    "filesystem": "exFAT",
                    "volume_label": "exFAT Volume",
                    "bytes_per_sector": 1 << boot[108] if 9 <= boot[108] <= 12 else 512,
                    "entries": [],
                }
            elif b"FAT32" in boot[82:90]:
                fs_info = _parse_fat32(fh, p_off, p_sz)
            elif p_off + 2048 <= image_size:
                fh.seek(p_off + 1024)
                sb = fh.read(128)
                if len(sb) >= 60 and struct.unpack("<H", sb[56:58])[0] == 0xEF53:
                    fs_info = _parse_ext4(fh, p_off, p_sz)
                else:
                    fs_info = {"filesystem": "RAW_UNFORMATTED", "entries": []}
            else:
                fs_info = {"filesystem": "RAW_UNFORMATTED", "entries": []}

            fs_details.append({"partition_index": part["index"], "byte_offset": p_off, **fs_info})

    return {
        "image_name": image_path.name,
        "image_size_bytes": image_size,
        "partition_scheme": ptable["scheme"],
        "partitions": ptable["partitions"],
        "filesystems": fs_details,
    }
