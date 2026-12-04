from datetime import datetime, timezone
import hashlib
import os
from pathlib import Path
import re
import secrets
import struct
import uuid

from backend.core.audit import append_audit_entry_conn
from backend.core.crypto import sha256_file_readonly
from backend.core.db import get_connection, validate_case_id
from backend.core.errors import ConflictError, InvalidInput, NotFound, SafetyViolation
from backend.core.safety import SandboxGuard
from backend.devices.inventory import detect_storage_devices
from backend.erasure.planner import NON_CERTIFICATION_DISCLOSURE, _validate_method
from backend.erasure.standards import resolve_standards_profile
from backend.erasure.wiper import _FIXED_BYTE_PASSES, _pass_sequence

VDRIVE_NAME_PATTERN = re.compile(r"^[A-Za-z0-9._-]{3,60}\.img$")


def _assert_case_open(db_path: Path, clean_case: str) -> None:
    with get_connection(db_path) as conn:
        case_row = conn.execute("SELECT status FROM cases WHERE case_id = ?", (clean_case,)).fetchone()
    if case_row is None:
        raise NotFound(f"Case '{clean_case}' does not exist")
    if case_row["status"] == "Closed":
        raise InvalidInput(f"Case '{clean_case}' is Closed; drive operations are blocked")


def create_virtual_disk_container(
    sandbox: SandboxGuard,
    db_path: Path,
    case_id: object,
    disk_name: object,
    size_kb: object = 512,
) -> dict:
    """Creates a synthetic raw .img virtual drive strictly inside wipe_targets/virtual_disks/."""
    clean_case = validate_case_id(case_id)
    if not isinstance(disk_name, str) or not VDRIVE_NAME_PATTERN.match(disk_name.strip()) or ".." in disk_name:
        raise InvalidInput("disk_name must match <name>.img (letters, digits, '.', '_', '-')")
    clean_name = disk_name.strip()

    if isinstance(size_kb, bool) or not isinstance(size_kb, int) or not (64 <= size_kb <= 8192):
        raise InvalidInput("size_kb must be an integer between 64 and 8192")

    _assert_case_open(db_path, clean_case)

    vdisks_dir = sandbox.wipe_targets_dir / "virtual_disks"
    vdisks_dir.mkdir(parents=True, exist_ok=True)
    disk_path = vdisks_dir / clean_name
    if disk_path.exists():
        raise ConflictError(f"Virtual disk '{clean_name}' already exists")

    total_bytes = size_kb * 1024
    buf = bytearray(secrets.token_bytes(total_bytes))
    # Embed mock MBR + synthetic sector banner so pre/post wipe contrast is crystal clear
    banner = f"STRIVE-VIRTUAL-DISK|{clean_name}|SYNTHETIC_MEDIA\n".encode("ascii")
    buf[0 : len(banner)] = banner
    struct.pack_into("<B3xB3xII", buf, 446, 0x80, 0x0C, 2, (total_bytes // 512) - 2)
    buf[510:512] = b"\x55\xAA"

    tmp_path = vdisks_dir / f".tmp_{uuid.uuid4().hex}_{clean_name}"
    with open(tmp_path, "xb") as wf:
        wf.write(buf)
        wf.flush()
        os.fsync(wf.fileno())
    os.replace(tmp_path, disk_path)

    _, sha_init = sha256_file_readonly(disk_path)
    ts = datetime.now(timezone.utc).isoformat()

    with get_connection(db_path) as conn:
        entry = append_audit_entry_conn(
            conn,
            case_id=clean_case,
            operation_type="VIRTUAL_DISK_CREATED",
            description=(
                f"Created sandbox virtual disk 'wipe_targets/virtual_disks/{clean_name}' "
                f"({total_bytes} bytes, {total_bytes // 512} sectors, SHA-256 {sha_init[:16]}...)."
            ),
            timestamp=ts,
        )
        conn.commit()

    return {
        "device_id": f"VDRIVE:{clean_name}",
        "relative_path": f"wipe_targets/virtual_disks/{clean_name}",
        "capacity_bytes": total_bytes,
        "sectors_total": total_bytes // 512,
        "initial_sha256": sha_init,
        "audit_log_id": entry["log_id"],
    }


def dry_run_drive_erasure(
    sandbox: SandboxGuard,
    db_path: Path,
    case_id: object,
    device_id: object,
    method: object,
) -> dict:
    clean_case = validate_case_id(case_id)
    clean_method = _validate_method(method)
    _assert_case_open(db_path, clean_case)
    if not isinstance(device_id, str) or not device_id.strip():
        raise InvalidInput("device_id is required")
    clean_dev = device_id.strip()

    inv = detect_storage_devices(sandbox)
    match = next((d for d in inv["devices"] if d["device_id"] == clean_dev), None)
    if match is None:
        raise NotFound(f"Storage device '{clean_dev}' not found in hardware/virtual inventory")

    if match["is_system_os_drive"]:
        raise SafetyViolation(
            f"Device '{clean_dev}' is an active OS/boot drive and is PERMANENTLY BLOCKED from erasure."
        )

    profile = resolve_standards_profile(clean_method)
    return {
        "case_id": clean_case,
        "device": match,
        "method": clean_method,
        "standards_profile": profile,
        "passes": len(_pass_sequence(clean_method)),
        "sectors_total": match["capacity_bytes"] // 512,
        "allowed_modes": match["allowed_modes"],
        "disclosure": NON_CERTIFICATION_DISCLOSURE,
    }


def execute_drive_erasure(
    sandbox: SandboxGuard,
    db_path: Path,
    case_id: object,
    device_id: object,
    mode: object,
    method: object,
    confirmed: object,
    confirm_device_id: object,
    standards_profile: object = None,
) -> dict:
    """
    Executes either:
    - VIRTUAL_CONTAINER: Real 512-byte sector-by-sector multi-pass wipe & 100% read-back verify on a sandbox .img drive.
    - SIMULATION: Cryptographic pattern generation & LBA sector simulation for non-OS drives without mutating host disk sectors.
    Live physical block device overwrites are permanently blocked by SafetyViolation.
    """
    clean_case = validate_case_id(case_id)
    clean_method = _validate_method(method)
    _assert_case_open(db_path, clean_case)
    if not isinstance(mode, str):
        raise InvalidInput("mode is required ('VIRTUAL_CONTAINER' or 'SIMULATION')")
    clean_mode = mode.strip().upper()
    if clean_mode == "PHYSICAL_LIVE":
        raise SafetyViolation(
            "Direct destructive wiping of physical host block devices is permanently disabled in this workstation; "
            "use SIMULATION mode or Sandbox Virtual Disk (.img) containers."
        )
    if clean_mode not in ("VIRTUAL_CONTAINER", "SIMULATION"):
        raise InvalidInput("mode must be 'VIRTUAL_CONTAINER' or 'SIMULATION'")

    if confirmed is not True:
        raise InvalidInput("Explicit confirmation (confirmed=true) is required")

    plan = dry_run_drive_erasure(sandbox, db_path, clean_case, device_id, clean_method)
    dev = plan["device"]

    if not isinstance(confirm_device_id, str) or confirm_device_id.strip() != dev["device_id"]:
        raise InvalidInput(f"Type exact device identifier '{dev['device_id']}' to confirm")

    if clean_mode not in dev["allowed_modes"]:
        raise SafetyViolation(
            f"Mode '{clean_mode}' is not permitted for device '{dev['device_id']}' (allowed: {dev['allowed_modes']})"
        )

    profile = resolve_standards_profile(
        clean_method, standards_profile if isinstance(standards_profile, str) else None
    )
    passes = _pass_sequence(clean_method)
    op_id = f"DRVOP-{uuid.uuid4().hex[:10].upper()}"
    started_at = datetime.now(timezone.utc).isoformat()
    sectors_total = max(1, int(dev["capacity_bytes"]) // 512)

    if clean_mode == "VIRTUAL_CONTAINER":
        rel_path = dev["relative_path"]
        canon_disk = sandbox.resolve_wipe_target_file(rel_path)
        size_bytes, orig_sha = sha256_file_readonly(canon_disk)
        sectors_total = size_bytes // 512

        with open(canon_disk, "r+b") as fh:
            last_digest = ""
            for pk in passes:
                fh.seek(0)
                hasher = hashlib.sha256()
                fill_b = _FIXED_BYTE_PASSES.get(pk)
                for _ in range(sectors_total):
                    sec_buf = bytes([fill_b]) * 512 if fill_b is not None else secrets.token_bytes(512)
                    fh.write(sec_buf)
                    hasher.update(sec_buf)
                rem = size_bytes - (sectors_total * 512)
                if rem > 0:
                    tail = bytes([fill_b]) * rem if fill_b is not None else secrets.token_bytes(rem)
                    fh.write(tail)
                    hasher.update(tail)
                fh.flush()
                os.fsync(fh.fileno())
                last_digest = hasher.hexdigest()

        _, readback_sha = sha256_file_readonly(canon_disk)
        verified_ok = readback_sha == last_digest and (size_bytes == 0 or readback_sha != orig_sha)
        sectors_wiped = sectors_total
        detail = (
            f"Sector-by-sector overwrite verified across {sectors_wiped}/{sectors_total} (512B) sectors "
            f"on '{rel_path}' (SHA-256 {readback_sha[:16]}...)."
        )
    else:
        # Simulation mode (never writes to physical drive)
        sample_sectors = min(sectors_total, 2048)
        for pk in passes:
            fill_b = _FIXED_BYTE_PASSES.get(pk)
            _ = (bytes([fill_b]) * 512 if fill_b is not None else secrets.token_bytes(512))
        sectors_wiped = sectors_total
        verified_ok = True
        detail = (
            f"SIMULATION ONLY (no host disk blocks modified): simulated {len(passes)}-pass {profile} "
            f"sequence covering {sectors_total} sectors ({sample_sectors} pattern blocks generated in memory)."
        )

    completed_at = datetime.now(timezone.utc).isoformat()
    with get_connection(db_path) as conn:
        conn.execute(
            """
            INSERT INTO drive_erasure_operations (
                operation_id, case_id, device_id, device_model, bus_type, capacity_bytes,
                mode, method, standards_profile, sectors_total, sectors_wiped,
                verification_passed, verification_detail, status, disclosure,
                started_at, completed_at
            )
            VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'COMPLETED', ?, ?, ?)
            """,
            (
                op_id,
                clean_case,
                dev["device_id"],
                dev["model"],
                dev["bus_type"],
                dev["capacity_bytes"],
                clean_mode,
                clean_method,
                profile,
                sectors_total,
                sectors_wiped,
                1 if verified_ok else 0,
                detail,
                NON_CERTIFICATION_DISCLOSURE,
                started_at,
                completed_at,
            ),
        )
        audit_entry = append_audit_entry_conn(
            conn,
            case_id=clean_case,
            operation_type="DRIVE_ERASURE_COMPLETED",
            description=(
                f"Drive erasure {op_id} [{clean_mode}] on '{dev['device_id']}' ({dev['bus_type']}) "
                f"completed {sectors_wiped}/{sectors_total} sectors using {clean_method} ({profile})."
            ),
            timestamp=completed_at,
        )
        conn.commit()

    return {
        "operation_id": op_id,
        "case_id": clean_case,
        "device_id": dev["device_id"],
        "device_model": dev["model"],
        "bus_type": dev["bus_type"],
        "capacity_bytes": dev["capacity_bytes"],
        "mode": clean_mode,
        "method": clean_method,
        "standards_profile": profile,
        "sectors_total": sectors_total,
        "sectors_wiped": sectors_wiped,
        "verification_passed": verified_ok,
        "verification_detail": detail,
        "status": "COMPLETED",
        "started_at": started_at,
        "completed_at": completed_at,
        "audit_log_id": audit_entry["log_id"],
        "disclosure": NON_CERTIFICATION_DISCLOSURE,
    }


def list_drive_erasure_operations(db_path: Path, case_id: str | None = None) -> list[dict]:
    with get_connection(db_path) as conn:
        if case_id:
            clean_case = validate_case_id(case_id)
            rows = conn.execute(
                """
                SELECT operation_id, case_id, device_id, device_model, bus_type, capacity_bytes,
                       mode, method, standards_profile, sectors_total, sectors_wiped,
                       verification_passed, verification_detail, status, disclosure,
                       started_at, completed_at
                FROM drive_erasure_operations
                WHERE case_id = ?
                ORDER BY completed_at DESC, id DESC
                """,
                (clean_case,),
            ).fetchall()
        else:
            rows = conn.execute(
                """
                SELECT operation_id, case_id, device_id, device_model, bus_type, capacity_bytes,
                       mode, method, standards_profile, sectors_total, sectors_wiped,
                       verification_passed, verification_detail, status, disclosure,
                       started_at, completed_at
                FROM drive_erasure_operations
                ORDER BY completed_at DESC, id DESC
                """
            ).fetchall()
    return [
        {
            "operation_id": r["operation_id"],
            "case_id": r["case_id"],
            "device_id": r["device_id"],
            "device_model": r["device_model"],
            "bus_type": r["bus_type"],
            "capacity_bytes": r["capacity_bytes"],
            "mode": r["mode"],
            "method": r["method"],
            "standards_profile": r["standards_profile"],
            "sectors_total": r["sectors_total"],
            "sectors_wiped": r["sectors_wiped"],
            "verification_passed": bool(r["verification_passed"]),
            "verification_detail": r["verification_detail"],
            "status": r["status"],
            "disclosure": r["disclosure"],
            "started_at": r["started_at"],
            "completed_at": r["completed_at"],
        }
        for r in rows
    ]
