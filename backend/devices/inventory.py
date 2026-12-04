import ctypes
import json
import os
from pathlib import Path
import subprocess

from backend.core.safety import SandboxGuard
from backend.erasure.standards import MEDIA_GUIDANCE


def _detect_windows_physical_disks_readonly() -> list[dict]:
    """
    Attempts non-destructive read-only enumeration of attached Windows disks via PowerShell CIM.
    Falls back cleanly to kernel32 logical drive metadata if CIM/WMI is blocked by sandbox policy.
    """
    sys_drive = os.environ.get("SystemDrive", "C:").upper().rstrip("\\")
    ps_script = (
        "$ErrorActionPreference='SilentlyContinue';"
        "$osDisk = (Get-Partition -DriveLetter '" + sys_drive[:1] + "' | Select-Object -First 1 -ExpandProperty DiskNumber);"
        "$phys = Get-PhysicalDisk | Select-Object DeviceId,FriendlyName,MediaType,BusType,Size,SerialNumber;"
        "$disks = @(); foreach($p in $phys){"
        "$num = [int]$p.DeviceId; "
        "$isOs = ($null -ne $osDisk -and $num -eq [int]$osDisk) -or ($num -eq 0);"
        "$disks += [PSCustomObject]@{device_id=('PhysicalDrive'+$num); disk_number=$num; model=$p.FriendlyName; "
        "media_type=[string]$p.MediaType; bus_type=[string]$p.BusType; size_bytes=[int64]$p.Size; is_os=$isOs}"
        "}; $disks | ConvertTo-Json -Compress"
    )
    try:
        proc = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", ps_script],
            capture_output=True,
            text=True,
            timeout=4,
            check=False,
        )
        raw = (proc.stdout or "").strip()
        if proc.returncode == 0 and raw:
            parsed = json.loads(raw)
            if isinstance(parsed, dict):
                parsed = [parsed]
            out: list[dict] = []
            for d in parsed:
                bus = (d.get("bus_type") or "UNKNOWN").upper()
                mtype = (d.get("media_type") or "UNSPECIFIED").upper()
                if "SSD" in mtype or bus == "NVME":
                    g_key = "SSD_NVME"
                elif bus == "USB":
                    g_key = "USB_FLASH"
                elif bus == "SD" or bus == "MMC":
                    g_key = "MEMORY_CARD"
                else:
                    g_key = "HDD"
                guidance = MEDIA_GUIDANCE[g_key]
                is_os = bool(d.get("is_os", True))
                out.append(
                    {
                        "device_id": str(d.get("device_id", "PhysicalDrive0")),
                        "model": str(d.get("model") or "Host Storage Controller"),
                        "bus_type": bus,
                        "media_type": g_key,
                        "capacity_bytes": int(d.get("size_bytes") or 0),
                        "is_system_os_drive": is_os,
                        "erasure_eligible": False,  # Live physical block writes remain disabled for host safety; SIMULATION eligible if non-OS
                        "simulation_eligible": not is_os,
                        "allowed_modes": [] if is_os else ["SIMULATION"],
                        "eligibility_reason": (
                            f"PERMANENTLY BLOCKED: Primary OS / boot disk ({sys_drive}) cannot be targeted."
                            if is_os
                            else "Non-OS attached volume: eligible for safe NIST/Verification SIMULATION only (destructive live host write blocked by workstation safety policy)."
                        ),
                        "recommended_standard": guidance["recommended_profile"],
                        "safety_warning": guidance["caveat"],
                    }
                )
            if out:
                return out
    except Exception:
        pass

    # Safe Win32 kernel32 fallback (strictly read-only logical drive metadata)
    disks: list[dict] = []
    if os.name == "nt":
        bitmask = ctypes.windll.kernel32.GetLogicalDrives()
        for i in range(26):
            if not (bitmask & (1 << i)):
                continue
            letter = chr(ord("A") + i)
            root = f"{letter}:\\"
            dtype = ctypes.windll.kernel32.GetDriveTypeW(root)
            if dtype not in (2, 3):  # Removable (2) or Fixed (3)
                continue
            free_avail = ctypes.c_ulonglong(0)
            total_bytes = ctypes.c_ulonglong(0)
            total_free = ctypes.c_ulonglong(0)
            ctypes.windll.kernel32.GetDiskFreeSpaceExW(
                root, ctypes.byref(free_avail), ctypes.byref(total_bytes), ctypes.byref(total_free)
            )
            is_os = f"{letter}:" == sys_drive
            bus = "USB" if dtype == 2 else "FIXED_DISK"
            g_key = "USB_FLASH" if dtype == 2 else "HDD"
            guidance = MEDIA_GUIDANCE[g_key]
            disks.append(
                {
                    "device_id": f"Volume_{letter}",
                    "model": f"Local {'Removable' if dtype == 2 else 'Fixed'} Volume ({letter}:)",
                    "bus_type": bus,
                    "media_type": g_key,
                    "capacity_bytes": int(total_bytes.value),
                    "is_system_os_drive": is_os,
                    "erasure_eligible": False,
                    "simulation_eligible": not is_os,
                    "allowed_modes": [] if is_os else ["SIMULATION"],
                    "eligibility_reason": (
                        f"PERMANENTLY BLOCKED: System OS drive ({letter}:) is protected."
                        if is_os
                        else "Non-OS volume: eligible for dry-run & safe SIMULATION only."
                    ),
                    "recommended_standard": guidance["recommended_profile"],
                    "safety_warning": guidance["caveat"],
                }
            )
    return disks


def detect_storage_devices(sandbox: SandboxGuard) -> dict:
    """Returns read-only host disk inventory + sandbox Virtual Disk (.img) wipe containers."""
    physical = _detect_windows_physical_disks_readonly()
    vdisks_dir = sandbox.wipe_targets_dir / "virtual_disks"
    virtual_devices: list[dict] = []
    guidance = MEDIA_GUIDANCE["VIRTUAL_DISK"]
    if vdisks_dir.exists():
        for p in sorted(vdisks_dir.iterdir(), key=lambda x: x.name):
            if p.is_file() and p.suffix.lower() == ".img" and not p.is_symlink():
                sz = p.stat().st_size
                virtual_devices.append(
                    {
                        "device_id": f"VDRIVE:{p.name}",
                        "model": f"Sandbox Virtual Disk ({p.name})",
                        "bus_type": "VIRTUAL",
                        "media_type": "VIRTUAL_DISK",
                        "capacity_bytes": sz,
                        "relative_path": f"wipe_targets/virtual_disks/{p.name}",
                        "is_system_os_drive": False,
                        "erasure_eligible": True,
                        "simulation_eligible": True,
                        "allowed_modes": ["VIRTUAL_CONTAINER", "SIMULATION"],
                        "eligibility_reason": "Sandboxed Virtual Disk (.img) inside wipe_targets/virtual_disks/: safe for full sector-by-sector overwrite & read-back verification.",
                        "recommended_standard": guidance["recommended_profile"],
                        "safety_warning": guidance["caveat"],
                    }
                )

    return {
        "devices": virtual_devices + physical,
        "physical_live_writes_blocked": True,
        "os_drive_protection_active": True,
        "safety_policy": (
            "Boot/OS drives are permanently blocked. Physical host block devices cannot be wiped destructively "
            "from the live workstation UI; use Sandbox Virtual Disks (.img) for sector-level wipe verification "
            "or SIMULATION mode for non-OS removable/secondary drives."
        ),
    }
