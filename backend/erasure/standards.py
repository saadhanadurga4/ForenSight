"""
Sanitization standards & media-guidance mapping for STRIVE Secure Forensics.

Documents NIST SP 800-88 Rev. 1, IEEE Std 2883-2022, and legacy DoD 5220.22-M
recommendations honestly alongside physical media limits (wear-leveling, FTL, COW/journaling).
"""

SANITATION_STANDARDS: dict[str, dict] = {
    "NIST_800_88_CLEAR": {
        "standard_id": "NIST_800_88_CLEAR",
        "title": "NIST SP 800-88 Rev. 1 - Clear",
        "ieee_reference": "IEEE Std 2883-2022 Clear",
        "passes": 1,
        "recommended_methods": ["ZERO_FILL", "CSPRNG_FILL", "NIST_CLEAR"],
        "suitable_media": ["HDD", "VIRTUAL_DISK", "USB_FLASH (logical blocks only)"],
        "limitation_note": (
            "Logical overwrite clears host-addressable blocks and verifies read-back. "
            "On SSD/NVMe/flash with FTL wear-leveling or file-level COW/journaling, hidden over-provisioned blocks may persist."
        ),
    },
    "NIST_800_88_PURGE_ADVISORY": {
        "standard_id": "NIST_800_88_PURGE_ADVISORY",
        "title": "NIST SP 800-88 Rev. 1 - Purge (Hardware/Crypto Advisory)",
        "ieee_reference": "IEEE Std 2883-2022 Purge",
        "passes": 3,
        "recommended_methods": ["THREE_PASS", "DOD_3PASS"],
        "suitable_media": ["SSD_NVME (requires ATA Security Erase / NVMe Format Crypto Erase)"],
        "limitation_note": (
            "True NIST Purge on SSDs/NVMe/SED requires firmware cryptographic erase or ATA/NVMe Sanitize commands "
            "via offline/vendor tooling; host-OS software overwrites alone cannot claim certified NIST Purge."
        ),
    },
    "DOD_5220_22_M_3PASS": {
        "standard_id": "DOD_5220_22_M_3PASS",
        "title": "DoD 5220.22-M (3-Pass Verification Profile)",
        "ieee_reference": "Legacy magnetic-media 3-pass overwrite (0x00, 0xFF, CSPRNG + verify)",
        "passes": 3,
        "recommended_methods": ["DOD_3PASS", "THREE_PASS"],
        "suitable_media": ["HDD", "VIRTUAL_DISK"],
        "limitation_note": (
            "Designed historically for platter magnetic media. Modern high-density HDDs require only 1 verified pass "
            "under NIST SP 800-88 Clear; flash media requires firmware sanitize for spare blocks."
        ),
    },
    "GUTMANN_7PASS_LITE": {
        "standard_id": "GUTMANN_7PASS_LITE",
        "title": "Extended 7-Pass Verification Profile (Research / Demonstration)",
        "ieee_reference": "Extended multi-pattern overwrite (0x55, 0xAA, 0x92, 0x49, 0x24, 0x00, CSPRNG)",
        "passes": 7,
        "recommended_methods": ["GUTMANN_7PASS"],
        "suitable_media": ["HDD (legacy research)", "VIRTUAL_DISK"],
        "limitation_note": (
            "Seven-pass deterministic + random overwrite for high-assurance legacy research. Causes unnecessary write amplification on SSDs."
        ),
    },
    "CONTROLLED_OVERWRITE": {
        "standard_id": "CONTROLLED_OVERWRITE",
        "title": "Controlled Software Overwrite + Independent Read-Back",
        "ieee_reference": "Sandboxed file/container logical verification",
        "passes": 1,
        "recommended_methods": ["ZERO_FILL", "CSPRNG_FILL", "THREE_PASS"],
        "suitable_media": ["VIRTUAL_DISK", "SANDBOX_FILE"],
        "limitation_note": (
            "Executes verified byte-level overwrite within sandbox_workspace. Logical verification confirms visible host bytes only."
        ),
    },
}

MEDIA_GUIDANCE: dict[str, dict] = {
    "HDD": {
        "media_type": "HDD",
        "recommended_profile": "NIST_800_88_CLEAR",
        "preferred_method": "ZERO_FILL",
        "caveat": "Host software overwrite clears LBA sectors cleanly; HPA/DCO hidden areas require ATA firmware reset.",
    },
    "SSD_NVME": {
        "media_type": "SSD_NVME",
        "recommended_profile": "NIST_800_88_PURGE_ADVISORY",
        "preferred_method": "CSPRNG_FILL",
        "caveat": (
            "FTL wear-leveling, over-provisioning, and SLC caches prevent host OS overwrites from reaching all physical NAND cells. "
            "Use NVMe Sanitize / ATA Secure Erase / hardware Crypto Erase for true physical sanitization."
        ),
    },
    "USB_FLASH": {
        "media_type": "USB_FLASH",
        "recommended_profile": "NIST_800_88_PURGE_ADVISORY",
        "preferred_method": "THREE_PASS",
        "caveat": "USB flash controllers remap logical blocks; wear-leveled spare blocks cannot be addressed from standard host writes.",
    },
    "MEMORY_CARD": {
        "media_type": "MEMORY_CARD",
        "recommended_profile": "NIST_800_88_CLEAR",
        "preferred_method": "CSPRNG_FILL",
        "caveat": "SD/eMMC cards perform controller-managed block remapping; SD ERASE CMD38 is required for physical Purge.",
    },
    "VIRTUAL_DISK": {
        "media_type": "VIRTUAL_DISK",
        "recommended_profile": "NIST_800_88_CLEAR",
        "preferred_method": "THREE_PASS",
        "caveat": "Virtual raw containers (.img) reflect logical sector overwrites directly inside the file, though host storage snapshots/COW remain governed by the host filesystem.",
    },
}


def resolve_standards_profile(method: str, requested_profile: str | None = None) -> str:
    m = (method or "").strip().upper()
    if requested_profile and requested_profile.strip().upper() in SANITATION_STANDARDS:
        return requested_profile.strip().upper()
    if m in ("DOD_3PASS",):
        return "DOD_5220_22_M_3PASS"
    if m in ("GUTMANN_7PASS",):
        return "GUTMANN_7PASS_LITE"
    if m in ("NIST_CLEAR",):
        return "NIST_800_88_CLEAR"
    if m == "THREE_PASS":
        return "DOD_5220_22_M_3PASS"
    return "NIST_800_88_CLEAR"


def get_standards_catalog() -> dict:
    return {
        "profiles": list(SANITATION_STANDARDS.values()),
        "media_guidance": list(MEDIA_GUIDANCE.values()),
        "filesystem_residual_notes": [
            "OS file-level deletion/overwrite on NTFS ($LogFile / USN Journal), ext4 (jbd2), APFS/Btrfs (Copy-on-Write), or cloud-sync folders may leave prior file extents or metadata in filesystem journals or volume shadow copies.",
            "Optional rename-obfuscation + zero-truncate + unlink reduces residual directory entry name traces inside sandboxed workflows, while physical host volume TRIM/Free-Space Wipe requires privileged OS/offline operations.",
        ],
    }
