# Sanitization Standards & Media Guidance Mapping

This document details how **STRIVE Secure Forensics** maps controlled sanitization profiles in `backend/erasure/standards.py` to NIST SP 800-88 Rev. 1, IEEE Std 2883-2022, and legacy DoD 5220.22-M concepts—while preserving strict transparency regarding software-only vs. physical firmware sanitization boundaries.

## 1. Profile Mapping

| Profile ID | Reference Standard | Passes | Mapped Methods | Applicable Media | Scope & Limitations |
|---|---|---:|---|---|---|
| `NIST_800_88_CLEAR` | NIST SP 800-88 Rev. 1 (Clear) / IEEE 2883 Clear | 1 | `ZERO_FILL`, `CSPRNG_FILL`, `NIST_CLEAR` | HDD, Virtual Disks (`.img`), Logical Files | Clears all host-addressable bytes and verifies via independent 100% SHA-256 read-back. Does not clear wear-leveled NAND spare blocks or NTFS `$LogFile`/COW snapshots. |
| `NIST_800_88_PURGE_ADVISORY` | NIST SP 800-88 Rev. 1 (Purge) / IEEE 2883 Purge | 3 | `THREE_PASS`, `DOD_3PASS` | SSD / NVMe / Flash (Advisory) | Multi-pass logical overwrite is **advisory only** on flash media; true physical Purge on SSDs/NVMe requires ATA Security Erase, NVMe Format/Sanitize, or Cryptographic Erase executed offline/via vendor firmware. |
| `DOD_5220_22_M_3PASS` | Legacy DoD 5220.22-M (3-Pass Verification) | 3 | `DOD_3PASS`, `THREE_PASS` | HDD, Virtual Disks | Performs `0x00 -> 0xFF -> CSPRNG` passes with `fsync()` per pass and independent SHA-256 read-back verification. |
| `GUTMANN_7PASS_LITE` | Extended 7-Pass Deterministic + CSPRNG | 7 | `GUTMANN_7PASS` | HDD (Legacy Research), Virtual Disks | Applies patterns `0x55, 0xAA, 0x92, 0x49, 0x24, 0x00, CSPRNG` for research/benchmark evaluation; not recommended on SSDs due to write amplification. |
| `CONTROLLED_OVERWRITE` | Application Logical Verification Profile | 1+ | All sandbox overwrite methods | Registered `wipe_targets/` | Baseline controlled software overwrite inside sandbox boundaries. |

## 2. Media-Type Specific Advisories (`MEDIA_GUIDANCE`)

- **HDD (`HDD`)**: Host logical LBAs map reliably to magnetic sectors (`NIST_800_88_CLEAR` recommended). Host Protected Areas (HPA) / Device Configuration Overlays (DCO) require controller-level reset outside user-mode OS tools.
- **SSD / NVMe (`SSD_NVME`)**: Flash Translation Layer (FTL) wear-leveling, over-provisioned spare cells, and SLC write caches prevent host software overwrites from guaranteeing physical cell erasure. Physical host device writes remain blocked by STRIVE's workstation safety policy.
- **USB Flash (`USB_FLASH`) & Memory Cards (`MEMORY_CARD`)**: Controller block remapping isolates worn/retired flash blocks; SD `CMD38` or vendor flash controller wipe is required for physical sanitization.
- **Virtual Disk Containers (`VIRTUAL_DISK`)**: `.img` containers inside `sandbox_workspace/wipe_targets/virtual_disks/` support full 512-byte sector-by-sector multi-pass overwrite and 100% read-back SHA-256 verification.

## 3. File Metadata Scrubbing & Residual Trace Reduction

- **Metadata Scrubbing (`backend/erasure/metadata_cleaner.py`)**: Strips embedded forensic headers without altering core file renderability:
  - **JPEG**: Removes `APP1`–`APP15` (`EXIF`, `XMP`, `IPTC`) and `COM` comment segments while verifying Pillow bitstream decode.
  - **PNG**: Removes `tEXt`, `zTXt`, `iTXt`, `eXIf`, `tIME`, `pHYs` ancillary chunks while preserving `IHDR`/`IDAT`/`IEND` CRC32.
  - **PDF**: Rewrites document pages cleanly with empty `/Info` dictionary and XMP removal via `pypdf`.
  - **DOCX**: Clears `docProps/core.xml`, `docProps/app.xml`, and `docProps/custom.xml` inside the OOXML ZIP archive.
- **Directory Trace Reduction (`unlink_after_wipe + rename_obfuscate`)**: When enabled on single-file or recursive folder erasure, files are first overwritten and read-back verified, then atomically renamed to randomized `.wiped_<hex>` names, truncated to `0` bytes (`fsync`), and unlinked. Host OS filesystem journals (`NTFS $LogFile`, `ext4 jbd2`, Volume Shadow Copies, or cloud sync caches like OneDrive) remain governed by the underlying operating system and storage driver.
