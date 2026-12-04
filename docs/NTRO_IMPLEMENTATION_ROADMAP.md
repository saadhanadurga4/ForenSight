# NTRO Implementation Roadmap — STRIVE Secure Forensics (Prompt 2 Execution Plan)

**Purpose:** Actionable engineering blueprint to evolve the verified Phases 1–8 MVP (`fc8ccbe`) into a complete NTRO-compliant Integrated Digital Forensics & Data Sanitization Workstation while preserving all safety boundaries, existing tests, and workstation UI quality.

---

## 1. Security Risks & Architectural Guardrails to Enforce During Expansion

1. **Physical Drive Protection Must Remain Fail-Closed by Default**:
   - Read-only device inspection (`WMI`/`SetupAPI`/`CreateFile` read-only) must never grant write access to OS boot volumes, mounted system partitions, or non-approved drives.
   - Drive-level sanitization must default to **Virtual Disk / Raw Container Mode** inside `sandbox_workspace/` unless explicitly unlocked via hardware confirmation tokens + non-OS removable target verification (and automated tests must NEVER write to physical hardware).
2. **Close Existing AppSec Gaps First**:
   - Add per-username/IP sliding-window brute-force throttling (`429 Too Many Requests`) on `POST /api/auth/login`.
   - Enforce CSRF origin/`X-STRIVE-CSRF` header check on mutating `/api/*` endpoints alongside `SameSite=Lax`.
   - Expose **Change Password** & **Security Auth Events** inside the workstation UI so examiners can rotate credentials directly.
3. **Preserve Non-Overwriting / TOCTOU / Hash-Chain Guarantees**:
   - All existing `SandboxGuard`, `lstat`/`fstat`, `os.fsync()`, pre/post `SHA-256`, and `audit_logs` chain invariants remain mandatory across batch, folder, fragmented-recovery, and virtual-drive workflows.

---

## 2. Dependencies & Compatibility

### Existing Verified Stack
- **Python**: `3.13.3` (`Flask>=3.1,<4.0`, `Werkzeug>=3.1,<4.0`, `reportlab>=4.2,<5.0`, `pypdf>=5.0,<6.0`, `pytest>=8.3,<9.0`)
- **Frontend**: `React 19`, `TypeScript ~5.7`, `Vite 6`, `Tailwind CSS v4`, `lucide-react`

### Recommended Additions for Prompt 2 (Pure Python / Windows-Friendly, No Heavy Native Compiler Dependencies Required)
| Capability | Package / Approach | Windows 11 / Python 3.13 Compatibility Notes |
|---|---|---|
| Cryptographic Audit & Report Signing | `cryptography>=43.0,<46.0` (Ed25519 + HMAC-SHA256) | Official prebuilt Windows `win_amd64` wheels for Python 3.13; clean FIPS-grade primitives. |
| Metadata Stripping (EXIF/Images) | `Pillow` (already installed as ReportLab dependency!) | Re-encoding / stripping EXIF/IPTC/PNG text chunks cleanly without native C compilation. |
| Read-Only Drive Inventory (Windows) | Built-in `ctypes` (`kernel32`/`advapi32`) + `wmi`/PowerShell `Get-PhysicalDisk`/`Get-Partition` | Zero external native compiler required; strictly read-only. |
| Filesystem Parsing (`MBR/GPT`, `FAT32`, `exFAT`, `NTFS`, `ext4`) | Pure-Python binary struct parsers in `backend/filesystems/` (with optional `pytsk3`/`pyewf` adapter if installed) | Pure-Python parsers guarantee zero `Visual C++ Build Tools` build failures on Python 3.13 Windows while supporting real formatted `.img`/`.dd` images deterministically. |
| Background Job Queue / Progress | Python `concurrent.futures.ThreadPoolExecutor` + SQLite `jobs` table + polling `/api/jobs/<id>` | Zero Redis/Celery external daemon overhead; works seamlessly via `run_project.bat`. |

---

## 3. Detailed Phased Implementation Sequence (For Prompt 2)

### Milestone A — Auth Hardening, Signing Keys & Background Job Infrastructure
1. **Auth Hardening (`backend/core/auth.py`, `backend/app.py`, `src/components/auth/`)**:
   - Add login rate limiting (`5` failures / 60s lockout) + `X-STRIVE-Request` CSRF check on state-changing endpoints.
   - Add UI **Security Settings** drawer/modal for **Change Password** & **Auth Events** table.
2. **Cryptographic Tamper-Resistance (`backend/core/signing.py`, `backend/core/audit.py`, `backend/reporting/`)**:
   - Generate/load workstation Ed25519 signing key (`data/keys/workstation_ed25519.pem`, excluded from git).
   - Add Merkle-tree checkpoint sealing on `audit_logs` (`audit_checkpoints` table) + signed `.sig.json` companion manifests for every exported JSON/PDF report + `/api/reports/<id>/verify` endpoint.
3. **Async Job Coordinator (`backend/core/jobs.py`, `backend/routes/jobs.py`)**:
   - Add SQLite `background_jobs` table (`job_id`, `job_type`, `status`, `progress_pct`, `detail`, `result_json`) to power large disk carving and batch erasure cleanly without HTTP timeouts.

### Milestone B — Multi-Filesystem, Partitioning & Device Inspector
1. **Read-Only Storage Device Inventory (`backend/devices/inventory.py`, `backend/routes/devices.py`)**:
   - Read-only Windows physical/logical disk & USB/SD enumeration (model, bus type `SATA/NVMe/USB/SD`, size, partition layout, OS system-disk flag) + safety lock showing why host OS disks are protected.
2. **External Disk Image Import & Bad-Sector Resilient Reader (`backend/fixtures/importer.py`, `backend/recovery/reader.py`)**:
   - Allow read-only registration of raw `.img`/`.dd`/`.raw` test images copied/mounted inside `sandbox_workspace/evidence_images/` with acquisition `SHA-256`.
   - Implement sector-level fault-tolerant reader recording unreadable/corrupted sector ranges instead of aborting scans.
3. **Partition & Filesystem Parsers (`backend/filesystems/`)**:
   - Implement pure-Python `MBR`/`GPT` partition table walker + `FAT32`, `exFAT`, `NTFS` (`$Boot` + `$MFT` record parser), and `ext4` superblock/inode inspection.
   - Add synthetic formatted/quick-formatted/corrupted test image builders (`backend/fixtures/formatted_images.py`) so all filesystem recovery claims are tested reproducibly in `pytest`.

### Milestone C — Fragmented-File Reconstruction, Intelligent Carving & Confidence Scoring
1. **Fragmented Synthetic Image Fixtures (`backend/fixtures/fragmented_image.py`)**:
   - Generate ground-truth synthetic raw & FAT32 images containing **2-way and 3-way split/interleaved `JPEG`, `PNG`, and `PDF` files** with known fragment `(start_offset, end_offset)` ground truth in `.manifest.json`.
2. **Expanded Signature + Structure Registry (`backend/recovery/signatures.py`, `validator.py`)**:
   - Expand to 12+ signatures (`JPEG`, `PNG`, `PDF`, `ZIP`/`DOCX`/`XLSX`, `OLE2`, `SQLite`, `MP4`/`MOV`, `GIF`, `BMP`, `ELF`, `PE`, `EML`) with OOXML/ZIP EOCD, SQLite page-0/B-tree, and MP4 atom validators.
3. **Intelligent Block Classifier & Fragment Reassembler (`backend/recovery/classifier.py`, `reassembler.py`)**:
   - Partition scanned/unallocated regions into candidate blocks; compute Shannon entropy, byte histograms, and structural anchors.
   - Implement **metadata-independent fragmented reconstruction**:
     - **PNG**: Chain `IHDR` + matching `IDAT` chunks using valid length headers + CRC32 verification + `zlib` decompression continuity (`zlib.decompressobj().decompress(...)` across candidate chunk boundaries) until `IEND`.
     - **JPEG**: Pair `SOI`/`SOF`/`DHT` headers with entropy continuation blocks + `RSTn` marker alignment + Huffman decode check (`PIL` / bitstream validator) + `EOI` (`0xFFD9`).
     - **PDF**: Collect orphan `%PDF-`, `N 0 obj ... endobj`, `xref`, and `startxref ... %%EOF` segments; resolve object numbering and byte offsets to reassemble multi-fragment PDFs cleanly.
   - Store scatter-gather fragment tables in `recovery_fragments` and export assembled files via ordered fragment reads (`carver.py`), verifying `assembled_sha256` against manifest in fragmented tests.
4. **Numeric Confidence Scoring Engine (`0–100%`)**:
   - Compute transparent weighted score (`confidence_score` + `confidence_factors`: header strength, internal structural CRC/marker validity, bitstream/zlib decode success, footer confirmation, contiguity vs fragment continuity).

### Milestone D — Drive/Virtual-Disk Eraser, Folder/Batch Wipe, Standards Mapping & Metadata Cleansing
1. **NIST SP 800-88 / IEEE 2883 Standards Engine (`backend/erasure/standards.py`)**:
   - Map media profiles (`HDD`, `SSD_NVME`, `USB_FLASH`, `MEMORY_CARD`, `VIRTUAL_DISK`, `FILE_STAGING`) to standard profiles (`NIST_800_88_CLEAR`, `NIST_800_88_PURGE_ADVISORY`, `DOD_5220_22_M_3PASS`, `CSPRNG_1PASS`, `ZERO_FILL_1PASS`) with honest hardware firmware requirements for NVMe/SSD (`nvme sanitize` / ATA Security Erase disclosures).
2. **Virtual Drive / Partition Container Eraser + Folder & Batch Wipe (`backend/erasure/folder_wiper.py`, `drive_eraser.py`)**:
   - Support virtual disk image (`.img`/`.vhd`) full-sector & partition sanitization inside `sandbox_workspace/` plus staging directory recursive folder wipe (`rename obfuscation -> truncate -> unlink` option) and multi-target Batch Queue UI.
3. **Metadata Cleanser (`backend/erasure/metadata_cleaner.py`)**:
   - Strip EXIF/GPS/IPTC from `JPEG`, text chunks from `PNG`, `/Info`/XMP from `PDF`, and `docProps` from `DOCX`, logging stripped fields and before/after `SHA-256`.

### Milestone E — UI Enhancements, Performance Benchmarks & NTRO Validation Package
1. **Workstation UI Extensions (`src/components/`)**:
   - Integrate **Devices & Filesystems** inspector, **Fragmentation Map + Confidence Gauge** inside Candidate Inspector, **Folder/Batch Erasure & Metadata Scrubber** tabs inside Secure Erasure, **Standards Compliance Profile** selector, **Signed Report Verification** tool, and **Security Settings** modal—preserving the light-navy workstation design language.
2. **Performance Evaluation & NTRO Documentation (`backend/tests/benchmark_eval.py`, `docs/`)**:
   - Benchmark carving throughput (MB/s), erasure throughput (MB/s), memory RSS, and fragmented carving Precision/Recall/F1 across contiguous, fragmented, and formatted datasets.
   - Produce `docs/NTRO_VALIDATION_REPORT.md` and `docs/PERFORMANCE_EVALUATION.md` with reproducible numbers.
