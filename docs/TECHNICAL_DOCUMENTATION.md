# STRIVE Secure Forensics — Technical Documentation

## 1. System Architecture Overview

STRIVE Secure Forensics is an integrated local digital forensics investigation, multi-format file carving/reconstruction, and sandboxed data sanitization workstation built with:
- **Backend**: Python 3.13 / Flask 3 (`backend/`) with modular domain packages (`core/`, `fixtures/`, `filesystems/`, `recovery/`, `erasure/`, `devices/`, `reporting/`, `routes/`).
- **Persistence**: Local SQLite database (`data/forensics.db`) with strict case-scoped foreign keys and deterministic append-only hash chaining + Ed25519 signing (`data/keys/`).
- **Frontend**: React 19 + TypeScript + Tailwind CSS (`src/`), compiled via Vite into `dist/` and served directly by Flask on `127.0.0.1` (`serve_production.py`).

## 2. Core Modules & Implementation Details

### 2.1 Security, Authentication & Cryptographic Integrity (`backend/core/`)
- **`auth.py`**: Single local `EXAMINER` setup & login using `hashlib.scrypt` password hashing, `SHA-256`-hashed `HttpOnly` session cookies (`SameSite=Lax`), sliding-window login brute-force throttling (`5` failures / `60s` -> HTTP `429 RATE_LIMITED`), password rotation with immediate session revocation, and `auth_events` logging.
- **`app.py`**: Enforces fail-closed session verification across all protected `/api/*` endpoints, CSRF defense checking `Sec-Fetch-Site: cross-site` and cross-origin `Origin` headers, and strict CSP/HSTS/nosniff headers.
- **`audit.py` & `signing.py`**:
  - Deterministic `SHA-256` hash-chained `audit_logs` (`sequence_num`, `prev_hash`, `entry_hash`) + `sqlite_sequence` deletion detection.
  - Persistent **Ed25519 keypair** (`data/keys/ed25519_private.pem`, `ed25519_public.pem`) generating binary SHA-256 **Merkle root checkpoints** (`audit_checkpoints`) and companion `.sig.json` cryptographic manifests for every generated JSON and PDF report.
- **`safety.py` (`SandboxGuard`)**: Canonicalizes paths, resolves symlinks/NTFS junctions cleanly, blocks raw device/drive prefixes (`\\.\PhysicalDrive*`, `HarddiskVolume*`), isolates wipe targets strictly inside `sandbox_workspace/wipe_targets/`, read-only evidence scanning inside `evidence_images/`, and exports inside `exports/`.
- **`jobs.py`**: SQLite-backed `ThreadPoolExecutor` async job coordinator (`/api/jobs`, `/api/jobs/<job_id>`).

### 2.2 Synthetic Evidence, Partitions & Filesystem Parsers (`backend/fixtures/`, `backend/filesystems/`)
- **`sample_builders.py` & `synthetic_image.py`**: Generates isolated raw and filesystem `.img` containers with ground-truth `.manifest.json` oracles across **11 formats** (`JPEG`, `PNG`, `PDF`, `GIF`, `BMP`, `ZIP`, `DOCX`, `SQLITE`, `MP4`, `EML`, `PE`) and **5 layouts** (`contiguous`, `fragmented`, `fragmented_shuffled`, `fat32`, `fat32_quick_format`).
- **`partitions.py`, `parsers.py`, `builder.py`**: Pure-Python read-only partition-table parser (`DOS MBR`, `GPT Protective + EFI PART`, `Superfloppy VBR`) and filesystem metadata inspectors for **FAT32** (including `0xE5` deleted directory entries), **exFAT**, **NTFS** (`$MFT` record attributes & in-use flags), and **ext4** (superblock metadata), exposed via `GET /api/filesystems/inspect/<fixture_id>`.

### 2.3 File Carving, Blind Fragment Reconstruction & Bad-Sector Resilience (`backend/recovery/`)
- **`reader.py` (`ResilientSectorReader`)**: Read-only 512-byte sector stream reader with fault tolerance (`try/except OSError` + configurable bad-sector simulation/zero-fill logging).
- **`signatures.py` & `validator.py`**: 64 KB overlapping multi-format scanner (`JPEG`, `PNG`, `PDF`, `GIF`, `BMP`, `ZIP`/`DOCX`/`XLSX`, `SQLITE`, `MP4`, `EML`, `PE`, `ELF`) with format-specific structural validators (PNG CRC32/IEND, JPEG markers/DRI restart interval/Pillow decode, PDF `startxref`/table/`%%EOF`, ZIP EOCD `cd_offset + cd_size` CRC check, SQLite `PRAGMA integrity_check`, ISO BMFF MP4 boxes, PE COFF headers, ELF headers).
- **`reassembler.py`**: Blind metadata-independent reconstruction engine (`recovery_fragments` scatter-gather table) without consulting manifests or FAT tables:
  - **PNG**: Collects intact prefix chunks, locates unclaimed sector runs of CRC32-valid `IDAT`/`IEND` chunks, and searches bounded continuation chains via incremental `zlib.decompressobj().copy()` continuity until clean `eof` + Pillow verification.
  - **JPEG**: Parses header `SOF0` + `DRI`, scans unclaimed sectors containing sequential `RST0..RST7` modulo-8 restart markers without invalid `0xFF` markers, pairs shortest valid prefix + middle + EOI tail matching expected RST count and Pillow decode.
  - **PDF**: Links header prefix, unclaimed `<N> 0 obj ... endobj` fragments, and `xref ... startxref ... %%EOF` trailer where the assembled buffer satisfies `pdf_bytes[xref_off:xref_off+4] == b"xref"`.
- **`classifier.py`**: Shannon entropy computation, block profiling (`ZERO_SLACK`, `TEXT_OR_STRUCTURED`, `HIGH_ENTROPY_COMPRESSED_OR_RANDOM`, `COMPRESSED_MEDIA_OR_ARCHIVE`), and explainable `0–100` confidence scoring + SHA-256 duplicate candidate flagging.
- **`carver.py`**: Scatter-gather fragment assembly on export (`seq_index` ordered reads), source `.img` pre/post `SHA-256` immutability check, and verified export digest persistence.

### 2.4 Secure Erasure, Metadata Scrubbing & Safe Drive Eraser (`backend/erasure/`, `backend/devices/`)
- **`planner.py`, `wiper.py`, `standards.py`**: Supports `ZERO_FILL`, `NIST_CLEAR`, `CSPRNG_FILL`, `THREE_PASS`, `DOD_3PASS`, and `GUTMANN_7PASS` with `lstat`/`fstat` TOCTOU verification, 64 KB `os.fsync()` chunked passes, independent SHA-256 read-back verification, and optional `rename_obfuscate + truncate(0) + unlink`.
- **`metadata_cleaner.py`**: Metadata inspection & stripping (`JPEG APPn/COM`, `PNG tEXt/eXIf/iTXt/tIME`, `PDF /Info & XMP`, `DOCX docProps/*`).
- **`folder_and_batch.py`**: Nested synthetic folder tree staging inside `wipe_targets/folders/`, recursive dry-run + confirmed overwrite/unlink, and coordinated multi-target batch jobs (`batch_erasure_jobs`).
- **`devices/inventory.py` & `devices/drive_eraser.py`**: Read-only Windows disk enumeration (`Get-PhysicalDisk` / `Get-Partition` CIM with `kernel32` fallback), permanent block on system/OS boot drives (`is_system_os_drive=True`) and direct `PHYSICAL_LIVE` destructive writes (`SafetyViolation`), sandboxed Virtual Disk (`.img`) creation, full 512-byte sector-by-sector overwrite + verification (`VIRTUAL_CONTAINER`), and non-destructive `SIMULATION` runs (`drive_erasure_operations`).
