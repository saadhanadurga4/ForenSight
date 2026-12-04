# NTRO Problem Statement Gap Analysis — STRIVE Secure Forensics

**Audit Date:** 2026-12-03  
**Project Root:** `C:\Users\hello\OneDrive\Desktop\STRIVE-SECURE-FORENSICS`  
**Baseline Audited:** Git commit `fc8ccbe` (`pytest backend\tests -q`: `39 passed in 36.52s`)  
**Official Problem Statement:** *Design and Development of an Integrated Secure Data Erasure and Advanced File Recovery Tool for Digital Forensics and Data Sanitization* (NTRO — Software / Blockchain & Cybersecurity)

---

## 1. Executive Assessment

**Does the current project meet the full NTRO problem statement?**  
**NO — NOT YET.**

The existing codebase is a well-engineered, strictly sandbox-confined **demonstration MVP** built around controlled synthetic `.img` fixtures (`sandbox_workspace/evidence_images/`) and application-registered synthetic wipe targets (`sandbox_workspace/wipe_targets/`). Its engineering hygiene is strong in areas it actually implements (SQLite WAL with foreign keys, canonical JSON + `SHA-256` hash-chained audit logs, overlapping-chunk signature scanning, CRC32/marker/xref validation, TOCTOU-guarded 3-pass logical overwriting with read-back `SHA-256`, `scrypt` authentication, and multi-page ReportLab PDF/JSON reporting).

However, **core NTRO technical requirements are missing, blocked by design, or restricted to narrow single-file contiguous synthetic demos**:
1. **No Secure Drive Eraser**: `SandboxGuard` (`backend/core/safety.py`) explicitly rejects raw device handles (`\\.\`, `PhysicalDrive`, `HarddiskVolume`). There is no HDD/SSD/USB/SD storage enumeration, no ATA Secure Erase / NVMe Sanitize / TRIM / HPA-DCO handling, and no NIST SP 800-88 Rev.1 *Clear/Purge/Destroy* execution engine.
2. **No Selective File & Folder / Metadata Eraser**: `backend/erasure/planner.py` only accepts individual synthetic files generated inside `sandbox_workspace/wipe_targets/` and tracked in `registered_wipe_targets`. Real user files, recursive directory erasure, filename obfuscation, MACB timestamp/directory-entry wiping, Windows Alternate Data Streams (ADS), and document metadata scrubbing (EXIF/XMP/PDF Info) are missing.
3. **No Fragmented-File Reconstruction**: `backend/recovery/scanner.py` + `validator.py` + `carver.py` only perform **linear contiguous carving** of `JPEG`, `PNG`, and `PDF`. Split/non-contiguous files immediately fail CRC32 or marker parsing (`PARTIAL`/`INVALID`).
4. **No Intelligent Carving, Confidence Scoring, or Broad Format/Filesystem Support**: Missing entropy/ML block classification, numeric `[0.0–100.0]` confidence scoring, NTFS/FAT32/exFAT/ext4 filesystem parsers, E01/VHD/external disk-image ingestion, and formats beyond `JPEG`/`PNG`/`PDF` (e.g., `DOCX`, `XLSX`, `ZIP`, `SQLite`, `MP4`, `EML`, `ELF`).
5. **No Batch Queue, Asymmetric Report Signing, or Performance Benchmarking**: Operations are strictly one-by-one synchronous HTTP calls; audit logs/reports lack cryptographic signatures (HMAC/Ed25519) or Merkle-root blockchain/immutable anchoring; no throughput/recall evaluation suite exists.

---

## 2. Current Architecture Overview

```text
[React 19 + TS SPA (src/)]  <--HttpOnly Cookie (strive_session)-->  [Flask 3.1 (backend/app.py)]
  - AuthScreen (Setup/Login)                                           - @before_request auth gate
  - WorkstationShell + Active Case bar                                 - Security headers + Cache-Control
  - 7 Views: Overview, Cases, Evidence, Recovery, Erasure, Audit, Reports
                                                                               |
     +-----------------------------------+-------------------------------------+
     |                                   |                                     |
[Core & Auth]                     [Erasure Engine]                     [Recovery & Reporting]
- auth.py (scrypt, sha256 sess)   - planner.py (dry-run, reg only)     - scanner.py (64KB RO scan)
- safety.py (SandboxGuard)        - wiper.py (0x00/FF/CSPRNG, fsync)   - validator.py (JPEG/PNG/PDF)
- db.py (SQLite WAL, FK ON)         [Single registered file only]      - carver.py (contiguous export)
- audit.py (SHA-256 chain)                                             - reporting/ (JSON + ReportLab PDF)
```

- **Archived Reference (`src-tauri/`)**: Legacy Phase 1 Rust/Tauri skeleton preserved on disk and excluded via `.gitignore`; unused at runtime and contains no recovery or erasure engine.

---

## 3. Existing Features That Must Be Preserved

1. **Unprivileged Sandbox Safety Guardrails (`SandboxGuard`)**: Canonical path resolution, traversal rejection, symlink/NTFS junction rejection (`_ensure_no_symlink_chain`), and strict isolation between `evidence_images/` and `exports/` unless an explicit, opt-in audited hardware/image workflow is gated safely.
2. **SQLite Forensic Case Management (`backend/core/db.py`)**: Case ID validation, Open/Closed lifecycle locking, parameterized SQL, `WAL` mode, and `ON DELETE RESTRICT` foreign keys.
3. **Tamper-Evident Hash-Chained Audit Trail (`backend/core/audit.py`)**: Deterministic canonical JSON `SHA-256` chaining, monotonic timestamps, and `verify_audit_chain()` detecting field edits, middle/first/tail deletions (`sqlite_sequence`), reordering, and broken `prev_hash` links.
4. **Read-Only Evidence Integrity & Non-Overwrite Exports (`backend/recovery/scanner.py`, `carver.py`)**: Pre/post `SHA-256` verification proving source evidence was never modified, atomic `.tmp_*` + `os.replace()` exports, and explicit approval gate for `PARTIAL` candidates.
5. **Explicit Erasure Confirmation & TOCTOU Verification (`backend/erasure/wiper.py`)**: Dry-run planning, checkbox + exact filename confirmation, `os.lstat` vs `os.fstat` (`st_ino`, `st_dev`, `st_size`) and pre-wipe digest checks, 64 KB chunked `os.fsync()`, independent read-back pass, and honest SSD wear-leveling/FTL disclosures.
6. **Integrated JSON & Multi-Page PDF Reporting (`backend/reporting/`)**: Case-scoped reporting directly from SQLite without mutating `audit_logs`.
7. **Authentication & Fail-Closed API Guard (`backend/core/auth.py`, `backend/app.py`)**: `scrypt` password hashing, `SHA-256` session tokens, setup lockdown (`403 FORBIDDEN`), automatic session revocation on password rotation, and HTTP security headers.

---

## 4. Detailed Audit Across All 20 Areas

### Area 1 — Secure Drive Eraser
- **Status**: **MISSING**
- **Evidence**: `backend/core/safety.py` lines 65–80 (`_reject_dangerous_patterns`) explicitly raises `SafetyViolation` for `\\.\`, `PhysicalDrive`, and `HarddiskVolume`. `backend/erasure/` has zero drive discovery, partition parsing, SMART/NVMe/ATA controller queries, or HPA/DCO checks.
- **Gap**: Cannot erase HDDs, SSDs, USB flash drives, SD memory cards, or external storage devices—or even read-only inspect mounted/physical drive hardware capabilities—neither via safe simulated raw virtual disk devices nor OS device interfaces.

### Area 2 — Secure File & Folder Eraser
- **Status**: **PARTIAL**
- **Evidence**: `backend/erasure/planner.py` lines 74–195 (`generate_registered_wipe_target`) and 237–342 (`create_erasure_plan`) require targets to exist both in `sandbox_workspace/wipe_targets/` and in SQLite `registered_wipe_targets`. `_validate_target_filename` forbids directories (`canon.is_file()` in `safety.py:114`).
- **Gap**: Cannot recursively erase folders/directory trees, cannot erase user-imported test/staging files or archives outside the synthetic generator, and leaves filenames/directory entries intact (`status = 'WIPED'` without rename-obfuscation/truncation/unlink option).

### Area 3 — Advanced File Carving and Recovery
- **Status**: **PARTIAL**
- **Evidence**: `backend/recovery/scanner.py:21-25` (`_SIGNATURES`), `carve_and_validate_png/jpeg/pdf` in `validator.py`, and `export_recovery_candidate` in `carver.py`.
- **Gap**: Limited strictly to 3 contiguous formats (`JPEG`, `PNG`, `PDF`) inside synthetic `.img` fixtures. Missing external raw/forensic images, formatted/corrupted filesystem images, container/archive/office/media/database formats, fragmentation handling, and confidence scoring.

### Area 4 — Fragmentation Detection and Reconstruction (**Critical Deep Audit**)
- **Status**: **MISSING**
- **Technical Trace**:
  1. **Non-contiguous block identification**: **No.** `scan_for_signatures_readonly` (`scanner.py:34-73`) only finds magic header offsets `(ftype, offset)`. `synthetic_image.py:206-219` always writes every sample as a single contiguous slice `image_buf[aligned_offset:end_offset] = payload`.
  2. **Fragment boundary identification**: **No.** `carve_and_validate_png` (`validator.py:76-130`) walks sequentially `pos += 12 + length`; any intermediate foreign block causes `stored_crc != computed_crc` (`validator.py:106-111`) or non-ASCII chunk type (`validator.py:85`) and halts immediately. `carve_and_validate_jpeg` (`validator.py:200-296`) walks sequentially from `0xFFD8` to `0xFFD9`; any gap block either breaks marker framing or causes false entropy decoding until `limit`. `carve_and_validate_pdf` (`validator.py:370-391`) scans linearly for the first `b"%%EOF"` and slices one contiguous buffer `[start_offset : end_offset]`.
  3. **Fragment ordering**: **No.** Neither cluster-chain heuristics, JPEG `RSTn` / Huffman DC/AC continuity, PNG `IDAT` zlib stream continuation (`zlib.decompressobj()`), nor PDF object-number graph ordering exist.
  4. **Original file reconstruction**: **No.** `recovery_candidates` (`db.py:154-177`) only stores scalar `start_offset` and `end_offset`. `carver.py:100-111` executes a single `src.seek(start)` and contiguous loop `remaining = carved_size`. There is no scatter-gather fragment list (`[(offset, length), ...]`).
  5. **Format coverage for fragmented files**: **No** (`JPEG`, `PNG`, `PDF` all require strict contiguity).
  6. **Validation of reconstructed files**: **Contiguous only** (`VALIDATED` only when entire file is contiguous from header to footer).
  7. **Recovery confidence calculation**: **No** (no percentage/probability score exists).
  8. **Filesystem metadata independence**: Raw signature scanning is metadata-independent for **contiguous** synthetic blobs, **not** for fragmented files without filesystem allocation tables (FAT/NTFS `$DATA` runs).
- **Conclusion**: The project performs **linear contiguous signature carving + structural end-validation**, NOT fragmented-file reconstruction.

### Area 5 — Signature-Based Carving
- **Status**: **PARTIAL**
- **Evidence**: `scan_for_signatures_readonly` (`scanner.py:34-73`) uses a clean 64 KB overlapping sliding window (`overlap = max_sig_len - 1`) handling boundary-spanning magic bytes, backed by `test_detects_signatures_crossing_chunk_boundaries`.
- **Gap**: Only 3 signatures (`\xFF\xD8\xFF`, `\x89PNG\r\n\x1a\n`, `%PDF-`). Missing common forensic types (`ZIP`/`DOCX`/`XLSX`/`PPTX` `PK\x03\x04`, `OLE2` `\xD0\xCF\x11\xE0`, `SQLite` `SQLite format 3\x00`, `MP4`/`MOV` `ftyp`, `GIF87a`/`GIF89a`, `ELF`, `PE`/`MZ`, `RIFF`/`AVI`/`WAV`, `BMP`, `RTF`, `GZIP`, `PST`/`MBOX`).

### Area 6 — Structure-Based Carving
- **Status**: **PARTIAL**
- **Evidence**: `validator.py` genuinely parses PNG chunks + CRC32 + `IHDR`/`IDAT`/`IEND`, JPEG segment lengths + `SOF`/`DHT`/`DQT`/`SOS` byte stuffing + `EOI`, and PDF `obj`/`endobj`/`xref`/`startxref`/`%%EOF`.
- **Gap**: Breaks on non-contiguous blocks; PDF parser uses `bytes.find(b"%%EOF")` stopping at the *first* `%%EOF` (failing on linearized or incremental multi-revision PDFs that contain multiple `%%EOF` trailers); lacks ZIP central directory/EOCD parser, SQLite page-size/B-tree validator, ISO-BMFF (`ftyp`/`moov`/`mdat`) box walker, and OOXML parser.

### Area 7 — Intelligent Carving
- **Status**: **MISSING**
- **Evidence**: No entropy calculation, chi-square/byte-histogram analysis, ML/statistical block type classifier, headerless fragment matching, or JPEG/PNG bitstream continuity scoring exists anywhere in `backend/recovery/`.

### Area 8 — Filesystem Metadata-Independent Recovery
- **Status**: **PARTIAL**
- **Evidence**: `scanner.py` never reads `.manifest.json` or filesystem structures during carving, proving raw byte carving works without metadata for contiguous `JPEG`/`PNG`/`PDF` inside `.img`.
- **Gap**: Cannot inspect or cross-reference filesystem metadata when present (to identify unallocated vs allocated space, original filenames, timestamps, or deleted inode/MFT entries) and cannot reassemble fragmented files in metadata-absent raw images.

### Area 9 — Recovery from Formatted / Damaged / Corrupted Media
- **Status**: **PARTIAL**
- **Evidence**: `test_png_crc32_malformed_partial_invalid_and_overlapping_candidates` verifies malformed CRC32 / truncated headers classify cleanly as `PARTIAL` or `INVALID`.
- **Gap**: Zero real filesystem/format tests (no formatted FAT32/NTFS/exFAT/ext4 synthetic disk images, no quick-format vs full-format recovery test), zero bad-sector read fault-tolerance / zero-fill fallback for damaged sector ranges (`ddrescue`-style block retry), and zero reconstruction of partially overwritten or fragmented files.

### Area 10 — File Classification and Confidence Scoring
- **Status**: **PARTIAL**
- **Evidence**: `validator.py` assigns `file_type` (`JPEG|PNG|PDF`) and 3 discrete statuses (`VALIDATED|PARTIAL|INVALID`).
- **Gap**: No numeric confidence score (`0–100%`), no sub-classification (e.g., `ZIP` vs `DOCX`/`XLSX`/`JAR` via internal archive entries), and no weighted scoring breakdown (header strength, structural integrity, entropy match, footer match, overlap check).

### Area 11 — Recovery Validation and Evidential Integrity
- **Status**: **COMPLETE** (for current synthetic `.img` scope)
- **Evidence**: `scanner.py:116,190-194` hashes entire `.img` before and after scan; `carver.py:119-129` verifies `exported_sha256 == candidate_sha256` and `evidence_sha_after == evidence_sha_before`; atomic `.tmp_*` write prevents partial exports. Note: Needs extension to fragment-map hashing and read-only external image SHA-256 verification once external images are supported.

### Area 12 — Multiple Filesystem and Storage Device Support
- **Status**: **MISSING**
- **Evidence**: `fixtures/synthetic_image.py:189-192` only writes a custom `STRIVE-SYNTHETIC-EVIDENCE-V1` header inside raw flat `.img`. No MBR/GPT partition parsing, no NTFS/FAT32/exFAT/ext4 parsing, no E01 (`pyewf`), VHD, or block device inventory (`psutil`/`WMI`/`SetupAPI`).

### Area 13 — Erasure Verification and Metadata Cleansing
- **Status**: **PARTIAL**
- **Evidence**: `wiper.py:61-130` (`_readback_verify`) performs an independent read-only SHA-256 + `0x00` check after `flush()` + `os.fsync()`.
- **Gap**: Content read-back only. Missing file metadata cleansing (EXIF/GPS/XMP image stripping, PDF `/Author`/`/Creator`/`/Producer` scrubbing, DOCX `docProps` cleaning, NTFS ADS clearing, filename randomization + truncation + `unlink()` + free-space sweep simulation).

### Area 14 — Batch Operations
- **Status**: **MISSING**
- **Evidence**: Every route in `backend/routes/` (`erasure.py`, `recovery.py`, `fixtures.py`, `reports.py`) accepts a single `target`, `fixture_id`, `candidate_id`, or `format`. No batch queue tables, background async task runner with progress polling/SSE, or multi-target selection UI exist.

### Area 15 — Audit Logs, Tamper Resistance, and Reports
- **Status**: **PARTIAL** (Strong tamper-evidence; lacks cryptographic non-repudiation & blockchain/immutable anchoring)
- **Evidence**: `audit.py` has solid deterministic `SHA-256` hash chaining + `sqlite_sequence` deletion checks; `reporting/` exports clean JSON and ReportLab PDF reports with `file_sha256`.
- **Gap**: Local SQLite + `file_sha256` detects naive SQL edits **only**, whereas an attacker with DB write access could recompute the entire unkeyed SHA-256 chain (`compute_audit_hash` uses no secret/HMAC key or asymmetric signature!). Given NTRO's *Blockchain & Cybersecurity* theme, missing HMAC/Ed25519 digital signatures on audit checkpoints & exported reports, missing Merkle-tree root sealing, and missing standalone verifiable verification bundle (`report.sig` / public-key verifier CLI or UI).

### Area 16 — Standards and Compliance Mapping
- **Status**: **PARTIAL**
- **Evidence**: `planner.py:42-45` explicitly states non-certification (`NOT NIST SP 800-88 certified`).
- **Gap**: No structured compliance matrix or standard selector mapping operations against **NIST SP 800-88 Rev.1** (`Clear`, `Purge`, `Destroy` applicability per media type: HDD vs SSD vs USB/Flash), **ISO/IEC 27037** (acquisition/chain-of-custody metadata), or **IEEE 2883-2022**.

### Area 17 — UI/UX and Complete User Workflow
- **Status**: **COMPLETE** (for Phases 1–8 MVP; **PARTIAL** for NTRO extended features)
- **Evidence**: Clean light workstation UI (`WorkstationShell.tsx`, `OverviewPage.tsx`, `CaseManagementPage.tsx`, `EvidenceGeneratorPage.tsx`, `FileRecoveryPage.tsx`, `SecureErasurePage.tsx`, `AuditLogPage.tsx`, `ForensicReportsPage.tsx`) verified via Playwright at `1920×1080` & `1366×768` with 0 JS errors.
- **Gap**: Needs UI workspaces/panels for Device & Filesystem Inspector, Folder & Batch Erasure Queue, Metadata Cleanser, Fragmentation Graph/Map Visualizer & Confidence Breakdown, Cryptographic Signature Verification, and Standards Compliance Selector.

### Area 18 — Backend API and Database Integrity
- **Status**: **COMPLETE**
- **Evidence**: Modular Flask Blueprints (`auth`, `safety`, `cases`, `audit`, `fixtures`, `erasure`, `recovery`, `reports`), unified `AppError` JSON error mapping (`400`/`401`/`403`/`404`/`409`/`500`), parameterized SQLite WAL with `foreign_keys = ON`.
- **Gap**: Synchronous single-request execution blocks HTTP workers on long operations (needs background job table + worker queue for multi-hundred-MB disk carving / batch wipes).

### Area 19 — Authentication, Authorization, and Application Security
- **Status**: **PARTIAL**
- **Evidence**: `backend/core/auth.py` + `app.py` enforce `scrypt` password hashing, 256-bit `SHA-256`-hashed `HttpOnly` + `SameSite=Lax` cookies, `@app.before_request` fail-closed gate, `MAX_CONTENT_LENGTH=16MB`, strict CSP/headers, and session revocation on password change (`4/4` tests in `test_auth_security.py`).
- **Security Risks Identified**:
  1. **No login brute-force rate limiting / account lockout**: `login_examiner()` allows unlimited password attempts per second (`POST /api/auth/login`).
  2. **No CSRF custom-header / double-submit token protection**: Relies solely on `SameSite=Lax`; explicit CSRF protection (`X-Requested-With` or origin/CSRF token check) is best practice for sensitive destructive endpoints (`/api/erasure/execute`).
  3. **No Change Password / Auth Events UI**: `/api/auth/change-password` and `/api/auth/events` exist in backend routes (`routes/auth.py:126-148`) with no frontend UI surface.
  4. **Single `EXAMINER` role only**: Appropriate for single-user workstation, but multi-operator NTRO deployments may require `ADMIN` / `EXAMINER` / `REVIEWER` separation of duties (e.g., dual-control approval for Purge/Drive wipe).
  5. **Cookie `secure=False` hardcoded (`routes/auth.py:26`)**: Acceptable for `127.0.0.1` HTTP, must become conditional if ever deployed behind TLS.

### Area 20 — Testing, Performance, Documentation, and Deliverables
- **Status**: **PARTIAL**
- **Evidence**: `39/39` pytest tests pass (`36.52s`), `npm run build` passes cleanly, `README.md`, `USER_GUIDE.md`, `DEMO_SCRIPT.md`, `ARCHITECTURE.md`, `DEMO_VERIFICATION_REPORT.md`, and `STRIVE_Secure_Forensics_Final_Demo.mp4` exist cleanly.
- **Gap**: No performance benchmark suite (carving MB/s, wipe MB/s, memory footprint on 100 MB–1 GB images, fragmented-file precision/recall/F1 metrics), no NTRO Technical Validation & Evaluation Report (`docs/PERFORMANCE_EVALUATION.md`), and no fragmented/corrupted/formatted image test corpus.

---

## 5. Critical Missing Features Ranked by Priority

| Priority | Feature | Why Critical for NTRO |
|---|---|---|
| **P0 (Critical)** | **Fragmented-File Detection & Reconstruction Engine** (with ground-truth fragmented fixture generator) | Explicitly called out as mandatory; linear header scanning fails on split files. |
| **P0 (Critical)** | **Confidence Scoring & Multi-Format Signature/Structure Carving** (`DOCX/XLSX/ZIP`, `SQLite`, `MP4`, `GIF/BMP`, `OLE2`, `EML`, entropy/block classification) | Required for "intelligent file carving", "automatic classification", and "confidence scoring". |
| **P0 (Critical)** | **Safe Multi-Filesystem Parser & Raw/Formatted Disk Image Support** (`FAT32`, `exFAT`, `NTFS`, `ext4` over MBR/GPT `.img`/`.dd`/`.raw` images + damaged-sector handling) | Required for "formatted, damaged, and corrupted media" and "multiple storage devices and filesystem support". |
| **P1 (High)** | **Storage Device Inventory + Safe Target/Drive Eraser Abstraction & NIST SP 800-88 / Standards Mapping** (read-only physical drive enumeration on Windows + full Clear/Purge/Verify simulation on loop/virtual disk containers + optional gated external target mode) | Bridges "Secure Drive Eraser" + "standards-aware sanitization" without risking accidental host OS wipe during demo/testing. |
| **P1 (High)** | **Folder Erasure, Batch Operations & Metadata Cleansing** (recursive folder wipe queue, rename+truncate+unlink option, EXIF/XMP/PDF/DOCX metadata scrubber) | Directly fulfills Requirements #2 ("Secure File & Folder Eraser"), "metadata cleansing", and "batch operations". |
| **P1 (High)** | **Cryptographic Tamper-Resistance** (Ed25519 / HMAC signed audit checkpoints, Merkle-root anchoring, signed JSON/PDF forensic export packages + verifier) | Addresses "tamper-resistant reporting" and *Blockchain & Cybersecurity* theme against full-DB rewrite attacks. |
| **P2 (Medium)** | **Auth Hardening & Operator Security UI** (login rate-limiting, CSRF header/origin verification, Change Password & Auth Events UI) | Closes remaining AppSec gaps. |
| **P2 (Medium)** | **Performance & Precision/Recall Evaluation Suite + NTRO Validation Documentation** | Fulfills "Validation/testing documentation ... and performance evaluation reports". |
