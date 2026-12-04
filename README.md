#**ForenSight – Integrated Digital Forensics & Secure Data Sanitization Platform**

An integrated, sandbox-confined **Digital Forensics & Data Sanitization Workstation** built for **Windows 11**, combining local Examiner authentication, SQLite case management, tamper-evident hash-chained audit logging with Ed25519 Merkle checkpoints, multi-format synthetic disk-image generation (contiguous, fragmented, and FAT32), blind fragmented-file reconstruction, NIST/DoD-mapped file/folder/metadata/virtual-drive sanitization, and cryptographically signed JSON/PDF forensic reporting.

> **Important Scope & Safety Notice**
> System/OS boot drives (`C:\` / `PhysicalDrive0`) and direct destructive writes to host physical block devices are **permanently blocked** inside the workstation UI. Storage inventory enumerates attached disks strictly read-only, while active multi-pass sanitization executes exclusively inside `sandbox_workspace/` (`wipe_targets/`, `wipe_targets/folders/`, `wipe_targets/virtual_disks/`).

---

## Main Features

1. **Local Examiner Authentication & Fail-Closed API Security**
   - Single justified local `EXAMINER` account created once via `/api/auth/setup` (permanently locked after initial setup) and stored with `scrypt` password hashes in `data/forensics.db`.
   - `HttpOnly`, `SameSite=Lax` `strive_session` cookie storing an opaque token hashed with `SHA-256` (`user_sessions`, 8-hour TTL) and authentication event logging (`auth_events`).
   - Fail-closed `@app.before_request` guard returns `401 Unauthorized` for unauthenticated requests to all protected `/api/*` endpoints, paired with strict HTTP security headers (`X-Content-Type-Options`, `X-Frame-Options: DENY`, `Referrer-Policy`, `Content-Security-Policy`, `Cache-Control: no-store`).
2. **Digital Forensics Workstation Shell & Sandbox Guardrails (`SandboxGuard`)**
   - Light-neutral investigation workspace optimized for `1366 × 768` displays with a sticky global Active Case bar, live Audit Chain indicator, collapsible rail, and slide-over **Sandbox Diagnostics** drawer.
   - Canonicalizes and restricts all file operations to `sandbox_workspace/` (`wipe_targets/`, `evidence_images/`, `exports/`).
   - Rejects raw Windows device handles (`\\.\PhysicalDriveN`, `HarddiskVolume`), system directories, traversal (`..`), symlinks, and NTFS directory junctions.
   - Streaming read-only `SHA-256` file hashing.
3. **SQLite Forensic Case Management**
   - Create, list, filter, inspect, update, and close investigation cases stored in `data/forensics.db` (`WAL` mode, parameterized SQL queries).
4. **Tamper-Evident Hash-Chained Audit Logging**
   - Append-only `audit_logs` table using deterministic canonical JSON + `SHA-256` chaining (`prev_hash -> entry_hash`).
   - Integrity verifier detects modified entries, first/middle/tail deletions, out-of-order sequences/timestamps, and broken hash links.
5. **Synthetic Evidence Generator**
   - Programmatically builds valid `JPEG` (JFIF), `PNG` (CRC32 + `zlib`), and `PDF` (valid `xref`/`startxref`/`%%EOF`) samples without reading real user files.
   - Embeds samples at 512-byte-aligned offsets inside synthetic `.img` containers alongside a ground-truth `.manifest.json`.
6. **Controlled Logical Data Erasure**
   - Operates exclusively on application-registered synthetic test files inside `sandbox_workspace/wipe_targets/`.
   - Uses a 3-stage pipeline: target registration, read-only **Dry-Run Plan**, and explicit checkbox + filename `ConfirmModal` before execution.
   - Supports **Zero Fill** (`0x00`), **CSPRNG Fill** (`secrets.token_bytes`), and **3-Pass Controlled Overwrite** (`0x00 -> 0xFF -> CSPRNG`) in 64 KB chunks with `os.fsync()` and independent read-back verification.
7. **Read-Only Signature File Recovery**
   - Scans registered synthetic `.img` files in overlapping read-only chunks (never consulting the manifest during scanning).
   - Carves and structurally validates `JPEG`, `PNG` (chunk lengths + CRC32 + `IEND`), and `PDF` (`obj`, `xref`/`startxref`, `%%EOF`) as `VALIDATED`, `PARTIAL`, or `INVALID`.
   - Exports approved candidates strictly to `sandbox_workspace/exports/` with `SHA-256` verification and pre/post source evidence hash comparison.
8. **Integrated JSON & PDF Forensic Reporting**
   - Aggregates case data directly from SQLite, verifies audit chain integrity (`VALID` or `TAMPERED`), and writes non-overwriting JSON and multi-page ReportLab PDF reports inside `sandbox_workspace/exports/reports/`.

---

## Technology Stack

* **Frontend**: React 19, TypeScript, Vite 6, Tailwind CSS v4, Lucide Icons
* **Backend**: Python 3.13, Flask 3.1, ReportLab 4.5 (PDF generation), SQLite 3 (WAL mode)
* **Testing**: `pytest` (with `pypdf` for PDF verification), TypeScript `tsc` + Vite production build

---

## Requirements & Quick Start (Windows 11)

### Prerequisites
* **Python 3.11+** (tested on Python 3.13.3) with `python` on `PATH`
* **Node.js 20+** and **npm** (tested on Node v24.11.1 / npm 11.6.2)

### One-Command Startup
Run from the project root:
```bat
run_project.bat
```
`run_project.bat` automatically:
1. Verifies Python, Node.js, and npm are available.
2. Creates `backend\.venv` and installs `backend\requirements.txt` if missing.
3. Installs `node_modules` and builds the React production bundle (`dist\`) if missing.
4. Detects if Flask is already running on `127.0.0.1:5000` to avoid duplicate processes.
5. Launches Flask strictly on `http://127.0.0.1:5000` (logs saved to `logs\`) and opens Microsoft Edge App Mode (or your default browser).

Optional flags:
* `run_project.bat --rebuild` — Forces `npm run build` before starting.
* `run_project.bat --no-browser` — Starts the backend server without opening a browser window.

### Clean Initialization (Reset Demo State)
To reset the database and sandbox runtime outputs cleanly (never affects source code):
1. Stop any running `python.exe` running `backend\app.py`.
2. Delete `data\forensics.db*` (keep `data\.gitkeep`).
3. Clear files inside `sandbox_workspace\wipe_targets\`, `sandbox_workspace\evidence_images\`, and `sandbox_workspace\exports\` (keep `.gitkeep` files).

---

## Project Structure

```text
strive-secure-forensics/
├── run_project.bat              # Single-command Windows launcher
├── package.json                 # Frontend scripts & dependencies
├── vite.config.ts               # Vite config & dev /api proxy
├── index.html                   # App shell HTML
├── src/                         # React + TypeScript + Tailwind UI
│   ├── App.tsx                  # Auth gate, WorkstationShell & SPA routing
│   ├── api/                     # Typed fetch wrappers (cookies, 401 expiry redirect)
│   ├── types/forensics.ts       # Shared TypeScript interfaces
│   └── components/              # ui/, layout/, auth/, cases/, audit/, fixtures/, erasure/, recovery/, reports/
├── backend/                     # Python Flask backend
│   ├── app.py                   # Flask app factory, SPA static serving (127.0.0.1:5000)
│   ├── healthcheck.py           # Port & /api/health probe for launcher
│   ├── requirements.txt         # Flask, Werkzeug, ReportLab, cryptography, Pillow, pypdf, pytest
│   ├── core/                    # auth.py, safety.py, crypto.py, db.py, audit.py, signing.py, jobs.py, errors.py
│   ├── fixtures/                # sample_builders.py, synthetic_image.py (11+ formats, contiguous/fragmented/FAT32)
│   ├── filesystems/             # partitions.py, parsers.py (MBR/GPT/FAT32/NTFS/ext4), builder.py
│   ├── erasure/                 # standards.py, metadata_cleaner.py, folder_and_batch.py, planner.py, wiper.py
│   ├── devices/                 # inventory.py (read-only host disks), drive_eraser.py (Virtual Container & Simulation)
│   ├── recovery/                # signatures.py, reader.py, validator.py, reassembler.py, classifier.py, scanner.py, carver.py
│   ├── reporting/               # collector.py, json_report.py, pdf_report.py, service.py (.sig.json signing)
│   ├── routes/                  # auth, safety, cases, audit, fixtures, filesystems, erasure, devices, recovery, reports, jobs
│   └── tests/                   # 52-test pytest suite + benchmark_eval.py
├── sandbox_workspace/           # Isolated runtime directories (wipe_targets, evidence_images, exports)
├── data/                        # SQLite database directory (data/forensics.db) & keys/ (Ed25519 keypair)
├── docs/                        # NTRO_REQUIREMENTS_MATRIX.md, TECHNICAL_DOCUMENTATION.md, USER_MANUAL.md,
│                                # VALIDATION_AND_TESTING.md, PERFORMANCE_EVALUATION.md, STANDARDS_MAPPING.md
└── src-tauri/                   # Archived Phase 1 Tauri/Rust reference (unused)
```

---

## Honest Technical Limitations

1. **Controlled Sandbox Scope & Physical Host Lock**: Evidence images and overwrite targets operate inside `sandbox_workspace/`. Windows disk inventory reads attached drives strictly read-only, while direct destructive writes to physical host block devices (`PHYSICAL_LIVE`) and OS boot drives are permanently blocked in software; sector-level wiping executes safely against Sandbox Virtual Disk (`.img`) containers or `SIMULATION` mode.
2. **Logical Overwrite vs. Physical SSD Sanitization**: Software overwriting confirms host-visible bytes via read-back only. On SSDs/NVMe/Flash drives with FTL wear-leveling, over-provisioning, or host OS COW/journaling (`NTFS $LogFile`, `ext4 jbd2`), software overwrites do **not** guarantee physical erasure of retired NAND cells (`NIST_800_88_PURGE_ADVISORY`).
3. **Carving, Reconstruction & Filesystem Scope**: Carves 11+ formats (`JPEG`, `PNG`, `PDF`, `GIF`, `BMP`, `ZIP`/`DOCX`/`XLSX`, `SQLITE`, `MP4`, `EML`, `PE`, `ELF`), blindly reconstructs 2–3 fragment `PNG`/`JPEG`/`PDF` files, and inspects MBR/GPT/FAT32/NTFS/ext4 metadata read-only; severely overwritten or encrypted multi-extent streams remain unrecoverable (`PARTIAL`/`INVALID`).
4. **Tamper-Evident Logging & Ed25519 Signatures**: SHA-256 hash chaining paired with Ed25519 Merkle checkpoints and signed report manifests (`.sig.json`) detect retroactive edits, deletions, and recomputed hash-chain forgeries; local key protection relies on filesystem permissions of `data/keys/`.
5. **No Formal NIST Certification Claim**: Mapped profiles (`NIST_800_88_CLEAR`, `DOD_5220_22_M_3PASS`, `GUTMANN_7PASS_LITE`) demonstrate verification mechanics and do **not** claim accredited third-party NIST/IEEE media sanitization certification.

