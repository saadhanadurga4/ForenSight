# STRIVE Secure Forensics — Validation & Testing Summary

## 1. Automated Backend Verification (`pytest`)

- **Command**: `backend\.venv\Scripts\python.exe -m pytest backend\tests -v`
- **Observed Result**: **`52 passed in 78.35s`** (`0 failed`, `0 skipped`).

### Test Suite Coverage by Module

| Test File | Tests | Scope Covered |
|---|---:|---|
| `test_audit.py` | 5 | Deterministic SHA-256 hash chaining, entry tampering, first/middle/tail deletion (`sqlite_sequence`), sequence reordering detection. |
| `test_auth_security.py` | 4 | Unauthenticated rejection across protected endpoints (`401`), single-setup lock, `scrypt` hashing, security headers, cookie revocation, session expiry, password rotation. |
| `test_cases.py` | 4 | Case CRUD lifecycle, duplicate/validation guards, status transitions (`Open` -> `Closed`), cross-restart persistence outside `src/`. |
| `test_end_to_end_workflows.py` | 1 | Production `dist/` SPA routing + complete E2E workflow (shuffled fragmented carving & export, FAT32 inspection, JPEG metadata scrub, recursive folder wipe, virtual disk wipe, signed Merkle checkpoint, verified JSON & PDF report signatures). |
| `test_erasure.py` | 7 | Non-destructive dry-run planning, explicit confirmation gates, `ZERO_FILL`/`CSPRNG_FILL`/`THREE_PASS` read-back verification (`0B`–`128KB`), unregistered/outside-path rejection, failed-wipe audit resilience. |
| `test_filesystems_and_fragmentation.py` | 4 | 11-format contiguous carving & SHA-256 verified export, candidate filtering/sorting, blind 2/3-way contiguous & shuffled fragmented reconstruction (`PNG`, `JPEG`, `PDF`), MBR/FAT32/Quick-Format/NTFS/ext4 parsers, bad-sector resilient reader (`ResilientSectorReader`). |
| `test_fixtures.py` | 2 | Synthetic image & `.manifest.json` generation, path traversal & overwrite prevention. |
| `test_ntro_erasure_and_drives.py` | 4 | Sanitization standards catalog, `NIST_CLEAR` / `DOD_3PASS` / `GUTMANN_7PASS` + rename/truncate/unlink, real metadata inspection & scrubbing (`JPEG`, `PNG`, `PDF`, `DOCX`), recursive folder wipe + safety blocks, multi-target batch erasure, hardware disk inventory, permanent OS-boot-drive & `PHYSICAL_LIVE` protection, verified `VIRTUAL_CONTAINER` sector wipe. |
| `test_production_serving.py` | 1 | Flask serving production Vite `dist/` index & SPA deep links. |
| `test_recovery.py` | 5 | Raw carving against ground-truth oracle, 13-byte cross-chunk-boundary signatures, corrupt/partial/overlapping candidate handling, export non-overwrite, interrupted scan failure logging. |
| `test_reports.py` | 4 | Integrated JSON & PDF (`pypdf` parsed) generation, multi-case isolation, tampered-chain reflection, closed-case protection. |
| `test_safety.py` | 6 | `SandboxGuard` blocking `\\.\PhysicalDriveN`, traversal, symlinks, NTFS junctions, and same-folder exports. |
| `test_signing_and_security.py` | 4 | Ed25519 Merkle checkpoint detection of recomputed hash-chain forgery, `.sig.json` report tamper detection, `429 RATE_LIMITED` login throttling, CSRF `Sec-Fetch-Site: cross-site` blocking, SQLite background job execution. |

## 2. Frontend TypeScript & Vite Production Build

- **Command**: `npx tsc --noEmit; npm run build`
- **Observed Result**: `tsc` clean (`0` errors); `vite build` transformed `1611 modules` and built `dist/index.html`, `dist/assets/index-*.css`, and `dist/assets/index-*.js` cleanly in `9.40s`.

## 3. Reproducible Benchmark Suite

- **Command**: `backend\.venv\Scripts\python.exe backend\tests\benchmark_eval.py`
- **Observed Result**: Exit code `0`; verified `1.000` precision & recall across `1 MB`–`8 MB` multi-format carving and `1.000` reconstruction accuracy on fragmented & shuffled images, alongside verified erasure throughput and Ed25519 signature checks (detailed in [`docs/PERFORMANCE_EVALUATION.md`](file:///C:/Users/hello/OneDrive/Desktop/STRIVE-SECURE-FORENSICS/docs/PERFORMANCE_EVALUATION.md)).
