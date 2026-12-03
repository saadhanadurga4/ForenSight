# System Architecture — STRIVE Secure Forensics & Data Sanitization

## 1. High-Level Architecture

The MVP is structured as a local-only, unprivileged client-server desktop web application:

```text
+-------------------------------------------------------------------------+
|                   FRONTEND (React 19 + TypeScript + Vite)               |
|  - AuthGate (AuthScreen) + WorkstationShell (Active Case & Drawer)      |
|  - SPA Routes: /, /cases, /audit, /fixtures, /erasure, /recovery, /reports
|  - Typed Fetch Client (src/api/*.ts, credentials: same-origin, 401 bus) |
+------------------------------------+------------------------------------+
                                     | HTTP/JSON (127.0.0.1:5000)
+------------------------------------v------------------------------------+
|                 BACKEND (Python 3.13 + Flask 3.1 Blueprints)            |
|  - Fail-Closed @app.before_request Auth Guard + Security Headers        |
|  - routes/auth.py     - routes/safety.py    - routes/cases.py           |
|  - routes/audit.py    - routes/fixtures.py  - routes/erasure.py         |
|  - routes/recovery.py - routes/reports.py   - SPA Static Serving (dist/)|
+-----------------+-------------------+-------------------+---------------+
                  |                   |                   |
    +-------------v----+  +-----------v------+  +---------v-----------+
    | Core & Auth      |  | Erasure Engine   |  | Recovery Engine     |
    | - auth.py (scrypt|  | - planner.py     |  | - scanner.py (RO)   |
    |   + SHA256 sess) |  | - wiper.py       |  | - validator.py      |
    | - SandboxGuard   |  |   (64KB chunks + |  | - carver.py         |
    | - sha256 / db.py |  |    fsync +       |  |   (JPEG/PNG/PDF +   |
    | - audit.py (chain|  |    read-back)    |  |    safe export)     |
    +--------+---------+  +--------+---------+  +---------+-----------+
             |                     |                      |
             +---------------------+----------------------+
                                   |
    +------------------------------v----------------------------------+
    |               ISOLATED PERSISTENCE & SANDBOX STORAGE            |
    |  - data/forensics.db (SQLite WAL, foreign keys ON)              |
    |  - sandbox_workspace/{wipe_targets,evidence_images,exports}/    |
    +-----------------------------------------------------------------+
```

---

## 2. Authentication & Security Architecture (`backend/core/auth.py`, `backend/app.py`)
- **Single Local Examiner Model**: Supports one local `EXAMINER` account bootstrapped once through `POST /api/auth/setup` (`setup_initial_examiner`), permanently rejecting subsequent `/setup` requests with `403 FORBIDDEN`. Passwords are salted and hashed with `werkzeug.security` `scrypt`, and password updates atomically revoke all existing active sessions for the user (`reauth_required`).
- **Server-Side Session Management**: Logins issue 256-bit `secrets.token_urlsafe(32)` tokens whose `SHA-256` digest is stored in `user_sessions` (`expires_at`, `revoked_at`, `8h` default TTL) and delivered via an `HttpOnly`, `SameSite=Lax` cookie (`strive_session`). Auth lifecycle events are recorded in `auth_events`.
- **Fail-Closed Request Guard & Headers**: `@app.before_request` validates sessions for every `/api/*` endpoint except `/api/health` and public auth endpoints (`/api/auth/status`, `/api/auth/setup`, `/api/auth/login`, `/api/auth/logout`), ensuring unauthenticated API requests fail with `401 Unauthorized`. `@app.after_request` attaches `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, `Content-Security-Policy`, and `Cache-Control: no-store` on API responses.

---

## 3. Safety & Sandbox Architecture (`backend/core/safety.py`)
- **`SandboxGuard`** canonicalizes `sandbox_workspace/` and its three isolated subdirectories on startup.
- Every path input is screened for raw Windows device strings (`\\.\`, `PhysicalDrive`, `HarddiskVolume`), empty values, traversal (`..`), symlinks (`is_symlink()`), and NTFS junctions (`is_junction()`).
- **Wipe Targets**: Restricted strictly to `sandbox_workspace/wipe_targets/` AND must exist in the `registered_wipe_targets` SQLite table. Evidence images, manifests, exports, and databases cannot be wiped.
- **Exports**: Restricted strictly to `sandbox_workspace/exports/` and forbidden from sharing the evidence source directory.

---

## 4. SQLite Persistence & Tamper-Evident Audit Chain
- Stored at `data/forensics.db` (outside frontend `src/`, `public/`, and `dist/`), using `WAL` journal mode, `PRAGMA foreign_keys = ON`, and parameterized SQL queries exclusively.
- **Hash Chaining (`backend/core/audit.py`)**:
  - Each entry stores `sequence_num`, `log_id`, `case_id`, `operation_type`, `description`, UTC ISO-8601 `timestamp`, `prev_hash` (`0 * 64` for genesis), and `entry_hash`.
  - `entry_hash = SHA-256(canonical_json(sequence_num, log_id, case_id, operation_type, description, timestamp, prev_hash))` using `json.dumps(..., sort_keys=True, separators=(",", ":"))`.
  - `verify_audit_chain()` checks `id` contiguity, `sequence_num` order, monotonic timestamps, `prev_hash` linkage, `entry_hash` recomputation, and `sqlite_sequence` max ID vs `MAX(id)` to detect modifications, first/middle/tail deletions, reordering, and broken links.
  - **Limitation**: Hash chaining makes tampering *detectable*; it does not make an unprotected local file physically immutable against a host-privileged attacker.

---

## 5. Synthetic Evidence & File Recovery Workflows (`backend/fixtures/`, `backend/recovery/`)
- **Generator (`backend/fixtures/`)**: Builds valid JFIF `JPEG`, CRC32-checked `PNG`, and byte-accurate `xref` `PDF 1.4` payloads in memory, embeds them at 512-byte-aligned offsets inside signature-sanitized PRNG `.img` files using atomic temp-file writes, and writes a `.manifest.json` oracle.
- **Recovery (`backend/recovery/`)**:
  - `scanner.py` opens `.img` strictly with `"rb"` and scans in overlapping chunks (`overlap = max_sig_len - 1`) so signatures crossing chunk boundaries are detected without loading large images into memory.
  - `validator.py` walks PNG chunk headers + CRC32 + `IEND`, JPEG marker segments + `SOS` byte-stuffing + `EOI`, and PDF `%PDF-` + `obj` + `xref`/`startxref` + `%%EOF`, classifying `VALIDATED`, `PARTIAL`, or `INVALID`.
  - `carver.py` extracts approved candidates atomically to `sandbox_workspace/exports/`, verifies exported `SHA-256 == candidate_sha256`, and verifies `evidence_sha256_after == evidence_sha256_before`.

---

## 6. Controlled Logical Data Erasure Workflow (`backend/erasure/`)
1. **Dry-Run (`planner.py`)**: Computes file size and `original_sha256` read-only without touching target bytes; records `ERASURE_PLANNED`.
2. **Execution (`wiper.py`)**: Requires `confirmed=True` and exact `confirm_filename`. Re-validates `SandboxGuard`, compares `os.lstat` vs `os.fstat` (`st_ino`, `st_dev`, `st_size`) and pre-wipe `SHA-256` to prevent TOCTOU swaps, overwrites in 64 KB chunks (`ZERO_FILL`, `CSPRNG_FILL`, or `THREE_PASS`) with `flush()` + `os.fsync()`, and verifies the final `SHA-256` via an independent read-back pass.
3. **Limitation**: Logical overwrite verification applies to host-visible file bytes only and does not guarantee physical SSD NAND erasure or NIST SP 800-88 compliance.

---

## 7. Cross-Module Reporting (`backend/reporting/`)
- `collector.py` aggregates case, fixture, recovery, erasure, failed-operation, and live audit verification records strictly from SQLite without mutating `audit_logs` or evidence files.
- `json_report.py` and `pdf_report.py` (ReportLab) write non-overwriting reports to `sandbox_workspace/exports/reports/<case_id>/`, compute post-write `SHA-256`, and record metadata in `reports`.

