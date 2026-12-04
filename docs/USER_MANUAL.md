# STRIVE Secure Forensics — Examiner User Manual

## 1. Launching & Authenticating

1. Double-click `launch_app.bat` (or run `backend\.venv\Scripts\python.exe serve_production.py`).
2. Open the local workstation URL (`http://127.0.0.1:5000` by default).
3. On first run, create the local **Examiner** account (`username`, `display_name`, password >= 8 chars). Subsequent launches present the Sign-In form (brute-force protection locks login temporarily for 60s after 5 consecutive failures).
4. Click **Security** in the top header bar to rotate your password (revoking older sessions) or inspect recent authentication events.

## 2. Case Management & Global Context

- Select or create an **Open** case from the **Active Case** dropdown in the top header bar or the **Cases** workspace.
- Closing a case locks all mutating operations (`generate`, `scan`, `export`, `erase`, `cleanse`) while preserving read-only access to logs and reports.

## 3. Synthetic Evidence Generator & Partition Inspector

1. Open **Evidence Generator** from the left navigation rail.
2. Enter or generate a **Fixture ID**, select image size (`256 KB`–`5 MB`), choose a **Disk Layout / Filesystem Mode**:
   - **Contiguous Raw Image**: Clean non-overlapping alignment across up to **11 file types** (`JPEG`, `PNG`, `PDF`, `GIF`, `BMP`, `ZIP`, `DOCX`, `SQLITE`, `MP4`, `EML`, `PE`).
   - **Fragmented Clusters / Shuffled Clusters**: Splits `PNG`, `JPEG`, and `PDF` payloads into non-contiguous or out-of-order sector runs separated by noise.
   - **MBR + FAT32 Volume / FAT32 Quick-Formatted**: Builds a genuine MBR partition table + FAT32 filesystem with active and `0xE5` deleted files (or cleared FAT tables).
3. Click **Inspect** on any generated fixture, then **Inspect Partition / Filesystem** to inspect partition LBAs, cluster size, and active/deleted directory entries read-only.

## 4. File Recovery Workspace

1. Open **File Recovery**, choose an evidence `.img` fixture, keep **Reassemble Fragments** checked, and click **Start Read-Only Scan**.
2. Filter results by format (`DOCX`, `PNG`, `SQLITE`, `MP4`, etc.), validation state (`VALIDATED`/`PARTIAL`/`INVALID`), **Fragmented Only**, or sort by **Confidence Score**.
3. Click a candidate row to inspect its **Confidence Score**, factor breakdown, duplicate indicator (`DUP`), and **Reconstructed Fragment Map** (`#0, #1, #2` cluster offsets).
4. Click **Export to Sandbox Exports...** to assemble contiguous or scatter-gather fragments into `sandbox_workspace/exports/` with automatic SHA-256 verification and unchanged source `.img` proof.

## 5. Secure Erasure, Metadata Scrubber & Drive Eraser

Use the four tabs inside **Secure Erasure**:
- **Single File & Standards**: Generate synthetic targets (`TEXT`, `PNG`, `JPEG`, `PDF`, `DOCX`, `BINARY`), select sanitization method (`ZERO_FILL`, `NIST_CLEAR`, `CSPRNG_FILL`, `THREE_PASS`, `DOD_3PASS`, `GUTMANN_7PASS`), run mandatory **Dry-Run Preview**, check optional rename+truncate+unlink, and confirm by typing the exact filename.
- **Folder & Batch Erasure**: Seed nested sandbox folders (`docs/`, `images/`, `logs/`), preview recursive file trees, and execute multi-file or multi-target batch sanitization with optional pre-wipe metadata scrubbing.
- **Metadata Scrubber**: Inspect embedded `JPEG` EXIF/APPn, `PNG` `tEXt`, `PDF /Info`, and `DOCX docProps` metadata, click **Cleanse Metadata Now**, and verify all creator/EXIF markers are removed cleanly.
- **Drive & Virtual Disk Eraser**: Inspect attached Windows drives (system/OS boot drives carry a permanent **OS PROTECTED** block) and create Sandbox Virtual Disks (`.img`) for verified 512-byte sector-by-sector sanitization or non-destructive `SIMULATION` runs.

## 6. Audit Trail & Forensic Reports

- **Audit Trail**: Click **Verify Chain Integrity** to verify every `SHA-256` link and deletion sequence, or click **Sign Merkle Checkpoint** / **Verify Checkpoints** to seal and validate Ed25519 Merkle tree checkpoints.
- **Forensic Reports**: Preview readiness summary, generate **PDF** or **JSON** reports (stored in `sandbox_workspace/exports/reports/` alongside a `.sig.json` Ed25519 signature), and click **Verify Sig** to verify cryptographic signature & file digest integrity.
