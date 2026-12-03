# User Guide — STRIVE Secure Forensics & Data Sanitization

## 1. Starting the Application & Examiner Sign-In
Double-click or run `run_project.bat` from the project directory. The application opens at `http://127.0.0.1:5000` using local-only Flask serving without administrator privileges.

- **First-Time Setup**: On an initialized database (`data/forensics.db` with no users), the workstation displays **Initial Local Examiner Account Setup**. Choose a lowercase username (`3–32` characters), a display name, and a password (`8+` characters). Once created, initial setup is permanently locked.
- **Returning Sign-In**: Subsequent launches display **Localhost Investigation Workstation Sign In** using your `EXAMINER` credentials. Sessions remain active via an `HttpOnly` cookie (`strive_session`) and expire automatically after 8 hours or upon clicking **Sign Out** in the top workstation bar.

---

## 2. Workstation Shell & Navigation
- **Top Bar**: Always shows the global **Active Case** switcher (`sessionStorage`-persisted across modules), live **Audit Chain** integrity pill, **`SANDBOX-ONLY`** button (opens the slide-over **Sandbox Diagnostics** drawer), and signed-in examiner name + **Sign Out**.
- **Sandbox Diagnostics Drawer**: Accessible from anywhere via the top-right `SANDBOX-ONLY` badge. Lets you inspect active sandbox paths, view mandatory SSD/NIST scope disclosures, test `SandboxGuard` path policy validation, and compute read-only `SHA-256` hashes inside `sandbox_workspace/`.

---

## 3. Module Walkthrough

### Overview (`/`)
- Investigation dossier for the active case (`Case ID`, investigator, status, quick-launch actions, and recent `audit_logs` activity).

### Cases (`/cases`)
- **Master-Detail Workspace**: Browse and filter cases on the left; inspect, edit, or close the selected case on the right.
- **New Case**: Click **New Case** to open the creation modal (`Case ID` or **Generate ID**, `Lead Investigator`, `Case Title`, `Description`).
- **Close Case**: Uses an explicit confirmation dialog; closed cases lock edits, scans, and erasures while keeping read-only reporting available.

### Evidence (`/fixtures`)
- With an `Open` active case, enter or generate a `Fixture ID`, select size (`256 KB` – `5 MB`), check sample types (`JPEG`, `PNG`, `PDF`), and click **Generate Synthetic Evidence**.
- Inspect registered `.img` fixtures and the ground-truth `.manifest.json` oracle (`Start Offset`, `End Offset`, `File Size`, `SHA-256`).

### File Recovery (`/recovery`)
- Select a registered synthetic `.img` fixture and click **Start Read-Only Scan**.
- Switch across **Candidates**, **Scan History**, and **Exports** tabs; verify **Source Evidence Integrity** (`SHA-256 Before == SHA-256 After`).
- Click a row to open the **Candidate Inspector** (`JPEG`/`PNG`/`PDF` validation details), confirm the export dialog (plus partial-approval confirmation for `PARTIAL` candidates), and export cleanly to `sandbox_workspace/exports/`.

### Secure Erasure (`/erasure`)
- **Stage 1 — Target Registration**: Generate an approved synthetic test file inside `sandbox_workspace/wipe_targets/` (`TEXT`, `PNG`, `PDF`, or `BINARY`, including `0 KB`).
- **Stage 2 — Dry-Run Plan**: Choose `ZERO_FILL`, `CSPRNG_FILL`, or `THREE_PASS` and run **Dry-Run Preview** without modifying bytes.
- **Stage 3 — Execute Overwrite**: Confirm via the checkbox + exact-filename modal, then inspect the independent read-back verification ledger and original vs. final `SHA-256`.

### Audit Trail (`/audit`)
- Inspect chronological operations for the active case, filter by operation type, inspect full `prev_hash` / `entry_hash` details in the right-hand inspector, optionally append an investigator note, and run **Verify Integrity**.

### Reports (`/reports`)
- Review live **Case Readiness** metrics, audit verification state, collapsible technical disclosures, and the **Generated Reports** ledger.
- Generate non-overwriting **JSON** or multi-page **PDF** reports under `sandbox_workspace/exports/reports/<case_id>/` and open or download them with verified `SHA-256` digests.
