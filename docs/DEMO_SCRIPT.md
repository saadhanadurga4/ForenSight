# Hackathon 5–7 Minute Demonstration Script

**Estimated Duration:** 6 minutes  
**Case ID:** `DEMO-2026-001`  
**Precondition:** Clean state (`data/forensics.db` empty or absent), run `run_project.bat` from the project root so `http://127.0.0.1:5000` opens.

---

### Step 0 — Local Examiner Authentication (30 sec)
1. On first launch, **Initial Local Examiner Account Setup** appears cleanly centered on the workstation canvas.
2. Create the local examiner account (e.g., `lead_examiner`, display name `Alex Rivera`, password `••••••••`) and sign in.
3. Point out that `/api/*` endpoints fail closed (`401 Unauthorized`) without a valid `HttpOnly` session cookie.

### Step 1 — Workstation Shell & Sandbox Guardrails (45 sec)
1. On **Overview** (`/`), point out the 48 px top bar with global Active Case switcher, Audit Chain badge, signed-in examiner + **Sign Out**, and the `SANDBOX-ONLY` button.
2. Click **`SANDBOX-ONLY`** to open the **Sandbox Diagnostics** drawer, validate `\\.\PhysicalDrive0` -> **BLOCKED BY GUARDRAIL**, and validate `C:\Windows\System32` -> **BLOCKED BY GUARDRAIL**. Close the drawer.

### Step 2 — Create Investigation Case (45 sec)
1. Navigate to **Cases** (`/cases`) and click **New Case**.
2. Create a case:
   - Case ID: `DEMO-2026-001`
   - Lead Investigator: `Alex Rivera`
   - Title: `Synthetic USB Evidence & Sanitization Demo`
   - Description: `Controlled hackathon demonstration inside sandbox_workspace`
3. Expected: Case appears in the master list as `Open`, and the global top bar switches to `DEMO-2026-001 (Open)`.

### Step 3 — Generate Synthetic Evidence Image (1 min)
1. Navigate to **Evidence** (`/fixtures`).
2. Enter Fixture ID `DEMO-IMG-001`, size `256 KB`, keep `JPEG`, `PNG`, and `PDF` checked, and click **Generate Synthetic Evidence**.
3. Expected: `DEMO-IMG-001.img` and `DEMO-IMG-001.manifest.json` created inside `sandbox_workspace/evidence_images/`. Show exact byte offsets and `SHA-256` hashes in the Manifest Oracle table.

### Step 4 — Read-Only File Recovery & Verified Export (1.5 min)
1. Navigate to **File Recovery** (`/recovery`).
2. Select `DEMO-IMG-001.img` and click **Start Read-Only Scan**.
3. Expected:
   - `Source Evidence Integrity: UNCHANGED` (`SHA-256` before == after).
   - `JPEG`, `PNG`, and `PDF` detected at offsets matching the manifest and marked `VALIDATED`.
4. Select the `PNG` candidate in the table to open its right-hand **Candidate Inspector** (`IHDR`, `IDAT`, `IEND`, CRC32 checks).
5. Click **Export Selected**, confirm in the export modal -> Expected: Exported to `sandbox_workspace/exports/DEMO-2026-001/...` with verified `SHA-256`.

### Step 5 — Controlled Logical Erasure & Read-Back Verification (1.5 min)
1. Navigate to **Secure Erasure** (`/erasure`).
2. **Stage 1**: Keep `test_secret_01.txt`, size `64 KB`, `TEXT`, and click **Create & Register Test File**.
3. **Stage 2**: Select `THREE_PASS` (`0x00 -> 0xFF -> CSPRNG`) and click **Run Dry-Run Preview**. Point out the original `SHA-256` and SSD/non-NIST disclosure.
4. **Stage 3**: Click **Execute Controlled Overwrite**, confirm the checkbox + type `test_secret_01.txt` in the confirmation modal -> Expected: `Verification Ledger` records `Passes: 3`, original vs. final `SHA-256` change, and honest logical read-back notice.

### Step 6 — Audit Chain Verification & Integrated Reports (1 min)
1. Navigate to **Audit Trail** (`/audit`), review the full operation chain (`CASE_CREATED` -> `EVIDENCE_GENERATED` -> `RECOVERY_*` -> `ERASURE_*`), and click **Verify Integrity** -> Expected: `AUDIT CHAIN VALID`.
2. Navigate to **Reports** (`/reports`), check live **Case Readiness** and `VALID` audit status.
3. Click **Generate JSON Report** and **Generate PDF Report**, then click **Open** on the PDF report -> Expected: Multi-page ReportLab PDF opens in browser showing case metadata, evidence hashes, recovery offsets, erasure verification, audit integrity, and scope disclosures.
