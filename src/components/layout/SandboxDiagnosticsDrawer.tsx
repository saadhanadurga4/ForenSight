import { useState } from "react";
import { computeFileSha256, validateSandboxPath } from "../../api/safety";
import type {
  HashResult,
  PathValidationResult,
  SandboxStatus,
} from "../../types/forensics";
import { HashBadge, InlineAlert, SlideOverDrawer, StatusPill } from "../ui";

interface SandboxDiagnosticsDrawerProps {
  open: boolean;
  status: SandboxStatus | null;
  onClose: () => void;
}

export function SandboxDiagnosticsDrawer({
  open,
  status,
  onClose,
}: SandboxDiagnosticsDrawerProps) {
  const [testPath, setTestPath] = useState("");
  const [testMode, setTestMode] = useState<
    "wipe_target" | "evidence_readonly" | "export_dest"
  >("wipe_target");
  const [validation, setValidation] = useState<PathValidationResult | null>(
    null
  );
  const [hashResult, setHashResult] = useState<HashResult | null>(null);
  const [actionError, setActionError] = useState<string | null>(null);

  async function handleValidatePath(e: React.FormEvent) {
    e.preventDefault();
    setActionError(null);
    setHashResult(null);
    try {
      const res = await validateSandboxPath(testPath, testMode);
      setValidation(res);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleHashFile() {
    setActionError(null);
    setHashResult(null);
    try {
      const res = await computeFileSha256(testPath);
      setHashResult(res);
    } catch (err) {
      setActionError(err instanceof Error ? err.message : String(err));
    }
  }

  return (
    <SlideOverDrawer
      open={open}
      title="Sandbox Containment & Diagnostics"
      subtitle="Strict filesystem isolation and read-only SHA-256 verification"
      onClose={onClose}
    >
      {status && (
        <>
          <div className="space-y-2">
            <div className="flex flex-wrap gap-2">
              <StatusPill tone="success">
                Physical Drive Access Blocked:{" "}
                {String(status.physical_drive_access_blocked)}
              </StatusPill>
              <StatusPill tone="success">
                Admin Elevation Disabled:{" "}
                {String(status.admin_elevation_disabled)}
              </StatusPill>
            </div>
            <InlineAlert tone="warning" title="Hardware & Compliance Disclosure">
              {status.ssd_disclosure}
            </InlineAlert>
          </div>

          <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-3.5 space-y-2 text-xs">
            <div className="font-semibold text-[#0F172A]">
              Enforced Sandbox Directories
            </div>
            <dl className="space-y-1.5">
              <div>
                <dt className="text-[#64748B]">Sandbox Root</dt>
                <dd className="font-mono text-[#0F172A] break-all">
                  {status.sandbox_root}
                </dd>
              </div>
              <div>
                <dt className="text-[#64748B]">Wipe Targets (Registered Only)</dt>
                <dd className="font-mono text-[#0F172A] break-all">
                  {status.wipe_targets_dir}
                </dd>
              </div>
              <div>
                <dt className="text-[#64748B]">Evidence Images (Read-Only)</dt>
                <dd className="font-mono text-[#0F172A] break-all">
                  {status.evidence_images_dir}
                </dd>
              </div>
              <div>
                <dt className="text-[#64748B]">Isolated Exports & Reports</dt>
                <dd className="font-mono text-[#0F172A] break-all">
                  {status.exports_dir}
                </dd>
              </div>
            </dl>
          </div>
        </>
      )}

      <div className="rounded-md border border-[#E2E8F0] bg-white p-4 space-y-3">
        <div>
          <h4 className="text-xs font-semibold text-[#0F172A]">
            Path Policy & SHA-256 Diagnostic Tool
          </h4>
          <p className="text-xs text-[#64748B] mt-0.5">
            Verify any path against <code>SandboxGuard</code> or hash an
            existing sandbox file in read-only mode.
          </p>
        </div>

        <form onSubmit={handleValidatePath} className="space-y-2.5">
          <input
            type="text"
            value={testPath}
            onChange={(e) => setTestPath(e.target.value)}
            placeholder="e.g. \\.\PhysicalDrive0 or wipe_targets/sample.txt"
            className="w-full rounded-md border border-[#CBD5E1] bg-white px-3 py-1.5 text-xs font-mono text-[#0F172A] focus:outline-none focus:border-[#1D4ED8]"
          />
          <div className="flex flex-wrap gap-2">
            <select
              value={testMode}
              onChange={(e) =>
                setTestMode(
                  e.target.value as
                    | "wipe_target"
                    | "evidence_readonly"
                    | "export_dest"
                )
              }
              className="rounded-md border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-xs text-[#0F172A]"
            >
              <option value="wipe_target">Wipe Target (Sandbox)</option>
              <option value="evidence_readonly">
                Evidence Image (Read-Only)
              </option>
              <option value="export_dest">Export Destination</option>
            </select>
            <button
              type="submit"
              className="px-3 py-1.5 rounded-md bg-[#1D4ED8] hover:bg-[#1E40AF] text-xs font-medium text-white transition"
            >
              Validate Policy
            </button>
            <button
              type="button"
              onClick={handleHashFile}
              className="px-3 py-1.5 rounded-md border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] text-xs font-medium text-[#334155] transition"
            >
              Compute SHA-256
            </button>
          </div>
        </form>

        {actionError && <InlineAlert tone="error">{actionError}</InlineAlert>}

        {validation && (
          <InlineAlert
            tone={validation.allowed ? "success" : "error"}
            title={validation.allowed ? "ALLOWED" : "BLOCKED BY GUARDRAIL"}
          >
            <p>{validation.reason}</p>
            {validation.normalized_path && (
              <p className="font-mono mt-1 break-all">
                Canonical: {validation.normalized_path}
              </p>
            )}
          </InlineAlert>
        )}

        {hashResult && (
          <div className="rounded-md border border-[#E2E8F0] bg-[#F8FAFC] p-3 text-xs space-y-1.5">
            <div className="font-mono text-[#334155] break-all">
              {hashResult.path} ({hashResult.size_bytes.toLocaleString()} B)
            </div>
            <HashBadge hash={hashResult.sha256} full />
          </div>
        )}
      </div>
    </SlideOverDrawer>
  );
}

