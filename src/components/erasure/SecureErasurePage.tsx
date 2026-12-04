import { useCallback, useEffect, useState } from "react";
import { Eraser, Flame, Loader2, Plus, RefreshCw } from "lucide-react";
import {
  createErasurePlan,
  executeErasurePlan,
  generateWipeTarget,
  listErasureResults,
  listWipeTargets,
} from "../../api/erasure";
import type {
  ErasureDryRunPlan,
  ErasureMethod,
  ErasureResult,
  ForensicCase,
  RegisteredWipeTarget,
  WipeTargetContentType,
} from "../../types/forensics";
import {
  ConfirmModal,
  DataTable,
  EmptyState,
  HashBadge,
  InlineAlert,
  SectionHeader,
  StatusPill,
  type TableColumn,
} from "../ui";
import {
  DriveEraserPanel,
  FolderAndBatchPanel,
  MetadataScrubberPanel,
} from "./AdvancedErasurePanels";

interface SecureErasurePageProps {
  activeCase: ForensicCase | null;
  onSelectActiveCase: (c: ForensicCase | null) => void;
}

type ErasureTab = "single" | "folder_batch" | "metadata" | "drives";

export function SecureErasurePage({ activeCase }: SecureErasurePageProps) {
  const selectedCaseId = activeCase?.case_id ?? "";
  const isClosedCase = activeCase?.status === "Closed";

  const [activeTab, setActiveTab] = useState<ErasureTab>("single");
  const [unlinkAfterWipe, setUnlinkAfterWipe] = useState(false);

  const [targets, setTargets] = useState<RegisteredWipeTarget[]>([]);
  const [loadingTargets, setLoadingTargets] = useState(false);

  // Target generator toggle
  const [showNewTarget, setShowNewTarget] = useState(false);
  const [newFilename, setNewFilename] = useState("test_secret_01.txt");
  const [newSizeKb, setNewSizeKb] = useState<number>(64);
  const [newContentType, setNewContentType] =
    useState<WipeTargetContentType>("TEXT");
  const [generatingTarget, setGeneratingTarget] = useState(false);

  // Planner
  const [selectedTargetId, setSelectedTargetId] = useState<string>("");
  const [selectedMethod, setSelectedMethod] =
    useState<ErasureMethod>("ZERO_FILL");
  const [planning, setPlanning] = useState(false);
  const [dryRunPlan, setDryRunPlan] = useState<ErasureDryRunPlan | null>(null);

  // Modal confirmation & execution
  const [confirmModalOpen, setConfirmModalOpen] = useState(false);
  const [confirmChecked, setConfirmChecked] = useState(false);
  const [confirmFilename, setConfirmFilename] = useState("");
  const [executing, setExecuting] = useState(false);

  // Results
  const [results, setResults] = useState<ErasureResult[]>([]);
  const [latestResult, setLatestResult] = useState<ErasureResult | null>(null);

  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const refreshData = useCallback(async (caseId: string) => {
    if (!caseId) {
      setTargets([]);
      setResults([]);
      return;
    }
    setLoadingTargets(true);
    try {
      const [tList, rList] = await Promise.all([
        listWipeTargets(caseId),
        listErasureResults(caseId),
      ]);
      setTargets(tList);
      setResults(rList);
      setSelectedTargetId((prev) =>
        tList.some((t) => t.target_id === prev)
          ? prev
          : tList[0]?.target_id ?? ""
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingTargets(false);
    }
  }, []);

  useEffect(() => {
    setDryRunPlan(null);
    setLatestResult(null);
    setErrorMsg(null);
    setSuccessMsg(null);
    refreshData(selectedCaseId);
  }, [selectedCaseId, refreshData]);

  async function handleGenerateTarget(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedCaseId) return;
    setErrorMsg(null);
    setSuccessMsg(null);
    setGeneratingTarget(true);
    try {
      const created = await generateWipeTarget({
        case_id: selectedCaseId,
        filename: newFilename,
        size_kb: newSizeKb,
        content_type: newContentType,
      });
      setSuccessMsg(
        `Registered synthetic target '${created.relative_path}' (${created.size_bytes} B).`
      );
      setSelectedTargetId(created.target_id);
      setShowNewTarget(false);
      const rand = Math.floor(10 + Math.random() * 89);
      setNewFilename(`test_target_${rand}.txt`);
      await refreshData(selectedCaseId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setGeneratingTarget(false);
    }
  }

  async function handleCreateDryRun(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedCaseId || !selectedTargetId) return;
    setErrorMsg(null);
    setSuccessMsg(null);
    setPlanning(true);
    try {
      const plan = await createErasurePlan({
        case_id: selectedCaseId,
        target: selectedTargetId,
        method: selectedMethod,
      });
      setDryRunPlan(plan);
      setSuccessMsg(
        `Dry-run plan ${plan.plan_id} created without modifying '${plan.relative_path}'.`
      );
      await refreshData(selectedCaseId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setPlanning(false);
    }
  }

  async function handleExecuteErasure() {
    if (!dryRunPlan) return;
    setErrorMsg(null);
    setSuccessMsg(null);
    setExecuting(true);
    try {
      const res = await executeErasurePlan({
        plan_id: dryRunPlan.plan_id,
        confirmed: confirmChecked,
        confirm_filename: confirmFilename,
        unlink_after_wipe: unlinkAfterWipe,
        rename_obfuscate: unlinkAfterWipe,
      });
      setLatestResult(res);
      setDryRunPlan(null);
      setConfirmModalOpen(false);
      setConfirmChecked(false);
      setConfirmFilename("");
      setSuccessMsg(
        `Controlled overwrite ${res.operation_id} completed and verified via read-back.`
      );
      await refreshData(selectedCaseId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setExecuting(false);
    }
  }

  const resultCols: TableColumn<ErasureResult>[] = [
    {
      key: "target",
      header: "Target",
      render: (r) => (
        <span className="font-mono text-[#0F172A]">{r.relative_path}</span>
      ),
    },
    {
      key: "method",
      header: "Method",
      render: (r) => <StatusPill tone="info">{r.method}</StatusPill>,
    },
    {
      key: "readback",
      header: "Verification",
      render: (r) => (
        <StatusPill tone={r.readback_verified ? "success" : "danger"}>
          {r.readback_verified ? "LOGICAL VERIFIED" : "FAILED"}
        </StatusPill>
      ),
    },
    {
      key: "final_hash",
      header: "Final SHA-256",
      render: (r) => <HashBadge hash={r.final_sha256} prefixChars={12} />,
    },
  ];

  if (!selectedCaseId) {
    return (
      <EmptyState
        title="No Active Case Selected"
        description="Select an Open case from the top bar before creating registered wipe targets or running sanitization."
      />
    );
  }

  return (
    <div className="space-y-4">
      {errorMsg && <InlineAlert tone="error">{errorMsg}</InlineAlert>}
      {successMsg && <InlineAlert tone="success">{successMsg}</InlineAlert>}

      {isClosedCase && (
        <InlineAlert tone="warning">
          Case {selectedCaseId} is Closed. Switch to an Open case to register
          targets or execute sanitization.
        </InlineAlert>
      )}

      <div className="flex flex-wrap items-center gap-1 rounded-md border border-[#E2E8F0] bg-white p-1 text-xs">
        {(
          [
            ["single", "Single File & Standards"],
            ["folder_batch", "Folder & Batch Erasure"],
            ["metadata", "Metadata Scrubber"],
            ["drives", "Drive & Virtual Disk Eraser"],
          ] as [ErasureTab, string][]
        ).map(([tab, label]) => (
          <button
            key={tab}
            type="button"
            onClick={() => setActiveTab(tab)}
            className={`px-3 py-1.5 rounded text-xs font-medium transition ${
              activeTab === tab
                ? "bg-[#EFF6FF] text-[#1D4ED8] border border-[#BFDBFE]"
                : "text-[#475569] hover:bg-[#F8FAFC]"
            }`}
          >
            {label}
          </button>
        ))}
      </div>

      {activeTab === "folder_batch" ? (
        <FolderAndBatchPanel
          caseId={selectedCaseId}
          isClosedCase={isClosedCase}
          targets={targets}
          onRefreshCaseData={() => refreshData(selectedCaseId)}
        />
      ) : activeTab === "metadata" ? (
        <MetadataScrubberPanel
          caseId={selectedCaseId}
          isClosedCase={isClosedCase}
          targets={targets}
          onRefreshCaseData={() => refreshData(selectedCaseId)}
        />
      ) : activeTab === "drives" ? (
        <DriveEraserPanel
          caseId={selectedCaseId}
          isClosedCase={isClosedCase}
        />
      ) : (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        {/* Left: 3-Stage Linear Sanitization Pipeline */}
        <section className="lg:col-span-5 rounded-md border border-[#E2E8F0] bg-white p-4 space-y-4">
          <SectionHeader
            title="Controlled Overwrite Pipeline"
            subtitle="Registered files inside sandbox_workspace/wipe_targets/ only"
            actions={
              <button
                type="button"
                disabled={isClosedCase}
                onClick={() => setShowNewTarget((v) => !v)}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] disabled:opacity-40 text-xs font-medium text-[#334155]"
              >
                <Plus className="w-3.5 h-3.5" />
                <span>{showNewTarget ? "Hide Generator" : "New Test Target"}</span>
              </button>
            }
          />

          {showNewTarget && (
            <form
              onSubmit={handleGenerateTarget}
              className="rounded border border-[#E2E8F0] bg-[#F8FAFC] p-3.5 space-y-2.5"
            >
              <div className="text-xs font-semibold text-[#0F172A]">
                Create Registered Synthetic Target
              </div>
              <div className="grid grid-cols-2 gap-2.5">
                <input
                  type="text"
                  required
                  value={newFilename}
                  onChange={(e) => setNewFilename(e.target.value)}
                  placeholder="test_secret_01.txt"
                  className="col-span-2 rounded border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-xs font-mono"
                />
                <select
                  value={newSizeKb}
                  onChange={(e) => setNewSizeKb(Number(e.target.value))}
                  className="rounded border border-[#CBD5E1] bg-white px-2 py-1.5 text-xs"
                >
                  <option value={0}>0 KB (Empty)</option>
                  <option value={64}>64 KB</option>
                  <option value={128}>128 KB</option>
                  <option value={256}>256 KB</option>
                  <option value={512}>512 KB</option>
                </select>
                <select
                  value={newContentType}
                  onChange={(e) =>
                    setNewContentType(e.target.value as WipeTargetContentType)
                  }
                  className="rounded border border-[#CBD5E1] bg-white px-2 py-1.5 text-xs"
                >
                  <option value="TEXT">TEXT</option>
                  <option value="PNG">PNG (with tEXt metadata)</option>
                  <option value="JPEG">JPEG (with EXIF APP1)</option>
                  <option value="PDF">PDF (with /Info metadata)</option>
                  <option value="DOCX">DOCX (with docProps)</option>
                  <option value="BINARY">BINARY</option>
                </select>
              </div>
              <button
                type="submit"
                disabled={generatingTarget}
                className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded bg-[#0F172A] hover:bg-[#1E293B] text-xs font-medium text-white"
              >
                {generatingTarget && (
                  <Loader2 className="w-3.5 h-3.5 animate-spin" />
                )}
                <span>Create & Register Target</span>
              </button>
            </form>
          )}

          {/* Stage 1 & 2: Target + Method -> Dry-Run */}
          <form onSubmit={handleCreateDryRun} className="space-y-3">
            <div>
              <label className="block text-xs font-medium text-[#334155] mb-1">
                1. Registered Target File
              </label>
              <select
                value={selectedTargetId}
                onChange={(e) => {
                  setSelectedTargetId(e.target.value);
                  setDryRunPlan(null);
                }}
                className="w-full rounded border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-xs font-mono text-[#0F172A]"
              >
                {targets.length === 0 ? (
                  <option value="">
                    No registered test files — click New Test Target
                  </option>
                ) : (
                  targets.map((t) => (
                    <option key={t.target_id} value={t.target_id}>
                      {t.filename} ({t.size_bytes.toLocaleString()} B ·{" "}
                      {t.status})
                    </option>
                  ))
                )}
              </select>
            </div>

            <div>
              <label className="block text-xs font-medium text-[#334155] mb-1">
                2. Overwrite Method
              </label>
              <select
                value={selectedMethod}
                onChange={(e) => {
                  setSelectedMethod(e.target.value as ErasureMethod);
                  setDryRunPlan(null);
                }}
                className="w-full rounded border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-xs text-[#0F172A]"
              >
                <option value="ZERO_FILL">Zero Fill (1-Pass 0x00)</option>
                <option value="NIST_CLEAR">NIST SP 800-88 Clear (1-Pass + Verify)</option>
                <option value="CSPRNG_FILL">
                  CSPRNG Fill (1-Pass Secure Random)
                </option>
                <option value="THREE_PASS">
                  3-Pass Overwrite (0x00 → 0xFF → CSPRNG)
                </option>
                <option value="DOD_3PASS">
                  DoD 5220.22-M (3-Pass Verification Profile)
                </option>
                <option value="GUTMANN_7PASS">
                  Extended 7-Pass Deterministic + CSPRNG
                </option>
              </select>
            </div>

            <label className="flex items-center gap-2 text-[11px] text-[#334155]">
              <input
                type="checkbox"
                checked={unlinkAfterWipe}
                onChange={(e) => setUnlinkAfterWipe(e.target.checked)}
                className="accent-[#1D4ED8]"
              />
              <span>Rename-obfuscate, truncate, and unlink after verification</span>
            </label>

            <button
              type="submit"
              disabled={planning || !selectedTargetId || isClosedCase}
              className="w-full inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 text-xs font-medium text-white transition"
            >
              {planning ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Eraser className="w-3.5 h-3.5" />
              )}
              <span>{planning ? "Analyzing..." : "Run Dry-Run Preview"}</span>
            </button>
          </form>

          {/* Stage 3: Dry-Run Preview & Modal Trigger */}
          {dryRunPlan && (
            <div className="rounded border border-[#FDE68A] bg-[#FFFBEB] p-3.5 space-y-2.5 text-xs">
              <div className="flex items-center justify-between">
                <span className="font-semibold text-[#92400E]">
                  3. Dry-Run Ready ({dryRunPlan.plan_id})
                </span>
                <StatusPill tone="warning">
                  {dryRunPlan.passes} Pass(es)
                </StatusPill>
              </div>
              <div className="space-y-1 text-[11px] text-[#78350F]">
                <div>
                  Target: <code>{dryRunPlan.relative_path}</code> (
                  {dryRunPlan.file_size.toLocaleString()} B)
                </div>
                <div className="flex items-center gap-1.5">
                  <span>Pre-Wipe SHA-256:</span>
                  <HashBadge
                    hash={dryRunPlan.original_sha256}
                    prefixChars={14}
                  />
                </div>
              </div>
              <button
                type="button"
                onClick={() => {
                  setConfirmChecked(false);
                  setConfirmFilename("");
                  setConfirmModalOpen(true);
                }}
                className="w-full inline-flex items-center justify-center gap-1.5 px-3.5 py-2 rounded bg-[#B91C1C] hover:bg-[#991B1B] text-xs font-medium text-white transition"
              >
                <Flame className="w-3.5 h-3.5" />
                <span>Confirm & Execute Logical Overwrite...</span>
              </button>
            </div>
          )}

          <p className="text-[11px] text-[#64748B] leading-relaxed">
            Logical read-back verifies host-visible bytes only. Does not
            guarantee physical SSD NAND sanitization and is not NIST SP 800-88
            certified.
          </p>
        </section>

        {/* Right: Read-Back Verification Receipt + Ledger */}
        <div className="lg:col-span-7 space-y-4">
          {latestResult && (
            <InlineAlert
              tone={latestResult.readback_verified ? "success" : "error"}
              title={`Read-Back Verification (${latestResult.operation_id})`}
            >
              <p>{latestResult.verification_detail}</p>
              <div className="mt-2 flex flex-wrap gap-3 items-center">
                <span>
                  Before:{" "}
                  <HashBadge
                    hash={latestResult.original_sha256}
                    prefixChars={12}
                  />
                </span>
                <span>
                  After:{" "}
                  <HashBadge
                    hash={latestResult.final_sha256}
                    prefixChars={12}
                  />
                </span>
              </div>
            </InlineAlert>
          )}

          <section className="rounded-md border border-[#E2E8F0] bg-white p-4 space-y-3">
            <SectionHeader
              title="Sanitization Verification Ledger"
              subtitle={`Recorded operations for ${selectedCaseId}`}
              actions={
                <button
                  type="button"
                  disabled={loadingTargets}
                  onClick={() => refreshData(selectedCaseId)}
                  className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] text-xs text-[#334155]"
                >
                  <RefreshCw
                    className={`w-3.5 h-3.5 ${
                      loadingTargets ? "animate-spin" : ""
                    }`}
                  />
                  <span>Refresh</span>
                </button>
              }
            />

            <DataTable
              columns={resultCols}
              rows={results}
              rowKey={(r) => r.operation_id}
              selectedKey={latestResult?.operation_id ?? null}
              onRowClick={(r) => setLatestResult(r)}
              loading={loadingTargets}
              emptyMessage="No erasure operations executed for this case yet."
              maxHeightClass="max-h-[380px]"
            />
          </section>
        </div>
      </div>
      )}

      <ConfirmModal
        open={confirmModalOpen}
        title="Confirm Controlled Logical Overwrite"
        confirmLabel="Execute Overwrite"
        tone="danger"
        busy={executing}
        disabled={
          !confirmChecked ||
          confirmFilename.trim() !== (dryRunPlan?.filename ?? "")
        }
        onConfirm={handleExecuteErasure}
        onCancel={() => setConfirmModalOpen(false)}
      >
        <p>{dryRunPlan?.disclosure}</p>
        <label className="flex items-start gap-2 cursor-pointer text-[#0F172A]">
          <input
            type="checkbox"
            checked={confirmChecked}
            onChange={(e) => setConfirmChecked(e.target.checked)}
            className="mt-0.5 accent-[#B91C1C]"
          />
          <span>
            I confirm overwriting synthetic file{" "}
            <code>{dryRunPlan?.filename}</code> inside{" "}
            <code>sandbox_workspace/wipe_targets/</code>.
          </span>
        </label>
        <div>
          <label className="block text-[11px] font-medium text-[#64748B] mb-1">
            Type <code>{dryRunPlan?.filename}</code> to unlock:
          </label>
          <input
            type="text"
            value={confirmFilename}
            onChange={(e) => setConfirmFilename(e.target.value)}
            placeholder={dryRunPlan?.filename ?? ""}
            className="w-full rounded border border-[#CBD5E1] px-2.5 py-1.5 text-xs font-mono text-[#0F172A]"
          />
        </div>
      </ConfirmModal>
    </div>
  );
}
