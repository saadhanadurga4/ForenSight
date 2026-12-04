import { useCallback, useEffect, useState } from "react";
import {
  Eraser,
  FolderX,
  HardDrive,
  Loader2,
  Plus,
  RefreshCw,
  ShieldAlert,
  Sparkles,
} from "lucide-react";
import {
  createVirtualDisk,
  dryRunDriveErasure,
  executeDriveErasure,
  listDriveOperations,
  listStorageDevices,
} from "../../api/devices";
import {
  cleanseTargetMetadata,
  dryRunFolderWipe,
  executeBatchErasure,
  executeFolderWipe,
  generateSyntheticFolder,
  getStandardsCatalog,
  inspectTargetMetadata,
  listBatchJobs,
  listSyntheticFolders,
} from "../../api/erasure";
import type {
  BatchErasureJob,
  DriveErasureOperation,
  DriveInventoryResponse,
  ErasureMethod,
  FolderDryRunPlan,
  MetadataCleanseResult,
  MetadataInspectResult,
  RegisteredWipeTarget,
  SanitationStandardsCatalog,
  SyntheticFolder,
} from "../../types/forensics";
import { InlineAlert, SectionHeader, StatusPill } from "../ui";

interface PanelProps {
  caseId: string;
  isClosedCase: boolean;
  targets: RegisteredWipeTarget[];
  onRefreshCaseData: () => Promise<void>;
}

export function FolderAndBatchPanel({
  caseId,
  isClosedCase,
  targets,
  onRefreshCaseData,
}: PanelProps) {
  const [folders, setFolders] = useState<SyntheticFolder[]>([]);
  const [batches, setBatches] = useState<BatchErasureJob[]>([]);
  const [newFolderName, setNewFolderName] = useState("staging_bundle_01");
  const [selectedFolder, setSelectedFolder] = useState("");
  const [folderMethod, setFolderMethod] = useState<ErasureMethod>("DOD_3PASS");
  const [folderDryRun, setFolderDryRun] = useState<FolderDryRunPlan | null>(null);
  const [confirmFolderText, setConfirmFolderText] = useState("");
  const [unlinkFolder, setUnlinkFolder] = useState(true);

  const [batchSelectedIds, setBatchSelectedIds] = useState<string[]>([]);
  const [batchMethod, setBatchMethod] = useState<ErasureMethod>("THREE_PASS");
  const [batchCleanseMeta, setBatchCleanseMeta] = useState(true);
  const [batchUnlink, setBatchUnlink] = useState(false);

  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const loadFolderAndBatch = useCallback(async () => {
    try {
      const [fl, bt] = await Promise.all([
        listSyntheticFolders(),
        listBatchJobs(caseId),
      ]);
      setFolders(fl);
      setBatches(bt);
      setSelectedFolder((prev) =>
        fl.some((f) => f.folder_name === prev) ? prev : fl[0]?.folder_name ?? ""
      );
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  }, [caseId]);

  useEffect(() => {
    loadFolderAndBatch();
  }, [loadFolderAndBatch]);

  async function handleGenerateFolder(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      const res = await generateSyntheticFolder({
        case_id: caseId,
        folder_name: newFolderName,
      });
      setMsg(
        `Created sandbox folder '${res.folder_name}' (${res.file_count} nested files, ${res.total_bytes} B).`
      );
      setNewFolderName(`staging_bundle_${Math.floor(10 + Math.random() * 89)}`);
      await loadFolderAndBatch();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function handleFolderDryRun() {
    if (!selectedFolder) return;
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      const dry = await dryRunFolderWipe({
        case_id: caseId,
        folder: selectedFolder,
        method: folderMethod,
      });
      setFolderDryRun(dry);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function handleExecuteFolderWipe() {
    if (!folderDryRun) return;
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      const res = await executeFolderWipe({
        case_id: caseId,
        folder: folderDryRun.folder_name,
        method: folderMethod,
        confirmed: true,
        confirm_folder_name: confirmFolderText,
        unlink_after_wipe: unlinkFolder,
        rename_obfuscate: true,
      });
      setMsg(
        `Recursive wipe ${res.batch_id} verified ${res.completed_count}/${res.target_count} files.`
      );
      setFolderDryRun(null);
      setConfirmFolderText("");
      await loadFolderAndBatch();
      await onRefreshCaseData();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function handleExecuteBatch() {
    if (batchSelectedIds.length === 0) return;
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      const res = await executeBatchErasure({
        case_id: caseId,
        target_ids: batchSelectedIds,
        method: batchMethod,
        confirmed: true,
        confirm_count: batchSelectedIds.length,
        cleanse_metadata_first: batchCleanseMeta,
        unlink_after_wipe: batchUnlink,
        rename_obfuscate: true,
      });
      setMsg(
        `Batch job ${res.batch_id} verified ${res.completed_count}/${res.target_count} targets (${res.standards_profile}).`
      );
      setBatchSelectedIds([]);
      await loadFolderAndBatch();
      await onRefreshCaseData();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  const readyTargets = targets.filter((t) => t.status !== "WIPED");

  return (
    <div className="space-y-4">
      {err && <InlineAlert tone="error">{err}</InlineAlert>}
      {msg && <InlineAlert tone="success">{msg}</InlineAlert>}

      <div className="grid grid-cols-1 lg:grid-cols-2 gap-4 items-start">
        {/* Recursive Folder Erasure */}
        <section className="rounded-md border border-[#E2E8F0] bg-white p-4 space-y-3 text-xs">
          <SectionHeader
            title="Recursive Folder Sanitization"
            subtitle="Strictly confined to sandbox_workspace/wipe_targets/folders/"
          />

          <form onSubmit={handleGenerateFolder} className="flex gap-2">
            <input
              type="text"
              value={newFolderName}
              onChange={(e) => setNewFolderName(e.target.value)}
              placeholder="staging_folder_01"
              className="flex-1 rounded border border-[#CBD5E1] px-2.5 py-1.5 font-mono text-xs"
            />
            <button
              type="submit"
              disabled={busy || isClosedCase}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-[#0F172A] text-white font-medium disabled:opacity-40"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Seed Folder</span>
            </button>
          </form>

          <div className="grid grid-cols-2 gap-2">
            <select
              value={selectedFolder}
              onChange={(e) => {
                setSelectedFolder(e.target.value);
                setFolderDryRun(null);
              }}
              className="rounded border border-[#CBD5E1] px-2 py-1.5 font-mono"
            >
              {folders.length === 0 ? (
                <option value="">No folders in wipe_targets/folders/</option>
              ) : (
                folders.map((f) => (
                  <option key={f.folder_name} value={f.folder_name}>
                    {f.folder_name} ({f.file_count} files · {f.total_bytes} B)
                  </option>
                ))
              )}
            </select>

            <select
              value={folderMethod}
              onChange={(e) => setFolderMethod(e.target.value as ErasureMethod)}
              className="rounded border border-[#CBD5E1] px-2 py-1.5"
            >
              <option value="DOD_3PASS">DoD 5220.22-M (3-Pass)</option>
              <option value="NIST_CLEAR">NIST 800-88 Clear (1-Pass)</option>
              <option value="CSPRNG_FILL">CSPRNG Fill</option>
              <option value="GUTMANN_7PASS">Extended 7-Pass</option>
            </select>
          </div>

          <button
            type="button"
            disabled={busy || !selectedFolder || isClosedCase}
            onClick={handleFolderDryRun}
            className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded bg-[#1D4ED8] text-white font-medium disabled:opacity-40"
          >
            {busy ? <Loader2 className="w-3.5 h-3.5 animate-spin" /> : <FolderX className="w-3.5 h-3.5" />}
            <span>Preview Recursive File Tree (Dry-Run)</span>
          </button>

          {folderDryRun && (
            <div className="rounded border border-[#FDE68A] bg-[#FFFBEB] p-3 space-y-2">
              <div className="font-semibold text-[#92400E]">
                Enumerated {folderDryRun.file_count} file(s) ({folderDryRun.total_bytes} B) · {folderDryRun.standards_profile}
              </div>
              <div className="max-h-28 overflow-y-auto space-y-1 font-mono text-[11px]">
                {folderDryRun.files.map((f) => (
                  <div key={f.relative_path} className="flex justify-between">
                    <span className="truncate">{f.relative_path}</span>
                    <span>{f.size_bytes} B</span>
                  </div>
                ))}
              </div>
              <label className="flex items-center gap-1.5 text-[11px] text-[#334155]">
                <input
                  type="checkbox"
                  checked={unlinkFolder}
                  onChange={(e) => setUnlinkFolder(e.target.checked)}
                  className="accent-[#1D4ED8]"
                />
                <span>Rename-obfuscate, zero-truncate, and unlink directory after read-back verify</span>
              </label>
              <div className="flex gap-2">
                <input
                  type="text"
                  value={confirmFolderText}
                  onChange={(e) => setConfirmFolderText(e.target.value)}
                  placeholder={`Type "${folderDryRun.folder_name}" to confirm`}
                  className="flex-1 rounded border border-[#CBD5E1] bg-white px-2.5 py-1 font-mono text-xs"
                />
                <button
                  type="button"
                  disabled={busy || confirmFolderText.trim() !== folderDryRun.folder_name}
                  onClick={handleExecuteFolderWipe}
                  className="px-3 py-1 rounded bg-[#991B1B] text-white font-medium disabled:opacity-40"
                >
                  Execute Wipe
                </button>
              </div>
            </div>
          )}
        </section>

        {/* Multi-Target Batch Queue */}
        <section className="rounded-md border border-[#E2E8F0] bg-white p-4 space-y-3 text-xs">
          <SectionHeader
            title="Multi-Target Batch Sanitization"
            subtitle="Queue multiple registered wipe targets in a single audited batch"
          />

          <div className="max-h-36 overflow-y-auto rounded border border-[#E2E8F0] divide-y divide-[#F1F5F9]">
            {readyTargets.length === 0 ? (
              <div className="p-3 text-[#64748B]">
                No un-wiped registered targets in this case. Generate new targets in Tab 1.
              </div>
            ) : (
              readyTargets.map((t) => {
                const checked = batchSelectedIds.includes(t.target_id);
                return (
                  <label
                    key={t.target_id}
                    className="flex items-center justify-between px-2.5 py-1.5 cursor-pointer hover:bg-[#F8FAFC]"
                  >
                    <span className="inline-flex items-center gap-2 font-mono">
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() =>
                          setBatchSelectedIds((prev) =>
                            checked
                              ? prev.filter((id) => id !== t.target_id)
                              : [...prev, t.target_id]
                          )
                        }
                        className="accent-[#1D4ED8]"
                      />
                      <span>{t.filename}</span>
                    </span>
                    <span className="font-mono text-[#64748B]">
                      {t.size_bytes} B
                    </span>
                  </label>
                );
              })
            )}
          </div>

          <div className="grid grid-cols-2 gap-2">
            <select
              value={batchMethod}
              onChange={(e) => setBatchMethod(e.target.value as ErasureMethod)}
              className="rounded border border-[#CBD5E1] px-2 py-1.5"
            >
              <option value="THREE_PASS">3-Pass Overwrite</option>
              <option value="NIST_CLEAR">NIST 800-88 Clear</option>
              <option value="DOD_3PASS">DoD 5220.22-M (3-Pass)</option>
              <option value="CSPRNG_FILL">CSPRNG Fill</option>
            </select>
            <div className="flex flex-col justify-center gap-1 text-[11px]">
              <label className="flex items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={batchCleanseMeta}
                  onChange={(e) => setBatchCleanseMeta(e.target.checked)}
                  className="accent-[#1D4ED8]"
                />
                <span>Cleanse metadata first</span>
              </label>
              <label className="flex items-center gap-1.5">
                <input
                  type="checkbox"
                  checked={batchUnlink}
                  onChange={(e) => setBatchUnlink(e.target.checked)}
                  className="accent-[#1D4ED8]"
                />
                <span>Truncate & unlink after wipe</span>
              </label>
            </div>
          </div>

          <button
            type="button"
            disabled={busy || batchSelectedIds.length === 0 || isClosedCase}
            onClick={handleExecuteBatch}
            className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded bg-[#991B1B] text-white font-medium disabled:opacity-40"
          >
            <Eraser className="w-3.5 h-3.5" />
            <span>
              Execute Batch Overwrite ({batchSelectedIds.length} Selected)
            </span>
          </button>
        </section>
      </div>

      {batches.length > 0 && (
        <section className="rounded-md border border-[#E2E8F0] bg-white p-4 space-y-2 text-xs">
          <SectionHeader title={`Batch & Folder Audit History (${batches.length})`} />
          <div className="space-y-1.5 max-h-40 overflow-y-auto font-mono text-[11px]">
            {batches.map((b) => (
              <div
                key={b.batch_id}
                className="flex flex-wrap items-center justify-between gap-2 rounded border border-[#E2E8F0] bg-[#F8FAFC] px-3 py-1.5"
              >
                <span className="font-semibold text-[#0F172A]">{b.batch_id}</span>
                <span>
                  {b.standards_profile} ({b.method})
                </span>
                <span>
                  {b.completed_count}/{b.target_count} verified
                </span>
                <StatusPill tone={b.status === "COMPLETED" ? "success" : "warning"}>
                  {b.status}
                </StatusPill>
              </div>
            ))}
          </div>
        </section>
      )}
    </div>
  );
}

export function MetadataScrubberPanel({
  caseId,
  isClosedCase,
  targets,
  onRefreshCaseData,
}: PanelProps) {
  const [selectedTarget, setSelectedTarget] = useState("");
  const [inspectRes, setInspectRes] = useState<MetadataInspectResult | null>(null);
  const [cleanseRes, setCleanseRes] = useState<MetadataCleanseResult | null>(null);
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    const active = targets.filter((t) => t.status !== "WIPED");
    setSelectedTarget((prev) =>
      active.some((t) => t.target_id === prev) ? prev : active[0]?.target_id ?? ""
    );
  }, [targets]);

  async function handleInspect() {
    if (!selectedTarget) return;
    setBusy(true);
    setErr(null);
    setCleanseRes(null);
    try {
      setInspectRes(await inspectTargetMetadata({ case_id: caseId, target: selectedTarget }));
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function handleCleanse() {
    if (!selectedTarget) return;
    setBusy(true);
    setErr(null);
    try {
      const res = await cleanseTargetMetadata({ case_id: caseId, target: selectedTarget });
      setCleanseRes(res);
      setInspectRes(await inspectTargetMetadata({ case_id: caseId, target: selectedTarget }));
      await onRefreshCaseData();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <section className="rounded-md border border-[#E2E8F0] bg-white p-4 space-y-3 text-xs">
      <SectionHeader
        title="Forensic Metadata Scrubber (JPEG EXIF / PNG Chunks / PDF /Info / DOCX docProps)"
        subtitle="Non-destructively removes embedded creator, GPS/EXIF, and header metadata inside wipe_targets/ while preserving file structure"
      />
      {err && <InlineAlert tone="error">{err}</InlineAlert>}

      <div className="flex flex-wrap items-center gap-2">
        <select
          value={selectedTarget}
          onChange={(e) => {
            setSelectedTarget(e.target.value);
            setInspectRes(null);
            setCleanseRes(null);
          }}
          className="flex-1 min-w-[220px] rounded border border-[#CBD5E1] px-2.5 py-1.5 font-mono"
        >
          {targets.filter((t) => t.status !== "WIPED").map((t) => (
            <option key={t.target_id} value={t.target_id}>
              {t.filename} ({t.size_bytes} B)
            </option>
          ))}
        </select>
        <button
          type="button"
          disabled={busy || !selectedTarget}
          onClick={handleInspect}
          className="px-3 py-1.5 rounded border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] font-medium"
        >
          Inspect Embedded Metadata
        </button>
        <button
          type="button"
          disabled={busy || !selectedTarget || isClosedCase}
          onClick={handleCleanse}
          className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded bg-[#1D4ED8] hover:bg-[#1E40AF] text-white font-medium disabled:opacity-40"
        >
          <Sparkles className="w-3.5 h-3.5" />
          <span>Cleanse Metadata Now</span>
        </button>
      </div>

      {inspectRes && (
        <div className="rounded border border-[#E2E8F0] bg-[#F8FAFC] p-3 space-y-1.5">
          <div className="flex items-center justify-between">
            <span className="font-semibold text-[#0F172A]">
              Inspection ({inspectRes.file_type})
            </span>
            <StatusPill tone={inspectRes.metadata_present ? "warning" : "success"}>
              {inspectRes.metadata_present ? "METADATA PRESENT" : "CLEAN / NO METADATA"}
            </StatusPill>
          </div>
          <pre className="text-[11px] font-mono text-[#334155] whitespace-pre-wrap">
            {JSON.stringify(inspectRes.metadata, null, 2)}
          </pre>
        </div>
      )}

      {cleanseRes && (
        <InlineAlert
          tone="success"
          title={`Stripped ${cleanseRes.fields_removed_count} metadata item(s) · ${cleanseRes.file_type}`}
        >
          <div className="font-mono text-[11px] space-y-0.5 mt-1">
            <div>Fields Removed: {cleanseRes.stripped_fields.join(", ") || "None"}</div>
            <div>
              Size: {cleanseRes.bytes_before} B → {cleanseRes.bytes_after} B · Audit {cleanseRes.audit_log_id}
            </div>
          </div>
        </InlineAlert>
      )}
    </section>
  );
}

export function DriveEraserPanel({
  caseId,
  isClosedCase,
}: {
  caseId: string;
  isClosedCase: boolean;
}) {
  const [inventory, setInventory] = useState<DriveInventoryResponse | null>(null);
  const [operations, setOperations] = useState<DriveErasureOperation[]>([]);
  const [standards, setStandards] = useState<SanitationStandardsCatalog | null>(null);
  const [newDiskName, setNewDiskName] = useState("usb_sim_01.img");
  const [newDiskKb, setNewDiskKb] = useState(256);

  const [selectedDeviceId, setSelectedDeviceId] = useState("");
  const [mode, setMode] = useState<"VIRTUAL_CONTAINER" | "SIMULATION">("VIRTUAL_CONTAINER");
  const [method, setMethod] = useState<ErasureMethod>("NIST_CLEAR");
  const [confirmDeviceText, setConfirmDeviceText] = useState("");
  const [dryPlan, setDryPlan] = useState<{
    method: string;
    standards_profile: string;
    sectors_total: number;
    passes: number;
  } | null>(null);

  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [msg, setMsg] = useState<string | null>(null);

  const refresh = useCallback(async () => {
    try {
      const [inv, ops, cat] = await Promise.all([
        listStorageDevices(),
        listDriveOperations(caseId),
        getStandardsCatalog(),
      ]);
      setInventory(inv);
      setOperations(ops);
      setStandards(cat);
      const firstEligible =
        inv.devices.find((d) => !d.is_system_os_drive) ?? inv.devices[0];
      if (firstEligible) {
        setSelectedDeviceId((prev) =>
          inv.devices.some((d) => d.device_id === prev) ? prev : firstEligible.device_id
        );
      }
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    }
  }, [caseId]);

  useEffect(() => {
    refresh();
  }, [refresh]);

  const activeDevice =
    inventory?.devices.find((d) => d.device_id === selectedDeviceId) ?? null;

  useEffect(() => {
    if (activeDevice) {
      if (activeDevice.allowed_modes.includes("VIRTUAL_CONTAINER")) {
        setMode("VIRTUAL_CONTAINER");
      } else {
        setMode("SIMULATION");
      }
    }
  }, [activeDevice]);

  async function handleCreateVirtualDisk(e: React.FormEvent) {
    e.preventDefault();
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      const created = await createVirtualDisk({
        case_id: caseId,
        disk_name: newDiskName,
        size_kb: newDiskKb,
      });
      setMsg(
        `Created Virtual Disk '${created.device_id}' (${created.sectors_total} sectors).`
      );
      setNewDiskName(`usb_sim_${Math.floor(10 + Math.random() * 89)}.img`);
      await refresh();
      setSelectedDeviceId(created.device_id);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function handleDryRun() {
    if (!selectedDeviceId) return;
    setBusy(true);
    setErr(null);
    try {
      const plan = await dryRunDriveErasure({
        case_id: caseId,
        device_id: selectedDeviceId,
        method,
      });
      setDryPlan(plan);
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  async function handleExecuteDriveWipe() {
    if (!selectedDeviceId) return;
    setBusy(true);
    setErr(null);
    setMsg(null);
    try {
      const res = await executeDriveErasure({
        case_id: caseId,
        device_id: selectedDeviceId,
        mode,
        method,
        confirmed: true,
        confirm_device_id: confirmDeviceText,
      });
      setMsg(
        `Drive erasure ${res.operation_id} [${res.mode}] verified ${res.sectors_wiped}/${res.sectors_total} sectors.`
      );
      setDryPlan(null);
      setConfirmDeviceText("");
      await refresh();
    } catch (e) {
      setErr(e instanceof Error ? e.message : String(e));
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="space-y-4">
      {err && <InlineAlert tone="error">{err}</InlineAlert>}
      {msg && <InlineAlert tone="success">{msg}</InlineAlert>}

      <InlineAlert tone="warning" title="Physical Host Safety Policy Active">
        {inventory?.safety_policy ??
          "System/OS boot drives are permanently blocked. Live destructive writes to host physical block devices are disabled; use Sandbox Virtual Disks (.img) for sector-by-sector verification or SIMULATION mode."}
      </InlineAlert>

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start text-xs">
        <section className="lg:col-span-6 rounded-md border border-[#E2E8F0] bg-white p-4 space-y-3">
          <SectionHeader
            title="Storage Inventory & Virtual Disk Staging"
            actions={
              <button
                type="button"
                onClick={refresh}
                className="inline-flex items-center gap-1 px-2 py-1 rounded border border-[#CBD5E1] bg-white text-[11px]"
              >
                <RefreshCw className="w-3 h-3" />
                <span>Scan Devices</span>
              </button>
            }
          />

          <form onSubmit={handleCreateVirtualDisk} className="flex flex-wrap gap-2">
            <input
              type="text"
              value={newDiskName}
              onChange={(e) => setNewDiskName(e.target.value)}
              className="flex-1 min-w-[140px] rounded border border-[#CBD5E1] px-2.5 py-1.5 font-mono"
              placeholder="usb_sim_01.img"
            />
            <select
              value={newDiskKb}
              onChange={(e) => setNewDiskKb(Number(e.target.value))}
              className="rounded border border-[#CBD5E1] px-2 py-1.5"
            >
              <option value={128}>128 KB (256 sectors)</option>
              <option value={256}>256 KB (512 sectors)</option>
              <option value={512}>512 KB (1024 sectors)</option>
            </select>
            <button
              type="submit"
              disabled={busy || isClosedCase}
              className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-[#0F172A] text-white font-medium disabled:opacity-40"
            >
              <Plus className="w-3.5 h-3.5" />
              <span>Create Virtual Disk</span>
            </button>
          </form>

          <div className="space-y-1.5 max-h-60 overflow-y-auto">
            {(inventory?.devices ?? []).map((dev) => {
              const selected = dev.device_id === selectedDeviceId;
              return (
                <button
                  key={dev.device_id}
                  type="button"
                  onClick={() => {
                    setSelectedDeviceId(dev.device_id);
                    setDryPlan(null);
                  }}
                  className={`w-full text-left rounded border p-2.5 transition ${
                    selected
                      ? "border-[#1D4ED8] bg-[#EFF6FF]"
                      : "border-[#E2E8F0] bg-[#F8FAFC] hover:bg-white"
                  }`}
                >
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-mono font-semibold text-[#0F172A]">
                      {dev.device_id} · {dev.model}
                    </span>
                    <StatusPill
                      tone={
                        dev.is_system_os_drive
                          ? "danger"
                          : dev.erasure_eligible
                          ? "success"
                          : "info"
                      }
                    >
                      {dev.is_system_os_drive
                        ? "OS PROTECTED"
                        : dev.bus_type}
                    </StatusPill>
                  </div>
                  <div className="text-[11px] text-[#475569] mt-0.5">
                    {(dev.capacity_bytes / (1024 * 1024) >= 1
                      ? `${(dev.capacity_bytes / (1024 * 1024)).toFixed(1)} MB`
                      : `${(dev.capacity_bytes / 1024).toFixed(0)} KB`)}{" "}
                    · {dev.recommended_standard}
                  </div>
                  <div className="text-[11px] text-[#64748B] mt-0.5">
                    {dev.eligibility_reason}
                  </div>
                </button>
              );
            })}
          </div>
        </section>

        <section className="lg:col-span-6 rounded-md border border-[#E2E8F0] bg-white p-4 space-y-3">
          <SectionHeader
            title="Sector Sanitization & NIST 800-88 Advisory"
            subtitle={activeDevice ? activeDevice.device_id : "Select a device"}
          />

          {activeDevice && (
            <div className="rounded border border-[#E2E8F0] bg-[#F8FAFC] p-2.5 text-[11px] text-[#334155]">
              <div className="font-semibold text-[#0F172A] mb-0.5">
                Media Guidance ({activeDevice.media_type}):
              </div>
              {activeDevice.safety_warning}
            </div>
          )}

          {activeDevice?.is_system_os_drive ? (
            <InlineAlert tone="error" title="Target Permanently Blocked">
              {activeDevice.eligibility_reason}
            </InlineAlert>
          ) : (
            <>
              <div className="grid grid-cols-2 gap-2">
                <select
                  value={mode}
                  onChange={(e) =>
                    setMode(
                      e.target.value as "VIRTUAL_CONTAINER" | "SIMULATION"
                    )
                  }
                  className="rounded border border-[#CBD5E1] px-2 py-1.5"
                >
                  {activeDevice?.allowed_modes.includes("VIRTUAL_CONTAINER") && (
                    <option value="VIRTUAL_CONTAINER">
                      VIRTUAL_CONTAINER (Real Sector Wipe)
                    </option>
                  )}
                  <option value="SIMULATION">
                    SIMULATION (Dry Cryptographic Pass)
                  </option>
                </select>
                <select
                  value={method}
                  onChange={(e) => setMethod(e.target.value as ErasureMethod)}
                  className="rounded border border-[#CBD5E1] px-2 py-1.5"
                >
                  <option value="NIST_CLEAR">NIST SP 800-88 Clear</option>
                  <option value="DOD_3PASS">DoD 5220.22-M (3-Pass)</option>
                  <option value="CSPRNG_FILL">CSPRNG Fill</option>
                  <option value="GUTMANN_7PASS">Extended 7-Pass</option>
                </select>
              </div>

              <button
                type="button"
                disabled={busy || !activeDevice || isClosedCase}
                onClick={handleDryRun}
                className="w-full inline-flex items-center justify-center gap-1.5 px-3 py-1.5 rounded bg-[#1D4ED8] text-white font-medium disabled:opacity-40"
              >
                <HardDrive className="w-3.5 h-3.5" />
                <span>Run Sector Eligibility Dry-Run</span>
              </button>

              {dryPlan && (
                <div className="rounded border border-[#FECACA] bg-[#FEF2F2] p-3 space-y-2">
                  <div className="font-semibold text-[#991B1B]">
                    Confirm {mode}: {dryPlan.sectors_total} sectors ({dryPlan.passes} pass(es), {dryPlan.standards_profile})
                  </div>
                  <div className="flex gap-2">
                    <input
                      type="text"
                      value={confirmDeviceText}
                      onChange={(e) => setConfirmDeviceText(e.target.value)}
                      placeholder={`Type "${activeDevice?.device_id}"`}
                      className="flex-1 rounded border border-[#FCA5A5] bg-white px-2.5 py-1 font-mono"
                    />
                    <button
                      type="button"
                      disabled={
                        busy ||
                        !activeDevice ||
                        confirmDeviceText.trim() !== activeDevice.device_id
                      }
                      onClick={handleExecuteDriveWipe}
                      className="px-3 py-1 rounded bg-[#991B1B] text-white font-medium disabled:opacity-40"
                    >
                      Execute
                    </button>
                  </div>
                </div>
              )}
            </>
          )}

          {operations.length > 0 && (
            <div className="space-y-1.5 pt-2 border-t border-[#E2E8F0]">
              <div className="font-semibold text-[#0F172A]">
                Recent Drive Operations ({operations.length})
              </div>
              <div className="max-h-36 overflow-y-auto space-y-1 font-mono text-[11px]">
                {operations.map((op) => (
                  <div
                    key={op.operation_id}
                    className="rounded border border-[#E2E8F0] bg-[#F8FAFC] p-2 flex flex-wrap justify-between gap-2"
                  >
                    <span>
                      {op.device_id} [{op.mode}]
                    </span>
                    <span>
                      {op.sectors_wiped}/{op.sectors_total} sectors
                    </span>
                    <StatusPill tone={op.verification_passed ? "success" : "danger"}>
                      {op.verification_passed ? "VERIFIED" : "FAILED"}
                    </StatusPill>
                  </div>
                ))}
              </div>
            </div>
          )}

          {standards && (
            <details className="rounded border border-[#E2E8F0] bg-[#F8FAFC] p-2.5">
              <summary className="cursor-pointer font-medium text-[#0F172A] flex items-center gap-1.5">
                <ShieldAlert className="w-3.5 h-3.5 text-[#1D4ED8]" />
                <span>Standards Mapping (NIST SP 800-88 / IEEE 2883 / DoD)</span>
              </summary>
              <div className="mt-2 space-y-1.5 text-[11px] text-[#334155]">
                {standards.profiles.map((p) => (
                  <div key={p.standard_id} className="border-t border-[#E2E8F0] pt-1">
                    <div className="font-semibold text-[#0F172A]">{p.title}</div>
                    <div>{p.limitation_note}</div>
                  </div>
                ))}
              </div>
            </details>
          )}
        </section>
      </div>
    </div>
  );
}
