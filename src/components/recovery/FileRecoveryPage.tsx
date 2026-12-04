import { useCallback, useEffect, useState } from "react";
import { Download, Loader2, RefreshCw, ScanSearch } from "lucide-react";
import {
  exportRecoveryCandidate,
  getRecoveryCandidate,
  getRecoveryScan,
  listRecoveryHistory,
  listRecoveryScans,
  listRegisteredEvidence,
  startRecoveryScan,
} from "../../api/recovery";
import type {
  FixtureSummary,
  ForensicCase,
  RecoveryCandidate,
  RecoveryExportResult,
  RecoveryHistoryItem,
  RecoveryScan,
} from "../../types/forensics";
import {
  ConfirmModal,
  DataTable,
  EmptyState,
  HashBadge,
  InlineAlert,
  SectionHeader,
  StatusPill,
  type PillTone,
  type TableColumn,
} from "../ui";

interface FileRecoveryPageProps {
  activeCase: ForensicCase | null;
  onSelectActiveCase: (c: ForensicCase | null) => void;
}

type WorkbenchTab = "candidates" | "scans" | "history";

export function FileRecoveryPage({ activeCase }: FileRecoveryPageProps) {
  const selectedCaseId = activeCase?.case_id ?? "";
  const isClosedCase = activeCase?.status === "Closed";

  const [evidenceList, setEvidenceList] = useState<FixtureSummary[]>([]);
  const [selectedFixtureId, setSelectedFixtureId] = useState<string>("");
  const [loadingData, setLoadingData] = useState(false);

  const [activeTab, setActiveTab] = useState<WorkbenchTab>("candidates");
  const [enableReassembly, setEnableReassembly] = useState(true);
  const [filterType, setFilterType] = useState("ALL");
  const [filterStatus, setFilterStatus] = useState("ALL");
  const [fragmentedOnly, setFragmentedOnly] = useState(false);
  const [sortBy, setSortBy] = useState<"offset" | "confidence" | "size">("offset");
  const [scanning, setScanning] = useState(false);
  const [activeScan, setActiveScan] = useState<RecoveryScan | null>(null);
  const [scans, setScans] = useState<RecoveryScan[]>([]);

  const [selectedCandidate, setSelectedCandidate] =
    useState<RecoveryCandidate | null>(null);
  const [exportModalOpen, setExportModalOpen] = useState(false);
  const [approvePartial, setApprovePartial] = useState(false);
  const [exporting, setExporting] = useState(false);
  const [lastExport, setLastExport] = useState<RecoveryExportResult | null>(
    null
  );

  const [history, setHistory] = useState<RecoveryHistoryItem[]>([]);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const refreshCaseRecoveryData = useCallback(async (caseId: string) => {
    if (!caseId) {
      setEvidenceList([]);
      setScans([]);
      setHistory([]);
      return;
    }
    setLoadingData(true);
    try {
      const [ev, sc, hist] = await Promise.all([
        listRegisteredEvidence(caseId),
        listRecoveryScans(caseId),
        listRecoveryHistory(caseId),
      ]);
      setEvidenceList(ev);
      setScans(sc);
      setHistory(hist);
      setSelectedFixtureId((prev) =>
        ev.some((e) => e.fixture_id === prev) ? prev : ev[0]?.fixture_id ?? ""
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingData(false);
    }
  }, []);

  useEffect(() => {
    setActiveScan(null);
    setSelectedCandidate(null);
    setLastExport(null);
    setErrorMsg(null);
    setSuccessMsg(null);
    refreshCaseRecoveryData(selectedCaseId);
  }, [selectedCaseId, refreshCaseRecoveryData]);

  async function handleStartScan() {
    if (!selectedCaseId || !selectedFixtureId) return;
    setErrorMsg(null);
    setSuccessMsg(null);
    setSelectedCandidate(null);
    setLastExport(null);
    setScanning(true);
    try {
      const scan = await startRecoveryScan({
        case_id: selectedCaseId,
        fixture_id: selectedFixtureId,
        enable_fragment_reassembly: enableReassembly,
      });
      setActiveScan(scan);
      setActiveTab("candidates");
      setSuccessMsg(
        `Read-only scan ${scan.scan_id} completed: ${scan.candidates_found} candidate(s) found (${scan.validated_count} validated). Source SHA-256 unchanged.`
      );
      await refreshCaseRecoveryData(selectedCaseId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setScanning(false);
    }
  }

  async function handleLoadScan(scanId: string) {
    setErrorMsg(null);
    setSelectedCandidate(null);
    try {
      const scan = await getRecoveryScan(scanId);
      setActiveScan(scan);
      setActiveTab("candidates");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleInspectCandidate(cand: RecoveryCandidate) {
    setErrorMsg(null);
    setApprovePartial(false);
    setLastExport(null);
    try {
      const fresh = await getRecoveryCandidate(cand.candidate_id);
      setSelectedCandidate(fresh);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    }
  }

  async function handleExportCandidate() {
    if (!selectedCandidate) return;
    setErrorMsg(null);
    setSuccessMsg(null);
    setExporting(true);
    try {
      const res = await exportRecoveryCandidate({
        candidate_id: selectedCandidate.candidate_id,
        approve_partial:
          selectedCandidate.validation_status === "PARTIAL"
            ? approvePartial
            : false,
      });
      setLastExport(res);
      setExportModalOpen(false);
      setSuccessMsg(
        `Exported ${res.file_type} candidate to '${res.exported_path}' (SHA-256 verified).`
      );
      if (activeScan) {
        const updatedScan = await getRecoveryScan(activeScan.scan_id);
        setActiveScan(updatedScan);
      }
      const freshCand = await getRecoveryCandidate(res.candidate_id);
      setSelectedCandidate(freshCand);
      await refreshCaseRecoveryData(selectedCaseId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setExporting(false);
    }
  }

  function statusTone(status: RecoveryCandidate["validation_status"]): PillTone {
    if (status === "VALIDATED") return "success";
    if (status === "PARTIAL") return "warning";
    return "danger";
  }

  const candidateCols: TableColumn<RecoveryCandidate>[] = [
    {
      key: "type",
      header: "Type",
      render: (c) => <StatusPill tone="info">{c.file_type}</StatusPill>,
    },
    {
      key: "offsets",
      header: "Offset Range",
      render: (c) => (
        <span className="font-mono text-[#0F172A] whitespace-nowrap">
          {c.start_offset} → {c.end_offset}
        </span>
      ),
    },
    {
      key: "size",
      header: "Size",
      render: (c) => (
        <span className="font-mono text-[#334155] whitespace-nowrap">
          {c.carved_size.toLocaleString()} B
        </span>
      ),
    },
    {
      key: "status",
      header: "Validation & Confidence",
      render: (c) => (
        <div className="flex flex-wrap items-center gap-1.5">
          <StatusPill tone={statusTone(c.validation_status)}>
            {c.validation_status}
          </StatusPill>
          {c.confidence_score !== undefined && c.confidence_score !== null && (
            <span className="font-mono text-[11px] font-semibold text-[#0F172A]">
              {c.confidence_score}%
            </span>
          )}
          {c.is_fragmented && (
            <StatusPill tone="info">
              {c.fragment_count ?? 2} frags
            </StatusPill>
          )}
          {Boolean(c.metadata?.is_duplicate) && (
            <StatusPill tone="warning">DUP</StatusPill>
          )}
        </div>
      ),
    },
    {
      key: "hash",
      header: "Candidate SHA-256",
      render: (c) => <HashBadge hash={c.candidate_sha256} prefixChars={12} />,
    },
    {
      key: "exported",
      header: "Export",
      render: (c) =>
        c.exported_path ? (
          <StatusPill tone="success">Exported</StatusPill>
        ) : (
          <span className="text-[11px] text-[#64748B]">—</span>
        ),
    },
  ];

  const scanCols: TableColumn<RecoveryScan>[] = [
    {
      key: "scan_id",
      header: "Scan ID",
      render: (s) => (
        <span className="font-mono font-medium text-[#0F172A]">
          {s.scan_id}
        </span>
      ),
    },
    {
      key: "image",
      header: "Evidence Image",
      render: (s) => (
        <span className="font-mono text-[#334155]">{s.image_name}</span>
      ),
    },
    {
      key: "status",
      header: "Status",
      render: (s) => (
        <StatusPill tone={s.status === "COMPLETED" ? "success" : "danger"}>
          {s.status}
        </StatusPill>
      ),
    },
    {
      key: "counts",
      header: "Found (Val/Part/Inv)",
      render: (s) => (
        <span className="font-mono text-[#334155]">
          {s.candidates_found} ({s.validated_count}/{s.partial_count}/
          {s.invalid_count})
        </span>
      ),
    },
    {
      key: "integrity",
      header: "Source Integrity",
      render: (s) => (
        <StatusPill tone={s.evidence_unchanged ? "success" : "danger"}>
          {s.evidence_unchanged ? "UNCHANGED" : "MISMATCH"}
        </StatusPill>
      ),
    },
  ];

  const historyCols: TableColumn<RecoveryHistoryItem>[] = [
    {
      key: "cand",
      header: "Candidate",
      render: (h) => (
        <span className="font-mono text-[#0F172A]">{h.candidate_id}</span>
      ),
    },
    {
      key: "type",
      header: "Type",
      render: (h) => <StatusPill tone="info">{h.file_type}</StatusPill>,
    },
    {
      key: "dest",
      header: "Exported Path",
      render: (h) => (
        <span className="font-mono text-[11px] text-[#334155] break-all">
          {h.exported_path}
        </span>
      ),
    },
    {
      key: "verified",
      header: "SHA-256",
      render: (h) => <HashBadge hash={h.exported_sha256} prefixChars={12} />,
    },
  ];

  if (!selectedCaseId) {
    return (
      <EmptyState
        title="No Active Case Selected"
        description="Select an investigation case from the top bar to scan synthetic evidence images."
      />
    );
  }

  return (
    <div className="space-y-4">
      {errorMsg && <InlineAlert tone="error">{errorMsg}</InlineAlert>}
      {successMsg && <InlineAlert tone="success">{successMsg}</InlineAlert>}

      {/* Compact Workbench Action Toolbar */}
      <div className="rounded-md border border-[#E2E8F0] bg-white p-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5 flex-1">
          <select
            value={selectedFixtureId}
            onChange={(e) => setSelectedFixtureId(e.target.value)}
            className="rounded border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-xs font-mono text-[#0F172A] min-w-[260px]"
          >
            {evidenceList.length === 0 ? (
              <option value="">
                No synthetic images — generate one in Evidence
              </option>
            ) : (
              evidenceList.map((ev) => (
                <option key={ev.fixture_id} value={ev.fixture_id}>
                  {ev.image_name} ({ev.image_size_bytes.toLocaleString()} B ·
                  Synthetic RO)
                </option>
              ))
            )}
          </select>

          <label className="inline-flex items-center gap-1.5 text-xs text-[#334155] px-1">
            <input
              type="checkbox"
              checked={enableReassembly}
              onChange={(e) => setEnableReassembly(e.target.checked)}
              className="accent-[#1D4ED8]"
            />
            <span>Reassemble Fragments</span>
          </label>

          <button
            type="button"
            disabled={
              scanning || !selectedFixtureId || isClosedCase
            }
            onClick={handleStartScan}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 text-xs font-medium text-white transition"
          >
            {scanning ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <ScanSearch className="w-3.5 h-3.5" />
            )}
            <span>
              {scanning ? "Scanning (Read-Only)..." : "Start Read-Only Scan"}
            </span>
          </button>

          <button
            type="button"
            disabled={loadingData}
            onClick={() => refreshCaseRecoveryData(selectedCaseId)}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] text-xs text-[#334155]"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${loadingData ? "animate-spin" : ""}`}
            />
          </button>

          {activeScan && (
            <StatusPill
              tone={activeScan.evidence_unchanged ? "success" : "danger"}
            >
              Source SHA-256:{" "}
              {activeScan.evidence_unchanged ? "Unchanged" : "Changed"}
            </StatusPill>
          )}
        </div>

        <div className="flex items-center rounded border border-[#E2E8F0] bg-[#F8FAFC] p-0.5 text-xs">
          {(
            [
              ["candidates", `Candidates (${activeScan?.candidates?.length ?? 0})`],
              ["scans", `Scans (${scans.length})`],
              ["history", `Exports (${history.length})`],
            ] as [WorkbenchTab, string][]
          ).map(([tab, label]) => (
            <button
              key={tab}
              type="button"
              onClick={() => setActiveTab(tab)}
              className={`px-2.5 py-1 rounded text-[11px] font-medium transition ${
                activeTab === tab
                  ? "bg-white text-[#1D4ED8] shadow-xs border border-[#E2E8F0]"
                  : "text-[#64748B] hover:text-[#0F172A]"
              }`}
            >
              {label}
            </button>
          ))}
        </div>
      </div>

      {isClosedCase && (
        <InlineAlert tone="info">
          Case {selectedCaseId} is Closed. Read-only scans and new exports are
          locked; existing history remains viewable.
        </InlineAlert>
      )}

      {/* Main Split Workbench */}
      {activeTab === "candidates" ? (
        <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
          <div className="lg:col-span-7 space-y-2.5">
            {activeScan && (activeScan.bad_sector_count ?? 0) > 0 && (
              <InlineAlert tone="warning">
                Bad sectors encountered and zero-filled cleanly during scan:{" "}
                {activeScan.bad_sectors?.join(", ")}
              </InlineAlert>
            )}

            <div className="flex flex-wrap items-center gap-2 rounded border border-[#E2E8F0] bg-white p-2 text-xs">
              <select
                value={filterType}
                onChange={(e) => setFilterType(e.target.value)}
                className="rounded border border-[#CBD5E1] px-2 py-1 text-[11px]"
              >
                <option value="ALL">All Formats</option>
                {Array.from(
                  new Set((activeScan?.candidates ?? []).map((c) => c.file_type))
                ).map((ft) => (
                  <option key={ft} value={ft}>
                    {ft}
                  </option>
                ))}
              </select>
              <select
                value={filterStatus}
                onChange={(e) => setFilterStatus(e.target.value)}
                className="rounded border border-[#CBD5E1] px-2 py-1 text-[11px]"
              >
                <option value="ALL">All Statuses</option>
                <option value="VALIDATED">VALIDATED</option>
                <option value="PARTIAL">PARTIAL</option>
                <option value="INVALID">INVALID</option>
              </select>
              <select
                value={sortBy}
                onChange={(e) =>
                  setSortBy(e.target.value as "offset" | "confidence" | "size")
                }
                className="rounded border border-[#CBD5E1] px-2 py-1 text-[11px]"
              >
                <option value="offset">Sort: Disk Offset</option>
                <option value="confidence">Sort: Confidence High→Low</option>
                <option value="size">Sort: Size High→Low</option>
              </select>
              <label className="inline-flex items-center gap-1 text-[11px] text-[#334155]">
                <input
                  type="checkbox"
                  checked={fragmentedOnly}
                  onChange={(e) => setFragmentedOnly(e.target.checked)}
                  className="accent-[#1D4ED8]"
                />
                <span>Fragmented Only</span>
              </label>
            </div>

            <DataTable
              columns={candidateCols}
              rows={(activeScan?.candidates ?? [])
                .filter(
                  (c) =>
                    (filterType === "ALL" || c.file_type === filterType) &&
                    (filterStatus === "ALL" ||
                      c.validation_status === filterStatus) &&
                    (!fragmentedOnly || Boolean(c.is_fragmented))
                )
                .sort((a, b) =>
                  sortBy === "confidence"
                    ? (b.confidence_score ?? 0) - (a.confidence_score ?? 0)
                    : sortBy === "size"
                    ? b.carved_size - a.carved_size
                    : a.start_offset - b.start_offset
                )}
              rowKey={(c) => c.candidate_id}
              selectedKey={selectedCandidate?.candidate_id ?? null}
              onRowClick={handleInspectCandidate}
              emptyMessage={
                activeScan
                  ? "No matching carved candidates found for active filters."
                  : "Select a synthetic .img file and click 'Start Read-Only Scan', or open a previous scan from the Scans tab."
              }
              maxHeightClass="max-h-[460px]"
            />
            <p className="text-[11px] text-[#64748B]">
              Multi-format read-only carving (JPEG, PNG, PDF, GIF, BMP, ZIP/DOCX, SQLite, MP4, EML, PE, ELF) with blind PNG/JPEG/PDF fragment reassembly and confidence scoring.
            </p>
          </div>

          <aside className="lg:col-span-5 rounded-md border border-[#E2E8F0] bg-white p-4 space-y-3.5">
            <SectionHeader
              title="Candidate Inspector"
              subtitle={
                selectedCandidate
                  ? `${selectedCandidate.candidate_id} · ${selectedCandidate.file_type}`
                  : "Select a carved candidate"
              }
              actions={
                selectedCandidate && (
                  <StatusPill
                    tone={statusTone(selectedCandidate.validation_status)}
                  >
                    {selectedCandidate.validation_status}
                  </StatusPill>
                )
              }
            />

            {!selectedCandidate ? (
              <EmptyState title="Select a candidate row to inspect validation details and export." />
            ) : (
              <div className="space-y-3 text-xs">
                <p className="text-[#334155] leading-relaxed">
                  {selectedCandidate.validation_detail}
                </p>

                <div className="rounded border border-[#E2E8F0] bg-[#F8FAFC] p-3 space-y-1.5">
                  <div className="flex justify-between">
                    <span className="text-[#64748B]">Offset Range</span>
                    <span className="font-mono text-[#0F172A]">
                      {selectedCandidate.start_offset} ..{" "}
                      {selectedCandidate.end_offset} (
                      {selectedCandidate.carved_size.toLocaleString()} B)
                    </span>
                  </div>
                  <div className="flex items-center justify-between gap-2">
                    <span className="text-[#64748B]">Candidate SHA-256</span>
                    <HashBadge
                      hash={selectedCandidate.candidate_sha256}
                      prefixChars={16}
                    />
                  </div>
                  {selectedCandidate.confidence_score !== undefined &&
                    selectedCandidate.confidence_score !== null && (
                      <div className="pt-1 space-y-1">
                        <div className="flex justify-between">
                          <span className="text-[#64748B]">
                            Confidence Score
                          </span>
                          <span className="font-mono font-semibold text-[#0F172A]">
                            {selectedCandidate.confidence_score}% (
                            {selectedCandidate.reconstruction_method ??
                              "CONTIGUOUS"}
                            )
                          </span>
                        </div>
                        <div className="w-full h-1.5 rounded bg-[#E2E8F0] overflow-hidden">
                          <div
                            className="h-full bg-[#1D4ED8]"
                            style={{
                              width: `${Math.min(
                                100,
                                Math.max(0, selectedCandidate.confidence_score)
                              )}%`,
                            }}
                          />
                        </div>
                      </div>
                    )}
                </div>

                {selectedCandidate.is_fragmented &&
                  selectedCandidate.fragments &&
                  selectedCandidate.fragments.length > 0 && (
                    <div className="rounded border border-[#BFDBFE] bg-[#F8FAFC] p-3 space-y-1.5">
                      <div className="font-semibold text-[#0F172A] text-[11px]">
                        Reconstructed Fragment Map (
                        {selectedCandidate.fragments.length} clusters)
                      </div>
                      <div className="max-h-32 overflow-y-auto space-y-1 font-mono text-[11px]">
                        {selectedCandidate.fragments.map((fr) => (
                          <div
                            key={fr.seq_index}
                            className="flex justify-between bg-white px-2 py-1 rounded border border-[#E2E8F0]"
                          >
                            <span>
                              #{fr.seq_index}: {fr.start_offset}..{fr.end_offset}
                            </span>
                            <span>{fr.length} B</span>
                          </div>
                        ))}
                      </div>
                    </div>
                  )}

                {/* Structured Metadata Summary + Collapsible Raw JSON */}
                <details className="rounded border border-[#E2E8F0] bg-[#F8FAFC] p-2.5">
                  <summary className="cursor-pointer text-[11px] font-medium text-[#334155]">
                    Structural Validation Metadata
                  </summary>
                  <pre className="mt-2 text-[11px] font-mono text-[#334155] whitespace-pre-wrap break-all">
                    {JSON.stringify(selectedCandidate.metadata, null, 2)}
                  </pre>
                </details>

                {selectedCandidate.exported_path ? (
                  <InlineAlert
                    tone="success"
                    title="Exported & Hash Verified"
                  >
                    <div className="font-mono break-all">
                      {selectedCandidate.exported_path}
                    </div>
                    <div className="mt-1">
                      <HashBadge
                        hash={selectedCandidate.exported_sha256}
                        prefixChars={18}
                      />
                    </div>
                  </InlineAlert>
                ) : selectedCandidate.validation_status === "INVALID" ? (
                  <InlineAlert tone="error">
                    INVALID candidates cannot be exported.
                  </InlineAlert>
                ) : (
                  <button
                    type="button"
                    disabled={isClosedCase}
                    onClick={() => {
                      setApprovePartial(false);
                      setExportModalOpen(true);
                    }}
                    className="w-full inline-flex items-center justify-center gap-1.5 px-4 py-2 rounded bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-40 text-xs font-medium text-white transition"
                  >
                    <Download className="w-3.5 h-3.5" />
                    <span>Export to Sandbox Exports...</span>
                  </button>
                )}

                {lastExport &&
                  lastExport.candidate_id === selectedCandidate.candidate_id && (
                    <div className="text-[11px] font-mono text-[#065F46]">
                      Verified: export SHA-256 matches · Source evidence
                      unchanged.
                    </div>
                  )}
              </div>
            )}
          </aside>
        </div>
      ) : activeTab === "scans" ? (
        <DataTable
          columns={scanCols}
          rows={scans}
          rowKey={(s) => s.scan_id}
          selectedKey={activeScan?.scan_id ?? null}
          onRowClick={(s) => handleLoadScan(s.scan_id)}
          emptyMessage="No recovery scans recorded for this case."
          maxHeightClass="max-h-[480px]"
        />
      ) : (
        <DataTable
          columns={historyCols}
          rows={history}
          rowKey={(h) => h.candidate_id}
          emptyMessage="No exported recovery artifacts for this case yet."
          maxHeightClass="max-h-[480px]"
        />
      )}

      <ConfirmModal
        open={exportModalOpen}
        title={`Export Candidate ${selectedCandidate?.candidate_id ?? ""}`}
        confirmLabel="Confirm Safe Export"
        busy={exporting}
        disabled={
          selectedCandidate?.validation_status === "PARTIAL" && !approvePartial
        }
        onConfirm={handleExportCandidate}
        onCancel={() => setExportModalOpen(false)}
      >
        <p>
          Extract carved <strong>{selectedCandidate?.file_type}</strong> slice (
          {selectedCandidate?.carved_size.toLocaleString()} bytes) read-only into{" "}
          <code>sandbox_workspace/exports/</code> and verify SHA-256 integrity.
          The source <code>.img</code> file will not be modified.
        </p>
        {selectedCandidate?.validation_status === "PARTIAL" && (
          <label className="flex items-start gap-2 rounded border border-[#FDE68A] bg-[#FFFBEB] p-2.5 text-[#92400E] cursor-pointer">
            <input
              type="checkbox"
              checked={approvePartial}
              onChange={(e) => setApprovePartial(e.target.checked)}
              className="mt-0.5 accent-[#1D4ED8]"
            />
            <span>
              I acknowledge this candidate is <strong>PARTIAL</strong>{" "}
              (incomplete/corrupted structure) and explicitly approve exporting
              it.
            </span>
          </label>
        )}
      </ConfirmModal>
    </div>
  );
}
