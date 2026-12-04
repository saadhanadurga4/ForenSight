import { useCallback, useEffect, useMemo, useState } from "react";
import { FilePlus2, KeyRound, Loader2, RefreshCw, ShieldCheck } from "lucide-react";
import {
  addCaseAuditNote,
  createAuditCheckpoint,
  getCaseAuditLogs,
  verifyAuditChain,
  verifyAuditCheckpoints,
} from "../../api/audit";
import type {
  AuditLogEntry,
  AuditVerificationResult,
  CheckpointVerifyResult,
  ForensicCase,
} from "../../types/forensics";
import {
  DataTable,
  EmptyState,
  HashBadge,
  InlineAlert,
  SectionHeader,
  StatusPill,
  type TableColumn,
} from "../ui";

interface AuditLogPageProps {
  activeCase: ForensicCase | null;
  onSelectActiveCase: (c: ForensicCase | null) => void;
}

export function AuditLogPage({ activeCase }: AuditLogPageProps) {
  const selectedCaseId = activeCase?.case_id ?? "";

  const [logs, setLogs] = useState<AuditLogEntry[]>([]);
  const [loadingLogs, setLoadingLogs] = useState(false);
  const [selectedEntry, setSelectedEntry] = useState<AuditLogEntry | null>(
    null
  );
  const [opFilter, setOpFilter] = useState("");

  const [verification, setVerification] =
    useState<AuditVerificationResult | null>(null);
  const [verifying, setVerifying] = useState(false);

  const [checkpointStatus, setCheckpointStatus] =
    useState<CheckpointVerifyResult | null>(null);
  const [checkpointBusy, setCheckpointBusy] = useState(false);

  const [noteText, setNoteText] = useState("");
  const [addingNote, setAddingNote] = useState(false);

  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const fetchLogs = useCallback(async (caseId: string) => {
    if (!caseId) {
      setLogs([]);
      return;
    }
    setLoadingLogs(true);
    setErrorMsg(null);
    try {
      const entries = await getCaseAuditLogs(caseId);
      setLogs(entries);
      setSelectedEntry((prev) =>
        prev
          ? entries.find((e) => e.log_id === prev.log_id) ?? entries[0] ?? null
          : entries[0] ?? null
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingLogs(false);
    }
  }, []);

  useEffect(() => {
    setVerification(null);
    setSelectedEntry(null);
    setSuccessMsg(null);
    fetchLogs(selectedCaseId);
  }, [selectedCaseId, fetchLogs]);

  async function handleVerifyIntegrity() {
    setErrorMsg(null);
    setVerifying(true);
    try {
      const res = await verifyAuditChain(selectedCaseId || undefined);
      setVerification(res);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setVerifying(false);
    }
  }

  async function handleCreateCheckpoint() {
    setCheckpointBusy(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const ck = await createAuditCheckpoint();
      const verified = await verifyAuditCheckpoints();
      setCheckpointStatus(verified);
      setSuccessMsg(
        `Signed Ed25519 Merkle Checkpoint ${ck.checkpoint_id} at Seq #${ck.head_sequence} (Root ${ck.merkle_root.slice(0, 12)}...).`
      );
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setCheckpointBusy(false);
    }
  }

  async function handleVerifyCheckpoints() {
    setCheckpointBusy(true);
    setErrorMsg(null);
    try {
      const verified = await verifyAuditCheckpoints();
      setCheckpointStatus(verified);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setCheckpointBusy(false);
    }
  }

  async function handleAddNote(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedCaseId) return;
    setErrorMsg(null);
    setSuccessMsg(null);
    setAddingNote(true);
    try {
      const created = await addCaseAuditNote(selectedCaseId, noteText);
      setNoteText("");
      setSuccessMsg(
        `Recorded note ${created.log_id} (sequence #${created.sequence_num}).`
      );
      setVerification(null);
      await fetchLogs(selectedCaseId);
      setSelectedEntry(created);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setAddingNote(false);
    }
  }

  const filteredLogs = useMemo(() => {
    const q = opFilter.trim().toLowerCase();
    if (!q) return logs;
    return logs.filter(
      (l) =>
        l.operation_type.toLowerCase().includes(q) ||
        l.description.toLowerCase().includes(q) ||
        l.log_id.toLowerCase().includes(q)
    );
  }, [logs, opFilter]);

  const columns: TableColumn<AuditLogEntry>[] = [
    {
      key: "seq",
      header: "Seq",
      render: (e) => (
        <span className="font-mono text-[#64748B]">#{e.sequence_num}</span>
      ),
    },
    {
      key: "ts",
      header: "Timestamp (UTC)",
      render: (e) => (
        <span className="font-mono text-[11px] text-[#475569] whitespace-nowrap">
          {new Date(e.timestamp).toLocaleString()}
        </span>
      ),
    },
    {
      key: "op",
      header: "Operation",
      render: (e) => <StatusPill tone="info">{e.operation_type}</StatusPill>,
    },
    {
      key: "desc",
      header: "Description",
      render: (e) => (
        <span className="text-[#0F172A] line-clamp-2">{e.description}</span>
      ),
    },
    {
      key: "hash",
      header: "Entry Hash",
      render: (e) => <HashBadge hash={e.entry_hash} prefixChars={12} />,
    },
  ];

  if (!selectedCaseId) {
    return (
      <EmptyState
        title="No Active Case Selected"
        description="Select an investigation case from the top bar to inspect its hash-chained audit trail."
      />
    );
  }

  return (
    <div className="space-y-4">
      {errorMsg && <InlineAlert tone="error">{errorMsg}</InlineAlert>}
      {successMsg && <InlineAlert tone="success">{successMsg}</InlineAlert>}

      {/* Toolbar */}
      <div className="rounded-md border border-[#E2E8F0] bg-white p-3.5 flex flex-wrap items-center justify-between gap-3">
        <div className="flex flex-wrap items-center gap-2.5 flex-1">
          <input
            type="text"
            value={opFilter}
            onChange={(e) => setOpFilter(e.target.value)}
            placeholder="Filter operation or description..."
            className="rounded border border-[#CBD5E1] px-3 py-1.5 text-xs text-[#0F172A] min-w-[220px] focus:outline-none focus:border-[#1D4ED8]"
          />
          <button
            type="button"
            disabled={loadingLogs}
            onClick={() => fetchLogs(selectedCaseId)}
            className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] text-xs text-[#334155]"
          >
            <RefreshCw
              className={`w-3.5 h-3.5 ${loadingLogs ? "animate-spin" : ""}`}
            />
            <span>Refresh</span>
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            disabled={checkpointBusy}
            onClick={handleCreateCheckpoint}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] disabled:opacity-50 text-xs font-medium text-[#0F172A] transition"
          >
            <KeyRound className="w-3.5 h-3.5 text-[#1D4ED8]" />
            <span>Sign Merkle Checkpoint</span>
          </button>

          <button
            type="button"
            disabled={checkpointBusy}
            onClick={handleVerifyCheckpoints}
            className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] disabled:opacity-50 text-xs font-medium text-[#334155] transition"
          >
            <span>Verify Checkpoints</span>
          </button>

          <button
            type="button"
            disabled={verifying}
            onClick={handleVerifyIntegrity}
            className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 text-xs font-medium text-white transition"
          >
            {verifying ? (
              <Loader2 className="w-3.5 h-3.5 animate-spin" />
            ) : (
              <ShieldCheck className="w-3.5 h-3.5" />
            )}
            <span>{verifying ? "Verifying..." : "Verify Chain Integrity"}</span>
          </button>
        </div>
      </div>

      {checkpointStatus && (
        <InlineAlert
          tone={checkpointStatus.all_valid ? "success" : "error"}
          title={
            checkpointStatus.checkpoint_count === 0
              ? "No Ed25519 Merkle Checkpoints Signed Yet"
              : checkpointStatus.all_valid
              ? `Ed25519 MERKLE CHECKPOINTS VERIFIED — ${checkpointStatus.checkpoint_count} checkpoint(s) valid`
              : "CHECKPOINT SIGNATURE OR MERKLE ROOT MISMATCH DETECTED"
          }
        >
          {checkpointStatus.checkpoints.length > 0 && (
            <div className="mt-1.5 space-y-1 font-mono text-[11px]">
              {checkpointStatus.checkpoints.slice(0, 3).map((ck) => (
                <div key={ck.checkpoint_id}>
                  {ck.checkpoint_id} · Seq #1..#{ck.head_sequence} · Key {ck.key_id} · Root {ck.merkle_root.slice(0, 16)}... ·{" "}
                  {ck.valid ? "SIGNATURE VALID" : ck.error || "INVALID"}
                </div>
              ))}
            </div>
          )}
        </InlineAlert>
      )}

      {/* Integrity Verification Output */}
      {verification && (
        <InlineAlert
          tone={verification.valid ? "success" : "error"}
          title={
            verification.valid
              ? `AUDIT CHAIN VALID — ${verification.total_entries} total entries (${verification.case_entry_count} in ${selectedCaseId})`
              : `TAMPERING DETECTED — ${verification.issues.length} issue(s) found`
          }
        >
          {!verification.valid && verification.issues.length > 0 && (
            <ul className="mt-1.5 space-y-1 font-mono text-[11px]">
              {verification.issues.map((iss, idx) => (
                <li key={`${iss.issue_type}-${idx}`}>
                  [{iss.issue_type}] Seq #{iss.sequence_num}: {iss.detail}
                </li>
              ))}
            </ul>
          )}
          <p className="mt-1 text-[11px] opacity-90">
            {verification.disclosure}
          </p>
        </InlineAlert>
      )}

      {/* Split Ledger + Cryptographic Link Inspector */}
      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        <div className="lg:col-span-8 space-y-3">
          <DataTable
            columns={columns}
            rows={filteredLogs}
            rowKey={(e) => e.log_id}
            selectedKey={selectedEntry?.log_id ?? null}
            onRowClick={(e) => setSelectedEntry(e)}
            loading={loadingLogs}
            emptyMessage="No audit entries recorded for this case."
            maxHeightClass="max-h-[420px]"
          />

          <form
            onSubmit={handleAddNote}
            className="rounded-md border border-[#E2E8F0] bg-white p-3 flex flex-wrap items-center gap-2.5"
          >
            <div className="inline-flex items-center gap-1.5 text-xs font-medium text-[#334155]">
              <FilePlus2 className="w-3.5 h-3.5 text-[#1D4ED8]" />
              <span>Append Note:</span>
            </div>
            <input
              type="text"
              required
              value={noteText}
              onChange={(e) => setNoteText(e.target.value)}
              placeholder="Record an append-only investigator observation..."
              className="flex-1 min-w-[200px] rounded border border-[#CBD5E1] px-2.5 py-1.5 text-xs text-[#0F172A] focus:outline-none focus:border-[#1D4ED8]"
            />
            <button
              type="submit"
              disabled={addingNote}
              className="px-3 py-1.5 rounded bg-[#0F172A] hover:bg-[#1E293B] disabled:opacity-50 text-xs font-medium text-white"
            >
              {addingNote ? "Appending..." : "Append"}
            </button>
          </form>
        </div>

        <aside className="lg:col-span-4 rounded-md border border-[#E2E8F0] bg-white p-4 space-y-3">
          <SectionHeader
            title="Chain Entry Inspector"
            subtitle={
              selectedEntry ? selectedEntry.log_id : "Select an audit entry"
            }
          />
          {!selectedEntry ? (
            <EmptyState title="Select an entry to inspect its SHA-256 chain link." />
          ) : (
            <div className="space-y-3 text-xs">
              <div className="rounded border border-[#E2E8F0] bg-[#F8FAFC] p-3 space-y-1.5">
                <div className="flex justify-between">
                  <span className="text-[#64748B]">Sequence</span>
                  <span className="font-mono font-medium">
                    #{selectedEntry.sequence_num}
                  </span>
                </div>
                <div className="flex justify-between">
                  <span className="text-[#64748B]">Operation</span>
                  <StatusPill tone="info">
                    {selectedEntry.operation_type}
                  </StatusPill>
                </div>
                <div>
                  <span className="text-[#64748B] block">Timestamp (UTC)</span>
                  <span className="font-mono text-[#0F172A]">
                    {selectedEntry.timestamp}
                  </span>
                </div>
              </div>

              <div>
                <div className="text-[11px] font-medium text-[#64748B] mb-1">
                  Description
                </div>
                <p className="text-[#0F172A] bg-[#F8FAFC] border border-[#E2E8F0] rounded p-2.5 leading-relaxed">
                  {selectedEntry.description}
                </p>
              </div>

              <div className="space-y-1">
                <div className="text-[11px] font-medium text-[#64748B]">
                  Previous Entry Hash
                </div>
                <HashBadge hash={selectedEntry.prev_hash} full />
              </div>

              <div className="space-y-1">
                <div className="text-[11px] font-medium text-[#64748B]">
                  Current Entry Hash (SHA-256)
                </div>
                <HashBadge hash={selectedEntry.entry_hash} full />
              </div>
            </div>
          )}
        </aside>
      </div>
    </div>
  );
}
