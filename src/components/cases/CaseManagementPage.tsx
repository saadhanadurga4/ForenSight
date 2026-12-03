import { useCallback, useEffect, useState } from "react";
import { Loader2, Lock, Plus, RefreshCw, Save, X } from "lucide-react";
import {
  closeCase,
  createCase,
  getCase,
  listCases,
  updateCase,
} from "../../api/cases";
import type { CaseStatus, ForensicCase } from "../../types/forensics";
import {
  ConfirmModal,
  DataTable,
  EmptyState,
  InlineAlert,
  SectionHeader,
  StatusPill,
  type TableColumn,
} from "../ui";

interface CaseManagementPageProps {
  activeCase: ForensicCase | null;
  onSelectActiveCase: (c: ForensicCase | null) => void;
}

export function CaseManagementPage({
  activeCase,
  onSelectActiveCase,
}: CaseManagementPageProps) {
  const [cases, setCases] = useState<ForensicCase[]>([]);
  const [statusFilter, setStatusFilter] = useState<"" | CaseStatus>("");
  const [loadingList, setLoadingList] = useState(false);

  // Create modal state
  const [createOpen, setCreateOpen] = useState(false);
  const [newCaseId, setNewCaseId] = useState("");
  const [newTitle, setNewTitle] = useState("");
  const [newInvestigator, setNewInvestigator] = useState("");
  const [newDescription, setNewDescription] = useState("");
  const [creating, setCreating] = useState(false);

  // Detail / Edit state
  const [selectedCase, setSelectedCase] = useState<ForensicCase | null>(
    activeCase
  );
  const [loadingDetail, setLoadingDetail] = useState(false);
  const [editTitle, setEditTitle] = useState("");
  const [editInvestigator, setEditInvestigator] = useState("");
  const [editDescription, setEditDescription] = useState("");
  const [savingEdit, setSavingEdit] = useState(false);

  // Close confirmation modal
  const [closeModalOpen, setCloseModalOpen] = useState(false);
  const [closingCase, setClosingCase] = useState(false);

  const [successMsg, setSuccessMsg] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  const syncEditFields = useCallback((c: ForensicCase | null) => {
    setEditTitle(c?.title ?? "");
    setEditInvestigator(c?.investigator ?? "");
    setEditDescription(c?.description ?? "");
  }, []);

  const fetchCases = useCallback(async () => {
    setLoadingList(true);
    setErrorMsg(null);
    try {
      const items = await listCases(
        statusFilter ? (statusFilter as CaseStatus) : undefined
      );
      setCases(items);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingList(false);
    }
  }, [statusFilter]);

  useEffect(() => {
    fetchCases();
  }, [fetchCases]);

  useEffect(() => {
    if (activeCase && activeCase.case_id !== selectedCase?.case_id) {
      setSelectedCase(activeCase);
    }
  }, [activeCase, selectedCase?.case_id]);

  useEffect(() => {
    syncEditFields(selectedCase);
  }, [selectedCase, syncEditFields]);

  function suggestCaseId() {
    const stamp = new Date().toISOString().slice(0, 10).replace(/-/g, "");
    const rand = Math.floor(100 + Math.random() * 900);
    setNewCaseId(`CASE-${stamp}-${rand}`);
  }

  async function handleCreateCase(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    setSuccessMsg(null);
    setCreating(true);
    try {
      const created = await createCase({
        case_id: newCaseId,
        title: newTitle,
        investigator: newInvestigator,
        description: newDescription,
      });
      setSuccessMsg(`Case ${created.case_id} created and persisted.`);
      setCreateOpen(false);
      setNewCaseId("");
      setNewTitle("");
      setNewInvestigator("");
      setNewDescription("");
      setSelectedCase(created);
      onSelectActiveCase(created);
      await fetchCases();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setCreating(false);
    }
  }

  async function handleSelectRow(row: ForensicCase) {
    setErrorMsg(null);
    setSuccessMsg(null);
    setLoadingDetail(true);
    try {
      const fresh = await getCase(row.case_id);
      setSelectedCase(fresh);
      onSelectActiveCase(fresh);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingDetail(false);
    }
  }

  async function handleSaveEdit(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedCase) return;
    setErrorMsg(null);
    setSuccessMsg(null);
    setSavingEdit(true);
    try {
      const updated = await updateCase(selectedCase.case_id, {
        title: editTitle,
        investigator: editInvestigator,
        description: editDescription,
      });
      setSelectedCase(updated);
      onSelectActiveCase(updated);
      setSuccessMsg(`Case ${updated.case_id} updated.`);
      await fetchCases();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setSavingEdit(false);
    }
  }

  async function handleCloseCase() {
    if (!selectedCase) return;
    setErrorMsg(null);
    setSuccessMsg(null);
    setClosingCase(true);
    try {
      const closed = await closeCase(selectedCase.case_id);
      setSelectedCase(closed);
      onSelectActiveCase(closed);
      setCloseModalOpen(false);
      setSuccessMsg(`Case ${closed.case_id} closed and locked.`);
      await fetchCases();
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setClosingCase(false);
    }
  }

  const columns: TableColumn<ForensicCase>[] = [
    {
      key: "case_id",
      header: "Case ID",
      render: (c) => (
        <span className="font-mono font-medium text-[#0F172A]">
          {c.case_id}
        </span>
      ),
    },
    {
      key: "title",
      header: "Title",
      render: (c) => <span className="text-[#0F172A]">{c.title}</span>,
    },
    {
      key: "investigator",
      header: "Investigator",
      render: (c) => <span className="text-[#475569]">{c.investigator}</span>,
    },
    {
      key: "status",
      header: "Status",
      render: (c) => (
        <StatusPill tone={c.status === "Open" ? "success" : "neutral"}>
          {c.status}
        </StatusPill>
      ),
    },
    {
      key: "created",
      header: "Created",
      render: (c) => (
        <span className="font-mono text-[11px] text-[#64748B] whitespace-nowrap">
          {new Date(c.created_at).toLocaleDateString()}
        </span>
      ),
    },
  ];

  return (
    <div className="space-y-4">
      {errorMsg && <InlineAlert tone="error">{errorMsg}</InlineAlert>}
      {successMsg && <InlineAlert tone="success">{successMsg}</InlineAlert>}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        {/* Left: Cases Registry */}
        <section className="lg:col-span-7 rounded-md border border-[#E2E8F0] bg-white p-4 space-y-3">
          <SectionHeader
            title="Investigation Cases"
            subtitle="Stored in SQLite (data/forensics.db)"
            actions={
              <>
                <select
                  value={statusFilter}
                  onChange={(e) =>
                    setStatusFilter(e.target.value as "" | CaseStatus)
                  }
                  className="rounded border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-xs text-[#0F172A]"
                >
                  <option value="">All Statuses</option>
                  <option value="Open">Open</option>
                  <option value="Closed">Closed</option>
                </select>
                <button
                  type="button"
                  onClick={fetchCases}
                  disabled={loadingList}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] text-xs text-[#334155]"
                >
                  <RefreshCw
                    className={`w-3.5 h-3.5 ${loadingList ? "animate-spin" : ""}`}
                  />
                  <span>Refresh</span>
                </button>
                <button
                  type="button"
                  onClick={() => setCreateOpen(true)}
                  className="inline-flex items-center gap-1 px-3 py-1.5 rounded bg-[#1D4ED8] hover:bg-[#1E40AF] text-xs font-medium text-white transition"
                >
                  <Plus className="w-3.5 h-3.5" />
                  <span>New Case</span>
                </button>
              </>
            }
          />

          <DataTable
            columns={columns}
            rows={cases}
            rowKey={(c) => c.case_id}
            selectedKey={selectedCase?.case_id ?? null}
            onRowClick={handleSelectRow}
            loading={loadingList}
            emptyMessage="No cases found. Click 'New Case' to create one."
            maxHeightClass="max-h-[470px]"
          />
        </section>

        {/* Right: Case Dossier & Edit Inspector */}
        <section className="lg:col-span-5 rounded-md border border-[#E2E8F0] bg-white p-4 space-y-4">
          <SectionHeader
            title="Case Dossier"
            subtitle={
              selectedCase
                ? `Inspecting ${selectedCase.case_id}`
                : "Select a case to view or edit"
            }
            actions={
              selectedCase && (
                <StatusPill
                  tone={selectedCase.status === "Open" ? "success" : "neutral"}
                >
                  {selectedCase.status}
                </StatusPill>
              )
            }
          />

          {loadingDetail ? (
            <div className="flex items-center justify-center gap-2 py-10 text-xs text-[#64748B]">
              <Loader2 className="w-4 h-4 animate-spin text-[#1D4ED8]" />
              <span>Loading case details...</span>
            </div>
          ) : !selectedCase ? (
            <EmptyState
              title="No case selected"
              description="Select a row from the cases table or create a new investigation case."
            />
          ) : (
            <form onSubmit={handleSaveEdit} className="space-y-3">
              <div className="rounded border border-[#E2E8F0] bg-[#F8FAFC] p-3 grid grid-cols-2 gap-2 text-[11px]">
                <div>
                  <span className="text-[#64748B] block">Case ID</span>
                  <span className="font-mono font-medium text-[#0F172A]">
                    {selectedCase.case_id}
                  </span>
                </div>
                <div>
                  <span className="text-[#64748B] block">Created (UTC)</span>
                  <span className="font-mono text-[#334155]">
                    {new Date(selectedCase.created_at).toLocaleString()}
                  </span>
                </div>
                <div className="col-span-2">
                  <span className="text-[#64748B] block">Last Updated</span>
                  <span className="font-mono text-[#334155]">
                    {new Date(selectedCase.updated_at).toLocaleString()}
                  </span>
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-[#334155] mb-1">
                  Title
                </label>
                <input
                  type="text"
                  required
                  disabled={selectedCase.status === "Closed"}
                  value={editTitle}
                  onChange={(e) => setEditTitle(e.target.value)}
                  className="w-full rounded border border-[#CBD5E1] bg-white px-3 py-1.5 text-xs text-[#0F172A] disabled:bg-[#F1F5F9] focus:outline-none focus:border-[#1D4ED8]"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-[#334155] mb-1">
                  Investigator
                </label>
                <input
                  type="text"
                  required
                  disabled={selectedCase.status === "Closed"}
                  value={editInvestigator}
                  onChange={(e) => setEditInvestigator(e.target.value)}
                  className="w-full rounded border border-[#CBD5E1] bg-white px-3 py-1.5 text-xs text-[#0F172A] disabled:bg-[#F1F5F9] focus:outline-none focus:border-[#1D4ED8]"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-[#334155] mb-1">
                  Description / Scope Notes
                </label>
                <textarea
                  rows={3}
                  disabled={selectedCase.status === "Closed"}
                  value={editDescription}
                  onChange={(e) => setEditDescription(e.target.value)}
                  className="w-full rounded border border-[#CBD5E1] bg-white px-3 py-1.5 text-xs text-[#0F172A] disabled:bg-[#F1F5F9] focus:outline-none focus:border-[#1D4ED8]"
                />
              </div>

              {selectedCase.status === "Open" ? (
                <div className="flex items-center justify-between pt-2 border-t border-[#E2E8F0]">
                  <button
                    type="submit"
                    disabled={savingEdit}
                    className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 text-xs font-medium text-white transition"
                  >
                    {savingEdit ? (
                      <Loader2 className="w-3.5 h-3.5 animate-spin" />
                    ) : (
                      <Save className="w-3.5 h-3.5" />
                    )}
                    <span>{savingEdit ? "Saving..." : "Save Changes"}</span>
                  </button>

                  <button
                    type="button"
                    onClick={() => setCloseModalOpen(true)}
                    className="inline-flex items-center gap-1 px-3 py-1.5 rounded border border-[#FECACA] bg-[#FEF2F2] hover:bg-[#FEE2E2] text-xs font-medium text-[#991B1B] transition"
                  >
                    <Lock className="w-3.5 h-3.5" />
                    <span>Close Case</span>
                  </button>
                </div>
              ) : (
                <InlineAlert tone="info">
                  Case is Closed and locked against edits, scans, or erasures.
                  Read-only reporting remains available.
                </InlineAlert>
              )}
            </form>
          )}
        </section>
      </div>

      {/* Create Case Modal */}
      {createOpen && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
          role="dialog"
          aria-modal="true"
        >
          <div className="w-full max-w-lg rounded-lg border border-[#E2E8F0] bg-white shadow-lg">
            <div className="flex items-center justify-between border-b border-[#E2E8F0] px-5 py-3.5">
              <h3 className="text-sm font-semibold text-[#0F172A]">
                Create Investigation Case
              </h3>
              <button
                type="button"
                onClick={() => setCreateOpen(false)}
                className="text-[#64748B] hover:text-[#0F172A]"
              >
                <X className="w-4 h-4" />
              </button>
            </div>
            <form onSubmit={handleCreateCase} className="p-5 space-y-3.5">
              <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
                <div>
                  <div className="flex items-center justify-between mb-1">
                    <label className="text-xs font-medium text-[#334155]">
                      Case ID *
                    </label>
                    <button
                      type="button"
                      onClick={suggestCaseId}
                      className="text-[11px] text-[#1D4ED8] hover:underline"
                    >
                      Generate
                    </button>
                  </div>
                  <input
                    type="text"
                    required
                    value={newCaseId}
                    onChange={(e) => setNewCaseId(e.target.value)}
                    placeholder="CASE-2026-001"
                    className="w-full rounded border border-[#CBD5E1] px-3 py-1.5 text-xs font-mono text-[#0F172A] focus:outline-none focus:border-[#1D4ED8]"
                  />
                </div>
                <div>
                  <label className="block text-xs font-medium text-[#334155] mb-1">
                    Lead Investigator *
                  </label>
                  <input
                    type="text"
                    required
                    value={newInvestigator}
                    onChange={(e) => setNewInvestigator(e.target.value)}
                    placeholder="Examiner full name"
                    className="w-full rounded border border-[#CBD5E1] px-3 py-1.5 text-xs text-[#0F172A] focus:outline-none focus:border-[#1D4ED8]"
                  />
                </div>
              </div>

              <div>
                <label className="block text-xs font-medium text-[#334155] mb-1">
                  Case Title *
                </label>
                <input
                  type="text"
                  required
                  value={newTitle}
                  onChange={(e) => setNewTitle(e.target.value)}
                  placeholder="Brief investigation title"
                  className="w-full rounded border border-[#CBD5E1] px-3 py-1.5 text-xs text-[#0F172A] focus:outline-none focus:border-[#1D4ED8]"
                />
              </div>

              <div>
                <label className="block text-xs font-medium text-[#334155] mb-1">
                  Description / Scope Notes
                </label>
                <textarea
                  rows={3}
                  value={newDescription}
                  onChange={(e) => setNewDescription(e.target.value)}
                  placeholder="Synthetic scope or sanitization objective..."
                  className="w-full rounded border border-[#CBD5E1] px-3 py-1.5 text-xs text-[#0F172A] focus:outline-none focus:border-[#1D4ED8]"
                />
              </div>

              <div className="flex justify-end gap-2 pt-2 border-t border-[#E2E8F0]">
                <button
                  type="button"
                  onClick={() => setCreateOpen(false)}
                  className="px-3.5 py-1.5 rounded border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] text-xs font-medium text-[#334155]"
                >
                  Cancel
                </button>
                <button
                  type="submit"
                  disabled={creating}
                  className="inline-flex items-center gap-1.5 px-4 py-1.5 rounded bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 text-xs font-medium text-white"
                >
                  {creating && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
                  <span>{creating ? "Creating..." : "Create Case"}</span>
                </button>
              </div>
            </form>
          </div>
        </div>
      )}

      <ConfirmModal
        open={closeModalOpen}
        title={`Close Case ${selectedCase?.case_id ?? ""}`}
        confirmLabel="Confirm Close Case"
        tone="danger"
        busy={closingCase}
        onConfirm={handleCloseCase}
        onCancel={() => setCloseModalOpen(false)}
      >
        <p>
          Closing <strong>{selectedCase?.case_id}</strong> permanently locks it
          against edits, new evidence generation, recovery scans, and erasure
          operations. Read-only reporting remains available.
        </p>
      </ConfirmModal>
    </div>
  );
}
