import { useEffect, useState } from "react";
import { ArrowRight, Eraser, FileText, ScanSearch } from "lucide-react";
import { getCaseAuditLogs } from "../../api/audit";
import { getReportPreview } from "../../api/reports";
import type { NavSection } from "./WorkstationShell";
import {
  DataTable,
  EmptyState,
  InlineAlert,
  SectionHeader,
  StatusPill,
  type TableColumn,
} from "../ui";
import type {
  AuditLogEntry,
  AuditVerificationResult,
  ForensicCase,
  ReportPreviewData,
  SandboxStatus,
} from "../../types/forensics";

interface OverviewPageProps {
  cases: ForensicCase[];
  activeCase: ForensicCase | null;
  auditSummary: AuditVerificationResult | null;
  sandboxStatus: SandboxStatus | null;
  onNavigate: (section: NavSection) => void;
  onOpenSandboxDrawer: () => void;
}

export function OverviewPage({
  cases,
  activeCase,
  auditSummary,
  sandboxStatus,
  onNavigate,
  onOpenSandboxDrawer,
}: OverviewPageProps) {
  const [preview, setPreview] = useState<ReportPreviewData | null>(null);
  const [recentLogs, setRecentLogs] = useState<AuditLogEntry[]>([]);

  useEffect(() => {
    if (!activeCase) {
      setPreview(null);
      setRecentLogs([]);
      return;
    }
    getReportPreview(activeCase.case_id)
      .then((res) => setPreview(res))
      .catch(() => setPreview(null));
    getCaseAuditLogs(activeCase.case_id)
      .then((logs) => setRecentLogs(logs.slice(-6).reverse()))
      .catch(() => setRecentLogs([]));
  }, [activeCase]);

  const logCols: TableColumn<AuditLogEntry>[] = [
    {
      key: "seq",
      header: "Seq",
      render: (l) => (
        <span className="font-mono text-[#64748B]">#{l.sequence_num}</span>
      ),
    },
    {
      key: "op",
      header: "Operation",
      render: (l) => <StatusPill tone="info">{l.operation_type}</StatusPill>,
    },
    {
      key: "desc",
      header: "Summary",
      render: (l) => <span className="text-[#0F172A]">{l.description}</span>,
    },
    {
      key: "ts",
      header: "Timestamp",
      render: (l) => (
        <span className="font-mono text-[11px] text-[#64748B] whitespace-nowrap">
          {new Date(l.timestamp).toLocaleString()}
        </span>
      ),
    },
  ];

  return (
    <div className="space-y-4">
      {!activeCase ? (
        <EmptyState
          title="No Investigation Case Active"
          description={`There are ${cases.length} saved case(s). Create or select an active case to begin working in the recovery and sanitization workspaces.`}
          action={
            <button
              type="button"
              onClick={() => onNavigate("cases")}
              className="px-4 py-2 rounded bg-[#1D4ED8] hover:bg-[#1E40AF] text-xs font-medium text-white"
            >
              Open Case Management
            </button>
          }
        />
      ) : (
        <>
          {/* Active Case Dossier & Telemetry */}
          <section className="rounded-md border border-[#E2E8F0] bg-white p-4 space-y-4">
            <div className="flex flex-wrap items-start justify-between gap-3">
              <div>
                <div className="flex items-center gap-2">
                  <span className="font-mono text-xs font-semibold text-[#1D4ED8]">
                    {activeCase.case_id}
                  </span>
                  <StatusPill
                    tone={activeCase.status === "Open" ? "success" : "neutral"}
                  >
                    {activeCase.status}
                  </StatusPill>
                  <StatusPill
                    tone={
                      auditSummary?.valid === false
                        ? "danger"
                        : auditSummary
                        ? "success"
                        : "neutral"
                    }
                  >
                    {auditSummary
                      ? auditSummary.valid
                        ? "Audit Chain Valid"
                        : "Audit Tampered"
                      : "Audit Pending"}
                  </StatusPill>
                </div>
                <h2 className="text-base font-semibold text-[#0F172A] mt-1">
                  {activeCase.title}
                </h2>
                <p className="text-xs text-[#64748B]">
                  Investigator: {activeCase.investigator}
                  {activeCase.description ? ` · ${activeCase.description}` : ""}
                </p>
              </div>

              <div className="flex flex-wrap gap-2">
                <button
                  type="button"
                  onClick={() => onNavigate("recovery")}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded bg-[#1D4ED8] hover:bg-[#1E40AF] text-xs font-medium text-white"
                >
                  <ScanSearch className="w-3.5 h-3.5" />
                  <span>Recovery Workspace</span>
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate("erasure")}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] text-xs font-medium text-[#0F172A]"
                >
                  <Eraser className="w-3.5 h-3.5" />
                  <span>Erasure Workspace</span>
                </button>
                <button
                  type="button"
                  onClick={() => onNavigate("reports")}
                  className="inline-flex items-center gap-1.5 px-3 py-1.5 rounded border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] text-xs font-medium text-[#0F172A]"
                >
                  <FileText className="w-3.5 h-3.5" />
                  <span>Reports</span>
                </button>
              </div>
            </div>

            {preview && (
              <div className="grid grid-cols-2 sm:grid-cols-5 gap-3 pt-2 border-t border-[#E2E8F0]">
                <div>
                  <div className="text-[11px] text-[#64748B]">
                    Synthetic Fixtures
                  </div>
                  <div className="text-lg font-semibold font-mono text-[#0F172A]">
                    {preview.summary.evidence_image_count}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-[#64748B]">
                    Recovery Scans
                  </div>
                  <div className="text-lg font-semibold font-mono text-[#0F172A]">
                    {preview.summary.recovery_scan_count}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-[#64748B]">
                    Carved / Exported
                  </div>
                  <div className="text-lg font-semibold font-mono text-[#0F172A]">
                    {preview.summary.recovered_candidate_count} /{" "}
                    {preview.summary.exported_candidate_count}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-[#64748B]">
                    Erasure Operations
                  </div>
                  <div className="text-lg font-semibold font-mono text-[#0F172A]">
                    {preview.summary.erasure_operation_count}
                  </div>
                </div>
                <div>
                  <div className="text-[11px] text-[#64748B]">
                    Case Audit Entries
                  </div>
                  <div className="text-lg font-semibold font-mono text-[#0F172A]">
                    {preview.summary.audit_entry_count}
                  </div>
                </div>
              </div>
            )}
          </section>

          {/* Recent Case Activity */}
          <section className="rounded-md border border-[#E2E8F0] bg-white p-4 space-y-3">
            <SectionHeader
              title="Recent Case Activity"
              subtitle={`Latest audit trail events for ${activeCase.case_id}`}
              actions={
                <button
                  type="button"
                  onClick={() => onNavigate("audit")}
                  className="inline-flex items-center gap-1 text-xs font-medium text-[#1D4ED8] hover:underline"
                >
                  <span>Full Audit Trail</span>
                  <ArrowRight className="w-3.5 h-3.5" />
                </button>
              }
            />
            <DataTable
              columns={logCols}
              rows={recentLogs}
              rowKey={(l) => l.log_id}
              emptyMessage="No audit entries recorded for this case yet."
              maxHeightClass="max-h-[260px]"
            />
          </section>
        </>
      )}

      {sandboxStatus && (
        <InlineAlert tone="warning" title="Sandbox & Hardware Boundary">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <span>{sandboxStatus.ssd_disclosure}</span>
            <button
              type="button"
              onClick={onOpenSandboxDrawer}
              className="text-xs font-semibold underline shrink-0"
            >
              Open Sandbox Diagnostics
            </button>
          </div>
        </InlineAlert>
      )}
    </div>
  );
}
