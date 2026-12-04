import { useCallback, useEffect, useState } from "react";
import {
  Download,
  ExternalLink,
  FileJson,
  FileText,
  Loader2,
  RefreshCw,
  ShieldCheck,
} from "lucide-react";
import {
  generateReport,
  getReportDownloadUrl,
  getReportPreview,
  listReports,
  verifyReportSignature,
} from "../../api/reports";
import type {
  ForensicCase,
  ReportFormat,
  ReportMetadata,
  ReportPreviewData,
  ReportSignatureVerification,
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

interface ForensicReportsPageProps {
  activeCase: ForensicCase | null;
  onSelectActiveCase: (c: ForensicCase | null) => void;
}

export function ForensicReportsPage({
  activeCase,
}: ForensicReportsPageProps) {
  const selectedCaseId = activeCase?.case_id ?? "";

  const [preview, setPreview] = useState<ReportPreviewData | null>(null);
  const [reports, setReports] = useState<ReportMetadata[]>([]);
  const [loading, setLoading] = useState(false);

  const [generatingFormat, setGeneratingFormat] =
    useState<ReportFormat | null>(null);
  const [sigVerifyResult, setSigVerifyResult] =
    useState<ReportSignatureVerification | null>(null);
  const [verifyingSigId, setVerifyingSigId] = useState<string | null>(null);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const refreshCaseReports = useCallback(async (caseId: string) => {
    if (!caseId) {
      setPreview(null);
      setReports([]);
      return;
    }
    setLoading(true);
    setErrorMsg(null);
    try {
      const [prevData, rptList] = await Promise.all([
        getReportPreview(caseId),
        listReports(caseId),
      ]);
      setPreview(prevData);
      setReports(rptList);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    setSuccessMsg(null);
    refreshCaseReports(selectedCaseId);
  }, [selectedCaseId, refreshCaseReports]);

  async function handleVerifySignature(reportId: string) {
    setVerifyingSigId(reportId);
    setErrorMsg(null);
    try {
      const res = await verifyReportSignature(reportId);
      setSigVerifyResult(res);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setVerifyingSigId(null);
    }
  }

  async function handleGenerate(format: ReportFormat) {
    if (!selectedCaseId) return;
    setErrorMsg(null);
    setSuccessMsg(null);
    setGeneratingFormat(format);
    try {
      const created = await generateReport({
        case_id: selectedCaseId,
        format,
      });
      setSuccessMsg(
        `Generated ${created.format} report ${created.report_id} (${created.file_size.toLocaleString()} bytes).`
      );
      await refreshCaseReports(selectedCaseId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setGeneratingFormat(null);
    }
  }

  const reportCols: TableColumn<ReportMetadata>[] = [
    {
      key: "id",
      header: "Report ID",
      render: (r) => (
        <span className="font-mono font-medium text-[#0F172A]">
          {r.report_id}
        </span>
      ),
    },
    {
      key: "format",
      header: "Format",
      render: (r) => (
        <StatusPill tone={r.format === "PDF" ? "success" : "info"}>
          {r.format}
        </StatusPill>
      ),
    },
    {
      key: "audit",
      header: "Audit",
      render: (r) => (
        <StatusPill
          tone={r.audit_integrity_status === "VALID" ? "success" : "danger"}
        >
          {r.audit_integrity_status}
        </StatusPill>
      ),
    },
    {
      key: "size",
      header: "Size",
      render: (r) => (
        <span className="font-mono text-[#334155]">
          {r.file_size.toLocaleString()} B
        </span>
      ),
    },
    {
      key: "sha",
      header: "File SHA-256",
      render: (r) => <HashBadge hash={r.file_sha256} prefixChars={12} />,
    },
    {
      key: "actions",
      header: "Actions",
      align: "right",
      render: (r) => (
        <div className="inline-flex items-center gap-1.5">
          <a
            href={getReportDownloadUrl(r.report_id, true)}
            target="_blank"
            rel="noreferrer"
            className="inline-flex items-center gap-1 px-2 py-1 rounded border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] text-[11px] text-[#334155]"
          >
            <ExternalLink className="w-3 h-3" />
            <span>Open</span>
          </a>
          <a
            href={getReportDownloadUrl(r.report_id, false)}
            download={r.filename}
            className="inline-flex items-center gap-1 px-2 py-1 rounded border border-[#BFDBFE] bg-[#EFF6FF] hover:bg-[#DBEAFE] text-[11px] font-medium text-[#1E40AF]"
          >
            <Download className="w-3 h-3" />
            <span>Save</span>
          </a>
          <button
            type="button"
            disabled={verifyingSigId === r.report_id}
            onClick={() => handleVerifySignature(r.report_id)}
            className="inline-flex items-center gap-1 px-2 py-1 rounded border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] text-[11px] font-medium text-[#0F172A]"
            title="Verify Ed25519 digital signature sidecar (.sig.json)"
          >
            <ShieldCheck className="w-3 h-3 text-[#1D4ED8]" />
            <span>
              {verifyingSigId === r.report_id ? "..." : "Verify Sig"}
            </span>
          </button>
        </div>
      ),
    },
  ];

  if (!selectedCaseId) {
    return (
      <EmptyState
        title="No Active Case Selected"
        description="Select an Open or Closed case from the top bar to generate JSON and PDF forensic reports."
      />
    );
  }

  return (
    <div className="space-y-4">
      {errorMsg && <InlineAlert tone="error">{errorMsg}</InlineAlert>}
      {successMsg && <InlineAlert tone="success">{successMsg}</InlineAlert>}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        {/* Left: Case Readiness & Generation */}
        <section className="lg:col-span-4 rounded-md border border-[#E2E8F0] bg-white p-4 space-y-4">
          <SectionHeader
            title="Case Report Readiness"
            subtitle={preview ? `${preview.case.case_id} · ${preview.case.status}` : "Loading..."}
            actions={
              preview && (
                <StatusPill
                  tone={
                    preview.summary.audit_integrity_status === "VALID"
                      ? "success"
                      : "danger"
                  }
                >
                  {preview.summary.audit_integrity_status}
                </StatusPill>
              )
            }
          />

          {preview && (
            <>
              <div className="grid grid-cols-2 gap-2.5 text-xs">
                <div className="rounded border border-[#E2E8F0] bg-[#F8FAFC] p-2.5">
                  <div className="text-[11px] text-[#64748B]">Fixtures</div>
                  <div className="font-mono font-semibold text-[#0F172A] text-base">
                    {preview.summary.evidence_image_count}
                  </div>
                </div>
                <div className="rounded border border-[#E2E8F0] bg-[#F8FAFC] p-2.5">
                  <div className="text-[11px] text-[#64748B]">
                    Scans / Carved
                  </div>
                  <div className="font-mono font-semibold text-[#0F172A] text-base">
                    {preview.summary.recovery_scan_count} /{" "}
                    {preview.summary.recovered_candidate_count}
                  </div>
                </div>
                <div className="rounded border border-[#E2E8F0] bg-[#F8FAFC] p-2.5">
                  <div className="text-[11px] text-[#64748B]">Erasure Ops</div>
                  <div className="font-mono font-semibold text-[#0F172A] text-base">
                    {preview.summary.erasure_operation_count}
                  </div>
                </div>
                <div className="rounded border border-[#E2E8F0] bg-[#F8FAFC] p-2.5">
                  <div className="text-[11px] text-[#64748B]">
                    Audit / Failed
                  </div>
                  <div className="font-mono font-semibold text-[#0F172A] text-base">
                    {preview.summary.audit_entry_count} /{" "}
                    {preview.summary.failed_operation_count}
                  </div>
                </div>
              </div>

              {preview.summary.audit_integrity_status === "TAMPERED" && (
                <InlineAlert tone="error">
                  Audit chain integrity is TAMPERED. Reports generated now will
                  explicitly record TAMPERED status.
                </InlineAlert>
              )}

              <div className="space-y-2">
                <button
                  type="button"
                  disabled={generatingFormat !== null}
                  onClick={() => handleGenerate("PDF")}
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 rounded bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 text-xs font-medium text-white transition"
                >
                  {generatingFormat === "PDF" ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <FileText className="w-3.5 h-3.5" />
                  )}
                  <span>
                    {generatingFormat === "PDF"
                      ? "Generating PDF..."
                      : "Generate PDF Report"}
                  </span>
                </button>
                <button
                  type="button"
                  disabled={generatingFormat !== null}
                  onClick={() => handleGenerate("JSON")}
                  className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 rounded border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] disabled:opacity-50 text-xs font-medium text-[#0F172A] transition"
                >
                  {generatingFormat === "JSON" ? (
                    <Loader2 className="w-3.5 h-3.5 animate-spin" />
                  ) : (
                    <FileJson className="w-3.5 h-3.5" />
                  )}
                  <span>
                    {generatingFormat === "JSON"
                      ? "Generating JSON..."
                      : "Generate JSON Report"}
                  </span>
                </button>
              </div>

              <details className="rounded border border-[#E2E8F0] bg-[#F8FAFC] p-2.5 text-[11px] text-[#475569]">
                <summary className="cursor-pointer font-medium text-[#0F172A]">
                  Included Scope & Limitation Disclosures
                </summary>
                <ul className="mt-2 space-y-1.5 list-disc list-inside leading-relaxed">
                  <li>{preview.disclosures.synthetic_vs_real_evidence}</li>
                  <li>
                    {preview.disclosures.logical_overwrite_vs_physical_sanitization}
                  </li>
                  <li>
                    {preview.disclosures.signature_carving_vs_filesystem_recovery}
                  </li>
                  <li>
                    {preview.disclosures.tamper_evident_vs_immutable_logging}
                  </li>
                </ul>
              </details>
            </>
          )}
        </section>

        {/* Right: Generated Reports Ledger */}
        <section className="lg:col-span-8 rounded-md border border-[#E2E8F0] bg-white p-4 space-y-3">
          <SectionHeader
            title={`Generated Reports (${selectedCaseId})`}
            subtitle="Stored inside sandbox_workspace/exports/reports/ without altering audit logs"
            actions={
              <button
                type="button"
                disabled={loading}
                onClick={() => refreshCaseReports(selectedCaseId)}
                className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] text-xs text-[#334155]"
              >
                <RefreshCw
                  className={`w-3.5 h-3.5 ${loading ? "animate-spin" : ""}`}
                />
                <span>Refresh</span>
              </button>
            }
          />

          <DataTable
            columns={reportCols}
            rows={reports}
            rowKey={(r) => r.report_id}
            loading={loading}
            emptyMessage="No JSON or PDF reports generated for this case yet."
            maxHeightClass="max-h-[460px]"
          />

          {sigVerifyResult && (
            <InlineAlert
              tone={sigVerifyResult.valid ? "success" : "error"}
              title={
                sigVerifyResult.valid
                  ? `Ed25519 Signature & Digest VALID (${sigVerifyResult.report_id})`
                  : `Signature Verification FAILED (${sigVerifyResult.report_id})`
              }
            >
              <div className="font-mono text-[11px] mt-1 space-y-0.5">
                <div>
                  Algorithm: {sigVerifyResult.algorithm} · Key ID: {sigVerifyResult.key_id}
                </div>
                <div>
                  File Digest Match: {sigVerifyResult.hash_matches ? "YES" : "NO"} · Signature Valid:{" "}
                  {sigVerifyResult.signature_valid ? "YES" : "NO"}
                </div>
                <div>SHA-256: {sigVerifyResult.actual_sha256}</div>
                {sigVerifyResult.error && (
                  <div className="text-[#991B1B]">{sigVerifyResult.error}</div>
                )}
              </div>
            </InlineAlert>
          )}
        </section>
      </div>
    </div>
  );
}
