import { apiFetch } from "./client";
import type {
  ReportFormat,
  ReportMetadata,
  ReportPreviewData,
  ReportSignatureVerification,
} from "../types/forensics";

export async function getReportPreview(
  caseId: string
): Promise<ReportPreviewData> {
  return apiFetch<ReportPreviewData>(
    `/api/reports/preview/${encodeURIComponent(caseId)}`
  );
}

export async function generateReport(payload: {
  case_id: string;
  format: ReportFormat;
}): Promise<ReportMetadata> {
  return apiFetch<ReportMetadata>("/api/reports/generate", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function listReports(
  caseId?: string
): Promise<ReportMetadata[]> {
  const query = caseId ? `?case_id=${encodeURIComponent(caseId)}` : "";
  const data = await apiFetch<{ reports: ReportMetadata[] }>(
    `/api/reports${query}`
  );
  return data.reports;
}

export async function getReportMetadata(
  reportId: string
): Promise<ReportMetadata> {
  return apiFetch<ReportMetadata>(
    `/api/reports/${encodeURIComponent(reportId)}`
  );
}

export function getReportDownloadUrl(
  reportId: string,
  inline = false
): string {
  const base = `/api/reports/${encodeURIComponent(reportId)}/download`;
  return inline ? `${base}?inline=1` : base;
}

export async function verifyReportSignature(
  reportId: string
): Promise<ReportSignatureVerification> {
  return apiFetch<ReportSignatureVerification>(
    `/api/reports/${encodeURIComponent(reportId)}/verify`
  );
}

