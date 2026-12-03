import { apiFetch } from "./client";
import type {
  AuditLogEntry,
  AuditVerificationResult,
} from "../types/forensics";

export async function getCaseAuditLogs(
  caseId: string
): Promise<AuditLogEntry[]> {
  const data = await apiFetch<{ case_id: string; logs: AuditLogEntry[] }>(
    `/api/audit/cases/${encodeURIComponent(caseId)}`
  );
  return data.logs;
}

export async function verifyAuditChain(
  caseId?: string
): Promise<AuditVerificationResult> {
  const url = caseId
    ? `/api/audit/cases/${encodeURIComponent(caseId)}/verify`
    : "/api/audit/verify";
  return apiFetch<AuditVerificationResult>(url);
}

export async function addCaseAuditNote(
  caseId: string,
  description: string
): Promise<AuditLogEntry> {
  return apiFetch<AuditLogEntry>(
    `/api/audit/cases/${encodeURIComponent(caseId)}/notes`,
    {
      method: "POST",
      body: JSON.stringify({ description }),
    }
  );
}

