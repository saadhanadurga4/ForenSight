import { apiFetch } from "./client";
import type {
  AuditCheckpoint,
  AuditLogEntry,
  AuditVerificationResult,
  CheckpointVerifyResult,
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

export async function createAuditCheckpoint(): Promise<AuditCheckpoint> {
  return apiFetch<AuditCheckpoint>("/api/audit/checkpoints", {
    method: "POST",
    body: JSON.stringify({}),
  });
}

export async function verifyAuditCheckpoints(): Promise<CheckpointVerifyResult> {
  return apiFetch<CheckpointVerifyResult>("/api/audit/checkpoints");
}

