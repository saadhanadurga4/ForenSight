import { apiFetch } from "./client";
import type {
  FixtureSummary,
  RecoveryCandidate,
  RecoveryExportResult,
  RecoveryHistoryItem,
  RecoveryScan,
} from "../types/forensics";

export async function listRegisteredEvidence(
  caseId?: string
): Promise<FixtureSummary[]> {
  const query = caseId ? `?case_id=${encodeURIComponent(caseId)}` : "";
  const data = await apiFetch<{ evidence: FixtureSummary[] }>(
    `/api/recovery/evidence${query}`
  );
  return data.evidence;
}

export async function startRecoveryScan(payload: {
  case_id: string;
  fixture_id: string;
}): Promise<RecoveryScan> {
  return apiFetch<RecoveryScan>("/api/recovery/scan", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function listRecoveryScans(
  caseId?: string
): Promise<RecoveryScan[]> {
  const query = caseId ? `?case_id=${encodeURIComponent(caseId)}` : "";
  const data = await apiFetch<{ scans: RecoveryScan[] }>(
    `/api/recovery/scans${query}`
  );
  return data.scans;
}

export async function getRecoveryScan(scanId: string): Promise<RecoveryScan> {
  return apiFetch<RecoveryScan>(
    `/api/recovery/scans/${encodeURIComponent(scanId)}`
  );
}

export async function getRecoveryCandidate(
  candidateId: string
): Promise<RecoveryCandidate> {
  return apiFetch<RecoveryCandidate>(
    `/api/recovery/candidates/${encodeURIComponent(candidateId)}`
  );
}

export async function exportRecoveryCandidate(payload: {
  candidate_id: string;
  approve_partial?: boolean;
}): Promise<RecoveryExportResult> {
  return apiFetch<RecoveryExportResult>("/api/recovery/export", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function listRecoveryHistory(
  caseId?: string
): Promise<RecoveryHistoryItem[]> {
  const query = caseId ? `?case_id=${encodeURIComponent(caseId)}` : "";
  const data = await apiFetch<{ history: RecoveryHistoryItem[] }>(
    `/api/recovery/history${query}`
  );
  return data.history;
}

