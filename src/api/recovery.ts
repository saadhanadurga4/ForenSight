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
  enable_fragment_reassembly?: boolean;
  corrupt_sectors?: number[];
}): Promise<RecoveryScan> {
  return apiFetch<RecoveryScan>("/api/recovery/scan", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function listRecoveryCandidates(params: {
  case_id?: string;
  scan_id?: string;
  file_type?: string;
  validation_status?: string;
  min_confidence?: number;
  fragmented_only?: boolean;
  sort_by?: string;
}): Promise<RecoveryCandidate[]> {
  const sp = new URLSearchParams();
  if (params.case_id) sp.set("case_id", params.case_id);
  if (params.scan_id) sp.set("scan_id", params.scan_id);
  if (params.file_type) sp.set("file_type", params.file_type);
  if (params.validation_status) sp.set("validation_status", params.validation_status);
  if (params.min_confidence !== undefined) sp.set("min_confidence", String(params.min_confidence));
  if (params.fragmented_only) sp.set("fragmented_only", "1");
  if (params.sort_by) sp.set("sort_by", params.sort_by);
  const data = await apiFetch<{ candidates: RecoveryCandidate[] }>(
    `/api/recovery/candidates?${sp.toString()}`
  );
  return data.candidates;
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

