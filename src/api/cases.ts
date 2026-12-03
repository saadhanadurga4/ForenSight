import { apiFetch } from "./client";
import type {
  CaseStatus,
  CreateCasePayload,
  ForensicCase,
  UpdateCasePayload,
} from "../types/forensics";

export async function listCases(status?: CaseStatus): Promise<ForensicCase[]> {
  const query = status ? `?status=${encodeURIComponent(status)}` : "";
  const data = await apiFetch<{ cases: ForensicCase[] }>(`/api/cases${query}`);
  return data.cases;
}

export async function getCase(caseId: string): Promise<ForensicCase> {
  return apiFetch<ForensicCase>(`/api/cases/${encodeURIComponent(caseId)}`);
}

export async function createCase(
  payload: CreateCasePayload
): Promise<ForensicCase> {
  return apiFetch<ForensicCase>("/api/cases", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function updateCase(
  caseId: string,
  payload: UpdateCasePayload
): Promise<ForensicCase> {
  return apiFetch<ForensicCase>(`/api/cases/${encodeURIComponent(caseId)}`, {
    method: "PUT",
    body: JSON.stringify(payload),
  });
}

export async function closeCase(caseId: string): Promise<ForensicCase> {
  return apiFetch<ForensicCase>(
    `/api/cases/${encodeURIComponent(caseId)}/close`,
    {
      method: "PATCH",
    }
  );
}

