import { apiFetch } from "./client";
import type {
  ErasureDryRunPlan,
  ErasureMethod,
  ErasureResult,
  RegisteredWipeTarget,
  WipeTargetContentType,
} from "../types/forensics";

export async function listWipeTargets(
  caseId?: string
): Promise<RegisteredWipeTarget[]> {
  const query = caseId ? `?case_id=${encodeURIComponent(caseId)}` : "";
  const data = await apiFetch<{ targets: RegisteredWipeTarget[] }>(
    `/api/erasure/targets${query}`
  );
  return data.targets;
}

export async function generateWipeTarget(payload: {
  case_id: string;
  filename: string;
  size_kb: number;
  content_type: WipeTargetContentType;
}): Promise<RegisteredWipeTarget> {
  return apiFetch<RegisteredWipeTarget>("/api/erasure/targets/generate", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function createErasurePlan(payload: {
  case_id: string;
  target: string;
  method: ErasureMethod;
}): Promise<ErasureDryRunPlan> {
  return apiFetch<ErasureDryRunPlan>("/api/erasure/plan", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function executeErasurePlan(payload: {
  plan_id: string;
  confirmed: boolean;
  confirm_filename: string;
}): Promise<ErasureResult> {
  return apiFetch<ErasureResult>("/api/erasure/execute", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function listErasureResults(
  caseId?: string
): Promise<ErasureResult[]> {
  const query = caseId ? `?case_id=${encodeURIComponent(caseId)}` : "";
  const data = await apiFetch<{ results: ErasureResult[] }>(
    `/api/erasure/results${query}`
  );
  return data.results;
}

