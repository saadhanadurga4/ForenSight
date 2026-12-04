import { apiFetch } from "./client";
import type {
  BatchErasureJob,
  ErasureDryRunPlan,
  ErasureMethod,
  ErasureResult,
  FolderDryRunPlan,
  MetadataCleanseResult,
  MetadataInspectResult,
  RegisteredWipeTarget,
  SanitationStandardsCatalog,
  SyntheticFolder,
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
  standards_profile?: string;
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
  unlink_after_wipe?: boolean;
  rename_obfuscate?: boolean;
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

export async function getStandardsCatalog(): Promise<SanitationStandardsCatalog> {
  return apiFetch<SanitationStandardsCatalog>("/api/erasure/standards");
}

export async function inspectTargetMetadata(payload: {
  case_id: string;
  target: string;
}): Promise<MetadataInspectResult> {
  return apiFetch<MetadataInspectResult>("/api/erasure/metadata/inspect", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function cleanseTargetMetadata(payload: {
  case_id: string;
  target: string;
}): Promise<MetadataCleanseResult> {
  return apiFetch<MetadataCleanseResult>("/api/erasure/metadata/cleanse", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function listSyntheticFolders(): Promise<SyntheticFolder[]> {
  const data = await apiFetch<{ folders: SyntheticFolder[] }>("/api/erasure/folders");
  return data.folders;
}

export async function generateSyntheticFolder(payload: {
  case_id: string;
  folder_name: string;
}): Promise<{ folder_name: string; file_count: number; total_bytes: number }> {
  return apiFetch("/api/erasure/folders/generate", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function dryRunFolderWipe(payload: {
  case_id: string;
  folder: string;
  method: ErasureMethod;
}): Promise<FolderDryRunPlan> {
  return apiFetch<FolderDryRunPlan>("/api/erasure/folders/dry-run", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function executeFolderWipe(payload: {
  case_id: string;
  folder: string;
  method: ErasureMethod;
  confirmed: boolean;
  confirm_folder_name: string;
  unlink_after_wipe: boolean;
  rename_obfuscate: boolean;
}): Promise<BatchErasureJob> {
  return apiFetch<BatchErasureJob>("/api/erasure/folders/execute", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function executeBatchErasure(payload: {
  case_id: string;
  target_ids: string[];
  method: ErasureMethod;
  confirmed: boolean;
  confirm_count: number;
  cleanse_metadata_first: boolean;
  unlink_after_wipe: boolean;
  rename_obfuscate: boolean;
}): Promise<BatchErasureJob> {
  return apiFetch<BatchErasureJob>("/api/erasure/batch/execute", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function listBatchJobs(caseId?: string): Promise<BatchErasureJob[]> {
  const q = caseId ? `?case_id=${encodeURIComponent(caseId)}` : "";
  const data = await apiFetch<{ batches: BatchErasureJob[] }>(`/api/erasure/batch${q}`);
  return data.batches;
}

