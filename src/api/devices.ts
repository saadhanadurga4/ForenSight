import { apiFetch } from "./client";
import type {
  DriveErasureOperation,
  DriveInventoryResponse,
  ErasureMethod,
} from "../types/forensics";

export async function listStorageDevices(): Promise<DriveInventoryResponse> {
  return apiFetch<DriveInventoryResponse>("/api/devices");
}

export async function createVirtualDisk(payload: {
  case_id: string;
  disk_name: string;
  size_kb: number;
}): Promise<{
  device_id: string;
  relative_path: string;
  capacity_bytes: number;
  sectors_total: number;
  initial_sha256: string;
}> {
  return apiFetch("/api/devices/virtual-disks/create", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function dryRunDriveErasure(payload: {
  case_id: string;
  device_id: string;
  method: ErasureMethod;
}): Promise<{
  case_id: string;
  method: string;
  standards_profile: string;
  passes: number;
  sectors_total: number;
  allowed_modes: string[];
  disclosure: string;
}> {
  return apiFetch("/api/devices/erase/dry-run", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function executeDriveErasure(payload: {
  case_id: string;
  device_id: string;
  mode: "VIRTUAL_CONTAINER" | "SIMULATION";
  method: ErasureMethod;
  confirmed: boolean;
  confirm_device_id: string;
}): Promise<DriveErasureOperation> {
  return apiFetch<DriveErasureOperation>("/api/devices/erase/execute", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function listDriveOperations(
  caseId?: string
): Promise<DriveErasureOperation[]> {
  const q = caseId ? `?case_id=${encodeURIComponent(caseId)}` : "";
  const data = await apiFetch<{ operations: DriveErasureOperation[] }>(
    `/api/devices/operations${q}`
  );
  return data.operations;
}
