import { apiFetch } from "./client";
import type {
  HashResult,
  PathValidationResult,
  SandboxFileListing,
  SandboxStatus,
} from "../types/forensics";

export async function getSandboxStatus(): Promise<SandboxStatus> {
  return apiFetch<SandboxStatus>("/api/safety/status");
}

export async function validateSandboxPath(
  candidatePath: string,
  mode: "wipe_target" | "evidence_readonly" | "export_dest"
): Promise<PathValidationResult> {
  return apiFetch<PathValidationResult>("/api/safety/validate-path", {
    method: "POST",
    body: JSON.stringify({ candidatePath, mode }),
  });
}

export async function computeFileSha256(
  candidatePath: string
): Promise<HashResult> {
  return apiFetch<HashResult>("/api/safety/sha256", {
    method: "POST",
    body: JSON.stringify({ candidatePath }),
  });
}

export async function listSandboxFiles(): Promise<SandboxFileListing> {
  return apiFetch<SandboxFileListing>("/api/safety/files");
}
