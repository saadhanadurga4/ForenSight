import { apiFetch } from "./client";
import type { FilesystemInspectionResult } from "../types/forensics";

export async function inspectFixtureFilesystem(
  fixtureId: string
): Promise<FilesystemInspectionResult> {
  return apiFetch<FilesystemInspectionResult>(
    `/api/filesystems/inspect/${encodeURIComponent(fixtureId)}`
  );
}
