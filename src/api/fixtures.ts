import { apiFetch } from "./client";
import type {
  FixtureManifest,
  FixtureSummary,
  GenerateFixturePayload,
  GenerateFixtureResponse,
} from "../types/forensics";

export async function generateFixture(
  payload: GenerateFixturePayload
): Promise<GenerateFixtureResponse> {
  return apiFetch<GenerateFixtureResponse>("/api/fixtures/generate", {
    method: "POST",
    body: JSON.stringify(payload),
  });
}

export async function listFixtures(
  caseId?: string
): Promise<FixtureSummary[]> {
  const query = caseId ? `?case_id=${encodeURIComponent(caseId)}` : "";
  const data = await apiFetch<{ fixtures: FixtureSummary[] }>(
    `/api/fixtures${query}`
  );
  return data.fixtures;
}

export async function getFixtureManifest(
  fixtureId: string
): Promise<FixtureManifest> {
  return apiFetch<FixtureManifest>(
    `/api/fixtures/${encodeURIComponent(fixtureId)}`
  );
}

