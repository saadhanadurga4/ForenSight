import { apiFetch } from "./client";
import type { AuthEventItem, AuthStatus, AuthUser } from "../types/forensics";

export async function getAuthStatus(): Promise<AuthStatus> {
  return apiFetch<AuthStatus>("/api/auth/status");
}

export async function setupExaminer(payload: {
  username: string;
  display_name: string;
  password: string;
}): Promise<AuthUser> {
  const data = await apiFetch<{ user: AuthUser }>("/api/auth/setup", {
    method: "POST",
    body: JSON.stringify(payload),
  });
  return data.user;
}

export async function loginExaminer(payload: {
  username: string;
  password: string;
}): Promise<AuthUser> {
  const data = await apiFetch<{ user: AuthUser }>("/api/auth/login", {
    method: "POST",
    body: JSON.stringify(payload),
  });
  return data.user;
}

export async function logoutExaminer(): Promise<void> {
  await apiFetch<{ logged_out: boolean }>("/api/auth/logout", {
    method: "POST",
  });
}

export async function changeExaminerPassword(payload: {
  current_password: string;
  new_password: string;
}): Promise<{ updated: boolean; reauth_required: boolean }> {
  return apiFetch<{ updated: boolean; reauth_required: boolean }>(
    "/api/auth/change-password",
    {
      method: "POST",
      body: JSON.stringify(payload),
    }
  );
}

export async function listAuthEvents(): Promise<AuthEventItem[]> {
  const data = await apiFetch<{ events: AuthEventItem[] }>("/api/auth/events");
  return data.events;
}

