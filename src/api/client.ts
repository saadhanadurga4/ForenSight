export interface ApiErrorPayload {
  error?: string;
  code?: string;
}

export const UNAUTHORIZED_EVENT = "strive:unauthorized";

export async function apiFetch<T>(
  url: string,
  options?: RequestInit
): Promise<T> {
  const response = await fetch(url, {
    credentials: "same-origin",
    headers: {
      "Content-Type": "application/json",
      "X-STRIVE-CSRF": "1",
      ...(options?.headers ?? {}),
    },
    ...options,
  });

  const contentType = response.headers.get("content-type") ?? "";
  const isJson = contentType.includes("application/json");
  const body = isJson ? await response.json() : await response.text();

  if (response.status === 401 && !url.startsWith("/api/auth/")) {
    window.dispatchEvent(new CustomEvent(UNAUTHORIZED_EVENT));
  }

  if (!response.ok) {
    if (typeof body === "object" && body !== null && "error" in body) {
      const payload = body as ApiErrorPayload;
      throw new Error(payload.error || `HTTP ${response.status}`);
    }
    throw new Error(
      typeof body === "string" && body ? body : `HTTP ${response.status}`
    );
  }

  return body as T;
}
