import { useState } from "react";
import { Loader2, Lock, ShieldCheck } from "lucide-react";
import { loginExaminer, setupExaminer } from "../../api/auth";
import type { AuthUser } from "../../types/forensics";
import { InlineAlert } from "../ui";

interface AuthScreenProps {
  setupRequired: boolean;
  sessionNotice?: string | null;
  onAuthenticated: (user: AuthUser) => void;
}

export function AuthScreen({
  setupRequired,
  sessionNotice,
  onAuthenticated,
}: AuthScreenProps) {
  const [username, setUsername] = useState("");
  const [displayName, setDisplayName] = useState("");
  const [password, setPassword] = useState("");
  const [confirmPassword, setConfirmPassword] = useState("");
  const [submitting, setSubmitting] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);

  async function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);

    if (setupRequired && password !== confirmPassword) {
      setErrorMsg("Passwords do not match.");
      return;
    }

    setSubmitting(true);
    try {
      const user = setupRequired
        ? await setupExaminer({
            username,
            display_name: displayName,
            password,
          })
        : await loginExaminer({ username, password });
      onAuthenticated(user);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen bg-[#F6F8FA] flex items-center justify-center p-4">
      <div className="w-full max-w-[400px] bg-white border border-[#E2E8F0] rounded-lg overflow-hidden shadow-sm">
        <div className="h-1 bg-[#1D4ED8]" />
        <div className="p-6 space-y-5">
          <div className="space-y-1">
            <div className="flex items-center gap-2 text-[#0F172A]">
              <ShieldCheck className="w-5 h-5 text-[#1D4ED8]" />
              <span className="text-base font-semibold tracking-tight">
                STRIVE Secure Forensics
              </span>
            </div>
            <p className="text-xs text-[#64748B]">
              {setupRequired
                ? "Initial Local Examiner Account Setup"
                : "Localhost Investigation Workstation Sign In"}
            </p>
          </div>

          {sessionNotice && (
            <InlineAlert tone="warning">{sessionNotice}</InlineAlert>
          )}
          {errorMsg && <InlineAlert tone="error">{errorMsg}</InlineAlert>}

          <form onSubmit={handleSubmit} className="space-y-3.5">
            <div>
              <label className="block text-xs font-medium text-[#334155] mb-1">
                Examiner Username
              </label>
              <input
                type="text"
                required
                autoFocus
                autoComplete="username"
                value={username}
                onChange={(e) => setUsername(e.target.value)}
                placeholder="e.g. lead_examiner"
                className="w-full rounded-md border border-[#CBD5E1] bg-white px-3 py-2 text-sm font-mono text-[#0F172A] focus:outline-none focus:border-[#1D4ED8]"
              />
            </div>

            {setupRequired && (
              <div>
                <label className="block text-xs font-medium text-[#334155] mb-1">
                  Display Name
                </label>
                <input
                  type="text"
                  required
                  value={displayName}
                  onChange={(e) => setDisplayName(e.target.value)}
                  placeholder="e.g. Alex Rivera"
                  className="w-full rounded-md border border-[#CBD5E1] bg-white px-3 py-2 text-sm text-[#0F172A] focus:outline-none focus:border-[#1D4ED8]"
                />
              </div>
            )}

            <div>
              <label className="block text-xs font-medium text-[#334155] mb-1">
                Password {setupRequired && "(minimum 8 characters)"}
              </label>
              <input
                type="password"
                required
                autoComplete={
                  setupRequired ? "new-password" : "current-password"
                }
                value={password}
                onChange={(e) => setPassword(e.target.value)}
                placeholder="••••••••"
                className="w-full rounded-md border border-[#CBD5E1] bg-white px-3 py-2 text-sm text-[#0F172A] focus:outline-none focus:border-[#1D4ED8]"
              />
            </div>

            {setupRequired && (
              <div>
                <label className="block text-xs font-medium text-[#334155] mb-1">
                  Confirm Password
                </label>
                <input
                  type="password"
                  required
                  autoComplete="new-password"
                  value={confirmPassword}
                  onChange={(e) => setConfirmPassword(e.target.value)}
                  placeholder="••••••••"
                  className="w-full rounded-md border border-[#CBD5E1] bg-white px-3 py-2 text-sm text-[#0F172A] focus:outline-none focus:border-[#1D4ED8]"
                />
              </div>
            )}

            <button
              type="submit"
              disabled={submitting}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 rounded-md bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 text-sm font-medium text-white transition"
            >
              {submitting ? (
                <Loader2 className="w-4 h-4 animate-spin" />
              ) : (
                <Lock className="w-4 h-4" />
              )}
              <span>
                {submitting
                  ? "Authenticating..."
                  : setupRequired
                  ? "Create Examiner Account & Sign In"
                  : "Sign In to Workstation"}
              </span>
            </button>
          </form>

          <div className="pt-3 border-t border-[#E2E8F0] text-[11px] text-[#64748B] leading-relaxed">
            Unprivileged Localhost Mode (<code>127.0.0.1:5000</code>). All
            operations remain strictly confined to{" "}
            <code>sandbox_workspace</code>.
          </div>
        </div>
      </div>
    </div>
  );
}

