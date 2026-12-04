import { useEffect, useState } from "react";
import { KeyRound, Loader2, ShieldAlert, X } from "lucide-react";
import { changeExaminerPassword, listAuthEvents } from "../../api/auth";
import type { AuthEventItem, AuthUser } from "../../types/forensics";
import { InlineAlert, StatusPill } from "../ui";

interface SecuritySettingsModalProps {
  open: boolean;
  user: AuthUser;
  onClose: () => void;
  onPasswordChangedReauth: () => void;
}

export function SecuritySettingsModal({
  open,
  user,
  onClose,
  onPasswordChangedReauth,
}: SecuritySettingsModalProps) {
  const [currentPassword, setCurrentPassword] = useState("");
  const [newPassword, setNewPassword] = useState("");
  const [saving, setSaving] = useState(false);
  const [events, setEvents] = useState<AuthEventItem[]>([]);
  const [loadingEvents, setLoadingEvents] = useState(false);
  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  useEffect(() => {
    if (!open) return;
    setErrorMsg(null);
    setSuccessMsg(null);
    setLoadingEvents(true);
    listAuthEvents()
      .then(setEvents)
      .catch((err) => setErrorMsg(err instanceof Error ? err.message : String(err)))
      .finally(() => setLoadingEvents(false));
  }, [open]);

  if (!open) return null;

  async function handleChangePassword(e: React.FormEvent) {
    e.preventDefault();
    setSaving(true);
    setErrorMsg(null);
    setSuccessMsg(null);
    try {
      const res = await changeExaminerPassword({
        current_password: currentPassword,
        new_password: newPassword,
      });
      setCurrentPassword("");
      setNewPassword("");
      if (res.reauth_required) {
        onPasswordChangedReauth();
        return;
      }
      setSuccessMsg("Examiner password updated.");
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setSaving(false);
    }
  }

  return (
    <div
      className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4"
      role="dialog"
      aria-modal="true"
      aria-label="Security Settings"
    >
      <div className="w-full max-w-2xl rounded-lg border border-[#E2E8F0] bg-white shadow-xl overflow-hidden flex flex-col max-h-[88vh]">
        <header className="px-4 py-3 border-b border-[#E2E8F0] bg-[#F8FAFC] flex items-center justify-between">
          <div className="flex items-center gap-2">
            <KeyRound className="w-4 h-4 text-[#1D4ED8]" />
            <div>
              <h2 className="text-sm font-semibold text-[#0F172A]">
                Examiner Security & Session Audit
              </h2>
              <p className="text-[11px] text-[#64748B]">
                Account: {user.username} ({user.display_name})
              </p>
            </div>
          </div>
          <button
            type="button"
            onClick={onClose}
            className="p-1 rounded text-[#64748B] hover:bg-[#E2E8F0]"
            aria-label="Close Security Settings"
          >
            <X className="w-4 h-4" />
          </button>
        </header>

        <div className="p-4 overflow-y-auto space-y-4">
          {errorMsg && <InlineAlert tone="error">{errorMsg}</InlineAlert>}
          {successMsg && <InlineAlert tone="success">{successMsg}</InlineAlert>}

          <form
            onSubmit={handleChangePassword}
            className="rounded-md border border-[#E2E8F0] p-3.5 space-y-3"
          >
            <h3 className="text-xs font-semibold text-[#0F172A]">
              Change Examiner Password
            </h3>
            <div className="grid grid-cols-1 sm:grid-cols-2 gap-3">
              <div>
                <label className="block text-[11px] font-medium text-[#334155] mb-1">
                  Current Password
                </label>
                <input
                  type="password"
                  required
                  value={currentPassword}
                  onChange={(e) => setCurrentPassword(e.target.value)}
                  className="w-full rounded border border-[#CBD5E1] px-2.5 py-1.5 text-xs text-[#0F172A]"
                />
              </div>
              <div>
                <label className="block text-[11px] font-medium text-[#334155] mb-1">
                  New Password (min 8 chars)
                </label>
                <input
                  type="password"
                  required
                  minLength={8}
                  value={newPassword}
                  onChange={(e) => setNewPassword(e.target.value)}
                  className="w-full rounded border border-[#CBD5E1] px-2.5 py-1.5 text-xs text-[#0F172A]"
                />
              </div>
            </div>
            <button
              type="submit"
              disabled={saving}
              className="inline-flex items-center gap-1.5 px-3.5 py-1.5 rounded bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 text-xs font-medium text-white"
            >
              {saving && <Loader2 className="w-3.5 h-3.5 animate-spin" />}
              <span>Update Password</span>
            </button>
          </form>

          <section className="rounded-md border border-[#E2E8F0] p-3.5 space-y-2.5">
            <div className="flex items-center justify-between">
              <div className="flex items-center gap-1.5">
                <ShieldAlert className="w-3.5 h-3.5 text-[#1D4ED8]" />
                <h3 className="text-xs font-semibold text-[#0F172A]">
                  Recent Authentication Events
                </h3>
              </div>
              <span className="text-[11px] text-[#64748B]">
                {events.length} event(s)
              </span>
            </div>

            {loadingEvents ? (
              <div className="flex items-center gap-2 py-4 text-xs text-[#64748B]">
                <Loader2 className="w-3.5 h-3.5 animate-spin text-[#1D4ED8]" />
                <span>Loading security events...</span>
              </div>
            ) : (
              <div className="max-h-56 overflow-y-auto border border-[#E2E8F0] rounded">
                <table className="w-full text-left text-[11px]">
                  <thead className="bg-[#F8FAFC] text-[#64748B] border-b border-[#E2E8F0]">
                    <tr>
                      <th className="px-2.5 py-1.5 font-medium">Event</th>
                      <th className="px-2.5 py-1.5 font-medium">User</th>
                      <th className="px-2.5 py-1.5 font-medium">Detail</th>
                      <th className="px-2.5 py-1.5 font-medium">Timestamp</th>
                    </tr>
                  </thead>
                  <tbody className="divide-y divide-[#F1F5F9]">
                    {events.slice(0, 25).map((ev) => (
                      <tr key={ev.event_id}>
                        <td className="px-2.5 py-1.5">
                          <StatusPill
                            tone={
                              ev.event_type.includes("FAILED")
                                ? "danger"
                                : "info"
                            }
                          >
                            {ev.event_type}
                          </StatusPill>
                        </td>
                        <td className="px-2.5 py-1.5 font-mono text-[#0F172A]">
                          {ev.username}
                        </td>
                        <td className="px-2.5 py-1.5 text-[#334155]">
                          {ev.detail}
                        </td>
                        <td className="px-2.5 py-1.5 font-mono text-[#64748B] whitespace-nowrap">
                          {new Date(ev.timestamp).toLocaleString()}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </div>
      </div>
    </div>
  );
}
