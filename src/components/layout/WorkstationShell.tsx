import { useState, type ReactNode } from "react";
import {
  Briefcase,
  ChevronLeft,
  ChevronRight,
  Database,
  Eraser,
  FileText,
  History,
  LayoutDashboard,
  Lock,
  ScanSearch,
  ShieldCheck,
} from "lucide-react";
import type {
  AuditVerificationResult,
  ForensicCase,
} from "../../types/forensics";
import { StatusPill } from "../ui";

export type NavSection =
  | "safety"
  | "cases"
  | "fixtures"
  | "recovery"
  | "erasure"
  | "audit"
  | "reports";

interface WorkstationShellProps {
  activeNav: NavSection;
  onNavigate: (section: NavSection) => void;
  pageTitle: string;
  pageSubtitle: string;
  cases: ForensicCase[];
  activeCase: ForensicCase | null;
  onSelectCaseId: (caseId: string) => void;
  auditSummary: AuditVerificationResult | null;
  onOpenSandboxDrawer: () => void;
  userSlot?: ReactNode;
  children: ReactNode;
}

const NAV_GROUPS: {
  label: string;
  items: { id: NavSection; label: string; icon: typeof LayoutDashboard }[];
}[] = [
  {
    label: "Investigation",
    items: [
      { id: "safety", label: "Overview", icon: LayoutDashboard },
      { id: "cases", label: "Cases", icon: Briefcase },
      { id: "fixtures", label: "Evidence", icon: Database },
    ],
  },
  {
    label: "Workspaces",
    items: [
      { id: "recovery", label: "File Recovery", icon: ScanSearch },
      { id: "erasure", label: "Secure Erasure", icon: Eraser },
    ],
  },
  {
    label: "Verification",
    items: [
      { id: "audit", label: "Audit Trail", icon: History },
      { id: "reports", label: "Reports", icon: FileText },
    ],
  },
];

export function WorkstationShell({
  activeNav,
  onNavigate,
  pageTitle,
  pageSubtitle,
  cases,
  activeCase,
  onSelectCaseId,
  auditSummary,
  onOpenSandboxDrawer,
  userSlot,
  children,
}: WorkstationShellProps) {
  const [collapsed, setCollapsed] = useState(false);

  return (
    <div className="min-h-screen flex flex-col bg-[#F6F8FA] text-[#0F172A]">
      {/* Global 48px Top Workstation Bar */}
      <header className="h-12 sticky top-0 z-30 bg-white border-b border-[#E2E8F0] px-4 flex items-center justify-between gap-3">
        <div className="flex items-center gap-3 min-w-0">
          <div className="flex items-center gap-2 shrink-0">
            <ShieldCheck className="w-5 h-5 text-[#1D4ED8]" />
            <span className="text-sm font-semibold tracking-tight text-[#0F172A]">
              STRIVE Workstation
            </span>
          </div>

          <span className="text-[#CBD5E1] hidden sm:inline">|</span>

          {/* Global Case Context Switcher */}
          <div className="flex items-center gap-2 min-w-0">
            <label
              htmlFor="global-case-select"
              className="text-[11px] font-medium uppercase tracking-wider text-[#64748B] hidden md:inline shrink-0"
            >
              Active Case
            </label>
            <select
              id="global-case-select"
              value={activeCase?.case_id ?? ""}
              onChange={(e) => onSelectCaseId(e.target.value)}
              className="rounded border border-[#CBD5E1] bg-[#F8FAFC] px-2.5 py-1 text-xs font-mono text-[#0F172A] max-w-[260px] focus:outline-none focus:border-[#1D4ED8]"
            >
              {cases.length === 0 ? (
                <option value="">No cases created</option>
              ) : (
                <>
                  {!activeCase && <option value="">Select case...</option>}
                  {cases.map((c) => (
                    <option key={c.case_id} value={c.case_id}>
                      {c.case_id} · {c.status} — {c.title}
                    </option>
                  ))}
                </>
              )}
            </select>
          </div>
        </div>

        <div className="flex items-center gap-2 shrink-0">
          <button
            type="button"
            onClick={() => onNavigate("audit")}
            className="hidden sm:inline-flex"
            title="Inspect Audit Trail"
          >
            <StatusPill
              tone={
                auditSummary?.valid === false
                  ? "danger"
                  : auditSummary
                  ? "success"
                  : "neutral"
              }
            >
              {auditSummary
                ? auditSummary.valid
                  ? `Chain: VALID (${auditSummary.total_entries})`
                  : "Chain: TAMPERED"
                : "Chain: ..."}
            </StatusPill>
          </button>

          <button
            type="button"
            onClick={onOpenSandboxDrawer}
            className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-[#CBD5E1] bg-[#F8FAFC] hover:bg-[#F1F5F9] text-[11px] font-medium text-[#334155] transition"
            title="View Sandbox Directories, Disclosures & Path Guardrail Tool"
          >
            <Lock className="w-3 h-3 text-[#1D4ED8]" />
            <span>SANDBOX-ONLY</span>
          </button>

          {userSlot}
        </div>
      </header>

      {/* Main Body: Slim Left Rail + Spacious Workspace */}
      <div className="flex-1 flex min-h-0">
        <aside
          className={`bg-white border-r border-[#E2E8F0] flex flex-col justify-between transition-all shrink-0 ${
            collapsed ? "w-14" : "w-52"
          }`}
        >
          <nav className="p-2.5 space-y-4">
            {NAV_GROUPS.map((group) => (
              <div key={group.label} className="space-y-1">
                {!collapsed && (
                  <div className="px-2.5 text-[10px] font-semibold uppercase tracking-wider text-[#64748B]">
                    {group.label}
                  </div>
                )}
                <div className="space-y-0.5">
                  {group.items.map((item) => {
                    const Icon = item.icon;
                    const active = activeNav === item.id;
                    return (
                      <button
                        key={item.id}
                        type="button"
                        onClick={() => onNavigate(item.id)}
                        title={collapsed ? item.label : undefined}
                        className={`w-full flex items-center gap-2.5 px-2.5 py-1.5 rounded-md text-xs transition ${
                          active
                            ? "bg-[#EFF6FF] text-[#1D4ED8] font-semibold"
                            : "text-[#334155] hover:bg-[#F1F5F9] hover:text-[#0F172A]"
                        } ${collapsed ? "justify-center" : ""}`}
                      >
                        <Icon className="w-4 h-4 shrink-0" />
                        {!collapsed && (
                          <span className="truncate">{item.label}</span>
                        )}
                      </button>
                    );
                  })}
                </div>
              </div>
            ))}
          </nav>

          <div className="p-2 border-t border-[#E2E8F0] flex items-center justify-between">
            {!collapsed && (
              <span className="text-[10px] text-[#64748B] px-1.5">
                127.0.0.1 · Local
              </span>
            )}
            <button
              type="button"
              onClick={() => setCollapsed((v) => !v)}
              className="p-1.5 rounded text-[#64748B] hover:bg-[#F1F5F9] hover:text-[#0F172A] ml-auto"
              title={collapsed ? "Expand navigation" : "Collapse navigation"}
            >
              {collapsed ? (
                <ChevronRight className="w-3.5 h-3.5" />
              ) : (
                <ChevronLeft className="w-3.5 h-3.5" />
              )}
            </button>
          </div>
        </aside>

        {/* Main Workspace Container */}
        <main className="flex-1 min-w-0 p-5 overflow-y-auto">
          <div className="max-w-[1360px] mx-auto space-y-5">
            <div className="flex flex-wrap items-center justify-between gap-2 pb-3 border-b border-[#E2E8F0]">
              <div>
                <h1 className="text-lg font-semibold text-[#0F172A] tracking-tight">
                  {pageTitle}
                </h1>
                <p className="text-xs text-[#64748B]">{pageSubtitle}</p>
              </div>
              {activeCase && (
                <StatusPill
                  tone={activeCase.status === "Open" ? "success" : "neutral"}
                >
                  {activeCase.case_id} · {activeCase.status}
                </StatusPill>
              )}
            </div>

            {children}
          </div>
        </main>
      </div>
    </div>
  );
}

