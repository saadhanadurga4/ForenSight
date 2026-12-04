import { useCallback, useEffect, useState } from "react";
import { KeyRound, Loader2, LogOut, UserCheck } from "lucide-react";
import { verifyAuditChain } from "./api/audit";
import { getAuthStatus, logoutExaminer } from "./api/auth";
import { getCase, listCases } from "./api/cases";
import { UNAUTHORIZED_EVENT } from "./api/client";
import { getSandboxStatus } from "./api/safety";
import { AuditLogPage } from "./components/audit/AuditLogPage";
import { AuthScreen } from "./components/auth/AuthScreen";
import { SecuritySettingsModal } from "./components/auth/SecuritySettingsModal";
import { CaseManagementPage } from "./components/cases/CaseManagementPage";
import { SecureErasurePage } from "./components/erasure/SecureErasurePage";
import { EvidenceGeneratorPage } from "./components/fixtures/EvidenceGeneratorPage";
import { SandboxDiagnosticsDrawer } from "./components/layout/SandboxDiagnosticsDrawer";
import { OverviewPage } from "./components/layout/OverviewPage";
import {
  type NavSection,
  WorkstationShell,
} from "./components/layout/WorkstationShell";
import { FileRecoveryPage } from "./components/recovery/FileRecoveryPage";
import { ForensicReportsPage } from "./components/reports/ForensicReportsPage";
import { InlineAlert } from "./components/ui";
import type {
  AuditVerificationResult,
  AuthUser,
  ForensicCase,
  SandboxStatus,
} from "./types/forensics";

const PATH_TO_SECTION: Record<string, NavSection> = {
  "/": "safety",
  "/cases": "cases",
  "/audit": "audit",
  "/fixtures": "fixtures",
  "/erasure": "erasure",
  "/recovery": "recovery",
  "/reports": "reports",
};

const SECTION_TO_PATH: Record<NavSection, string> = {
  safety: "/",
  cases: "/cases",
  audit: "/audit",
  fixtures: "/fixtures",
  erasure: "/erasure",
  recovery: "/recovery",
  reports: "/reports",
};

const ACTIVE_CASE_STORAGE_KEY = "strive_active_case_id";

function readSectionFromUrl(): NavSection {
  const path = window.location.pathname.replace(/\/+$/, "") || "/";
  return PATH_TO_SECTION[path] ?? "safety";
}

export default function App() {
  const [authLoading, setAuthLoading] = useState(true);
  const [setupRequired, setSetupRequired] = useState(false);
  const [currentUser, setCurrentUser] = useState<AuthUser | null>(null);
  const [sessionNotice, setSessionNotice] = useState<string | null>(null);

  const [activeNav, setActiveNav] = useState<NavSection>(readSectionFromUrl);
  const [cases, setCases] = useState<ForensicCase[]>([]);
  const [activeCase, setActiveCaseState] = useState<ForensicCase | null>(null);
  const [status, setStatus] = useState<SandboxStatus | null>(null);
  const [statusError, setStatusError] = useState<string | null>(null);
  const [auditSummary, setAuditSummary] =
    useState<AuditVerificationResult | null>(null);
  const [drawerOpen, setDrawerOpen] = useState(false);
  const [securityModalOpen, setSecurityModalOpen] = useState(false);

  const setActiveCase = useCallback((c: ForensicCase | null) => {
    setActiveCaseState(c);
    if (c) {
      sessionStorage.setItem(ACTIVE_CASE_STORAGE_KEY, c.case_id);
    } else {
      sessionStorage.removeItem(ACTIVE_CASE_STORAGE_KEY);
    }
  }, []);

  const navigateTo = useCallback((section: NavSection) => {
    setActiveNav(section);
    const targetPath = SECTION_TO_PATH[section];
    if (window.location.pathname !== targetPath) {
      window.history.pushState({}, "", targetPath);
    }
  }, []);

  useEffect(() => {
    const onPopState = () => setActiveNav(readSectionFromUrl());
    window.addEventListener("popstate", onPopState);
    return () => window.removeEventListener("popstate", onPopState);
  }, []);

  useEffect(() => {
    getAuthStatus()
      .then((res) => {
        setSetupRequired(res.setup_required);
        setCurrentUser(res.authenticated ? res.user : null);
      })
      .catch((err) => {
        setStatusError(
          err instanceof Error
            ? err.message
            : "Unable to connect to Python Flask backend (start backend/app.py on 127.0.0.1:5000)."
        );
      })
      .finally(() => setAuthLoading(false));
  }, []);

  useEffect(() => {
    const onUnauthorized = () => {
      setCurrentUser(null);
      setSessionNotice("Your session expired or was signed out. Please sign in.");
    };
    window.addEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
    return () => window.removeEventListener(UNAUTHORIZED_EVENT, onUnauthorized);
  }, []);

  const refreshGlobalContext = useCallback(async () => {
    if (!currentUser) return;
    try {
      const [allCases, auditRes] = await Promise.all([
        listCases(),
        verifyAuditChain(),
      ]);
      setCases(allCases);
      setAuditSummary(auditRes);

      const savedId = sessionStorage.getItem(ACTIVE_CASE_STORAGE_KEY);
      if (savedId) {
        const match = allCases.find((c) => c.case_id === savedId) ?? null;
        setActiveCaseState(match);
      } else if (allCases.length > 0) {
        const preferred =
          allCases.find((c) => c.status === "Open") ?? allCases[0];
        setActiveCase(preferred);
      }
    } catch {
      // Connection/auth error surfaced cleanly
    }
  }, [currentUser, setActiveCase]);

  useEffect(() => {
    if (!currentUser) return;
    getSandboxStatus()
      .then((res) => {
        setStatus(res);
        setStatusError(null);
      })
      .catch((err) => {
        setStatusError(
          err instanceof Error
            ? err.message
            : "Unable to connect to Python Flask backend."
        );
      });

    refreshGlobalContext();
  }, [currentUser, refreshGlobalContext]);

  useEffect(() => {
    if (currentUser) {
      refreshGlobalContext();
    }
  }, [activeNav, currentUser, refreshGlobalContext]);

  function handleSelectGlobalCase(caseId: string) {
    if (!caseId) {
      setActiveCase(null);
      return;
    }
    const localMatch = cases.find((c) => c.case_id === caseId);
    if (localMatch) {
      setActiveCase(localMatch);
    }
    getCase(caseId)
      .then((fresh) => setActiveCase(fresh))
      .catch(() => {});
  }

  async function handleLogout() {
    try {
      await logoutExaminer();
    } finally {
      setCurrentUser(null);
      setCases([]);
      setAuditSummary(null);
      setSessionNotice(null);
    }
  }

  if (authLoading) {
    return (
      <div className="min-h-screen bg-[#F6F8FA] flex items-center justify-center text-xs text-[#64748B] gap-2">
        <Loader2 className="w-4 h-4 animate-spin text-[#1D4ED8]" />
        <span>Verifying workstation session...</span>
      </div>
    );
  }

  if (!currentUser) {
    return (
      <AuthScreen
        setupRequired={setupRequired}
        sessionNotice={sessionNotice}
        onAuthenticated={(user) => {
          setSetupRequired(false);
          setSessionNotice(null);
          setCurrentUser(user);
        }}
      />
    );
  }

  const headerMeta: Record<NavSection, { title: string; subtitle: string }> = {
    safety: {
      title: "Investigation Overview",
      subtitle:
        "Active case posture, audit verification status, and sandbox containment",
    },
    cases: {
      title: "Case Management",
      subtitle:
        "Create, inspect, update, and close SQLite-persisted investigation cases",
    },
    fixtures: {
      title: "Synthetic Evidence & Filesystem Generator",
      subtitle:
        "Build contiguous, fragmented, and FAT32 .img evidence containers across 11+ formats and inspect partitions",
    },
    recovery: {
      title: "File Recovery Workspace",
      subtitle:
        "Read-only multi-format carving, blind fragment reconstruction, confidence scoring, and scatter-gather export",
    },
    erasure: {
      title: "Secure Erasure & Drive Sanitization Workspace",
      subtitle:
        "NIST 800-88 / DoD 5220.22-M single-file, folder, batch, metadata cleansing, and safe virtual/drive wiping",
    },
    audit: {
      title: "Audit Trail",
      subtitle:
        "Tamper-evident SHA-256 hash-chained operation log and integrity verifier",
    },
    reports: {
      title: "Forensic Reports",
      subtitle:
        "Generate case-linked JSON and PDF forensic reports with scope disclosures",
    },
  };

  const userSlot = (
    <div className="flex items-center gap-2 pl-2 border-l border-[#E2E8F0]">
      <span className="hidden md:inline-flex items-center gap-1 text-xs text-[#334155]">
        <UserCheck className="w-3.5 h-3.5 text-[#1D4ED8]" />
        <span className="font-medium">{currentUser.display_name}</span>
      </span>
      <button
        type="button"
        onClick={() => setSecurityModalOpen(true)}
        className="inline-flex items-center gap-1 px-2 py-1 rounded border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] text-[11px] font-medium text-[#334155] transition"
        title="Security Settings & Auth Events"
      >
        <KeyRound className="w-3 h-3 text-[#1D4ED8]" />
        <span className="hidden sm:inline">Security</span>
      </button>
      <button
        type="button"
        onClick={handleLogout}
        className="inline-flex items-center gap-1 px-2 py-1 rounded border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] text-[11px] font-medium text-[#334155] transition"
        title={`Sign out (${currentUser.username})`}
      >
        <LogOut className="w-3 h-3" />
        <span className="hidden sm:inline">Sign Out</span>
      </button>
    </div>
  );

  return (
    <>
      <WorkstationShell
        activeNav={activeNav}
        onNavigate={navigateTo}
        pageTitle={headerMeta[activeNav].title}
        pageSubtitle={headerMeta[activeNav].subtitle}
        cases={cases}
        activeCase={activeCase}
        onSelectCaseId={handleSelectGlobalCase}
        auditSummary={auditSummary}
        onOpenSandboxDrawer={() => setDrawerOpen(true)}
        userSlot={userSlot}
      >
        {statusError && (
          <InlineAlert tone="error" title="Backend Connection Unavailable">
            {statusError}
          </InlineAlert>
        )}

        {activeNav === "cases" ? (
          <CaseManagementPage
            activeCase={activeCase}
            onSelectActiveCase={(c) => {
              setActiveCase(c);
              refreshGlobalContext();
            }}
          />
        ) : activeNav === "audit" ? (
          <AuditLogPage
            activeCase={activeCase}
            onSelectActiveCase={setActiveCase}
          />
        ) : activeNav === "fixtures" ? (
          <EvidenceGeneratorPage
            activeCase={activeCase}
            onSelectActiveCase={setActiveCase}
          />
        ) : activeNav === "erasure" ? (
          <SecureErasurePage
            activeCase={activeCase}
            onSelectActiveCase={setActiveCase}
          />
        ) : activeNav === "recovery" ? (
          <FileRecoveryPage
            activeCase={activeCase}
            onSelectActiveCase={setActiveCase}
          />
        ) : activeNav === "reports" ? (
          <ForensicReportsPage
            activeCase={activeCase}
            onSelectActiveCase={setActiveCase}
          />
        ) : (
          <OverviewPage
            cases={cases}
            activeCase={activeCase}
            auditSummary={auditSummary}
            sandboxStatus={status}
            onNavigate={navigateTo}
            onOpenSandboxDrawer={() => setDrawerOpen(true)}
          />
        )}
      </WorkstationShell>

      <SandboxDiagnosticsDrawer
        open={drawerOpen}
        status={status}
        onClose={() => setDrawerOpen(false)}
      />

      <SecuritySettingsModal
        open={securityModalOpen}
        user={currentUser}
        onClose={() => setSecurityModalOpen(false)}
        onPasswordChangedReauth={() => {
          setSecurityModalOpen(false);
          setCurrentUser(null);
          setCases([]);
          setAuditSummary(null);
          setSessionNotice(
            "Examiner password updated. Previous sessions were revoked — please sign in with your new password."
          );
        }}
      />
    </>
  );
}
