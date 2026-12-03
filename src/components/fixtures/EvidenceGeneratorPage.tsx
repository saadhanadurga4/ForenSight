import { useCallback, useEffect, useState } from "react";
import { Database, Eye, Loader2, RefreshCw } from "lucide-react";
import {
  generateFixture,
  getFixtureManifest,
  listFixtures,
} from "../../api/fixtures";
import type {
  EmbeddedSampleManifest,
  FixtureManifest,
  FixtureSampleType,
  FixtureSummary,
  ForensicCase,
} from "../../types/forensics";
import {
  DataTable,
  EmptyState,
  HashBadge,
  InlineAlert,
  SectionHeader,
  StatusPill,
  type TableColumn,
} from "../ui";

interface EvidenceGeneratorPageProps {
  activeCase: ForensicCase | null;
  onSelectActiveCase: (c: ForensicCase | null) => void;
}

const SIZE_OPTIONS = [
  { label: "256 KB (Fast Test)", kb: 256 },
  { label: "512 KB (Default)", kb: 512 },
  { label: "1 MB (1,024 KB)", kb: 1024 },
  { label: "2 MB (2,048 KB)", kb: 2048 },
  { label: "5 MB (5,120 KB)", kb: 5120 },
];

const SAMPLE_OPTIONS: FixtureSampleType[] = ["JPEG", "PNG", "PDF"];

export function EvidenceGeneratorPage({
  activeCase,
}: EvidenceGeneratorPageProps) {
  const selectedCaseId = activeCase?.case_id ?? "";
  const isClosedCase = activeCase?.status === "Closed";

  const [fixtureId, setFixtureId] = useState("");
  const [imageSizeKb, setImageSizeKb] = useState<number>(512);
  const [selectedTypes, setSelectedTypes] = useState<FixtureSampleType[]>([
    "JPEG",
    "PNG",
    "PDF",
  ]);
  const [generating, setGenerating] = useState(false);

  const [fixtures, setFixtures] = useState<FixtureSummary[]>([]);
  const [loadingFixtures, setLoadingFixtures] = useState(false);
  const [activeManifest, setActiveManifest] = useState<FixtureManifest | null>(
    null
  );
  const [loadingManifest, setLoadingManifest] = useState(false);

  const [errorMsg, setErrorMsg] = useState<string | null>(null);
  const [successMsg, setSuccessMsg] = useState<string | null>(null);

  const refreshFixtures = useCallback(async (caseId: string) => {
    if (!caseId) {
      setFixtures([]);
      return;
    }
    setLoadingFixtures(true);
    try {
      const items = await listFixtures(caseId);
      setFixtures(items);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingFixtures(false);
    }
  }, []);

  useEffect(() => {
    setActiveManifest(null);
    setSuccessMsg(null);
    setErrorMsg(null);
    refreshFixtures(selectedCaseId);
  }, [selectedCaseId, refreshFixtures]);

  function toggleSampleType(ftype: FixtureSampleType) {
    setSelectedTypes((prev) =>
      prev.includes(ftype) ? prev.filter((t) => t !== ftype) : [...prev, ftype]
    );
  }

  function suggestFixtureId() {
    const rand = Math.floor(100 + Math.random() * 900);
    setFixtureId(`SYNTH-${rand}`);
  }

  async function handleGenerate(e: React.FormEvent) {
    e.preventDefault();
    setErrorMsg(null);
    setSuccessMsg(null);

    if (!selectedCaseId) {
      setErrorMsg("Select an Open case from the top bar first.");
      return;
    }
    if (selectedTypes.length === 0) {
      setErrorMsg("Select at least one sample type (JPEG, PNG, or PDF).");
      return;
    }

    setGenerating(true);
    try {
      const resp = await generateFixture({
        case_id: selectedCaseId,
        fixture_id: fixtureId,
        image_size_kb: imageSizeKb,
        file_types: selectedTypes,
      });
      setActiveManifest(resp.manifest);
      setSuccessMsg(
        `Generated ${resp.manifest.image_name} (${resp.manifest.image_size_bytes.toLocaleString()} bytes) · Audit ${resp.audit_log_id}.`
      );
      setFixtureId("");
      await refreshFixtures(selectedCaseId);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setGenerating(false);
    }
  }

  async function handleInspectFixture(id: string) {
    setErrorMsg(null);
    setLoadingManifest(true);
    try {
      const manifest = await getFixtureManifest(id);
      setActiveManifest(manifest);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingManifest(false);
    }
  }

  const fixtureCols: TableColumn<FixtureSummary>[] = [
    {
      key: "fixture_id",
      header: "Fixture ID",
      render: (f) => (
        <span className="font-mono font-medium text-[#0F172A]">
          {f.fixture_id}
        </span>
      ),
    },
    {
      key: "image_name",
      header: "Image",
      render: (f) => (
        <span className="font-mono text-[#334155]">{f.image_name}</span>
      ),
    },
    {
      key: "size",
      header: "Size",
      render: (f) => (
        <span className="font-mono text-[#334155]">
          {f.image_size_bytes.toLocaleString()} B
        </span>
      ),
    },
    {
      key: "samples",
      header: "Samples",
      render: (f) => <StatusPill tone="info">{f.embedded_count}</StatusPill>,
    },
    {
      key: "sha256",
      header: "Image SHA-256",
      render: (f) => <HashBadge hash={f.image_sha256} prefixChars={12} />,
    },
    {
      key: "action",
      header: "Manifest",
      align: "right",
      render: (f) => (
        <button
          type="button"
          onClick={(e) => {
            e.stopPropagation();
            handleInspectFixture(f.fixture_id);
          }}
          className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] text-[11px] font-medium text-[#334155]"
        >
          <Eye className="w-3 h-3" />
          <span>Inspect</span>
        </button>
      ),
    },
  ];

  const manifestCols: TableColumn<EmbeddedSampleManifest>[] = [
    {
      key: "type",
      header: "Type",
      render: (m) => <StatusPill tone="info">{m.file_type}</StatusPill>,
    },
    {
      key: "filename",
      header: "Sample Name",
      render: (m) => (
        <span className="font-mono text-[#0F172A]">{m.original_filename}</span>
      ),
    },
    {
      key: "offsets",
      header: "Byte Range",
      render: (m) => (
        <span className="font-mono text-[#334155]">
          {m.start_offset} .. {m.end_offset} (0x{m.start_offset.toString(16)})
        </span>
      ),
    },
    {
      key: "size",
      header: "Size",
      render: (m) => (
        <span className="font-mono text-[#334155]">{m.file_size} B</span>
      ),
    },
    {
      key: "sha",
      header: "SHA-256",
      render: (m) => <HashBadge hash={m.sha256} prefixChars={14} />,
    },
  ];

  if (!selectedCaseId) {
    return (
      <EmptyState
        title="No Active Case Selected"
        description="Select or create an Open investigation case from the top bar or Cases page before generating synthetic evidence."
      />
    );
  }

  return (
    <div className="space-y-4">
      {errorMsg && <InlineAlert tone="error">{errorMsg}</InlineAlert>}
      {successMsg && <InlineAlert tone="success">{successMsg}</InlineAlert>}

      <div className="grid grid-cols-1 lg:grid-cols-12 gap-4 items-start">
        {/* Left: Generator Form */}
        <section className="lg:col-span-4 rounded-md border border-[#E2E8F0] bg-white p-4 space-y-3.5">
          <SectionHeader
            title="New Synthetic Image"
            subtitle="Stored inside sandbox_workspace/evidence_images/"
          />

          {isClosedCase && (
            <InlineAlert tone="warning">
              Case {selectedCaseId} is Closed. Switch to an Open case to
              generate new evidence.
            </InlineAlert>
          )}

          <form onSubmit={handleGenerate} className="space-y-3">
            <div>
              <div className="flex items-center justify-between mb-1">
                <label className="text-xs font-medium text-[#334155]">
                  Fixture ID *
                </label>
                <button
                  type="button"
                  onClick={suggestFixtureId}
                  className="text-[11px] text-[#1D4ED8] hover:underline"
                >
                  Generate ID
                </button>
              </div>
              <input
                type="text"
                required
                value={fixtureId}
                onChange={(e) => setFixtureId(e.target.value)}
                placeholder="SYNTH-001"
                className="w-full rounded border border-[#CBD5E1] px-3 py-1.5 text-xs font-mono text-[#0F172A] focus:outline-none focus:border-[#1D4ED8]"
              />
            </div>

            <div>
              <label className="block text-xs font-medium text-[#334155] mb-1">
                Approximate Image Size
              </label>
              <select
                value={imageSizeKb}
                onChange={(e) => setImageSizeKb(Number(e.target.value))}
                className="w-full rounded border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-xs text-[#0F172A]"
              >
                {SIZE_OPTIONS.map((opt) => (
                  <option key={opt.kb} value={opt.kb}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <span className="block text-xs font-medium text-[#334155] mb-1.5">
                Embedded Valid Sample Payloads *
              </span>
              <div className="flex flex-wrap gap-2">
                {SAMPLE_OPTIONS.map((ftype) => {
                  const checked = selectedTypes.includes(ftype);
                  return (
                    <label
                      key={ftype}
                      className={`inline-flex items-center gap-1.5 px-2.5 py-1.5 rounded border text-xs cursor-pointer ${
                        checked
                          ? "border-[#1D4ED8] bg-[#EFF6FF] text-[#1E40AF] font-medium"
                          : "border-[#CBD5E1] bg-white text-[#475569]"
                      }`}
                    >
                      <input
                        type="checkbox"
                        checked={checked}
                        onChange={() => toggleSampleType(ftype)}
                        className="accent-[#1D4ED8]"
                      />
                      <span>{ftype}</span>
                    </label>
                  );
                })}
              </div>
            </div>

            <button
              type="submit"
              disabled={generating || isClosedCase}
              className="w-full inline-flex items-center justify-center gap-2 px-4 py-2 rounded bg-[#1D4ED8] hover:bg-[#1E40AF] disabled:opacity-50 text-xs font-medium text-white transition"
            >
              {generating ? (
                <Loader2 className="w-3.5 h-3.5 animate-spin" />
              ) : (
                <Database className="w-3.5 h-3.5" />
              )}
              <span>
                {generating
                  ? "Generating .img & Manifest..."
                  : "Generate Synthetic Evidence"}
              </span>
            </button>

            <p className="text-[11px] text-[#64748B] leading-relaxed">
              Programmatic synthetic payloads only—not a physical disk image or
              user data.
            </p>
          </form>
        </section>

        {/* Right: Registered Fixtures + Ground-Truth Manifest */}
        <div className="lg:col-span-8 space-y-4">
          <section className="rounded-md border border-[#E2E8F0] bg-white p-4 space-y-3">
            <SectionHeader
              title={`Registered Fixtures (${selectedCaseId})`}
              subtitle="Atomic .img containers and ground-truth manifests"
              actions={
                <button
                  type="button"
                  disabled={loadingFixtures}
                  onClick={() => refreshFixtures(selectedCaseId)}
                  className="inline-flex items-center gap-1 px-2.5 py-1.5 rounded border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] text-xs text-[#334155]"
                >
                  <RefreshCw
                    className={`w-3.5 h-3.5 ${
                      loadingFixtures ? "animate-spin" : ""
                    }`}
                  />
                  <span>Refresh</span>
                </button>
              }
            />

            <DataTable
              columns={fixtureCols}
              rows={fixtures}
              rowKey={(f) => f.fixture_id}
              selectedKey={activeManifest?.fixture_id ?? null}
              onRowClick={(f) => handleInspectFixture(f.fixture_id)}
              loading={loadingFixtures}
              emptyMessage="No synthetic images generated for this case yet."
              maxHeightClass="max-h-[240px]"
            />
          </section>

          {(loadingManifest || activeManifest) && (
            <section className="rounded-md border border-[#E2E8F0] bg-white p-4 space-y-3">
              <SectionHeader
                title={
                  activeManifest
                    ? `Manifest Oracle: ${activeManifest.image_name}`
                    : "Loading Manifest..."
                }
                subtitle={activeManifest?.manifest_relative_path}
              />

              {loadingManifest ? (
                <div className="flex items-center justify-center gap-2 py-6 text-xs text-[#64748B]">
                  <Loader2 className="w-4 h-4 animate-spin text-[#1D4ED8]" />
                  <span>Reading manifest...</span>
                </div>
              ) : (
                activeManifest && (
                  <>
                    <div className="rounded border border-[#E2E8F0] bg-[#F8FAFC] p-3 flex flex-wrap items-center justify-between gap-3 text-xs">
                      <div>
                        <span className="text-[#64748B]">Image Size: </span>
                        <span className="font-mono font-medium text-[#0F172A]">
                          {activeManifest.image_size_bytes.toLocaleString()} B
                        </span>
                      </div>
                      <div className="flex items-center gap-2">
                        <span className="text-[#64748B]">Image SHA-256:</span>
                        <HashBadge
                          hash={activeManifest.image_sha256}
                          prefixChars={20}
                        />
                      </div>
                    </div>

                    <DataTable
                      columns={manifestCols}
                      rows={activeManifest.embedded_files}
                      rowKey={(m) => m.original_filename}
                      maxHeightClass="max-h-[220px]"
                    />
                  </>
                )
              )}
            </section>
          )}
        </div>
      </div>
    </div>
  );
}
