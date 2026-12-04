import { useCallback, useEffect, useState } from "react";
import { Database, Eye, HardDrive, Loader2, RefreshCw } from "lucide-react";
import { inspectFixtureFilesystem } from "../../api/filesystems";
import {
  generateFixture,
  getFixtureManifest,
  listFixtures,
} from "../../api/fixtures";
import type {
  EmbeddedSampleManifest,
  FilesystemInspectionResult,
  FixtureLayout,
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

const SAMPLE_OPTIONS: FixtureSampleType[] = [
  "JPEG",
  "PNG",
  "PDF",
  "GIF",
  "BMP",
  "ZIP",
  "DOCX",
  "SQLITE",
  "MP4",
  "EML",
  "PE",
];

const LAYOUT_OPTIONS: { value: FixtureLayout; label: string }[] = [
  { value: "contiguous", label: "Contiguous Raw Image" },
  { value: "fragmented", label: "Fragmented Clusters (In-Order)" },
  { value: "fragmented_shuffled", label: "Fragmented & Shuffled Clusters" },
  { value: "fat32", label: "MBR + FAT32 Volume (Live & Deleted)" },
  { value: "fat32_quick_format", label: "FAT32 Quick-Formatted (Cleared FAT)" },
];

export function EvidenceGeneratorPage({
  activeCase,
}: EvidenceGeneratorPageProps) {
  const selectedCaseId = activeCase?.case_id ?? "";
  const isClosedCase = activeCase?.status === "Closed";

  const [fixtureId, setFixtureId] = useState("");
  const [imageSizeKb, setImageSizeKb] = useState<number>(512);
  const [layout, setLayout] = useState<FixtureLayout>("contiguous");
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
  const [fsInspection, setFsInspection] =
    useState<FilesystemInspectionResult | null>(null);
  const [inspectingFs, setInspectingFs] = useState(false);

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
    setFsInspection(null);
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
        layout,
      });
      setActiveManifest(resp.manifest);
      setFsInspection(null);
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
    setFsInspection(null);
    try {
      const manifest = await getFixtureManifest(id);
      setActiveManifest(manifest);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setLoadingManifest(false);
    }
  }

  async function handleInspectFilesystem(id: string) {
    setErrorMsg(null);
    setInspectingFs(true);
    try {
      const fs = await inspectFixtureFilesystem(id);
      setFsInspection(fs);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : String(err));
    } finally {
      setInspectingFs(false);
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
      header: "Byte Range / Fragments",
      render: (m) => (
        <span className="font-mono text-[#334155]">
          {m.start_offset} .. {m.end_offset}
          {m.is_fragmented && m.fragments ? ` (${m.fragments.length} frags)` : ""}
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
              <label className="block text-xs font-medium text-[#334155] mb-1">
                Disk Layout / Filesystem Mode
              </label>
              <select
                value={layout}
                onChange={(e) => setLayout(e.target.value as FixtureLayout)}
                className="w-full rounded border border-[#CBD5E1] bg-white px-2.5 py-1.5 text-xs text-[#0F172A]"
              >
                {LAYOUT_OPTIONS.map((opt) => (
                  <option key={opt.value} value={opt.value}>
                    {opt.label}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <div className="flex items-center justify-between mb-1.5">
                <span className="text-xs font-medium text-[#334155]">
                  Embedded Sample Payloads *
                </span>
                <div className="flex gap-2 text-[11px]">
                  <button
                    type="button"
                    onClick={() => setSelectedTypes(["JPEG", "PNG", "PDF"])}
                    className="text-[#1D4ED8] hover:underline"
                  >
                    Core 3
                  </button>
                  <button
                    type="button"
                    onClick={() => setSelectedTypes([...SAMPLE_OPTIONS])}
                    className="text-[#1D4ED8] hover:underline"
                  >
                    All 11
                  </button>
                </div>
              </div>
              <div className="flex flex-wrap gap-1.5">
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
                actions={
                  activeManifest && (
                    <button
                      type="button"
                      disabled={inspectingFs}
                      onClick={() =>
                        handleInspectFilesystem(activeManifest.fixture_id)
                      }
                      className="inline-flex items-center gap-1 px-2.5 py-1 rounded border border-[#CBD5E1] bg-white hover:bg-[#F1F5F9] text-xs font-medium text-[#0F172A]"
                    >
                      <HardDrive className="w-3.5 h-3.5 text-[#1D4ED8]" />
                      <span>
                        {inspectingFs
                          ? "Parsing..."
                          : "Inspect Partition / Filesystem"}
                      </span>
                    </button>
                  )
                }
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

                    {fsInspection && (
                      <div className="rounded border border-[#BFDBFE] bg-[#F8FAFC] p-3 space-y-2 text-xs">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="font-semibold text-[#0F172A]">
                            Read-Only Partition & Filesystem Inspection
                          </span>
                          <StatusPill tone="info">
                            Scheme: {fsInspection.partition_scheme}
                          </StatusPill>
                        </div>
                        {fsInspection.filesystems.map((fs) => (
                          <div
                            key={`${fs.partition_index}-${fs.filesystem}`}
                            className="rounded border border-[#E2E8F0] bg-white p-2.5 space-y-1.5"
                          >
                            <div className="flex flex-wrap items-center justify-between text-[11px]">
                              <span className="font-mono font-semibold text-[#0F172A]">
                                Partition #{fs.partition_index} · {fs.filesystem} ({fs.volume_label || "Container"})
                              </span>
                              <span className="font-mono text-[#64748B]">
                                Offset {fs.byte_offset} B · Cluster {fs.cluster_size ?? fs.block_size ?? "N/A"} B
                              </span>
                            </div>
                            {fs.entries.length > 0 ? (
                              <div className="max-h-36 overflow-y-auto border border-[#F1F5F9] rounded">
                                <table className="w-full text-left text-[11px] font-mono">
                                  <thead className="bg-[#F8FAFC] text-[#64748B]">
                                    <tr>
                                      <th className="px-2 py-1">Entry Name</th>
                                      <th className="px-2 py-1">State</th>
                                      <th className="px-2 py-1">Size</th>
                                      <th className="px-2 py-1">Cluster / Offset</th>
                                    </tr>
                                  </thead>
                                  <tbody className="divide-y divide-[#F1F5F9]">
                                    {fs.entries.map((ent, idx) => (
                                      <tr key={`${ent.name}-${idx}`}>
                                        <td className="px-2 py-1 text-[#0F172A]">
                                          {ent.name}
                                        </td>
                                        <td className="px-2 py-1">
                                          <StatusPill
                                            tone={ent.deleted ? "warning" : "success"}
                                          >
                                            {ent.deleted ? "DELETED (0xE5)" : "ACTIVE"}
                                          </StatusPill>
                                        </td>
                                        <td className="px-2 py-1 text-[#334155]">
                                          {ent.size_bytes ?? "—"} B
                                        </td>
                                        <td className="px-2 py-1 text-[#64748B]">
                                          #{ent.first_cluster} ({ent.data_offset ?? "—"})
                                        </td>
                                      </tr>
                                    ))}
                                  </tbody>
                                </table>
                              </div>
                            ) : (
                              <div className="text-[11px] text-[#64748B]">
                                No root directory entries parsed (raw or quick-formatted allocation table; use raw signature carving in File Recovery).
                              </div>
                            )}
                          </div>
                        ))}
                      </div>
                    )}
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
