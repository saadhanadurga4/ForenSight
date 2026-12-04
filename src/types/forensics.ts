export interface SandboxStatus {
  sandbox_root: string;
  wipe_targets_dir: string;
  evidence_images_dir: string;
  exports_dir: string;
  physical_drive_access_blocked: boolean;
  admin_elevation_disabled: boolean;
  ssd_disclosure: string;
}

export interface PathValidationResult {
  allowed: boolean;
  normalized_path: string | null;
  reason: string;
}

export interface HashResult {
  path: string;
  size_bytes: number;
  sha256: string;
}

export interface SandboxFileListing {
  wipe_targets: string[];
  evidence_images: string[];
  exports: string[];
}

export type CaseStatus = "Open" | "Closed";

export interface ForensicCase {
  case_id: string;
  title: string;
  description: string;
  investigator: string;
  status: CaseStatus;
  created_at: string;
  updated_at: string;
}

export interface CreateCasePayload {
  case_id: string;
  title: string;
  description: string;
  investigator: string;
}

export interface UpdateCasePayload {
  title: string;
  description: string;
  investigator: string;
}

export interface AuditLogEntry {
  id: number;
  sequence_num: number;
  log_id: string;
  case_id: string;
  operation_type: string;
  description: string;
  timestamp: string;
  prev_hash: string;
  entry_hash: string;
}

export interface AuditIssue {
  issue_type: string;
  sequence_num: number;
  log_id: string | null;
  case_id: string | null;
  detail: string;
}

export interface AuditVerificationResult {
  valid: boolean;
  total_entries: number;
  case_entry_count: number;
  checked_case_id: string | null;
  checked_at: string;
  issues: AuditIssue[];
  disclosure: string;
}

export type FixtureSampleType =
  | "JPEG"
  | "PNG"
  | "PDF"
  | "GIF"
  | "BMP"
  | "ZIP"
  | "DOCX"
  | "XLSX"
  | "SQLITE"
  | "MP4"
  | "EML"
  | "PE"
  | "ELF";

export type FixtureLayout =
  | "contiguous"
  | "fragmented"
  | "fragmented_shuffled"
  | "fat32"
  | "fat32_quick_format";

export interface FragmentSpanManifest {
  seq_index: number;
  start_offset: number;
  end_offset: number;
  length: number;
  sha256: string;
}

export interface EmbeddedSampleManifest {
  file_type: FixtureSampleType;
  original_filename: string;
  start_offset: number;
  end_offset: number;
  file_size: number;
  is_fragmented?: boolean;
  fragments?: FragmentSpanManifest[];
  sha256: string;
}

export interface FixtureManifest {
  fixture_id: string;
  case_id: string;
  image_name: string;
  manifest_name: string;
  image_relative_path: string;
  manifest_relative_path: string;
  image_size_bytes: number;
  image_sha256: string;
  created_at: string;
  is_synthetic: boolean;
  disclaimer: string;
  embedded_files: EmbeddedSampleManifest[];
}

export interface FixtureSummary {
  fixture_id: string;
  case_id: string;
  image_name: string;
  manifest_name: string;
  image_relative_path: string;
  image_size_bytes: number;
  image_sha256: string;
  embedded_count: number;
  created_at: string;
}

export interface GenerateFixturePayload {
  case_id: string;
  fixture_id: string;
  image_size_kb: number;
  file_types: FixtureSampleType[];
  layout?: FixtureLayout;
}

export interface GenerateFixtureResponse {
  manifest: FixtureManifest;
  audit_log_id: string;
}

export type ErasureMethod =
  | "ZERO_FILL"
  | "NIST_CLEAR"
  | "CSPRNG_FILL"
  | "THREE_PASS"
  | "DOD_3PASS"
  | "GUTMANN_7PASS";

export type WipeTargetContentType =
  | "TEXT"
  | "PNG"
  | "PDF"
  | "BINARY"
  | "JPEG"
  | "DOCX";

export interface RegisteredWipeTarget {
  target_id: string;
  case_id: string;
  filename: string;
  relative_path: string;
  size_bytes: number;
  initial_sha256: string;
  status: "READY" | "PLANNED" | "WIPED" | "FAILED";
  created_at: string;
}

export interface ErasureDryRunPlan {
  plan_id: string;
  case_id: string;
  target_id: string;
  filename: string;
  relative_path: string;
  method: ErasureMethod;
  method_label: string;
  passes: number;
  pass_descriptions: string[];
  file_size: number;
  original_sha256: string;
  status: string;
  created_at: string;
  audit_log_id: string;
  disclosure: string;
}

export interface ErasureResult {
  operation_id: string;
  plan_id: string;
  case_id: string;
  target_id: string;
  relative_path: string;
  method: ErasureMethod;
  file_size: number;
  original_sha256: string;
  final_sha256: string | null;
  passes_completed: number;
  readback_verified: boolean;
  standards_profile?: string;
  target_kind?: string;
  unlinked?: boolean;
  verification_detail: string;
  status: "COMPLETED" | "FAILED";
  error_message?: string | null;
  started_at: string;
  completed_at: string;
  audit_log_id?: string;
  disclosure: string;
}

export interface RecoveryFragment {
  seq_index: number;
  start_offset: number;
  end_offset: number;
  length: number;
  fragment_sha256: string;
  confidence_note?: string;
}

export type ValidationStatus = "VALIDATED" | "PARTIAL" | "INVALID";

export interface RecoveryCandidate {
  candidate_id: string;
  scan_id: string;
  case_id: string;
  fixture_id: string;
  file_type: FixtureSampleType;
  start_offset: number;
  end_offset: number;
  carved_size: number;
  candidate_sha256: string;
  validation_status: ValidationStatus;
  validation_detail: string;
  metadata: Record<string, unknown>;
  confidence_score?: number | null;
  confidence_factors?: Record<string, unknown> | null;
  is_fragmented?: boolean;
  fragment_count?: number;
  reconstruction_method?: string | null;
  fragments?: RecoveryFragment[];
  exported_path: string | null;
  exported_sha256: string | null;
  export_verified: boolean;
  exported_at: string | null;
}

export interface RecoveryScan {
  scan_id: string;
  case_id: string;
  fixture_id: string;
  image_name: string;
  image_size_bytes: number;
  evidence_sha256_before: string;
  evidence_sha256_after: string;
  evidence_unchanged: boolean;
  candidates_found: number;
  validated_count: number;
  partial_count: number;
  invalid_count: number;
  bad_sectors?: number[];
  bad_sector_count?: number;
  status: "COMPLETED" | "FAILED";
  error_message?: string | null;
  started_at: string;
  completed_at: string;
  audit_log_id?: string;
  disclosure: string;
  candidates?: RecoveryCandidate[];
}

export interface RecoveryExportResult {
  candidate_id: string;
  scan_id: string;
  case_id: string;
  file_type: FixtureSampleType;
  exported_path: string;
  exported_full_path: string;
  exported_size: number;
  candidate_sha256: string;
  exported_sha256: string;
  hash_verified: boolean;
  evidence_sha256_before: string;
  evidence_sha256_after: string;
  evidence_unchanged: boolean;
  is_fragmented?: boolean;
  fragment_count?: number;
  exported_at: string;
  audit_log_id: string;
}

export interface RecoveryHistoryItem {
  candidate_id: string;
  scan_id: string;
  case_id: string;
  fixture_id: string;
  file_type: FixtureSampleType;
  start_offset: number;
  end_offset: number;
  carved_size: number;
  candidate_sha256: string;
  validation_status: ValidationStatus;
  exported_path: string;
  exported_sha256: string;
  export_verified: boolean;
  exported_at: string;
}

export type ReportFormat = "JSON" | "PDF";

export interface ReportMetadata {
  report_id: string;
  case_id: string;
  format: ReportFormat;
  filename: string;
  relative_path: string;
  file_size: number;
  file_sha256: string;
  audit_integrity_status: "VALID" | "TAMPERED";
  generated_at: string;
}

export interface AuthUser {
  user_id: string;
  username: string;
  display_name: string;
  role: "EXAMINER";
  session_id: string;
  expires_at: string;
}

export interface AuthStatus {
  authenticated: boolean;
  setup_required: boolean;
  user: AuthUser | null;
}

export interface ReportPreviewData {
  report_schema_version: string;
  generated_at: string;
  case: ForensicCase;
  summary: {
    evidence_image_count: number;
    recovery_scan_count: number;
    recovered_candidate_count: number;
    exported_candidate_count: number;
    wipe_target_count: number;
    erasure_operation_count: number;
    failed_operation_count: number;
    audit_entry_count: number;
    audit_integrity_status: "VALID" | "TAMPERED";
  };
  disclosures: {
    synthetic_vs_real_evidence: string;
    logical_overwrite_vs_physical_sanitization: string;
    signature_carving_vs_filesystem_recovery: string;
    tamper_evident_vs_immutable_logging: string;
  };
}

export interface PartitionInfo {
  index: number;
  type_code: string;
  type_name: string;
  bootable: boolean;
  start_lba: number;
  sector_count: number;
  byte_offset: number;
  byte_size: number;
}

export interface FilesystemEntry {
  name: string;
  deleted: boolean;
  is_directory: boolean;
  size_bytes: number | null;
  first_cluster: number;
  data_offset: number | null;
}

export interface FilesystemDetail {
  partition_index: number;
  byte_offset: number;
  filesystem: string;
  volume_label?: string;
  bytes_per_sector?: number;
  cluster_size?: number;
  block_size?: number;
  mft_records_parsed?: number;
  entries: FilesystemEntry[];
}

export interface FilesystemInspectionResult {
  image_name: string;
  image_size_bytes: number;
  partition_scheme: string;
  partitions: PartitionInfo[];
  filesystems: FilesystemDetail[];
}

export interface AuditCheckpoint {
  checkpoint_id: string;
  total_entries: number;
  head_sequence: number;
  head_hash: string;
  merkle_root: string;
  key_id: string;
  signature_b64?: string;
  public_key_pem?: string;
  created_at: string;
  valid?: boolean;
  signature_valid?: boolean;
  merkle_matches_history?: boolean;
  error?: string | null;
}

export interface CheckpointVerifyResult {
  all_valid: boolean;
  checkpoint_count: number;
  live_entry_count: number;
  live_merkle_root: string;
  checkpoints: AuditCheckpoint[];
}

export interface ReportSignatureVerification {
  report_id: string;
  algorithm: string;
  key_id: string;
  signed_at: string;
  expected_sha256: string;
  actual_sha256: string;
  hash_matches: boolean;
  signature_valid: boolean;
  valid: boolean;
  error?: string | null;
}

export interface SanitationStandardProfile {
  standard_id: string;
  title: string;
  ieee_reference: string;
  passes: number;
  recommended_methods: string[];
  suitable_media: string[];
  limitation_note: string;
}

export interface MediaGuidanceItem {
  media_type: string;
  recommended_profile: string;
  preferred_method: string;
  caveat: string;
}

export interface SanitationStandardsCatalog {
  profiles: SanitationStandardProfile[];
  media_guidance: MediaGuidanceItem[];
  filesystem_residual_notes: string[];
}

export interface MetadataInspectResult {
  target_id: string;
  relative_path: string;
  file_type: string;
  file_size: number;
  sha256: string;
  metadata_present: boolean;
  metadata: Record<string, unknown>;
}

export interface MetadataCleanseResult {
  target_id: string;
  case_id: string;
  relative_path: string;
  file_type: string;
  stripped_fields: string[];
  fields_removed_count: number;
  bytes_before: number;
  bytes_after: number;
  sha256_before: string;
  sha256_after: string;
  audit_log_id: string;
  cleansed_at: string;
}

export interface SyntheticFolder {
  folder_name: string;
  relative_folder: string;
  file_count: number;
  total_bytes: number;
}

export interface FolderDryRunPlan {
  case_id: string;
  folder_name: string;
  relative_folder: string;
  method: ErasureMethod;
  standards_profile: string;
  passes: number;
  file_count: number;
  total_bytes: number;
  files: { relative_path: string; filename: string; size_bytes: number; sha256: string }[];
  disclosure: string;
}

export interface BatchErasureJob {
  batch_id: string;
  case_id: string;
  method: ErasureMethod;
  standards_profile: string;
  target_count: number;
  completed_count: number;
  failed_count: number;
  status: "COMPLETED" | "PARTIAL" | "FAILED";
  results?: Record<string, unknown>[];
  summary?: { results?: Record<string, unknown>[]; folder_removed?: boolean };
  folder_removed?: boolean;
  created_at: string;
  completed_at: string;
}

export interface StorageDevice {
  device_id: string;
  model: string;
  bus_type: string;
  media_type: string;
  capacity_bytes: number;
  relative_path?: string;
  is_system_os_drive: boolean;
  erasure_eligible: boolean;
  simulation_eligible: boolean;
  allowed_modes: string[];
  eligibility_reason: string;
  recommended_standard: string;
  safety_warning: string;
}

export interface DriveInventoryResponse {
  devices: StorageDevice[];
  physical_live_writes_blocked: boolean;
  os_drive_protection_active: boolean;
  safety_policy: string;
}

export interface DriveErasureOperation {
  operation_id: string;
  case_id: string;
  device_id: string;
  device_model: string;
  bus_type: string;
  capacity_bytes: number;
  mode: "SIMULATION" | "VIRTUAL_CONTAINER";
  method: ErasureMethod;
  standards_profile: string;
  sectors_total: number;
  sectors_wiped: number;
  verification_passed: boolean;
  verification_detail: string;
  status: "COMPLETED" | "FAILED";
  disclosure: string;
  started_at: string;
  completed_at: string;
}

export interface AuthEventItem {
  event_id: string;
  username: string;
  event_type: string;
  detail: string;
  timestamp: string;
}
