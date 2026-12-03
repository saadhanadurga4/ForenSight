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

export type FixtureSampleType = "JPEG" | "PNG" | "PDF";

export interface EmbeddedSampleManifest {
  file_type: FixtureSampleType;
  original_filename: string;
  start_offset: number;
  end_offset: number;
  file_size: number;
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
}

export interface GenerateFixtureResponse {
  manifest: FixtureManifest;
  audit_log_id: string;
}

export type ErasureMethod = "ZERO_FILL" | "CSPRNG_FILL" | "THREE_PASS";
export type WipeTargetContentType = "TEXT" | "PNG" | "PDF" | "BINARY";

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
  verification_detail: string;
  status: "COMPLETED" | "FAILED";
  error_message?: string | null;
  started_at: string;
  completed_at: string;
  audit_log_id?: string;
  disclosure: string;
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
