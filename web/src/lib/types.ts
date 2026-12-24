export type Ecosystem = "pypi" | "npm";
export type Severity = "info" | "warning" | "critical";
export type DriftKind =
  | "major_bump"
  | "minor_bump"
  | "patch_bump"
  | "deprecated_package"
  | "invalid_version";
export type MatchKind = "manifest" | "import";
export type PatchRiskLevel = "low" | "medium" | "high";
export type GeneratorSource = "gemini" | "deterministic";
export type AuditMode = "sandbox" | "local" | "github";

export type AuditAction =
  | "scan"
  | "audit"
  | "propose"
  | "approve"
  | "pr_created"
  | "pr_dry_run"
  | "pr_blocked"
  | "mcp_tool";
export type AuditStatus = "ok" | "warning" | "blocked" | "error";

export interface HealthResponse {
  status: string;
  version: string;
  env: string;
  store_backend: string;
  gemini_configured: boolean;
  github_configured: boolean;
  approval_configured: boolean;
  mcp_mounted: boolean;
  mcp_endpoint: string | null;
}

export interface DriftFinding {
  package: string;
  ecosystem: Ecosystem;
  current_version: string;
  latest_version: string | null;
  drift_kind: DriftKind;
  severity: Severity;
  summary: string;
  release_url: string | null;
  replacement: string | null;
  detected_at: string;
}

export interface DriftReport {
  total_checked: number;
  drifts_found: number;
  critical_count: number;
  warning_count: number;
  findings: DriftFinding[];
  errors: string[];
  scanned_at: string;
}

export interface CodeLocation {
  path: string;
  line_number: number;
  line_content: string;
  match_kind: MatchKind;
  context: string;
}

export interface TracedImpact {
  finding: DriftFinding;
  manifest_locations: CodeLocation[];
  import_locations: CodeLocation[];
  total_hits: number;
}

export interface RepoAuditReport {
  repo: string;
  branch: string;
  files_scanned: number;
  dependencies_extracted: number;
  drift_report: DriftReport;
  impacts: TracedImpact[];
  errors: string[];
  audited_at: string;
}

export interface FileEdit {
  path: string;
  original_content: string;
  updated_content: string;
  unified_diff: string;
  rationale: string;
}

export interface PatchProposal {
  proposal_id: string;
  repo: string;
  branch: string;
  package: string;
  ecosystem: Ecosystem;
  drift_kind: DriftKind;
  target_version: string | null;
  replacement: string | null;
  title: string;
  summary: string;
  risk_level: PatchRiskLevel;
  generator_source: GeneratorSource;
  model_used: string | null;
  edits: FileEdit[];
  combined_diff: string;
  patch_sha256: string;
  prompt_injection_flags: string[];
  verification_steps: string[];
  created_at: string;
}

export interface ApprovalToken {
  token: string;
  proposal_id: string;
  patch_sha256: string;
  repo: string;
  issued_at: number;
  expires_at: number;
}

export interface PullRequestResult {
  status: "created" | "dry_run";
  repo: string;
  base_branch: string;
  head_branch: string;
  title: string;
  body: string;
  files_changed: string[];
  patch_sha256: string;
  commit_sha: string | null;
  pr_number: number | null;
  pr_url: string | null;
}

export interface AuditEvent {
  event_id: string;
  action: AuditAction;
  repo: string;
  package: string | null;
  status: AuditStatus;
  summary: string;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface OverviewResponse {
  total_audits: number;
  total_proposals: number;
  total_prs_created: number;
  total_dry_runs: number;
  blocked_attempts: number;
  recent_events: AuditEvent[];
  latest_audit: RepoAuditReport | null;
}

export interface McpToolInfo {
  name: string;
  description: string;
  args: string[];
  requires_hmac: boolean;
}

export interface McpToolsResponse {
  server: string;
  endpoint: string | null;
  tools: McpToolInfo[];
}