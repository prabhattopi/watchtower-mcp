import type {
  ApprovalToken,
  AuditEvent,
  AuditMode,
  HealthResponse,
  McpToolsResponse,
  OverviewResponse,
  PatchProposal,
  PullRequestResult,
  RepoAuditReport,
} from "./types";

export const API_BASE_URL = (
  process.env.NEXT_PUBLIC_API_BASE_URL ?? "http://127.0.0.1:8000"
).replace(/\/$/, "");

export class ApiError extends Error {
  status: number;

  constructor(status: number, message: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
  }
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const response = await fetch(`${API_BASE_URL}${path}`, {
    ...init,
    cache: "no-store",
    headers: {
      "Content-Type": "application/json",
      ...init?.headers,
    },
  });

  if (!response.ok) {
    let detail = `Request failed (${response.status})`;
    try {
      const payload = (await response.json()) as { detail?: unknown };
      if (typeof payload.detail === "string" && payload.detail.trim()) {
        detail = payload.detail;
      }
    } catch {
      // Fallback to HTTP status message when body is non-JSON
    }
    throw new ApiError(response.status, detail);
  }

  return (await response.json()) as T;
}

export function fetchHealth(): Promise<HealthResponse> {
  return request<HealthResponse>("/health");
}

export function fetchOverview(): Promise<OverviewResponse> {
  return request<OverviewResponse>("/api/overview");
}

export function fetchProposals(limit = 25): Promise<PatchProposal[]> {
  return request<PatchProposal[]>(`/api/proposals?limit=${limit}`);
}

export function fetchAuditLog(limit = 50): Promise<AuditEvent[]> {
  return request<AuditEvent[]>(`/api/audit-log?limit=${limit}`);
}

export function fetchMcpTools(): Promise<McpToolsResponse> {
  return request<McpToolsResponse>("/api/mcp/tools");
}

export function runRepoAudit(params: {
  mode: AuditMode;
  repo?: string;
  ref?: string;
}): Promise<RepoAuditReport> {
  return request<RepoAuditReport>("/api/audit", {
    method: "POST",
    body: JSON.stringify(params),
  });
}

export function createPatchProposal(params: {
  repo: string;
  branch?: string;
  package: string;
}): Promise<PatchProposal> {
  return request<PatchProposal>("/api/proposals", {
    method: "POST",
    body: JSON.stringify(params),
  });
}

export function approvePatchProposal(proposalId: string): Promise<ApprovalToken> {
  return request<ApprovalToken>(
    `/api/proposals/${encodeURIComponent(proposalId)}/approve`,
    { method: "POST" }
  );
}

export function submitPullRequest(
  proposalId: string,
  params: { approval_token: string; dry_run: boolean }
): Promise<PullRequestResult> {
  return request<PullRequestResult>(
    `/api/proposals/${encodeURIComponent(proposalId)}/pr`,
    {
      method: "POST",
      body: JSON.stringify(params),
    }
  );
}

export function formatTime(iso: string): string {
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return iso;
  return date.toLocaleTimeString([], {
    hour: "2-digit",
    minute: "2-digit",
    second: "2-digit",
  });
}