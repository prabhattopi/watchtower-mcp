"use client";

import { useCallback, useEffect, useState } from "react";
import { AlertTriangle } from "lucide-react";
import {
  ApiError,
  approvePatchProposal,
  createPatchProposal,
  fetchAuditLog,
  fetchHealth,
  fetchMcpTools,
  fetchOverview,
  fetchProposals,
  runRepoAudit,
  submitPullRequest,
} from "@/lib/api";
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
} from "@/lib/types";
import { AuditLogAndMcp } from "./AuditLogAndMcp";
import { AuditPanel } from "./AuditPanel";
import { PatchWorkbench } from "./PatchWorkbench";
import { StatusBar } from "./StatusBar";

export function ControlRoom() {
  const [health, setHealth] = useState<HealthResponse | null>(null);
  const [overview, setOverview] = useState<OverviewResponse | null>(null);
  const [report, setReport] = useState<RepoAuditReport | null>(null);
  const [proposals, setProposals] = useState<PatchProposal[]>([]);
  const [activeProposal, setActiveProposal] = useState<PatchProposal | null>(null);
  const [events, setEvents] = useState<AuditEvent[]>([]);
  const [mcp, setMcp] = useState<McpToolsResponse | null>(null);

  const [token, setToken] = useState<ApprovalToken | null>(null);
  const [prResult, setPrResult] = useState<PullRequestResult | null>(null);
  const [gateError, setGateError] = useState<string | null>(null);
  const [bannerError, setBannerError] = useState<string | null>(null);

  const [syncing, setSyncing] = useState(true);
  const [auditing, setAuditing] = useState(false);
  const [proposingPkg, setProposingPkg] = useState<string | null>(null);
  const [approving, setApproving] = useState(false);
  const [submittingPr, setSubmittingPr] = useState(false);

  const syncAll = useCallback(async () => {
    setSyncing(true);
    setBannerError(null);
    const [healthRes, overviewRes, proposalsRes, logRes, mcpRes] = await Promise.allSettled([
      fetchHealth(),
      fetchOverview(),
      fetchProposals(),
      fetchAuditLog(),
      fetchMcpTools(),
    ]);

    if (healthRes.status === "fulfilled") {
      setHealth(healthRes.value);
    } else {
      setHealth(null);
      setBannerError(
        "Cannot reach Watchtower FastAPI backend. Start uvicorn on port 8000 or check NEXT_PUBLIC_API_BASE_URL."
      );
    }
    if (overviewRes.status === "fulfilled") {
      setOverview(overviewRes.value);
      if (overviewRes.value.latest_audit) {
        setReport((prev) => prev ?? overviewRes.value.latest_audit);
      }
    }
    if (proposalsRes.status === "fulfilled") {
      setProposals(proposalsRes.value);
      if (proposalsRes.value.length > 0) {
        setActiveProposal((prev) => prev ?? proposalsRes.value[0]);
      }
    }
    if (logRes.status === "fulfilled") setEvents(logRes.value);
    if (mcpRes.status === "fulfilled") setMcp(mcpRes.value);

    setSyncing(false);
  }, []);

  useEffect(() => {
    let active = true;
    (async () => {
      if (active) {
        await syncAll();
      }
    })();
    return () => {
      active = false;
    };
  }, [syncAll]);

  async function refreshActivity() {
    const [overviewRes, logRes, propRes] = await Promise.allSettled([
      fetchOverview(),
      fetchAuditLog(),
      fetchProposals(),
    ]);
    if (overviewRes.status === "fulfilled") setOverview(overviewRes.value);
    if (logRes.status === "fulfilled") setEvents(logRes.value);
    if (propRes.status === "fulfilled") setProposals(propRes.value);
  }

  async function handleRunAudit(params: {
    mode: AuditMode;
    repo?: string;
    ref?: string;
  }) {
    setAuditing(true);
    setBannerError(null);
    try {
      const nextReport = await runRepoAudit(params);
      setReport(nextReport);
      await refreshActivity();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Repo audit failed.");
    } finally {
      setAuditing(false);
    }
  }

  async function handleGeneratePatch(repo: string, branch: string, pkg: string) {
    setProposingPkg(pkg);
    setBannerError(null);
    setGateError(null);
    setPrResult(null);
    setToken(null);
    try {
      const proposal = await createPatchProposal({ repo, branch, package: pkg });
      setActiveProposal(proposal);
      setProposals((prev) => [
        proposal,
        ...prev.filter((item) => item.proposal_id !== proposal.proposal_id),
      ]);
      await refreshActivity();
    } catch (err) {
      setBannerError(err instanceof Error ? err.message : "Failed to generate patch proposal.");
    } finally {
      setProposingPkg(null);
    }
  }

  function handleSelectProposal(proposal: PatchProposal) {
    setActiveProposal(proposal);
    setToken(null);
    setPrResult(null);
    setGateError(null);
  }

  async function handleApprove(proposalId: string) {
    setApproving(true);
    setGateError(null);
    setPrResult(null);
    try {
      const issued = await approvePatchProposal(proposalId);
      setToken(issued);
      await refreshActivity();
    } catch (err) {
      setGateError(err instanceof Error ? err.message : "Could not issue approval token.");
    } finally {
      setApproving(false);
    }
  }

  async function handleSubmitPr(
    proposalId: string,
    approvalToken: string,
    dryRun: boolean
  ) {
    setSubmittingPr(true);
    setGateError(null);
    try {
      const result = await submitPullRequest(proposalId, {
        approval_token: approvalToken,
        dry_run: dryRun,
      });
      setPrResult(result);
    } catch (err) {
      if (err instanceof ApiError) {
        setGateError(`HTTP ${err.status} — ${err.message}`);
      } else {
        setGateError(err instanceof Error ? err.message : "PR submission failed.");
      }
      setPrResult(null);
    } finally {
      setSubmittingPr(false);
      await refreshActivity();
    }
  }

  const kpis = [
    { label: "Total Audits", value: overview?.total_audits ?? 0, tone: "text-cyan-300" },
    { label: "Patch Proposals", value: overview?.total_proposals ?? 0, tone: "text-white" },
    { label: "Tampered Blocked", value: overview?.blocked_attempts ?? 0, tone: "text-rose-300" },
    { label: "Dry-Run Previews", value: overview?.total_dry_runs ?? 0, tone: "text-amber-300" },
    { label: "Live PRs Opened", value: overview?.total_prs_created ?? 0, tone: "text-emerald-300" },
  ];

  return (
    <div className="flex min-h-screen flex-col">
      <StatusBar health={health} loading={syncing} onRefresh={syncAll} />

      <main className="mx-auto flex w-full max-w-7xl flex-1 flex-col gap-5 px-4 py-5 sm:px-6">
        {bannerError ? (
          <div className="flex items-start gap-2.5 rounded-xl border border-rose-500/40 bg-rose-950/40 px-4 py-3 text-xs text-rose-200">
            <AlertTriangle className="mt-0.5 h-4 w-4 shrink-0 text-rose-400" />
            <span>{bannerError}</span>
          </div>
        ) : null}

        {/* KPI Strip */}
        <section className="grid grid-cols-2 gap-3 sm:grid-cols-3 lg:grid-cols-5">
          {kpis.map((item) => (
            <div
              key={item.label}
              className="rounded-xl border border-slate-800/90 bg-[#0b1120] px-4 py-3"
            >
              <div className={`font-mono text-2xl font-bold ${item.tone}`}>{item.value}</div>
              <div className="mt-0.5 text-[11px] text-slate-400">{item.label}</div>
            </div>
          ))}
        </section>

        {/* Main Split Workspace */}
        <div className="grid gap-5 xl:grid-cols-[1.05fr_1fr]">
          <AuditPanel
            report={report}
            auditing={auditing}
            proposingPkg={proposingPkg}
            onRunAudit={handleRunAudit}
            onGeneratePatch={handleGeneratePatch}
          />
          <PatchWorkbench
            proposals={proposals}
            activeProposal={activeProposal}
            onSelectProposal={handleSelectProposal}
            token={token}
            prResult={prResult}
            gateError={gateError}
            githubConfigured={Boolean(health?.github_configured)}
            approving={approving}
            submittingPr={submittingPr}
            onApprove={handleApprove}
            onSubmitPr={handleSubmitPr}
          />
        </div>

        {/* Bottom Log & MCP Tools */}
        <AuditLogAndMcp events={events} mcp={mcp} />
      </main>
    </div>
  );
}