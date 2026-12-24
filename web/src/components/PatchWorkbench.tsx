"use client";

import { useState } from "react";
import {
  AlertTriangle,
  Ban,
  Check,
  Copy,
  ExternalLink,
  GitPullRequest,
  KeyRound,
  Loader2,
  ShieldAlert,
  ShieldCheck,
} from "lucide-react";
import type {
  ApprovalToken,
  PatchProposal,
  PullRequestResult,
} from "@/lib/types";
import { DiffViewer } from "./DiffViewer";

interface PatchWorkbenchProps {
  proposals: PatchProposal[];
  activeProposal: PatchProposal | null;
  onSelectProposal: (proposal: PatchProposal) => void;
  token: ApprovalToken | null;
  prResult: PullRequestResult | null;
  gateError: string | null;
  githubConfigured: boolean;
  approving: boolean;
  submittingPr: boolean;
  onApprove: (proposalId: string) => void;
  onSubmitPr: (proposalId: string, approvalToken: string, dryRun: boolean) => void;
}

const RISK_STYLE: Record<PatchProposal["risk_level"], string> = {
  low: "border-emerald-500/40 bg-emerald-500/15 text-emerald-300",
  medium: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  high: "border-rose-500/40 bg-rose-500/15 text-rose-300",
};

export function PatchWorkbench({
  proposals,
  activeProposal,
  onSelectProposal,
  token,
  prResult,
  gateError,
  githubConfigured,
  approving,
  submittingPr,
  onApprove,
  onSubmitPr,
}: PatchWorkbenchProps) {
  const [dryRun, setDryRun] = useState(true);
  const [copiedSha, setCopiedSha] = useState(false);

  const tokenMatchesActive =
    token !== null &&
    activeProposal !== null &&
    token.proposal_id === activeProposal.proposal_id;

  async function copySha(sha: string) {
    try {
      await navigator.clipboard.writeText(sha);
      setCopiedSha(true);
      setTimeout(() => setCopiedSha(false), 1800);
    } catch {
      // Ignore clipboard restrictions
    }
  }

  return (
   <section className="flex min-w-0 flex-col gap-4 rounded-2xl border border-slate-800 bg-[#0b1120] p-4 sm:p-5">
      <div>
        <h2 className="text-sm font-semibold text-white">
          2. Patch Workbench &amp; HMAC-SHA256 Approval Gate
        </h2>
        <p className="text-xs text-slate-400">
          Inspect unified diff, security flags, and cryptographically sign before any PR.
        </p>
      </div>

      {/* Saved proposal chips */}
      {proposals.length > 0 ? (
        <div className="flex flex-wrap gap-1.5">
          {proposals.slice(0, 6).map((prop) => {
            const selected = activeProposal?.proposal_id === prop.proposal_id;
            return (
              <button
                key={prop.proposal_id}
                type="button"
                onClick={() => onSelectProposal(prop)}
                className={`inline-flex cursor-pointer items-center gap-1.5 rounded-lg border px-2.5 py-1 font-mono text-[11px] transition ${
                  selected
                    ? "border-cyan-500/60 bg-cyan-500/20 text-cyan-200"
                    : "border-slate-800 bg-slate-950/70 text-slate-400 hover:border-slate-700 hover:text-slate-200"
                }`}
              >
                {prop.prompt_injection_flags.length > 0 ? (
                  <AlertTriangle className="h-3 w-3 text-rose-400" />
                ) : null}
                <span>{prop.package}</span>
                <span className="text-[10px] opacity-60">{prop.proposal_id.slice(3, 8)}</span>
              </button>
            );
          })}
        </div>
      ) : null}

      {!activeProposal ? (
        <div className="rounded-xl border border-dashed border-slate-700/80 bg-slate-950/40 p-8 text-center">
          <KeyRound className="mx-auto mb-2 h-7 w-7 text-emerald-400/70" />
          <p className="text-sm font-medium text-slate-200">No patch proposal selected</p>
          <p className="mt-1 text-xs text-slate-400">
            Click <strong className="text-emerald-300">Generate Patch</strong> on any traced
            drift finding on the left to inspect its diff and HMAC approval flow.
          </p>
        </div>
      ) : (
        <div className="flex flex-col gap-3.5">
          {/* Header card */}
          <div className="rounded-xl border border-slate-800 bg-slate-950/80 p-3.5">
            <div className="flex flex-wrap items-center gap-1.5">
              <span
                className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${RISK_STYLE[activeProposal.risk_level]}`}
              >
                risk: {activeProposal.risk_level}
              </span>
              <span className="rounded border border-cyan-500/30 bg-cyan-500/10 px-1.5 py-0.5 font-mono text-[10px] text-cyan-200">
                {activeProposal.generator_source}
                {activeProposal.model_used ? ` · ${activeProposal.model_used}` : ""}
              </span>
              <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                {activeProposal.edits.length} file(s)
              </span>
            </div>

            <h3 className="mt-2 text-sm font-semibold text-white">{activeProposal.title}</h3>
            <p className="mt-1 text-xs leading-relaxed text-slate-300">
              {activeProposal.summary}
            </p>

            <div className="mt-2.5 flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-900/70 px-2.5 py-1.5">
              <span className="shrink-0 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
                SHA-256
              </span>
              <span className="min-w-0 flex-1 truncate font-mono text-[11px] text-emerald-300">
                {activeProposal.patch_sha256}
              </span>
              <button
                type="button"
                onClick={() => copySha(activeProposal.patch_sha256)}
                className="inline-flex cursor-pointer items-center gap-1 text-[10px] text-slate-400 hover:text-white"
              >
                {copiedSha ? (
                  <Check className="h-3 w-3 text-emerald-400" />
                ) : (
                  <Copy className="h-3 w-3" />
                )}
              </button>
            </div>
          </div>

          {/* Prompt-injection security banner */}
          {activeProposal.prompt_injection_flags.length > 0 ? (
            <div className="rounded-xl border border-rose-500/40 bg-rose-500/10 p-3">
              <div className="flex items-center gap-2 text-xs font-semibold text-rose-200">
                <ShieldAlert className="h-4 w-4 text-rose-400" />
                Indirect Prompt-Injection Guard Triggered (
                {activeProposal.prompt_injection_flags.length})
              </div>
              <ul className="mt-1.5 list-disc space-y-0.5 pl-5 font-mono text-[11px] text-rose-200/90">
                {activeProposal.prompt_injection_flags.map((flag) => (
                  <li key={flag}>{flag}</li>
                ))}
              </ul>
              <p className="mt-1.5 text-[11px] text-rose-300/80">
                Untrusted repo code was isolated inside data-only XML tags. Review the diff
                below carefully before signing.
              </p>
            </div>
          ) : null}

          {/* Diff Viewer */}
          <DiffViewer
            diff={activeProposal.combined_diff}
            title={`Diff · ${activeProposal.repo}@${activeProposal.branch}`}
          />

          {/* Verification Checklist */}
          {activeProposal.verification_steps.length > 0 ? (
            <div className="rounded-xl border border-slate-800/80 bg-slate-950/60 p-3">
              <div className="mb-1.5 text-[11px] font-semibold uppercase tracking-wider text-slate-400">
                Verification Checklist
              </div>
              <ul className="space-y-1 text-xs text-slate-300">
                {activeProposal.verification_steps.map((step, i) => (
                  <li key={`${i}-${step.slice(0, 18)}`} className="flex items-start gap-2">
                    <span className="mt-1 h-1.5 w-1.5 shrink-0 rounded-full bg-cyan-400" />
                    <span>{step}</span>
                  </li>
                ))}
              </ul>
            </div>
          ) : null}

          {/* HMAC-SHA256 Approval Gate Controls */}
          <div className="rounded-xl border border-emerald-500/25 bg-emerald-950/15 p-3.5">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-xs font-semibold text-emerald-200">
                <KeyRound className="h-4 w-4 text-emerald-400" />
                Cryptographic Human Approval Gate
              </div>

              <label className="inline-flex cursor-pointer items-center gap-2 text-[11px] text-slate-300">
                <input
                  type="checkbox"
                  checked={dryRun || !githubConfigured}
                  disabled={!githubConfigured}
                  onChange={(e) => setDryRun(e.target.checked)}
                  className="accent-cyan-400"
                />
                <span>
                  Dry-run preview{" "}
                  {!githubConfigured ? (
                    <span className="text-slate-500">(set GITHUB_TOKEN for live PR)</span>
                  ) : null}
                </span>
              </label>
            </div>

            {tokenMatchesActive && token ? (
              <div className="mt-2.5 rounded-lg border border-emerald-500/30 bg-slate-950/80 px-2.5 py-2 font-mono text-[11px] text-emerald-300">
                <div className="flex items-center gap-1.5 text-[10px] uppercase text-emerald-400">
                  <ShieldCheck className="h-3.5 w-3.5" />
                  Signed token issued (bound to SHA-256 digest)
                </div>
                <div className="mt-1 truncate opacity-90">{token.token}</div>
              </div>
            ) : null}

            <div className="mt-3 flex flex-wrap gap-2">
              <button
                type="button"
                onClick={() => onApprove(activeProposal.proposal_id)}
                disabled={approving}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-emerald-500 px-3 py-2 text-xs font-semibold text-slate-950 transition hover:bg-emerald-400 disabled:cursor-not-allowed disabled:opacity-50"
              >
                {approving ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <KeyRound className="h-3.5 w-3.5" />
                )}
                1. Sign &amp; Issue HMAC Token
              </button>

              <button
                type="button"
                onClick={() =>
                  onSubmitPr(
                    activeProposal.proposal_id,
                    tokenMatchesActive && token ? token.token : "",
                    dryRun || !githubConfigured
                  )
                }
                disabled={!tokenMatchesActive || submittingPr}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg bg-cyan-500 px-3 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-40"
              >
                {submittingPr ? (
                  <Loader2 className="h-3.5 w-3.5 animate-spin" />
                ) : (
                  <GitPullRequest className="h-3.5 w-3.5" />
                )}
                2. {dryRun || !githubConfigured ? "Preview Approved PR" : "Open Live GitHub PR"}
              </button>

              <button
                type="button"
                onClick={() =>
                  onSubmitPr(
                    activeProposal.proposal_id,
                    "tampered.invalid-signature-demo",
                    true
                  )
                }
                disabled={submittingPr}
                className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-rose-500/40 bg-rose-500/10 px-3 py-2 text-xs font-medium text-rose-200 transition hover:bg-rose-500/20 disabled:opacity-50"
                title="Prove the server blocks invalid or tampered approval tokens with HTTP 403"
              >
                <Ban className="h-3.5 w-3.5" />
                Test Tampered Token (403)
              </button>
            </div>

            {gateError ? (
              <div className="mt-2.5 rounded-lg border border-rose-500/40 bg-rose-950/50 px-3 py-2 text-xs text-rose-200">
                <strong className="font-mono">BLOCKED:</strong> {gateError}
              </div>
            ) : null}

            {prResult ? (
              <div className="mt-3 rounded-lg border border-cyan-500/35 bg-slate-950/90 p-3 text-xs">
                <div className="flex flex-wrap items-center justify-between gap-2">
                  <span className="inline-flex items-center gap-1.5 font-semibold text-cyan-300">
                    <GitPullRequest className="h-4 w-4" />
                    PR {prResult.status === "created" ? "Created Live" : "Dry-Run Verified"}
                  </span>
                  {prResult.pr_url ? (
                    <a
                      href={prResult.pr_url}
                      target="_blank"
                      rel="noreferrer"
                      className="inline-flex items-center gap-1 rounded bg-cyan-500/20 px-2 py-0.5 font-mono text-[11px] text-cyan-200 hover:bg-cyan-500/30"
                    >
                      PR #{prResult.pr_number}
                      <ExternalLink className="h-3 w-3" />
                    </a>
                  ) : null}
                </div>
                <div className="mt-2 space-y-1 font-mono text-[11px] text-slate-300">
                  <div>
                    branch: <span className="text-emerald-300">{prResult.head_branch}</span> →{" "}
                    {prResult.base_branch}
                  </div>
                  <div>files: {prResult.files_changed.join(", ")}</div>
                  {prResult.commit_sha ? (
                    <div>commit: {prResult.commit_sha.slice(0, 12)}</div>
                  ) : null}
                </div>
              </div>
            ) : null}
          </div>
        </div>
      )}
    </section>
  );
}