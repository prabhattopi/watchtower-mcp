"use client";

import { useState } from "react";
import {
  AlertTriangle,
  ExternalLink,
  FileCode2,
  FlaskConical,
  FolderGit2,
  Laptop,
  Loader2,
  Search,
  Sparkles,
} from "lucide-react";
import type { AuditMode, RepoAuditReport, Severity } from "@/lib/types";

interface AuditPanelProps {
  report: RepoAuditReport | null;
  auditing: boolean;
  proposingPkg: string | null;
  onRunAudit: (params: { mode: AuditMode; repo?: string; ref?: string }) => void;
  onGeneratePatch: (repo: string, branch: string, pkg: string) => void;
}

const SEVERITY_BADGE: Record<Severity, string> = {
  critical: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  warning: "border-amber-500/40 bg-amber-500/15 text-amber-300",
  info: "border-sky-500/40 bg-sky-500/15 text-sky-300",
};

const MODE_OPTIONS: { id: AuditMode; label: string; icon: typeof FlaskConical }[] = [
  { id: "sandbox", label: "Sandbox Demo", icon: FlaskConical },
  { id: "local", label: "Local Repo", icon: Laptop },
  { id: "github", label: "GitHub Repo", icon: FolderGit2 },
];

export function AuditPanel({
  report,
  auditing,
  proposingPkg,
  onRunAudit,
  onGeneratePatch,
}: AuditPanelProps) {
  const [mode, setMode] = useState<AuditMode>("sandbox");
  const [githubRepo, setGithubRepo] = useState("prabhattopi/watchtower-mcp");
  const [gitRef, setGitRef] = useState("");
  const [filterSeverity, setFilterSeverity] = useState<Severity | "all">("all");

  const filteredImpacts = (report?.impacts ?? []).filter((item) =>
    filterSeverity === "all" ? true : item.finding.severity === filterSeverity
  );

  // Track first occurrence per package so duplicate secondary findings stay visually clear
  const seenPackages = new Set<string>();

  function handleSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (mode === "github") {
      onRunAudit({
        mode,
        repo: githubRepo.trim(),
        ref: gitRef.trim() || undefined,
      });
    } else {
      onRunAudit({ mode });
    }
  }

  return (
   <section className="flex min-w-0 flex-col gap-4 rounded-2xl border border-slate-800 bg-[#0b1120] p-4 sm:p-5">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div>
          <h2 className="text-sm font-semibold text-white">
            1. Dependency Drift &amp; Impact Tracer
          </h2>
          <p className="text-xs text-slate-400">
            Parses manifests, queries live PyPI/npm registries, and maps exact import lines.
          </p>
        </div>
        {report ? (
          <span className="rounded-md border border-slate-700 bg-slate-900 px-2 py-1 font-mono text-[11px] text-cyan-300">
            {report.repo}@{report.branch}
          </span>
        ) : null}
      </div>

      {/* Mode selector & target input */}
      <form onSubmit={handleSubmit} className="flex flex-col gap-3">
        <div className="grid grid-cols-3 gap-1.5 rounded-xl border border-slate-800 bg-slate-950/70 p-1">
          {MODE_OPTIONS.map((opt) => {
            const Icon = opt.icon;
            const active = mode === opt.id;
            return (
              <button
                key={opt.id}
                type="button"
                onClick={() => setMode(opt.id)}
                className={`inline-flex cursor-pointer items-center justify-center gap-1.5 rounded-lg px-2 py-1.5 text-xs font-medium transition ${
                  active
                    ? "bg-cyan-500/20 text-cyan-200 ring-1 ring-cyan-500/40"
                    : "text-slate-400 hover:bg-slate-900 hover:text-slate-200"
                }`}
              >
                <Icon className="h-3.5 w-3.5" />
                <span className="truncate">{opt.label}</span>
              </button>
            );
          })}
        </div>

        {mode === "github" ? (
          <div className="grid gap-2 sm:grid-cols-[1fr_140px]">
            <input
              type="text"
              value={githubRepo}
              onChange={(e) => setGithubRepo(e.target.value)}
              placeholder="owner/repo"
              required
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
            />
            <input
              type="text"
              value={gitRef}
              onChange={(e) => setGitRef(e.target.value)}
              placeholder="branch (opt)"
              className="rounded-lg border border-slate-700 bg-slate-950 px-3 py-2 font-mono text-xs text-slate-100 placeholder:text-slate-500 focus:border-cyan-500 focus:outline-none"
            />
          </div>
        ) : null}

        <button
          type="submit"
          disabled={auditing || (mode === "github" && !githubRepo.trim())}
          className="inline-flex cursor-pointer items-center justify-center gap-2 rounded-lg bg-cyan-500 px-4 py-2 text-xs font-semibold text-slate-950 transition hover:bg-cyan-400 disabled:cursor-not-allowed disabled:opacity-50"
        >
          {auditing ? (
            <>
              <Loader2 className="h-3.5 w-3.5 animate-spin" />
              Scanning Live Registries &amp; Tracing Imports...
            </>
          ) : (
            <>
              <Search className="h-3.5 w-3.5" />
              Run Repo Audit ({MODE_OPTIONS.find((o) => o.id === mode)?.label})
            </>
          )}
        </button>
      </form>

      {/* Audit summary metrics */}
      {report ? (
        <>
          <div className="grid grid-cols-4 gap-2">
            {[
              { label: "Files", value: report.files_scanned, accent: "text-slate-100" },
              { label: "Deps", value: report.dependencies_extracted, accent: "text-cyan-300" },
              { label: "Drifts", value: report.drift_report.drifts_found, accent: "text-amber-300" },
              { label: "Critical", value: report.drift_report.critical_count, accent: "text-rose-300" },
            ].map((stat) => (
              <div
                key={stat.label}
                className="rounded-xl border border-slate-800/90 bg-slate-950/60 px-3 py-2 text-center"
              >
                <div className={`font-mono text-lg font-bold ${stat.accent}`}>
                  {stat.value}
                </div>
                <div className="text-[10px] uppercase tracking-wider text-slate-500">
                  {stat.label}
                </div>
              </div>
            ))}
          </div>

          {report.errors.length > 0 ? (
            <div className="rounded-lg border border-amber-500/30 bg-amber-500/10 p-2.5 text-xs text-amber-200">
              <div className="mb-1 flex items-center gap-1.5 font-medium">
                <AlertTriangle className="h-3.5 w-3.5" />
                Partial scan warnings ({report.errors.length})
              </div>
              <ul className="list-disc space-y-0.5 pl-4 font-mono text-[11px] opacity-90">
                {report.errors.slice(0, 3).map((err, i) => (
                  <li key={`${i}-${err.slice(0, 20)}`}>{err}</li>
                ))}
              </ul>
            </div>
          ) : null}

          {/* Severity filter */}
          <div className="flex flex-wrap items-center gap-1.5">
            {(["all", "critical", "warning", "info"] as const).map((lvl) => (
              <button
                key={lvl}
                type="button"
                onClick={() => setFilterSeverity(lvl)}
                className={`cursor-pointer rounded-md border px-2 py-0.5 text-[11px] font-medium capitalize transition ${
                  filterSeverity === lvl
                    ? "border-cyan-500/50 bg-cyan-500/15 text-cyan-200"
                    : "border-slate-800 bg-slate-950/50 text-slate-400 hover:text-slate-200"
                }`}
              >
                {lvl}
              </button>
            ))}
          </div>

          {/* Traced Impact cards */}
          <div className="flex max-h-[540px] flex-col gap-2.5 overflow-y-auto pr-1">
            {filteredImpacts.length === 0 ? (
              <div className="rounded-xl border border-dashed border-slate-700 p-6 text-center text-xs text-slate-400">
                No findings match the current filter.
              </div>
            ) : (
              filteredImpacts.map((impact, idx) => {
                const { finding } = impact;
                const pkgKey = `${finding.ecosystem}:${finding.package.toLowerCase()}`;
                const isPrimary = !seenPackages.has(pkgKey);
                seenPackages.add(pkgKey);
                const busy = proposingPkg === finding.package;

                return (
                  <article
                    key={`${finding.ecosystem}-${finding.package}-${finding.drift_kind}-${idx}`}
                    className="rounded-xl border border-slate-800 bg-slate-950/75 p-3.5 transition hover:border-slate-700"
                  >
                    <div className="flex flex-wrap items-start justify-between gap-2">
                      <div className="min-w-0 flex-1">
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span className="font-mono text-sm font-semibold text-white">
                            {finding.package}
                          </span>
                          <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] uppercase text-slate-300">
                            {finding.ecosystem}
                          </span>
                          <span
                            className={`rounded border px-1.5 py-0.5 text-[10px] font-semibold uppercase ${SEVERITY_BADGE[finding.severity]}`}
                          >
                            {finding.severity}
                          </span>
                          <span className="rounded border border-slate-700/80 px-1.5 py-0.5 font-mono text-[10px] text-slate-400">
                            {finding.drift_kind}
                          </span>
                        </div>

                        <p className="mt-1 text-xs leading-relaxed text-slate-300">
                          {finding.summary}
                        </p>

                        <div className="mt-1.5 flex flex-wrap items-center gap-2 font-mono text-[11px] text-slate-400">
                          <span>
                            {finding.current_version}
                            {finding.latest_version ? ` → ${finding.latest_version}` : ""}
                          </span>
                          {finding.replacement ? (
                            <span className="text-emerald-300">
                              replace → {finding.replacement}
                            </span>
                          ) : null}
                          {finding.release_url ? (
                            <a
                              href={finding.release_url}
                              target="_blank"
                              rel="noreferrer"
                              className="inline-flex items-center gap-0.5 text-cyan-400 hover:underline"
                            >
                              Registry
                              <ExternalLink className="h-3 w-3" />
                            </a>
                          ) : null}
                        </div>
                      </div>

                      {isPrimary ? (
                        <button
                          type="button"
                          onClick={() =>
                            onGeneratePatch(report.repo, report.branch, finding.package)
                          }
                          disabled={busy}
                          className="inline-flex shrink-0 cursor-pointer items-center gap-1.5 rounded-lg border border-emerald-500/40 bg-emerald-500/15 px-2.5 py-1.5 text-xs font-medium text-emerald-200 transition hover:bg-emerald-500/25 disabled:cursor-not-allowed disabled:opacity-50"
                        >
                          {busy ? (
                            <Loader2 className="h-3.5 w-3.5 animate-spin" />
                          ) : (
                            <Sparkles className="h-3.5 w-3.5" />
                          )}
                          Generate Patch
                        </button>
                      ) : (
                        <span className="rounded border border-slate-700/70 bg-slate-900 px-2 py-1 text-[10px] text-slate-400">
                          Secondary signal
                        </span>
                      )}
                    </div>

                    {/* Exact line hits */}
                    {impact.total_hits > 0 ? (
                      <div className="mt-2.5 space-y-1 border-t border-slate-800/80 pt-2">
                        {[...impact.manifest_locations, ...impact.import_locations].map(
                          (loc) => (
                            <div
                              key={`${loc.path}:${loc.line_number}:${loc.match_kind}`}
                              className="flex items-start gap-2 rounded-md bg-slate-900/70 px-2 py-1 font-mono text-[11px]"
                            >
                              <FileCode2 className="mt-0.5 h-3 w-3 shrink-0 text-cyan-400" />
                              <span
                                className={`shrink-0 rounded px-1 text-[9px] uppercase ${
                                  loc.match_kind === "manifest"
                                    ? "bg-violet-500/20 text-violet-300"
                                    : "bg-cyan-500/20 text-cyan-300"
                                }`}
                              >
                                {loc.match_kind}
                              </span>
                              <span className="shrink-0 text-slate-400">
                                {loc.path}:{loc.line_number}
                              </span>
                              <span className="truncate text-slate-200">
                                {loc.line_content}
                              </span>
                            </div>
                          )
                        )}
                      </div>
                    ) : (
                      <div className="mt-2 text-[11px] text-slate-500">
                        No direct import hits detected in scanned source files.
                      </div>
                    )}
                  </article>
                );
              })
            )}
          </div>
        </>
      ) : (
        <div className="rounded-xl border border-dashed border-slate-700/80 bg-slate-950/40 p-8 text-center">
          <FlaskConical className="mx-auto mb-2 h-7 w-7 text-cyan-400/80" />
          <p className="text-sm font-medium text-slate-200">
            Ready to audit your first repository
          </p>
          <p className="mt-1 text-xs text-slate-400">
            Click <strong className="text-cyan-300">Run Repo Audit (Sandbox Demo)</strong>{" "}
            for a live PyPI/npm scan with a built-in prompt-injection test comment.
          </p>
        </div>
      )}
    </section>
  );
}