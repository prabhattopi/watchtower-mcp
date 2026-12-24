"use client";

import { Activity, RefreshCw, Server, ShieldCheck } from "lucide-react";
import type { HealthResponse } from "@/lib/types";

interface StatusBarProps {
  health: HealthResponse | null;
  loading: boolean;
  onRefresh: () => void;
}

function Pill({
  label,
  active,
  detail,
}: {
  label: string;
  active: boolean;
  detail?: string;
}) {
  return (
    <span
      className={`inline-flex items-center gap-1.5 rounded-full border px-2.5 py-1 text-xs font-medium ${
        active
          ? "border-emerald-500/30 bg-emerald-500/10 text-emerald-300"
          : "border-slate-700/80 bg-slate-900/70 text-slate-400"
      }`}
    >
      <span
        className={`h-1.5 w-1.5 rounded-full ${active ? "bg-emerald-400" : "bg-slate-500"}`}
      />
      {label}
      {detail ? <span className="font-mono text-[11px] opacity-80">{detail}</span> : null}
    </span>
  );
}

export function StatusBar({ health, loading, onRefresh }: StatusBarProps) {
  const online = health?.status === "ok";

  return (
    <header className="sticky top-0 z-30 border-b border-slate-800/80 bg-[#070b14]/90 backdrop-blur-md">
      <div className="mx-auto flex max-w-7xl flex-wrap items-center justify-between gap-3 px-4 py-3 sm:px-6">
        <div className="flex items-center gap-3">
          <div className="flex h-9 w-9 items-center justify-center rounded-xl border border-cyan-500/30 bg-cyan-500/10 text-cyan-300">
            <ShieldCheck className="h-5 w-5" />
          </div>
          <div>
            <div className="flex items-center gap-2">
              <h1 className="text-base font-semibold tracking-tight text-white">
                Watchtower MCP
              </h1>
              <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-slate-300">
                v{health?.version ?? "0.1.0"}
              </span>
            </div>
            <p className="text-xs text-slate-400">
              Self-Healing Dependency Drift Agent &bull; HMAC-SHA256 Approval Gate
            </p>
          </div>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <Pill
            label={online ? "API Online" : "API Offline"}
            active={online}
            detail={health?.store_backend ? `(${health.store_backend})` : undefined}
          />
          <Pill
            label="MCP"
            active={Boolean(health?.mcp_mounted)}
            detail={health?.mcp_endpoint ?? undefined}
          />
          <Pill label="Gemini" active={Boolean(health?.gemini_configured)} />
          <Pill label="GitHub PR" active={Boolean(health?.github_configured)} />

          <button
            type="button"
            onClick={onRefresh}
            disabled={loading}
            className="inline-flex cursor-pointer items-center gap-1.5 rounded-lg border border-slate-700 bg-slate-900 px-2.5 py-1 text-xs font-medium text-slate-200 transition hover:border-cyan-500/50 hover:text-white disabled:cursor-not-allowed disabled:opacity-50"
            title="Refresh backend status and audit data"
          >
            {loading ? (
              <Activity className="h-3.5 w-3.5 animate-pulse text-cyan-400" />
            ) : (
              <RefreshCw className="h-3.5 w-3.5" />
            )}
            <Server className="hidden h-3 w-3 text-slate-500 sm:inline" />
            Sync
          </button>
        </div>
      </div>
    </header>
  );
}