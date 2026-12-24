"use client";

import { useState } from "react";
import { Check, Clock, Copy, Lock, Terminal, Wrench } from "lucide-react";
import { API_BASE_URL, formatTime } from "@/lib/api";
import type { AuditEvent, McpToolsResponse } from "@/lib/types";

interface AuditLogAndMcpProps {
  events: AuditEvent[];
  mcp: McpToolsResponse | null;
}

const STATUS_STYLE: Record<AuditEvent["status"], string> = {
  ok: "border-emerald-500/30 bg-emerald-500/10 text-emerald-300",
  warning: "border-amber-500/30 bg-amber-500/10 text-amber-300",
  blocked: "border-rose-500/40 bg-rose-500/15 text-rose-300",
  error: "border-rose-500/40 bg-rose-500/15 text-rose-300",
};

export function AuditLogAndMcp({ events, mcp }: AuditLogAndMcpProps) {
  const [copiedEndpoint, setCopiedEndpoint] = useState(false);
  const fullMcpUrl = mcp?.endpoint ? `${API_BASE_URL}${mcp.endpoint}` : `${API_BASE_URL}/mcp`;

  async function copyEndpoint() {
    try {
      await navigator.clipboard.writeText(fullMcpUrl);
      setCopiedEndpoint(true);
      setTimeout(() => setCopiedEndpoint(false), 1800);
    } catch {
      // Ignore clipboard restrictions
    }
  }

  return (
    <div className="grid gap-4 lg:grid-cols-2">
      {/* Audit Log */}
    <section className="min-w-0 rounded-2xl border border-slate-800 bg-[#0b1120] p-4 sm:p-5">
        <div className="mb-3 flex items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Clock className="h-4 w-4 text-cyan-400" />
            <h2 className="text-sm font-semibold text-white">Immutable Audit Log</h2>
          </div>
          <span className="font-mono text-[11px] text-slate-500">
            {events.length} event(s)
          </span>
        </div>

        <div className="flex max-h-80 flex-col gap-2 overflow-y-auto pr-1">
          {events.length === 0 ? (
            <div className="rounded-xl border border-dashed border-slate-700 p-6 text-center text-xs text-slate-500">
              No audit events recorded yet. Run an audit or test the HMAC gate above.
            </div>
          ) : (
            events.map((ev) => (
              <div
                key={ev.event_id}
                className="flex items-start justify-between gap-3 rounded-lg border border-slate-800/80 bg-slate-950/70 px-3 py-2"
              >
                <div className="min-w-0 flex-1">
                  <div className="flex flex-wrap items-center gap-1.5">
                    <span
                      className={`rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold uppercase ${STATUS_STYLE[ev.status]}`}
                    >
                      {ev.action}
                    </span>
                    <span className="truncate font-mono text-[11px] text-slate-400">
                      {ev.repo}
                    </span>
                    {ev.package ? (
                      <span className="rounded bg-slate-800 px-1.5 py-0.5 font-mono text-[10px] text-cyan-300">
                        {ev.package}
                      </span>
                    ) : null}
                  </div>
                  <p className="mt-1 text-xs text-slate-300">{ev.summary}</p>
                </div>
                <span className="shrink-0 font-mono text-[10px] text-slate-500">
                  {formatTime(ev.created_at)}
                </span>
              </div>
            ))
          )}
        </div>
      </section>

      {/* MCP Tool Catalog */}
      <section className="min-w-0 rounded-2xl border border-slate-800 bg-[#0b1120] p-4 sm:p-5">
        <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
          <div className="flex items-center gap-2">
            <Terminal className="h-4 w-4 text-emerald-400" />
            <h2 className="text-sm font-semibold text-white">MCP Server Tool Catalog</h2>
          </div>
          <span className="rounded bg-slate-800 px-2 py-0.5 font-mono text-[10px] text-emerald-300">
            {mcp?.server ?? "watchtower-mcp"}
          </span>
        </div>

        <div className="mb-3 flex items-center gap-2 rounded-lg border border-slate-800 bg-slate-950/90 px-3 py-2">
          <span className="shrink-0 text-[10px] font-semibold uppercase tracking-wider text-slate-500">
            Endpoint
          </span>
          <span className="min-w-0 flex-1 truncate font-mono text-xs text-cyan-300">
            {fullMcpUrl}
          </span>
          <button
            type="button"
            onClick={copyEndpoint}
            className="inline-flex cursor-pointer items-center gap-1 rounded border border-slate-700 px-2 py-0.5 text-[10px] text-slate-300 hover:border-cyan-500/50 hover:text-white"
          >
            {copiedEndpoint ? (
              <>
                <Check className="h-3 w-3 text-emerald-400" />
                Copied
              </>
            ) : (
              <>
                <Copy className="h-3 w-3" />
                Copy
              </>
            )}
          </button>
        </div>

        <div className="flex max-h-64 flex-col gap-2 overflow-y-auto pr-1">
          {(mcp?.tools ?? []).map((tool) => (
            <div
              key={tool.name}
              className="rounded-lg border border-slate-800/80 bg-slate-950/70 p-2.5"
            >
              <div className="flex flex-wrap items-center justify-between gap-2">
                <div className="flex items-center gap-1.5 font-mono text-xs font-semibold text-white">
                  <Wrench className="h-3 w-3 text-cyan-400" />
                  {tool.name}
                </div>
                {tool.requires_hmac ? (
                  <span className="inline-flex items-center gap-1 rounded border border-emerald-500/40 bg-emerald-500/15 px-1.5 py-0.5 text-[10px] font-semibold uppercase text-emerald-300">
                    <Lock className="h-2.5 w-2.5" />
                    HMAC Gated
                  </span>
                ) : null}
              </div>
              <p className="mt-1 text-xs text-slate-400">{tool.description}</p>
              <div className="mt-1.5 flex flex-wrap gap-1">
                {tool.args.map((arg) => (
                  <span
                    key={arg}
                    className="rounded bg-slate-900 px-1.5 py-0.5 font-mono text-[10px] text-slate-300 ring-1 ring-slate-800"
                  >
                    {arg}
                  </span>
                ))}
              </div>
            </div>
          ))}
        </div>
      </section>
    </div>
  );
}