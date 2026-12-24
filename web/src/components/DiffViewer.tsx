"use client";

import { useState } from "react";
import { Check, Copy } from "lucide-react";

interface DiffViewerProps {
  diff: string;
  title?: string;
}

export function DiffViewer({ diff, title = "Unified Diff" }: DiffViewerProps) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(diff);
      setCopied(true);
      setTimeout(() => setCopied(false), 1800);
    } catch {
      // Clipboard API may be blocked in non-HTTPS contexts
    }
  }

  const lines = diff ? diff.split("\n") : [];

  return (
    <div className="overflow-hidden rounded-xl border border-slate-800 bg-[#05080f]">
      <div className="flex items-center justify-between border-b border-slate-800/80 bg-slate-900/70 px-3 py-2">
        <span className="font-mono text-xs font-medium text-slate-300">{title}</span>
        <button
          type="button"
          onClick={handleCopy}
          disabled={!diff}
          className="inline-flex cursor-pointer items-center gap-1 rounded-md border border-slate-700/80 bg-slate-800/80 px-2 py-0.5 text-[11px] text-slate-300 transition hover:border-slate-500 hover:text-white disabled:opacity-40"
        >
          {copied ? (
            <>
              <Check className="h-3 w-3 text-emerald-400" />
              Copied
            </>
          ) : (
            <>
              <Copy className="h-3 w-3" />
              Copy diff
            </>
          )}
        </button>
      </div>

      {lines.length === 0 ? (
        <div className="p-4 text-xs text-slate-500">No textual diff generated.</div>
      ) : (
        <div className="max-h-72 overflow-auto py-2 font-mono text-[12px] leading-5">
          {lines.map((line, index) => {
            let rowClass = "text-slate-300";
            if (line.startsWith("+++") || line.startsWith("---")) {
              rowClass = "bg-slate-900/60 font-semibold text-slate-400";
            } else if (line.startsWith("@@")) {
              rowClass = "bg-cyan-950/35 text-cyan-300";
            } else if (line.startsWith("+")) {
              rowClass = "bg-emerald-950/45 text-emerald-300";
            } else if (line.startsWith("-")) {
              rowClass = "bg-rose-950/45 text-rose-300";
            }
            return (
              <div
                key={`${index}-${line.slice(0, 20)}`}
                className={`flex min-w-max gap-3 px-3 ${rowClass}`}
              >
                <span className="w-6 shrink-0 select-none text-right text-slate-600">
                  {index + 1}
                </span>
                <span className="whitespace-pre">{line || " "}</span>
              </div>
            );
          })}
        </div>
      )}
    </div>
  );
}