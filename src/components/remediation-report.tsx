"use client";

import { useState } from "react";
import {
  assess, confidenceLevels, dispositions, noteFields, priorityFactors, priorityLabel, remediationMarkdown,
  type Assessment, type ReportScope,
} from "@/lib/remediation";
import { severityBreakdown } from "@/lib/security-report";
import { IconShield, SeverityBadge } from "@/components/ui";

const field = "mt-1.5 block w-full min-w-0 rounded-md border border-line bg-canvas px-3 py-2 text-sm text-fg";

export function RemediationReport({ report, commentKeys }: { report: ReportScope; commentKeys: Record<string, string> }) {
  const [drafts, setDrafts] = useState<Record<string, Assessment>>({});
  const items = report.security.map((row) => {
    const draft = drafts[row.id] ?? {};
    return { row, draft, result: assess(draft) };
  });
  const invalid = items.some(({ result }) => result.error);

  function update(id: string, change: Assessment) {
    setDrafts((current) => ({ ...current, [id]: { ...current[id], ...change } }));
  }

  function download() {
    const blob = new Blob([remediationMarkdown(report, drafts)], { type: "text/markdown;charset=utf-8" });
    const link = document.createElement("a");
    link.download = `codrevia-pr-${report.prNumber}-security.md`;
    link.href = URL.createObjectURL(blob);
    link.click();
    setTimeout(() => URL.revokeObjectURL(link.href), 1000);
  }

  return (
    <section aria-label="Security report" className="mb-7 overflow-hidden rounded-xl border border-line bg-surface">
      <div className="space-y-3 p-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <div>
            <h2 className="flex items-center gap-2 font-semibold text-fg">
              <IconShield className="h-4 w-4 text-accent" /> Security report
            </h2>
            {items.length > 0 && <p className="mt-1 text-xs text-fg-2">Listed severity · {severityBreakdown(report.security)}</p>}
          </div>
          <button type="button" onClick={download} disabled={invalid}
            className="rounded-lg border border-line-strong bg-raised px-3.5 py-2 text-xs font-semibold text-fg hover:border-fg-3 disabled:opacity-50">
            Download Markdown
          </button>
        </div>
        {items.length ? (
          <>
            <p className="text-sm leading-relaxed text-fg-2">
              Open an item to document a decision. This draft stays in this tab and resets on reload.
              Download it before leaving. Use record references, not secrets or customer data.
            </p>
            <div className="flex flex-wrap gap-x-5 gap-y-1 text-xs text-fg-2" aria-live="polite">
              {dispositions.map((status) => (
                <span key={status}>{status} <strong className="ml-1 tabular-nums text-fg">{items.filter(({ result }) => result.status === status).length}</strong></span>
              ))}
            </div>
          </>
        ) : <p className="text-sm text-fg-2">{report.reported === 0
          ? "No security items were reported for the supplied changes. This is not a security clearance."
          : "The published list is unavailable. The download includes only the reported count and limitations."}</p>}
        {invalid && <p role="alert" className="text-sm text-warning">Complete the evidence required for your decisions before downloading.</p>}
      </div>
      {items.map(({ row, draft, result }) => (
        <details key={row.id} className="group border-t border-line">
          <summary className="flex cursor-pointer list-none flex-wrap items-center gap-3 px-5 py-4 hover:bg-raised [&::-webkit-details-marker]:hidden">
            {row.severity === "unrated" ? <span className="text-xs text-fg-2">Unrated</span> : <SeverityBadge severity={row.severity} />}
            <span className="min-w-0 flex-1 basis-44">
              <span className="block break-words text-sm font-medium text-fg">{row.title}</span>
              <span className="mt-1 block break-all font-mono text-xs text-fg-2">{row.location}</span>
            </span>
            <span className="text-right text-xs text-fg-2">
              <span className={result.error ? "text-warning" : "text-fg"}>{result.error ? "Evidence required" : result.status}</span>
              <span className="mt-1 block">Priority: {priorityLabel(result)}</span>
            </span>
            <span aria-hidden className="text-fg-2 group-open:rotate-90">&gt;</span>
          </summary>
          <div className="space-y-4 bg-raised/60 px-5 pb-5 pt-3 text-xs text-fg-2">
            <div className="flex flex-wrap items-center justify-between gap-2">
              <p className="break-all font-mono">{row.id} · {row.source} · Rule: {row.rule}</p>
              {commentKeys[row.id] && <a href={`#finding-${commentKeys[row.id]}`} className="text-info underline underline-offset-4">View inline comment</a>}
            </div>
            <div className="grid gap-3 sm:grid-cols-2">
              <label>Reviewer decision
                <select className={field} value={draft.status ?? "Pending"}
                  onChange={(e) => update(row.id, { status: dispositions[e.currentTarget.selectedIndex] })}>
                  {dispositions.map((s) => <option key={s}>{s}</option>)}
                </select>
              </label>
              <label>Evidence confidence
                <select className={field} value={draft.confidence ?? "Unverified"}
                  onChange={(e) => update(row.id, { confidence: confidenceLevels[e.currentTarget.selectedIndex] })}>
                  {confidenceLevels.map((level) => <option key={level}>{level}</option>)}
                </select>
              </label>
              {noteFields.map(([key, label]) => (
                <label key={key} className={key === "evidence" ? "sm:col-span-2" : ""}>{label}
                  <textarea className={field} rows={key === "evidence" ? 1 : 2} autoComplete="off" maxLength={1000}
                    value={draft[key] ?? ""} onChange={(e) => update(row.id, { [key]: e.currentTarget.value })} />
                </label>
              ))}
            </div>
            {result.error && <p role="alert" className="text-sm text-warning">{result.error}</p>}
            {draft.status === "Confirmed" && (
              <fieldset>
                <legend className="text-sm font-medium text-fg">Remediation priority: {priorityLabel(result)}</legend>
                <p className="mt-1 leading-relaxed">
                  Rate only documented factors. Unknown is not zero. Each scale runs from 0 to 4;
                  add the first four ratings and (4 minus control effectiveness), then multiply by 5.
                  This is not an exploitation probability.
                </p>
                <div className="mt-3 grid gap-3 sm:grid-cols-2 lg:grid-cols-3">
                  {priorityFactors.map(({ key, label, scale }) => (
                    <label key={key}>{label}
                      <select className={field} value={draft.ratings?.[key] ?? ""}
                        onChange={(e) => {
                          const value = e.currentTarget.value;
                          update(row.id, { ratings: { ...draft.ratings, [key]: value === "" ? undefined : Number(value) } });
                        }}>
                        <option value="">Unknown</option>
                        {scale.map((level, n) => <option key={level} value={n}>{n} - {level}</option>)}
                      </select>
                    </label>
                  ))}
                </div>
              </fieldset>
            )}
          </div>
        </details>
      ))}
    </section>
  );
}
