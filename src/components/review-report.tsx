import { SyntaxCode } from "@/components/syntax-code";
import { EmptyState, SeverityBadge, VerdictBadge } from "@/components/ui";
import { RemediationReport } from "@/components/remediation-report";
import type { DashboardReview } from "@/lib/dashboard/review";
import { severityBreakdown } from "@/lib/security-report";

export function ReviewReport({ review, repository, prNumber, prUrl }: {
  review: DashboardReview; repository: string; prNumber: number; prUrl: string;
}) {
  const { verdict, findings, security, reported, comments, revision, warnings } = review;
  return (
    <>
      <div className="mb-5 flex flex-wrap items-center gap-3 text-sm text-fg-2">
        <VerdictBadge verdict={verdict} size="lg" />
        <span>Reported findings: {findings ?? "Unknown"}</span>
        <span>Security items: {reported ?? "Unknown"}</span>
        {revision && <code className="break-all text-xs" title={revision}>Revision {revision.slice(0, 12)}</code>}
      </div>
      {warnings.length > 0 && (
        <div role="status" className="mb-5 space-y-1 rounded-lg border border-warning-border bg-warning-soft p-4 text-sm text-warning">
          {warnings.map((warning) => <p key={warning}>{warning}</p>)}
        </div>
      )}
      {(reported !== null || security.length > 0) && (
        <RemediationReport
          key={`${repository}/${prNumber}/${revision ?? "unknown"}`}
          report={{ repository, prNumber, security, reported, revision, warnings }}
          commentKeys={Object.fromEntries(comments.map((comment) => [comment.id, comment.key]))}
        />
      )}
      <div className="mb-3 flex flex-wrap items-center justify-between gap-2">
        <h2 className="text-sm font-semibold text-fg">Inline review comments ({comments.length})</h2>
        <span className="text-xs text-fg-2">{severityBreakdown(comments)}</span>
      </div>
      {comments.length === 0 ? (
        <div className="rounded-xl border border-line-subtle bg-surface">
          <EmptyState title="No inline comments to display"
            body="This does not establish that the project is secure. Check the published summary for the scope of this review."
            cta={{ href: prUrl, label: "Open pull request", external: true }} />
        </div>
      ) : (
        <div className="space-y-3">
          {comments.map((f) => (
            <article key={f.key} id={`finding-${f.key}`} className="overflow-hidden rounded-xl border border-line-subtle bg-surface">
              <header className="flex flex-wrap items-center gap-2.5 px-5 py-4">
                {f.severity === "unrated" ? <span className="text-xs text-fg-2">Unrated</span> : <SeverityBadge severity={f.severity} />}
                <h3 className="min-w-0 flex-1 basis-44 break-words text-sm font-semibold text-fg">{f.title}</h3>
                <a href={f.href || prUrl} target="_blank" rel="noopener noreferrer"
                  className="break-all rounded-md border border-line bg-raised px-2 py-1 font-mono text-xs text-fg-2 hover:underline">
                  {f.location}
                </a>
              </header>
              <div className="space-y-3 border-t border-line-subtle px-5 py-4">
                <p className="break-words text-xs text-fg-2">
                  {f.id} · {f.category || "Uncategorized"} · Source: {f.source} · Rule: {f.rule}
                </p>
                {f.explanation && <p className="whitespace-pre-wrap break-words text-sm leading-relaxed text-fg">{f.explanation}</p>}
                {f.action && <p className="break-words text-sm text-fg-2"><strong>Recommended action:</strong> {f.action}</p>}
                {f.suggestion && (
                  <div className="overflow-hidden rounded-lg border border-line-subtle">
                    <p className="border-b border-line-subtle bg-raised px-4 py-2 text-xs font-semibold text-fg-2">Suggested change</p>
                    <SyntaxCode code={f.suggestion} filePath={f.path} />
                  </div>
                )}
              </div>
            </article>
          ))}
        </div>
      )}
    </>
  );
}
