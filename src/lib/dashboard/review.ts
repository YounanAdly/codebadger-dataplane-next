import { FINGERPRINT_REGEX, reviewMetrics } from "../branding.ts";
import {
  plainReportText, readSecuritySection, reportLocation, reportSeverity, securityCategory, severityOrder,
  type SecurityRow,
} from "../security-report.ts";

export interface InlineNote {
  key: string;
  body: string;
  path: string;
  line?: number | null;
  endLine?: number | null;
  original?: boolean;
  left?: boolean;
  href?: string;
}

function readInline(note: InlineNote) {
  const body = note.body.replace(/\r\n/g, "\n");
  const [header, ...lines] = body.split("\n");
  const heading = header.match(/^(?:### )?(?:🛑|⚠️|🟡|🔵|ℹ️|•)?\s*(?:\*\*)?(critical|high|medium|low|info|unrated)(?: · (.*?))?(?:\*\*)? [—–-] (.+)$/i);
  const category = heading?.[2] ?? body.match(/^\*\*Category:\*\* `([^`\n]+)`/m)?.[1] ?? "";
  const ref = body.match(/^\*\*Report ID:\*\* `(SEC-[0-9a-f]{12})` · \*\*Source:\*\* (AI|Scanner|Unknown)$/m);
  const rule = body.match(/^\*\*Rule:\*\* `([^`\n]+)`/m)?.[1] ?? body.match(/^📖 _(.+)_$/m)?.[1];
  const suggestion = body.match(/^```suggestion[ \t]*\n([\s\S]*?)\n```[ \t]*$/m)?.[1] ?? null;
  const action = body.match(/^\*\*Recommended action:\*\* (.+)$/m)?.[1];
  const end = lines.findIndex((line) => /^(?:```suggestion|\*\*Suggested fix:|\*\*Recommended action:|📖 _|<sub>🛡️|(?:🔍|🦡|🛡️) _|<!--)/.test(line));
  const explanation = (heading ? [] : [header]).concat(lines.slice(0, end < 0 ? undefined : end))
    .filter((line) => !/^\*\*(?:Report ID|Status|Category|Rule):\*\*/.test(line))
    .join("\n").replace(/\n---\s*$/, "").trim();
  const location = reportLocation(note.path, note.line, note.endLine) +
    (note.left ? " (before change)" : "") + (note.original ? " (original revision)" : "");

  return {
    key: note.key, href: note.href, path: note.path, location, category,
    id: ref?.[1] ?? note.key, source: ref?.[2] ?? "Unknown", rule: rule ?? "Not supplied",
    severity: reportSeverity(heading?.[1]), title: plainReportText(heading?.[3] ?? "Review comment"),
    explanation, suggestion, action: action ? plainReportText(action) : null,
  };
}

export function dashboardReview(summary: string | null, notes: InlineNote[], errors: string[]) {
  const warnings = [...errors];
  const body = summary ?? "";
  const { verdict, findings } = reviewMetrics(body);
  const report = body.split("\n### AI summary\n", 1)[0];
  const revision = report.match(/^\*\*Scope\*\*: .*Revision: `([^`\n]+)`/m)?.[1] ?? null;
  const { reported, rows } = readSecuritySection(report);
  const comments = notes.filter((note) => FINGERPRINT_REGEX.test(note.body)).map(readInline)
    .sort((a, b) => severityOrder.indexOf(a.severity) - severityOrder.indexOf(b.severity));

  if (!summary) warnings.push("No published review summary is available. Inline comments alone cannot establish the result.");
  if (report.includes("> **Partial input:**")) warnings.push("Some changes were omitted before review.");
  if (reported !== null && reported !== rows.length) {
    warnings.push(`Only ${rows.length} of ${reported} reported security items are available in the summary.`);
  }
  if (findings !== null && findings !== comments.length) {
    warnings.push(`The summary reports ${findings} findings; ${comments.length} inline comments are available. Comments can span revisions or be missing.`);
  }

  // Old summaries have no security table. Keep that fallback explicitly scoped
  // to the visible comments; never mix them into a newer revision's table.
  const security: SecurityRow[] = rows;
  if (reported === null) {
    const seen = new Set<string>();
    for (const { id, source, location, severity, title, rule, category } of comments) {
      if (!securityCategory(category) || seen.has(id)) continue;
      seen.add(id);
      security.push({ id, source, location, severity, title, rule });
    }
  }
  if (reported === null && security.length) warnings.push("Security items come from live comments only, not a revision-specific summary.");
  return { verdict, findings, reported, revision, security, comments, warnings };
}

export type DashboardReview = ReturnType<typeof dashboardReview>;
