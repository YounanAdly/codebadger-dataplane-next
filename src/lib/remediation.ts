import type { DashboardReview } from "./dashboard/review.ts";
import { reportText, severityBreakdown } from "./security-report.ts";

export const dispositions = ["Pending", "Confirmed", "Resolved", "Dismissed"] as const;
export const confidenceLevels = ["Unverified", "Low", "Medium", "High"] as const;

export const priorityFactors = [
  { key: "technical", label: "Technical impact", scale: ["None", "Minor", "Moderate", "Major", "Severe"] },
  { key: "business", label: "Business criticality", scale: ["None", "Low", "Moderate", "High", "Essential"] },
  { key: "customer", label: "Confirmed customer impact", scale: ["None", "Minor", "Moderate", "Major", "Severe"] },
  { key: "urgency", label: "Remediation urgency", scale: ["None", "Planned", "Soon", "Urgent", "Immediate"] },
  { key: "controls", label: "Compensating control effectiveness", scale: ["None", "Limited", "Partial", "Strong", "Full"] },
] as const;

export const noteFields = [
  ["evidence", "Evidence reference"],
  ["technicalNote", "Technical explanation and affected component"],
  ["cause", "Technical cause, if established"],
  ["impact", "Documented business impact"],
  ["action", "Corrective action and implementation notes"],
  ["verification", "Verification record or regression test"],
] as const;

type Factor = typeof priorityFactors[number]["key"];
export type Assessment = Partial<Record<typeof noteFields[number][0], string>> & {
  status?: typeof dispositions[number];
  confidence?: typeof confidenceLevels[number];
  ratings?: Partial<Record<Factor, number>>;
};

export function assess(draft: Assessment) {
  const requested = draft.status ?? "Pending";
  const error = requested !== "Pending" && !draft.evidence?.trim()
    ? "Add an evidence reference before recording a decision."
    : requested === "Resolved" && (!draft.action?.trim() || !draft.verification?.trim())
      ? "Resolution requires both the corrective action and a verification record."
      : null;
  const status = error ? "Pending" : requested;
  const confidence = draft.confidence ?? "Unverified";
  let priority: number | null = null;
  if (status === "Confirmed") {
    let points = 0;
    for (const { key } of priorityFactors) {
      const value = draft.ratings?.[key];
      if (value === undefined || !Number.isInteger(value) || value < 0 || value > 4) {
        return { status, confidence, priority, error };
      }
      points += key === "controls" ? 4 - value : value;
    }
    priority = points * 5;
  }
  return { status, confidence, priority, error };
}

export function priorityLabel(result: ReturnType<typeof assess>) {
  if (result.status === "Resolved" || result.status === "Dismissed") return "Not applicable";
  return result.priority === null ? "Unassessed" : `${result.priority}/100`;
}

export type ReportScope = Pick<DashboardReview, "security" | "reported" | "revision" | "warnings"> & {
  repository: string;
  prNumber: number;
};

export function remediationMarkdown(report: ReportScope, drafts: Record<string, Assessment>) {
  const items = report.security.map((row) => {
    const draft = drafts[row.id] ?? {};
    const result = assess(draft);
    if (result.error) throw new Error(`${row.id}: ${result.error}`);
    return { row, draft, result };
  });
  const counts = dispositions.map((state) => `${state}: ${items.filter((i) => i.result.status === state).length}`);
  const lines = [
    `# Codrevia security remediation draft - ${reportText(report.repository)} / PR ${report.prNumber}`,
    "",
    `Revision: ${reportText(report.revision) || "Unavailable"} · Prepared: ${new Date().toISOString()}`,
    "",
    "## Executive summary",
    "",
    `Items included: ${items.length} · Security items in published summary: ${report.reported ?? "Unknown"}`,
    "",
    counts.join(" · "),
    "",
    `Severity: ${severityBreakdown(report.security) || "No ratings available"}`,
    "",
    "Scope: supplied changes only. This is not a security clearance. Decisions and impact ratings are local reviewer entries, not provider approvals or incident attribution.",
    ...report.warnings.map((message) => `- **Limitation:** ${reportText(message)}`),
    "",
    "## Remediation priorities",
    "",
    "Open confirmed items use 5 x (technical + business + customer + urgency + 4 - controls), each rated 0-4. Missing ratings are unknown, not zero. This is not CVSS or an exploitation probability.",
  ];
  items.sort((a, b) => (b.result.priority ?? -1) - (a.result.priority ?? -1));
  const next = {
    Pending: "Review the referenced evidence before making a decision.",
    Confirmed: "Assign the correction and verify it on the affected release.",
    Dismissed: "Retain the decision rationale and evidence reference.",
    Resolved: "Retain the change and verification records with the release.",
  };
  for (const { row, draft, result } of items) {
    lines.push(
      "", `### ${reportText(row.id)} - ${reportText(row.title)}`, "",
      `- Location: ${reportText(row.location, 240)} · Rule: ${reportText(row.rule)}`,
      `- Source: ${reportText(row.source)} · Severity: ${row.severity} · Confidence: ${result.confidence}`,
      `- Decision: ${result.status} · Remediation priority: ${priorityLabel(result)}`,
    );
    if (result.status === "Confirmed") {
      lines.push(`- Ratings: ${priorityFactors.map(({ key, label }) => `${label}: ${draft.ratings?.[key] ?? "Unknown"}`).join(" · ")}`);
    }
    for (const [key, label] of noteFields) lines.push(`- ${label}: ${reportText(draft[key], 1000) || "Not documented"}`);
    const needsAssessment = result.status === "Confirmed" && result.priority === null;
    lines.push(`- Next action: ${needsAssessment ? "Complete the impact and controls assessment." : next[result.status]}`);
  }
  lines.push("", "## Process references", "",
    "- [NIST SSDF 1.1, RV.2 and RV.3](https://csrc.nist.gov/pubs/sp/800/218/final)",
    "- [OWASP SAMM - Defect Management](https://owaspsamm.org/model/implementation/defect-management/)", "");
  return lines.join("\n");
}
