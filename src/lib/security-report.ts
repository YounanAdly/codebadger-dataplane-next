/** Reporting only. These fields describe already published records, not code to analyze. */
export interface SecurityRow {
  id: string;
  severity: string;
  source: string;
  location: string;
  rule: string;
  title: string;
}

export const severityOrder = ["critical", "high", "medium", "low", "info", "unrated"] as const;
export type ReportSeverity = typeof severityOrder[number];

export function reportSeverity(value: unknown): ReportSeverity {
  const normalized = typeof value === "string" ? value.trim().toLowerCase() : "";
  return severityOrder.find((level) => level === normalized) ?? "unrated";
}

export function securityCategory(value: unknown): boolean {
  return typeof value === "string" && value.trim().toLowerCase() === "security";
}

export function reportLocation(file?: string | null, line?: number | null, endLine?: number | null) {
  if (typeof file !== "string" || !file.trim() || file.startsWith("(")) return "Review level";
  if (!line || line < 1 || !Number.isSafeInteger(line)) return file;
  return `${file}:${line}${endLine && endLine > line && Number.isSafeInteger(endLine) ? `-${endLine}` : ""}`;
}

// Keep provider and reviewer text inside one Markdown cell. Encode '&' too so
// decoding our table once cannot change literal entities in paths or titles.
export function reportText(value: unknown, limit = 200): string {
  const clean = typeof value === "string" ? value.replace(/\s+/g, " ").trim() : "";
  const short = clean.length > limit ? `${clean.slice(0, limit - 1).replace(/[\uD800-\uDBFF]$/, "")}…` : clean;
  return short.replace(/[&<>|`\\*_[\]~@#]/g, (c) => `&#${c.charCodeAt(0)};`);
}

export function plainReportText(text: string) {
  return text.replace(/&#(\d{1,3});/g, (entity, code) => {
    const character = String.fromCharCode(Number(code));
    return reportText(character) === entity ? character : entity;
  });
}

export function severityBreakdown(rows: readonly { severity: string }[]) {
  return severityOrder.flatMap((level) => {
    const count = rows.filter((row) => row.severity === level).length;
    return count ? [`${level}: ${count}`] : [];
  }).join(" · ");
}

const TABLE_HEADER = "| ID | Severity | Source | Location | Rule | Finding |";
const SEPARATOR = "| --- | --- | --- | --- | --- | --- |";

export function securitySection(records: SecurityRow[]): string {
  if (!records.length) return "**Security findings**: 0\n\nNo security items reported in the supplied changes. This is not a security clearance.";
  const rows = [...new Map(records.map((row) => [row.id, row])).values()];
  rows.sort((a, b) => severityOrder.indexOf(reportSeverity(a.severity)) - severityOrder.indexOf(reportSeverity(b.severity)));
  const repeats = records.length - rows.length;
  const table = [TABLE_HEADER, SEPARATOR];
  const encoder = new TextEncoder();
  let remaining = 30_000;
  for (const row of rows) {
    const line = `| ${row.id} | ${row.severity} | ${row.source} | ${reportText(row.location, 240)} | ${reportText(row.rule, 100)} | ${reportText(row.title, 140)} |`;
    remaining -= encoder.encode(line).length + 1;
    if (remaining < 0) break;
    table.push(line);
  }
  const shown = table.length - 2;
  return [
    "### Security review",
    "",
    `**Security findings**: ${rows.length}${repeats ? ` (${repeats} repeated records grouped)` : ""}`,
    "",
    `**Security severity**: ${severityBreakdown(rows)}`,
    "",
    "**Status:** Needs validation · **Confidence:** Unverified · **Remediation priority:** Unassessed",
    "",
    ...table,
    ...(shown < rows.length ? ["", `**Partial list:** ${shown} of ${rows.length} security items shown due to the report size limit.`] : []),
    "",
    "Verify the cited revision and record the business impact before prioritizing. Link the corrective change and its verification before closing. A reported issue is not proof of incident cause.",
  ].join("\n");
}

/** Read only the bounded table written above, never arbitrary prose as a security record. */
export function readSecuritySection(body: string) {
  const lines = body.split(/\r?\n/);
  const start = lines.findIndex((line) => line.startsWith("**Security findings**: "));
  const count = lines[start]?.match(/^\*\*Security findings\*\*: (\d+)\b/)?.[1];
  const reported = count === undefined ? null : Number(count);
  const rows: SecurityRow[] = [];
  if (reported) {
    const header = lines.indexOf(TABLE_HEADER, start + 1);
    if (header > start && lines[header + 1] === SEPARATOR) {
      for (let i = header + 2; rows.length < reported && lines[i]?.startsWith("| "); i++) {
        const cells = lines[i].slice(2, -2).split(" | ").map(plainReportText);
        const [id, severity, source, location, rule, title] = cells;
        if (cells.length !== 6 || !/^SEC-[a-f0-9]{12}$/.test(id) || rows.some((r) => r.id === id)) continue;
        rows.push({ id, severity: reportSeverity(severity), source, location, rule, title });
      }
    }
  }
  return { reported, rows };
}
