import assert from "node:assert/strict";
import { test } from "node:test";
import { FINGERPRINT_REGEX, hasBotFooter, SUMMARY_MARKER } from "../src/lib/branding.ts";
import { renderReviewOutput, renderSummary, fingerprintOf, type ReportFinding } from "../src/lib/reviewer-core/review-runner.ts";
import { renderComment as githubComment, githubReviewComment } from "../src/lib/providers/github.ts";
import { renderComment as azureComment } from "../src/lib/review-jobs/azure-job.ts";
import { dashboardReview } from "../src/lib/dashboard/review.ts";
import { assess, priorityLabel, remediationMarkdown, type Assessment } from "../src/lib/remediation.ts";

const record = {
  category: "security", file: "docs/demo_guide.txt", line: 8, endLine: 10, source: "scanner",
  title: "Existing review note", severity: "high", ruleRef: "TEAM_DOCS_1",
  explanation: "The previous record needs clarification.", suggestion: "Update the record with the approval date.",
};

function published(findings: ReportFinding[], partial = false) {
  return `${SUMMARY_MARKER}\n${renderSummary({
    summary: "Synthetic editorial review", verdict: "comment", findings, revision: "abc1234", partial,
  })}`;
}

test("the publication handoff keeps unanchored records in the summary and assigns provenance without changing input", () => {
  const ai = Object.freeze({ ...record, line: 14, endLine: 12, source: "scanner" });
  const result = renderReviewOutput({
    summary: "", verdict: "request_changes", renderComment: githubComment, scannerCount: 1,
    findings: [record, ai, { ...record, line: 0 }, { ...record, file: "(general)", line: null }],
  });
  const report = dashboardReview(result.summaryMd, [], []);
  assert.equal(report.verdict, "failure");
  assert.equal(report.findings, 4);
  assert.equal(report.security.length, 4);
  assert.deepEqual(report.security.map((row) => row.source), ["Scanner", "AI", "AI", "AI"]);
  assert.deepEqual(result.comments.map((c) => [c.line, c.endLine]), [[8, 10], [14, undefined]]);
  assert.equal(report.security[2].location, record.file);
  assert.match(result.comments[1].body, /\*\*Source:\*\* AI/);
  assert.equal(ai.source, "scanner");
});

test("the security section includes third-in-file and unlocated items, not unrelated records or extra votes", () => {
  const summary = published([
    record, { ...record }, { ...record, source: "ai" },
    { ...record, line: 12, severity: "critical", title: "Third item" },
    { ...record, category: " Security ", file: null, severity: "custom", title: "PR note" },
    { ...record, category: "quality", title: "Security heading typography" },
  ]);
  const report = dashboardReview(summary, [], []);
  assert.equal(report.findings, 6);
  assert.equal(report.reported, 4);
  assert.equal(report.security.length, 4);
  assert.deepEqual(report.security.map((item) => item.severity), ["critical", "high", "high", "unrated"]);
  assert.deepEqual(report.security.slice(1, 3).map((item) => item.source), ["Scanner", "AI"]);
  assert.equal(report.security.at(-1)?.location, "Review level");
  assert.equal(new Set(report.security.map((item) => item.id)).size, 4);
  assert.match(summary, /repeated records grouped/);
  assert.match(summary, /Security heading typography/);
  assert.match(report.warnings.join(), /0 inline comments/);
});

test("the same report ID, rule, range and non-clickable guidance survive both provider formats", () => {
  const summary = published([record]);
  for (const renderer of [githubComment, azureComment]) {
    const body = renderer(record);
    assert.ok(hasBotFooter(body));
    assert.equal(FINGERPRINT_REGEX.exec(body)?.[1], fingerprintOf(record));
    assert.doesNotMatch(body, /```suggestion/);
    const report = dashboardReview(summary, [{ key: "note-1", body, path: record.file, line: 8, endLine: 10 }], []);
    assert.deepEqual(report.warnings, []);
    const note = report.comments[0];
    assert.equal(note.id, report.security[0].id);
    assert.equal(note.location, "docs/demo_guide.txt:8-10");
    assert.equal(note.rule, "TEAM_DOCS_1");
    assert.equal(note.category, "security");
    assert.equal(note.explanation, record.explanation);
    assert.equal(note.action, record.suggestion);
    assert.equal(note.source, "Scanner");
  }
});

test("native code suggestions retain indentation and GitHub line coordinates", () => {
  const suggestion = "  displayTitle: 'Example',";
  const body = githubComment({ ...record, source: "ai", suggestion });
  const single = githubReviewComment({ file: record.file, line: 8, body });
  assert.equal(single.line, 8);
  assert.ok(!("start_line" in single));
  const range = githubReviewComment({ file: record.file, line: 8, endLine: 10, body });
  assert.ok("start_line" in range);
  assert.equal(range.start_line, 8);
  assert.equal(range.line, 10);
  const report = dashboardReview(null, [{ key: "GH-3", body, path: record.file, line: 8, original: true }], []);
  assert.equal(report.comments[0].suggestion, suggestion);
  assert.match(report.comments[0].location, /original revision/);
  assert.match(report.warnings.join(), /live comments only/);
});

test("legacy notes remain visible without a summary, but cannot override a new report", () => {
  const old = { key: "ADO-1-2", path: "guide.txt", line: 12, left: true,
    body: "### ⚠️ HIGH — Earlier note\n\n**Category:** `security`\n**Rule:** `TEAM_1`\n\nOriginal text\n\n---\n<sub>🛡️ CodeBadger Reviewer — CodeBadger</sub>\n<!-- codebadger-ai-review-fp:legacy -->" };
  const legacy = dashboardReview(null, [old], ["Summary unavailable"]);
  assert.equal(legacy.findings, null);
  assert.equal(legacy.security[0].location, "guide.txt:12 (before change)");
  assert.equal(legacy.security[0].source, "Unknown");
  assert.equal(legacy.comments[0].explanation, "Original text");
  const updated = dashboardReview(published([]), [old], []);
  assert.equal(updated.comments.length, 1);
  assert.equal(updated.security.length, 0);
  assert.equal(updated.reported, 0);
  assert.ok(updated.warnings.length);
});

test("report text round trips special characters without adding Markdown rows or HTML", () => {
  const title = "A | B & <tag> @editor `demo` **note** &#124; مثال";
  const body = published([{ ...record, title, file: "docs/a | b.txt" }]);
  assert.doesNotMatch(body, /<tag>|@editor/);
  const report = dashboardReview(body, [], []);
  assert.equal(report.security.length, 1);
  assert.equal(report.security[0].title, title);
  assert.equal(report.security[0].location, "docs/a | b.txt:8-10");
});

test("zero security items and missing table rows do not imply a security clearance", () => {
  const empty = dashboardReview(published([]), [], []);
  const draft = remediationMarkdown({ ...empty, repository: "demo", prNumber: 3 }, {});
  assert.match(draft, /Security items in published summary: 0/);
  assert.match(draft, /not a security clearance/i);
  const missing = dashboardReview(published([record]).replace(/^\| SEC-.+$/m, ""), [], []);
  assert.equal(missing.reported, 1);
  assert.equal(missing.security.length, 0);
  assert.match(missing.warnings.join(), /Only 0 of 1/);
});

test("input and display limits remain visible in the dashboard and downloaded report", () => {
  const body = published(Array.from({ length: 500 }, (_, i) => ({
    ...record, line: i + 1, title: `Review entry ${i} ${"م".repeat(110)}`,
  })), true);
  assert.ok(Buffer.byteLength(body) < 65_000);
  assert.match(body, /Partial list/);
  const report = dashboardReview(body, [], []);
  assert.equal(report.reported, 500);
  assert.ok(report.security.length > 0 && report.security.length < 500);
  const draft = remediationMarkdown({ ...report, repository: "demo", prNumber: 9 }, {});
  assert.match(draft, /Some changes were omitted/);
  assert.match(draft, /of 500 reported security items/);
});

const rated: Assessment = {
  status: "Confirmed", evidence: "Approved note R-7",
  ratings: { technical: 3, business: 4, customer: 2, urgency: 4, controls: 1 },
};

test("priority uses documented inputs only; confidence and severity do not assign or scale it", () => {
  assert.equal(assess(rated).priority, 80);
  assert.equal(assess({ ...rated, confidence: "Low" }).priority, 80);
  assert.equal(assess({ ...rated, status: "Pending", confidence: "High" }).priority, null);
  assert.equal(assess({ ...rated, evidence: " " }).priority, null);
  for (const customer of [undefined, -1, 2.5, 5, NaN]) {
    assert.equal(assess({ ...rated, ratings: { ...rated.ratings, customer } }).priority, null);
  }
  const zero = assess({ ...rated, ratings: { technical: 0, business: 0, customer: 0, urgency: 0, controls: 4 } });
  assert.equal(priorityLabel(zero), "0/100");
  assert.equal(assess({ ...rated, ratings: { technical: 4, business: 4, customer: 4, urgency: 4, controls: 0 } }).priority, 100);
});

test("an export separates decisions, rejects unsupported closure and omits raw patch text", () => {
  const summary = published([record, { ...record, line: 30, severity: "critical", suggestion: "  displayTitle: 'Patch'," }]);
  const report = { ...dashboardReview(summary, [], []), prNumber: 12, repository: "demo" };
  const [first, second] = report.security;
  const incomplete: Assessment = { status: "Resolved", evidence: "R-7", action: "Amend the example" };
  assert.throws(() => remediationMarkdown(report, { [first.id]: incomplete }), /verification record/);
  assert.throws(() => remediationMarkdown(report, { [first.id]: { status: "Dismissed" } }), /evidence reference/);
  const draft = remediationMarkdown(report, { [second.id]: rated });
  assert.match(draft, /Pending: 1 · Confirmed: 1/);
  assert.match(draft, /Confirmed · Remediation priority: 80\/100/);
  assert.match(draft, /Pending · Remediation priority: Unassessed/);
  assert.ok(draft.indexOf(second.id) < draft.indexOf(first.id));
  assert.doesNotMatch(draft, /displayTitle/);
  const closed = remediationMarkdown(report, { [first.id]: { ...incomplete, verification: "Check 7" } });
  assert.match(closed, /Resolved · Remediation priority: Not applicable/);
  assert.match(closed, /Check 7/);
});
