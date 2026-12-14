// Core orchestrator. Merges deterministic scanner findings with AI findings,
// computes the verdict client-side (never trusts the model to decide fail/pass),
// and renders comments with ```suggestion blocks for the native Apply button.

import { createHash } from 'node:crypto';
import { COMPANY_NAME, BOT_NAME, BOT_ROLE, formatLogoBadge, isValidSuggestion } from '../branding.ts';
import {
  reportLocation, reportSeverity, reportText, securityCategory, securitySection, severityOrder,
  type SecurityRow,
} from '../security-report.ts';

const SEVERITY_ORDER: Record<string, number> = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
const SEVERITY_ICON: Record<string, string> = {
  critical: '🛑',
  high: '⚠️',
  medium: '🟡',
  low: '🔵',
  info: 'ℹ️',
};
const SOURCE_ICON: Record<string, string> = {
  scanner: '🔍',
  ai: '🛡️',
};

export async function runReview({ cfg, provider, systemPrompt, userPrompt }: { cfg: any; provider: any; systemPrompt: string; userPrompt: string }) {
  const raw = await provider.review({
    system: systemPrompt,
    user: userPrompt,
    model: cfg.model,
    temperature: cfg.temperature,
    maxOutputTokens: cfg.maxOutputTokens,
  });

  const parsed = safeParseJson(raw);
  if (!parsed) {
    throw new Error(`Model returned invalid JSON. First 500 chars:\n${raw.slice(0, 500)}`);
  }

  const findings = Array.isArray(parsed.findings) ? parsed.findings : [];
  for (const f of findings) f.source = 'ai';

  return {
    summary: parsed.summary || '',
    findings,
  };
}

/**
 * Merge deterministic scanner findings with AI findings and drop duplicates on
 * the (file, line, category) triple. Scanner findings win — they are always
 * correct by construction, and the AI's version might soften the severity.
 */
export function mergeFindings(scannerFindings: any[], aiFindings: any[]) {
  const seen = new Set();
  const merged: any[] = [];
  const push = (f: any) => {
    const key = `${f.file}::${f.line}::${f.category}`;
    if (seen.has(key)) return;
    seen.add(key);
    merged.push(f);
  };
  (scannerFindings || []).forEach(push);
  (aiFindings || []).forEach(push);
  merged.sort((a, b) => (SEVERITY_ORDER[a.severity] ?? 9) - (SEVERITY_ORDER[b.severity] ?? 9));
  return merged;
}

/**
 * Client-side verdict. The AI's own verdict is ignored — we decide based on
 * merged findings so no clever prompt can talk us into approving a critical break.
 */
export function computeVerdict(findings: any[], failOnSeverity: string[] = ['critical', 'high']) {
  if (findings.some((f) => failOnSeverity.includes(f.severity))) return 'request_changes';
  return 'comment'; // never auto-approve — humans still stamp
}

export function findingsToComments(findings: any[]) {
  return findings.map((f) => ({
    path: f.file,
    line: f.line,
    endLine: f.endLine,
    body: renderCommentBody(f),
    fingerprint: fingerprintOf(f),
  }));
}

// Stable per-finding identity used for cross-run dedup.
export function fingerprintOf(f: any) {
  const rule = f.scannerRuleId || slugify(f.title || 'unknown');
  const file = String(f.file || 'x').replace(/[^a-z0-9._/-]/gi, '_');
  const cat = String(f.category || 'x').replace(/[^a-z0-9]/gi, '_');
  const end = f.endLine && f.endLine > f.line ? f.endLine : f.line;
  return `${file}::${f.line}::${end}::${cat}::${rule}`;
}

function slugify(s: string) {
  return String(s).toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/(^-|-$)/g, '').slice(0, 40) || 'x';
}

export interface ReportFinding {
  category?: string;
  file?: string | null;
  line?: number | null;
  endLine?: number | null;
  title?: string;
  severity?: string;
  confidence?: string;
  riskScore?: number;
  cwe?: string[];
  owasp?: string[];
  source?: string;
  explanation?: string;
  description?: string;
  remediation?: string;
  suggestion?: string | null;
  ruleRef?: string;
  scannerRuleId?: string;
}

function securityRow(f: ReportFinding): SecurityRow {
  const source = f.source === 'scanner' ? 'Scanner' : f.source === 'ai' ? 'AI' : 'Unknown';
  // Content references for reporting only. Never change the provider's deduplication fingerprint.
  const identity = [source, f.file, f.line, f.endLine, f.scannerRuleId, f.ruleRef, f.title, f.severity, f.explanation, f.description, f.suggestion];
  const hash = createHash('sha256').update(JSON.stringify(identity)).digest('hex').slice(0, 12);
  return {
    id: `SEC-${hash}`, source, severity: reportSeverity(f.severity),
    location: reportLocation(f.file, f.line, f.endLine),
    rule: f.ruleRef || f.scannerRuleId || 'Not supplied',
    title: f.title || 'Untitled finding',
  };
}

export function renderCommentBody(f: ReportFinding, style: 'github' | 'azure' | 'legacy' = 'legacy') {
  const security = securityCategory(f.category) ? securityRow(f) : null;
  const rating = reportSeverity(f.severity);
  const icon = SEVERITY_ICON[rating] || '•';
  const category = security ? 'security' : f.category || 'rule';
  const title = security ? reportText(security.title, 300) : f.title;
  const suppliedRule = f.ruleRef || (security && f.scannerRuleId);
  const rule = typeof suppliedRule === 'string' ? suppliedRule.replace(/[\r\n`]+/g, ' ').trim() : '';
  const azure = style === 'azure';
  const parts = azure
    ? [`### ${icon} ${rating.toUpperCase()} — ${title}`, '', `**Category:** \`${category}\``]
    : [`${icon} **${rating.toUpperCase()} · ${category}** — ${title}`];
  if (azure && rule) parts.push(`**Rule:** \`${rule}\``);
  if (security) {
    const confLabel = typeof f.confidence === 'string' && f.confidence.trim()
      ? f.confidence.trim().charAt(0).toUpperCase() + f.confidence.trim().slice(1).toLowerCase()
      : 'Unverified';
    const priorityText = typeof f.riskScore === 'number' && Number.isFinite(f.riskScore)
      ? `${Math.round(f.riskScore)}/100 (heuristic)`
      : 'Unassessed';
    parts.push('', `**Report ID:** \`${security.id}\` · **Source:** ${security.source}`,
      '', `**Status:** Needs validation · **Confidence:** ${confLabel} · **Priority:** ${priorityText}`);
  }
  parts.push('', f.explanation || f.description || '');
  if (!azure && rule) parts.push('', `📖 _${rule}_`);
  const suggestion = typeof f.suggestion === 'string' ? f.suggestion : '';
  const remediation = typeof f.remediation === 'string' ? f.remediation : '';
  if (isValidSuggestion(suggestion, f.file ?? undefined) && !suggestion.includes('```')) {
    if (azure) parts.push('', '**Suggested fix:**');
    parts.push('', '```suggestion', suggestion, '```');
  } else if (security && (suggestion.trim() || remediation.trim())) {
    // Keep prose outside the provider's clickable replacement block.
    parts.push('', `**Recommended action:** ${reportText(suggestion.trim() || remediation.trim(), 800)}`);
  }
  if (azure) {
    parts.push('', '---', `<sub>🛡️ ${BOT_ROLE} — ${COMPANY_NAME}</sub>`);
  } else {
    const scanner = style === 'legacy' && f.source === 'scanner';
    parts.push('', `${SOURCE_ICON[scanner ? 'scanner' : 'ai']} _${scanner ? 'Deterministic rules scanner' : 'AI reviewer'} — ${BOT_NAME}_`);
  }
  parts.push(`<!-- codrevia-ai-review-fp:${fingerprintOf(f)} -->`);
  return parts.join('\n');
}

function fileSummary(findings: ReportFinding[]) {
  const files = new Map<string, ReportFinding[]>();
  for (const finding of findings) {
    const file = typeof finding.file === 'string' ? finding.file.trim() : '';
    if (securityCategory(finding.category) || !file || file.startsWith('(')) continue;
    if (!files.has(file)) files.set(file, []);
    files.get(file)!.push(finding);
  }
  if (!files.size) return '';
  const lines = ['### Files with findings outside the security section', ''];
  let remaining = 14_000;
  for (const [file, items] of [...files].sort(([a], [b]) => a.localeCompare(b))) {
    const details = items.slice(0, 2).map((item) => {
      const explanation = reportText(item.explanation || item.description, 100);
      return `**${reportSeverity(item.severity).toUpperCase()}** ${reportText(item.title || 'Finding', 72)}${explanation ? ` — ${explanation}` : ''}`;
    });
    const more = items.length > 2 ? `; +${items.length - 2} more` : '';
    const line = `- ${reportText(file, 240)} (${items.length} finding${items.length === 1 ? '' : 's'}): ${details.join('; ')}${more}`;
    remaining -= Buffer.byteLength(line) + 1;
    if (remaining < 0) {
      lines.push(`- File list shortened: ${lines.length - 2} of ${files.size} files shown.`);
      break;
    }
    lines.push(line);
  }
  return lines.join('\n');
}

interface SummaryInput {
  summary: string;
  findings: ReportFinding[];
  verdict: string;
  provider?: string;
  model?: string;
  platform?: string;
  revision?: string;
  partial?: boolean;
}

export function renderReviewOutput({ scannerCount, renderComment, findings, ...context }: SummaryInput & {
  scannerCount: number;
  renderComment: (finding: ReportFinding) => string;
}) {
  // The original list is scanner-first. Attribute the presentation copy without
  // changing the records used by the verdict or control-plane telemetry.
  const records = findings.map((f, i) => ({ ...f, source: i < scannerCount ? 'scanner' : 'ai' }));
  const comments = records.flatMap((finding) => {
    const { file, line, endLine } = finding;
    if (typeof file !== 'string' || !file.trim() || file.startsWith('(') ||
        typeof line !== 'number' || !Number.isSafeInteger(line) || line <= 0) return [];
    return [{
      file, line, body: renderComment(finding),
      endLine: endLine && Number.isSafeInteger(endLine) && endLine > line ? endLine : undefined,
    }];
  });
  return { comments, summaryMd: renderSummary({ ...context, findings: records }) };
}

export function renderSummary({ summary, findings, verdict, provider, model, platform, revision, partial }: SummaryInput) {
  const counts = new Map<string, number>();
  let scanner = 0;
  let ai = 0;
  for (const f of findings) {
    const level = reportSeverity(f.severity);
    counts.set(level, (counts.get(level) ?? 0) + 1);
    if (f.source === 'scanner') scanner++;
    else if (f.source === 'ai') ai++;
  }

  const verdictLabel = ({
    approve: '✅ **Approve** — no blocking issues.',
    comment: '💬 **Comment** — please review the notes below.',
    request_changes: '🛑 **Changes required** — review the reported issues before merging.',
  } as Record<string, string>)[verdict] || verdict;

  const badge =
    severityOrder.filter((sev) => counts.has(sev))
      .map((sev) => `${SEVERITY_ICON[sev] || '•'} ${counts.get(sev)} ${sev}`)
      .join(' · ') || '✨ No findings.';
  const unknown = findings.length - scanner - ai;
  const security = findings.filter((f) => securityCategory(f.category)).map(securityRow);
  const files = fileSummary(findings);
  const notes = summary?.trim();
  const footer = [
    `Reviewed by **${COMPANY_NAME}**`,
    platform && `Platform: ${reportText(platform)}`,
    provider && `AI: ${reportText(provider)}${model ? ` / ${reportText(model)}` : ''}`,
  ].filter(Boolean).join(' · ');

  return [
    `## ${formatLogoBadge()} ${BOT_NAME}`,
    '',
    verdictLabel,
    '',
    `**Findings**: ${badge}`,
    '',
    `**Source**: Scanner: ${scanner} · AI: ${ai}${unknown ? ` · Unknown: ${unknown}` : ''}`,
    '',
    `**Scope**: Supplied changes only${revision ? ` · Revision: \`${reportText(revision, 64)}\`` : ''}.`,
    ...(partial ? ['', '> **Partial input:** Some changes were omitted before review.'] : []),
    '',
    securitySection(security),
    ...(notes ? ['', '### AI summary', '', notes.length > 2500 ? `${notes.slice(0, 2500)}… (summary shortened)` : notes] : []),
    ...(files ? ['', files] : []),
    '',
    '---',
    `<sub>${footer}</sub>`,
  ].join('\n');
}

function safeParseJson(text: string) {
  if (!text) return null;
  try {
    return JSON.parse(text);
  } catch {
    const match = text.match(/```(?:json)?\s*([\s\S]*?)```/);
    if (match) {
      try {
        return JSON.parse(match[1]);
      } catch {
        /* fall through */
      }
    }
    const first = text.indexOf('{');
    const last = text.lastIndexOf('}');
    if (first >= 0 && last > first) {
      try {
        return JSON.parse(text.slice(first, last + 1));
      } catch {
        /* give up */
      }
    }
    return null;
  }
}
