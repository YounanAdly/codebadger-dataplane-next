// src/lib/reviewer-core/partial-json.ts
/**
 * Lenient salvage of a TRUNCATED review JSON document plus the merge used by
 * contextual continuation.
 *
 * A review response that stopped mid-stream (MAX_TOKENS, dropped connection)
 * usually contains many complete finding objects before the cut. We keep those
 * verbatim, ask the model for ONLY the findings it has not yet reported (a new
 * request carrying the already-reported list as context — NOT a token-offset
 * resume, which no provider API offers), and merge both parts.
 */

export interface SalvagedReview {
  summary?: string;
  verdict?: string;
  prTitle?: string;
  /** Fully received finding objects, in order. */
  findings: any[];
  /** True when the document was a complete top-level JSON object. */
  complete: boolean;
}

function stripWrapper(text: string): string {
  let value = text.trim().replace(/^\uFEFF/, "");
  const fenced = value.match(/^```(?:json)?\s*([\s\S]*?)(?:```\s*)?$/i);
  if (fenced) value = fenced[1].trim();
  return value;
}

/** Reads a JSON string starting at `start` (which must be `"`). Returns the
 *  decoded value and the index after the closing quote, or null if cut off. */
function readString(source: string, start: number): { value: string; end: number } | null {
  let index = start + 1;
  let escaped = false;
  while (index < source.length) {
    const char = source[index];
    if (escaped) escaped = false;
    else if (char === "\\") escaped = true;
    else if (char === '"') {
      try {
        return { value: JSON.parse(source.slice(start, index + 1)) as string, end: index + 1 };
      } catch {
        return null;
      }
    }
    index++;
  }
  return null;
}

/** Index just past the balanced object/array starting at `start`, or -1. */
function skipBalanced(source: string, start: number): number {
  let depth = 0;
  let inString = false;
  let escaped = false;
  for (let index = start; index < source.length; index++) {
    const char = source[index];
    if (inString) {
      if (escaped) escaped = false;
      else if (char === "\\") escaped = true;
      else if (char === '"') inString = false;
      continue;
    }
    if (char === '"') inString = true;
    else if (char === "{" || char === "[") depth++;
    else if ((char === "}" || char === "]") && --depth === 0) return index + 1;
  }
  return -1;
}

function skipSpace(source: string, index: number): number {
  while (index < source.length && /[\s,]/.test(source[index])) index++;
  return index;
}

/** Index after a primitive literal (number/true/false/null), or -1 if cut off
 *  before a delimiter was seen. */
function skipLiteral(source: string, start: number): number {
  let index = start;
  while (index < source.length && !/[,}\]\s]/.test(source[index])) index++;
  return index >= source.length ? -1 : index;
}

export function salvagePartialReviewJson(text: string): SalvagedReview {
  const source = stripWrapper(text);
  const result: SalvagedReview = { findings: [], complete: false };

  try {
    const whole = JSON.parse(source);
    if (whole && typeof whole === "object" && !Array.isArray(whole)) {
      const record = whole as Record<string, unknown>;
      if (typeof record.summary === "string") result.summary = record.summary;
      if (typeof record.verdict === "string") result.verdict = record.verdict;
      if (typeof record.prTitle === "string") result.prTitle = record.prTitle;
      if (Array.isArray(record.findings)) result.findings = record.findings.filter((f) => f && typeof f === "object");
      result.complete = true;
      return result;
    }
  } catch {
    // fall through to the lenient reader
  }

  let pos = source.indexOf("{");
  if (pos < 0) return result;
  pos++;
  while (pos < source.length) {
    pos = skipSpace(source, pos);
    if (source[pos] === "}") { result.complete = true; break; }
    if (source[pos] !== '"') break;
    const key = readString(source, pos);
    if (!key) break;
    pos = skipSpace(source, key.end);
    if (source[pos] !== ":") break;
    pos = skipSpace(source, pos + 1);
    const lead = source[pos];

    if (key.value === "findings" && lead === "[") {
      pos++;
      let closed = false;
      while (pos < source.length) {
        pos = skipSpace(source, pos);
        if (source[pos] === "]") { pos++; closed = true; break; }
        if (source[pos] === "{") {
          const end = skipBalanced(source, pos);
          if (end < 0) { pos = source.length; break; } // cut-off element: discard
          try {
            const finding = JSON.parse(source.slice(pos, end));
            if (finding && typeof finding === "object") result.findings.push(finding);
          } catch {
            // an unparseable element is skipped, never guessed
          }
          pos = end;
        } else if (source[pos] === '"') {
          const str = readString(source, pos);
          if (!str) { pos = source.length; break; }
          pos = str.end;
        } else {
          const end = skipLiteral(source, pos);
          if (end < 0) { pos = source.length; break; }
          pos = end;
        }
      }
      if (!closed) break;
      continue;
    }

    if (lead === '"') {
      const str = readString(source, pos);
      if (!str) break; // value cut off mid-string — not trustworthy
      if (key.value === "summary") result.summary = str.value;
      else if (key.value === "verdict") result.verdict = str.value;
      else if (key.value === "prTitle") result.prTitle = str.value;
      pos = str.end;
    } else if (lead === "{" || lead === "[") {
      const end = skipBalanced(source, pos);
      if (end < 0) break;
      pos = end;
    } else {
      const end = skipLiteral(source, pos);
      if (end < 0) break;
      pos = end;
    }
  }
  return result;
}

export function findingKey(finding: any): string {
  return `${String(finding?.file ?? "")}::${String(finding?.line ?? "")}::${String(finding?.title ?? "").toLowerCase()}`;
}

/** Compact, content-light list of what was already received (for the prompt). */
export function summarizeReceivedFindings(findings: any[], limit = 80): Array<{ file: string; line: number | null; title: string }> {
  return findings.slice(0, limit).map((finding) => ({
    file: String(finding?.file ?? "").slice(0, 300),
    line: Number.isFinite(Number(finding?.line)) ? Number(finding.line) : null,
    title: String(finding?.title ?? "").slice(0, 200),
  }));
}

export function hasSalvageableContent(salvaged: SalvagedReview): boolean {
  return salvaged.findings.length > 0 || !!salvaged.summary;
}

/**
 * Merge a truncated first response with its continuation into one valid
 * review JSON text. Returns null when the continuation carries no usable
 * review structure (the attempt is then reported as unusable output).
 */
export function mergeReviewContinuation(partialText: string, continuationText: string): string | null {
  const partial = salvagePartialReviewJson(partialText);
  const continuation = salvagePartialReviewJson(continuationText);
  if (!continuation.complete && continuation.findings.length === 0 && !continuation.summary) return null;
  const seen = new Set<string>();
  const findings: any[] = [];
  for (const finding of [...partial.findings, ...continuation.findings]) {
    const key = findingKey(finding);
    if (seen.has(key)) continue;
    seen.add(key);
    findings.push(finding);
  }
  const merged: Record<string, unknown> = {
    summary: continuation.summary || partial.summary || "",
    verdict: continuation.verdict || partial.verdict || "comment",
    findings,
  };
  const prTitle = partial.prTitle || continuation.prTitle;
  if (prTitle) merged.prTitle = prTitle;
  return JSON.stringify(merged);
}
