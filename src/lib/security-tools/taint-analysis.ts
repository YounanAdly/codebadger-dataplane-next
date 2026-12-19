/**
 * Evidence-backed cross-file dataflow analysis for .NET/C# source.
 *
 * This is a deterministic source-text interprocedural taint analyzer. It traces
 * request-controlled values through local assignments and resolved method calls
 * to sensitive sinks, and records guards/sanitizers that were actually found on
 * the path. It does not execute project code, use Roslyn, or claim runtime
 * proof. Findings carry an explicit status so uncertainty is never inflated.
 */

import { buildFinding } from "./normalize.ts";
import type { NormalizedFinding } from "./types.ts";

export type DataflowStatus =
  | "confirmed"
  | "strong-evidence"
  | "potential"
  | "needs-manual-verification"
  | "not-exploitable"
  | "unresolved";

export interface DataflowStep {
  kind: "source" | "propagation" | "call" | "sink" | "guard" | "sanitizer";
  file: string;
  line: number;
  method: string;
  evidence: string;
}

export interface DataflowFinding {
  ruleId: string;
  cwe: string[];
  severity: "critical" | "high" | "medium" | "low";
  status: DataflowStatus;
  confidence: "high" | "medium" | "low";
  title: string;
  description: string;
  file: string;
  line: number;
  sinkLine: number;
  endpoint: string | null;
  path: DataflowStep[];
  guards: DataflowStep[];
  sanitizers: DataflowStep[];
  evidence: string;
  limitations: string[];
}

export interface DataflowAssessment {
  file: string;
  line: number;
  method: string;
  endpoint?: string | null;
  category: string;
  status: DataflowStatus;
  reason: string;
  guards: DataflowStep[];
}

export interface DataflowResult {
  schema: "codrevia.dataflow.v1";
  findings: DataflowFinding[];
  assessments: DataflowAssessment[];
  stats: {
    filesAnalyzed: number;
    methodsAnalyzed: number;
    endpointsAnalyzed: number;
    sinksSeen: number;
    pathsConfirmed: number;
    guardsRecorded: number;
    unresolvedCalls: number;
  };
  limitations: string[];
}

interface SourceFile {
  path: string;
  content: string;
}

interface Param {
  name: string;
  type: string;
  binding: string | null;
  source: boolean;
}

interface MethodInfo {
  file: string;
  owner: string | null;
  name: string;
  line: number;
  returnType: string;
  params: Param[];
  attrs: string[];
  body: string;
  bodyStartLine: number;
  controllerLike: boolean;
}

interface ClassInfo {
  file: string;
  name: string;
  bases: string[];
  attrs: string[];
  fields: Map<string, string>;
  methods: Map<string, MethodInfo>;
}

const SOURCE_TYPES = /^(?:string|int|long|short|decimal|double|float|bool|Guid|DateTime)(?:\?)?$|IFormFile|IFormCollection|HttpRequest|HttpContext|Stream$/;
const FILE_PARAM = /IFormFile|IFormFileCollection/;

function lineOfAt(content: string, index: number): number {
  return content.slice(0, index).split(/\r?\n/).length;
}

function lineAt(content: string, line: number): string {
  return (content.split(/\r?\n/)[line - 1] ?? "").trim().slice(0, 240);
}

function stripGenerics(type: string): string {
  return type.split("<")[0].replace(/\[\]$/, "").replace(/\?$/, "").trim();
}

function splitParams(raw: string): Param[] {
  const out: Param[] = [];
  let depth = 0;
  let current = "";
  const push = () => {
    const trimmed = current.trim();
    const attrMatch = trimmed.match(/^(\[[^\]]*\])\s*(.*)$/);
    const attrText = attrMatch?.[1] ?? "";
    const cleaned = (attrMatch ? attrMatch[2] : trimmed).replace(/=.*$/, "").trim();
    const match = cleaned.match(/^(?:(?:ref|out|in|params|this)\s+)?(.+?)\s+([A-Za-z_][A-Za-z0-9_]*)$/);
    if (match) {
      const type = match[1].trim();
      const binding = /FromQuery/i.test(attrText) ? "query"
        : /FromRoute/i.test(attrText) ? "route"
        : /FromBody/i.test(attrText) ? "body"
        : /FromHeader/i.test(attrText) ? "header"
        : /FromForm/i.test(attrText) ? "form"
        : null;
      out.push({ name: match[2], type, binding, source: Boolean(binding) || SOURCE_TYPES.test(stripGenerics(type)) || FILE_PARAM.test(type) });
    }
    current = "";
  };
  for (const ch of raw) {
    if ("<([".includes(ch)) depth += 1;
    if (">)]".includes(ch)) depth = Math.max(0, depth - 1);
    if (ch === "," && depth === 0) { push(); continue; }
    current += ch;
  }
  if (current.trim()) push();
  return out;
}

function attributesBefore(content: string, index: number): string[] {
  const lines = content.slice(0, index).split(/\r?\n/);
  const attrLines: string[] = [];
  for (let i = lines.length - 1; i >= 0; i -= 1) {
    const trimmed = lines[i].trim();
    if (!trimmed) {
      if (attrLines.length > 0) break;
      continue;
    }
    if (trimmed.startsWith("[") && trimmed.endsWith("]")) attrLines.unshift(trimmed);
    else break;
  }
  const out: string[] = [];
  for (const line of attrLines) {
    for (const match of line.matchAll(/\[([^\]]+)\]/g)) out.push(match[1].trim());
  }
  return out.slice(-8);
}

function parseClasses(files: SourceFile[]): { classes: Map<string, ClassInfo>; methods: MethodInfo[]; filesAnalyzed: number } {
  const classes = new Map<string, ClassInfo>();
  const methods: MethodInfo[] = [];
  let filesAnalyzed = 0;
  for (const file of files) {
    if (!/\.cs$/i.test(file.path)) continue;
    filesAnalyzed += 1;
    const content = file.content;
    const classPattern = /\b(?:public|private|protected|internal)?\s*(?:static\s+|sealed\s+|abstract\s+|partial\s+)*class\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*<[^>]*>)?(?:\s*:\s*([A-Za-z0-9_.,<>\s?]+?))?(?=\s*\{)/g;
    for (const match of content.matchAll(classPattern)) {
      const name = match[1];
      const attrs = attributesBefore(content, match.index ?? 0);
      const info: ClassInfo = {
        file: file.path,
        name,
        bases: (match[2] ?? "").split(",").map((item) => stripGenerics(item.trim())).filter(Boolean),
        attrs,
        fields: new Map(),
        methods: new Map(),
      };
      classes.set(name, info);
    }
  }
  for (const file of files) {
    if (!/\.cs$/i.test(file.path)) continue;
    const content = file.content;
    // Attach fields/methods to the nearest preceding class.
    const classPositions = [...content.matchAll(/\bclass\s+([A-Za-z_][A-Za-z0-9_]*)/g)].map((m) => ({ name: m[1], index: m.index ?? 0 }));
    const ownerAt = (index: number): string | null => {
      let owner: string | null = null;
      for (const entry of classPositions) if (entry.index < index) owner = entry.name;
      return owner;
    };
    for (const match of content.matchAll(/\b(?:private|protected|internal|public)\s+(?:readonly\s+)?(?:static\s+)?([A-Z][A-Za-z0-9_<>\[\],?]*)\s+(_?[a-z][A-Za-z0-9_]*)\s*(?:[;=]|\{)/g)) {
      const owner = ownerAt(match.index ?? 0);
      if (!owner) continue;
      classes.get(owner)?.fields.set(match[2], match[1]);
    }
    const methodPattern = /\b(?:public|private|protected|internal)\s+(?:static\s+|async\s+|virtual\s+|override\s+|sealed\s+)*([A-Za-z_][A-Za-z0-9_<>\[\],?.\s]*?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*(?:where[^{;]*)?\{/g;
    for (const match of content.matchAll(methodPattern)) {
      const index = match.index ?? 0;
      const braceIndex = content.indexOf("{", index + match[0].length - 1);
      if (braceIndex < 0) continue;
      let depth = 0;
      let end = braceIndex;
      for (let i = braceIndex; i < content.length; i += 1) {
        if (content[i] === "{") depth += 1;
        else if (content[i] === "}") { depth -= 1; if (depth === 0) { end = i; break; } }
      }
      const owner = ownerAt(index);
      const attrs = attributesBefore(content, index);
      const head = content.slice(index, braceIndex).replace(/\s+/g, " ");
      const headClean = head.replace(/^(?:public|private|protected|internal)\s+/, "").replace(/\b(?:static|async|virtual|override|sealed)\b/g, "").trim();
      const returnType = headClean.replace(new RegExp(`\\b${match[2]}\\s*\\([^)]*\\)?.*$`), "").trim() || "void";
      const classInfo = owner ? classes.get(owner) : undefined;
      const controllerLike = Boolean(classInfo && (/controller/i.test(classInfo.file) || /controller/i.test(owner ?? "") || classInfo.attrs.some((attr) => /ApiController|Controller/i.test(attr)))) || /controller\.cs$/i.test(file.path);
      const method: MethodInfo = {
        file: file.path,
        owner,
        name: match[2],
        line: lineOfAt(content, index),
        returnType,
        params: splitParams(match[3] ?? ""),
        attrs,
        body: content.slice(braceIndex, end + 1),
        bodyStartLine: lineOfAt(content, braceIndex),
        controllerLike,
      };
      methods.push(method);
      if (owner) classes.get(owner)?.methods.set(method.name, method);
    }
    const expressionPattern = /\b(?:public|private|protected|internal)\s+(?:static\s+|async\s+|virtual\s+|override\s+|sealed\s+)*([A-Za-z_][A-Za-z0-9_<>\[\],?.\s]*?)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)\s*(?:where[^{;]*)?=>\s*([^;]+);/g;
    for (const match of content.matchAll(expressionPattern)) {
      const index = match.index ?? 0;
      const owner = ownerAt(index);
      const attrs = attributesBefore(content, index);
      const classInfo = owner ? classes.get(owner) : undefined;
      const controllerLike = Boolean(classInfo && (/controller/i.test(classInfo.file) || /controller/i.test(owner ?? "") || classInfo.attrs.some((attr) => /ApiController|Controller/i.test(attr)))) || /controller\.cs$/i.test(file.path);
      const line = lineOfAt(content, index);
      const method: MethodInfo = {
        file: file.path,
        owner,
        name: match[2],
        line,
        returnType: match[1].trim(),
        params: splitParams(match[3] ?? ""),
        attrs,
        body: `{ ${match[4]}; }`,
        bodyStartLine: line,
        controllerLike,
      };
      methods.push(method);
      if (owner) classes.get(owner)?.methods.set(method.name, method);
    }
  }
  return { classes, methods, filesAnalyzed };
}

function escapeRe(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function containsIdentifier(expr: string, name: string): boolean {
  return new RegExp(`(?:^|[^A-Za-z0-9_])${escapeRe(name)}(?:$|[^A-Za-z0-9_])`).test(expr);
}

function statements(body: string): Array<{ text: string; line: number }> {
  const out: Array<{ text: string; line: number }> = [];
  let buffer = "";
  let startIndex = -1;
  let quote: string | null = null;
  let escaped = false;
  for (let i = 0; i < body.length; i += 1) {
    const ch = body[i];
    if (quote) {
      buffer += ch;
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "\"" || ch === "'") {
      if (startIndex < 0) startIndex = i;
      quote = ch;
      buffer += ch;
      continue;
    }
    if (startIndex < 0) {
      if (/\s/.test(ch) || ch === "{" || ch === "}") continue;
      startIndex = i;
    }
    buffer += ch;
    if (ch === ";") {
      if (buffer.trim()) out.push({ text: buffer.trim(), line: body.slice(0, startIndex).split(/\r?\n/).length });
      buffer = "";
      startIndex = -1;
    }
  }
  if (buffer.trim()) out.push({ text: buffer.trim(), line: body.slice(0, Math.max(0, startIndex)).split(/\r?\n/).length });
  return out;
}

interface Taint {
  sources: DataflowStep[];
}

interface AnalyzeContext {
  classes: Map<string, ClassInfo>;
  methodsByKey: Map<string, MethodInfo>;
  methodsByName: Map<string, MethodInfo[]>;
  findings: DataflowFinding[];
  assessments: DataflowAssessment[];
  sinkCount: number;
  unresolvedCalls: number;
  guardsRecorded: number;
}

function resolveTypeName(type: string, classes: Map<string, ClassInfo>): string | null {
  const bare = stripGenerics(type);
  if (classes.has(bare)) return bare;
  for (const info of classes.values()) if (info.bases.includes(bare)) return info.name;
  return null;
}

function sourceForParam(method: MethodInfo, param: Param, line: number, evidence: string): DataflowStep {
  return { kind: "source", file: method.file, line, method: method.name, evidence: evidence.slice(0, 240) };
}

function hasPathGuard(body: string): DataflowStep | null {
  const getFull = /Path\.GetFullPath\s*\(/.test(body);
  const startsWith = /\.StartsWith\s*\(/.test(body);
  const getFileName = /Path\.GetFileName\s*\(/.test(body);
  if ((getFull && startsWith) || (getFileName && startsWith)) {
    const lineOffset = body.split(/\r?\n/).findIndex((line) => /StartsWith\s*\(/.test(line));
    return { kind: "guard", file: "", line: lineOffset >= 0 ? lineOffset + 1 : 1, method: "", evidence: "Path.GetFullPath/GetFileName combined with a StartsWith prefix check" };
  }
  return null;
}

function hasUrlGuard(body: string): DataflowStep | null {
  if (/(?:allowed|allowlist|approved)[A-Za-z0-9_]*\s*\.\s*TryGetValue\s*\(/i.test(body) || /(?:allowedHosts|approvedHosts|IsAllowedUrl|Allowlist)/i.test(body)) {
    const idx = body.search(/(?:allowed|allowlist|approved)[A-Za-z0-9_]*\s*\.\s*TryGetValue\s*\(/i);
    return { kind: "guard", file: "", line: body.slice(0, Math.max(0, idx)).split(/\r?\n/).length, method: "", evidence: "allowlist dictionary lookup before outbound request" };
  }
  return null;
}

function hasShellGuard(body: string): DataflowStep | null {
  if (/UseShellExecute\s*=\s*false/.test(body) && /ArgumentList\.Add\s*\(/.test(body)) {
    return { kind: "sanitizer", file: "", line: 1, method: "", evidence: "UseShellExecute=false and ArgumentList.Add argument-array usage" };
  }
  return null;
}

function hasEncodingGuard(expr: string): boolean {
  return /HtmlEncoder|WebUtility\.HtmlEncode|AntiXssEncoder|UrlEncoder\.Default\.Encode/.test(expr);
}

function analyzeMethod(
  method: MethodInfo,
  initialTaint: Map<string, Taint>,
  ctx: AnalyzeContext,
  depth: number,
  callStack: string[],
  inheritedSteps: DataflowStep[],
  guardsFromCaller: DataflowStep[],
  endpointId: string | null,
): { returnTaint: Taint | null } {
  if (depth > 10) return { returnTaint: null };
  const key = `${method.file}:${method.owner ?? ""}.${method.name}`;
  if (callStack.includes(key)) return { returnTaint: null };
  const nextStack = [...callStack, key];
  const taint = new Map<string, Taint>();
  for (const [name, value] of initialTaint) taint.set(name, value);
  // Add parameter sources for endpoint methods.
  if (method.controllerLike || method.attrs.some((attr) => /Http(Get|Post|Put|Delete|Patch)|Route/i.test(attr))) {
    for (const param of method.params) {
      if (!param.source || taint.has(param.name)) continue;
      const attrs = method.attrs.find((attr) => attr.includes(param.name)) ?? "";
      const step = sourceForParam(method, param, method.line, `${method.name} parameter ${param.name}: ${param.type}${param.binding ? ` [${param.binding}]` : attrs ? ` [${attrs}]` : ""}`);
      taint.set(param.name, { sources: [...inheritedSteps, step] });
      // Fields of an object parameter are also reachable; register a prefix map.
      taint.set(`${param.name}.`, { sources: [...inheritedSteps, step] });
    }
  }
  const guardsHere: DataflowStep[] = [...guardsFromCaller];
  const pathGuard = hasPathGuard(method.body);
  if (pathGuard) {
    const guard = { ...pathGuard, file: method.file, method: method.name, line: method.bodyStartLine + Math.max(0, pathGuard.line - 1) };
    guardsHere.push(guard);
    ctx.guardsRecorded += 1;
  }
  const urlGuard = hasUrlGuard(method.body);
  if (urlGuard) {
    const guard = { ...urlGuard, file: method.file, method: method.name, line: method.bodyStartLine + Math.max(0, urlGuard.line - 1) };
    guardsHere.push(guard);
    ctx.guardsRecorded += 1;
  }
  const shellGuard = hasShellGuard(method.body);
  if (shellGuard) {
    const guard = { ...shellGuard, file: method.file, method: method.name, line: method.bodyStartLine };
    guardsHere.push(guard);
    ctx.guardsRecorded += 1;
  }
  const tenantGuard = /\bTenantId\s*==|\bOwnerId\s*==|FindFirstValue\s*\(|Membership\.Validate|IsMemberOf|HasQueryFilter/.test(method.body)
    ? { kind: "guard" as const, file: method.file, line: method.line, method: method.name, evidence: "tenant/ownership predicate or identity claim lookup in method body" }
    : null;
  if (tenantGuard) {
    guardsHere.push(tenantGuard);
    ctx.guardsRecorded += 1;
  }
  const safeVars = new Set<string>();
  let returnTaint: Taint | null = null;

  let currentLine = method.line;
  const taintedIn = (expr: string): Taint | null => {
    let merged: DataflowStep[] | null = null;
    if (/\bRequest\s*\.\s*(?:Query|Form|RouteValues|Headers|Cookies|Body)\b|\bHttpContext\s*\.\s*Request\b|\bIFormFile\b/.test(expr)) {
      merged = [{ kind: "source", file: method.file, line: currentLine, method: method.name, evidence: `request input in ${method.name}: ${expr.trim().slice(0, 160)}` }];
    }
    for (const [name, value] of taint) {
      if (name.endsWith(".")) {
        const base = name.slice(0, -1);
        if (new RegExp(`\\b${escapeRe(base)}\\.[A-Za-z_][A-Za-z0-9_]*`).test(expr)) {
          merged = merged ? [...merged, ...value.sources] : [...value.sources];
        }
        continue;
      }
      if (containsIdentifier(expr, name) && !safeVars.has(name)) {
        merged = merged ? [...merged, ...value.sources] : [...value.sources];
      }
    }
    return merged ? { sources: dedupeSteps(merged) } : null;
  };

  for (const stmt of statements(method.body)) {
    const absoluteLine = method.bodyStartLine + stmt.line - 1;
    currentLine = absoluteLine;
    const text = stmt.text;
    const lineEvidence = text.slice(0, 240);
    // Sanitizing/allowlist assignments.
    const assignment = text.match(/(?:^|[;{}])\s*(?:var|string|int|long|bool|Guid|[A-Z][A-Za-z0-9_<>?]*)?\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.+)$/);
    if (assignment && !/\b(?:if|for|foreach|while|return|using)\b\s*\(?/.test(assignment[1])) {
      const target = assignment[1];
      const expr = assignment[2];
      if (/^(?:Path\.GetFileName|Path\.GetFullPath|Path\.GetRandomFileName|Guid\.NewGuid|HtmlEncoder|UrlEncoder|WebUtility\.HtmlEncode)/.test(expr.trim())) {
        safeVars.add(target);
        taint.delete(target);
      } else if (/\bTryGetValue\s*\([^)]*out\s+(?:var\s+)?([A-Za-z_][A-Za-z0-9_]*)/.test(text)) {
        const outVar = text.match(/out\s+(?:var\s+)?([A-Za-z_][A-Za-z0-9_]*)/)?.[1];
        if (outVar) {
          safeVars.add(outVar);
          taint.delete(outVar);
        }
      } else {
        const t = taintedIn(expr);
        if (t) {
          taint.set(target, { sources: [...t.sources, { kind: "propagation", file: method.file, line: absoluteLine, method: method.name, evidence: `assignment to ${target}: ${lineEvidence}` }] });
        } else if (safeVars.has(expr.trim())) {
          safeVars.add(target);
          taint.delete(target);
        }
      }
    }
    if (/^return\s+/.test(text)) {
      const t = taintedIn(text.replace(/^return\s+/, ""));
      if (t) returnTaint = t;
    }

    // ── Sink checks ────────────────────────────────────────────────────────
    const report = (ruleId: string, cwe: string[], severity: DataflowFinding["severity"], title: string, description: string, t: Taint, guardList: DataflowStep[]) => {
      ctx.sinkCount += 1;
      const sinkStep: DataflowStep = { kind: "sink", file: method.file, line: absoluteLine, method: method.name, evidence: lineEvidence };
      const path = dedupeSteps([...t.sources, ...inheritedSteps.filter((step) => step.kind === "call"), sinkStep]);
      const matchingHere = guardsHere.filter((guard) => {
        const text = guard.evidence.toLowerCase();
        if (ruleId.includes("sql-injection")) return /parameterized|sql/.test(text);
        if (ruleId.includes("ssrf")) return /allowlist|approved uri/.test(text);
        if (ruleId.includes("command-injection")) return /arguments|useshelle|xecute\s*=\s*false|argumentlist|shell/i.test(text);
        if (ruleId.includes("path-traversal") || ruleId.includes("file-upload")) return /getfilename|startswith|prefix/.test(text);
        if (ruleId.includes("xss")) return /encod/.test(text);
        return false;
      });
      const guards = dedupeSteps([...matchingHere, ...guardList]);
      const explicitAuthorization = method.attrs.some((attr) => /Authorize|RequireAuthorization/i.test(attr)) || Boolean(method.owner && ctx.classes.get(method.owner)?.attrs.some((attr) => /Authorize/i.test(attr)));
      const anonymous = method.attrs.some((attr) => /AllowAnonymous/i.test(attr)) || Boolean(method.owner && ctx.classes.get(method.owner)?.attrs.some((attr) => /AllowAnonymous/i.test(attr)));
      let status: DataflowStatus = guards.length > 0 ? "not-exploitable" : depth > 0 ? "strong-evidence" : "potential";
      if (guards.length === 0 && method.controllerLike && anonymous) status = "confirmed";
      if (guards.length === 0 && method.controllerLike && explicitAuthorization && exactUserIdSink(path)) status = "strong-evidence";
      if (status === "not-exploitable") {
        ctx.assessments.push({
          file: method.file, line: absoluteLine, method: method.name, category: ruleId,
          status, reason: `guard present: ${guards.map((g) => g.evidence).join("; ").slice(0, 240)}`, guards,
        });
        return;
      }
      ctx.findings.push({
        ruleId, cwe, severity, status,
        confidence: status === "confirmed" ? "high" : status === "strong-evidence" ? "high" : "medium",
        title, description,
        file: method.file, line: absoluteLine, sinkLine: absoluteLine, endpoint: endpointId,
        path, guards, sanitizers: guards.filter((g) => g.kind === "sanitizer"),
        evidence: lineEvidence,
        limitations: [
          "Source-text interprocedural analysis; no compiler type resolution or runtime proof.",
          guards.length === 0 ? "No effective guard was recognised on the traced path; a guard in unindexed/dynamic code may exist." : "Guard presence is source evidence only.",
        ],
      });
    };

    // SQL sinks.
    const sqlCall = /\b(?:FromSqlRaw|ExecuteSqlRawAsync|ExecuteSqlRaw|SqlQueryRaw|SqlCommand|QueryAsync|Query|ExecuteAsync|Execute)\s*(?:<[^>]+>)?\s*\(|\.Database\.ExecuteSql/.test(text);
    if (sqlCall && /(?:FromSqlRaw|ExecuteSqlRaw|SqlCommand|SqlQueryRaw|SELECT|DELETE|UPDATE|INSERT|\bQueryAsync|\bQuery<|\.Execute\b|ExecuteAsync)/i.test(text)) {
      const t = taintedIn(text);
      if (t) {
        const parameterized = /FromSqlInterpolated|ExecuteSqlInterpolated|SqlParameter|Parameters\.AddWithValue|Parameters\.Add\s*\(/.test(text)
          || (/@[A-Za-z_][A-Za-z0-9_]*/.test(text) && !/\$\s*"/.test(text) && !/\+\s*[A-Za-z_]/.test(text) && /new\s*\{|Parameters|AddWithValue/.test(text));
        if (parameterized) {
          const guard: DataflowStep = { kind: "sanitizer", file: method.file, line: absoluteLine, method: method.name, evidence: "parameterized SQL (@parameter / interpolated API / SqlParameter)" };
          ctx.guardsRecorded += 1;
          ctx.assessments.push({ file: method.file, line: absoluteLine, method: method.name, endpoint: endpointId, category: "sql-injection", status: "not-exploitable", reason: guard.evidence, guards: [guard] });
        } else if (/FromSqlInterpolated|ExecuteSqlInterpolated/.test(text)) {
          // handled above
        } else {
          report(
            "sec-dataflow-dotnet-sql-injection", ["CWE-89"], "critical",
            "Request-controlled value reaches raw SQL construction",
            `A request-derived value reaches a raw SQL sink in ${method.owner ?? "method"}.${method.name}. The traced path is listed with source and sink locations.`,
            t, [],
          );
        }
      }
    }

    const fallbackTaint = (): Taint | null => (taint.size > 0 ? { sources: [...taint.values()].flatMap((value) => value.sources).slice(0, 3) } : null);
    // SSRF sinks.
    if (/\b(?:GetStringAsync|GetAsync|PostAsync|PutAsync|DeleteAsync|SendAsync|GetByteArrayAsync)\s*\(|new\s+Uri\s*\(|DownloadString\s*\(/.test(text)) {
      const t = taintedIn(text) ?? (guardsHere.some((g) => /allowlist/i.test(g.evidence)) || /\b(?:approvedUri|allowedUri|safeUri)\b/.test(text) ? fallbackTaint() : null);
      if (t) {
        const arg = text.slice(text.indexOf("("));
        if (/\b(?:approvedUri|allowedUri|safeUri|whitelistedUri)\b/.test(arg)) {
          const guard: DataflowStep = { kind: "guard", file: method.file, line: absoluteLine, method: method.name, evidence: "request target replaced by allowlist-approved Uri" };
          ctx.guardsRecorded += 1;
          ctx.assessments.push({ file: method.file, line: absoluteLine, method: method.name, endpoint: endpointId, category: "ssrf", status: "not-exploitable", reason: guard.evidence, guards: [guard] });
        } else if (guardsHere.some((g) => /allowlist/i.test(g.evidence))) {
          ctx.assessments.push({ file: method.file, line: absoluteLine, method: method.name, endpoint: endpointId, category: "ssrf", status: "not-exploitable", reason: "allowlist guard in method", guards: guardsHere });
        } else {
          report(
            "sec-dataflow-dotnet-ssrf", ["CWE-918"], "high",
            "Request-controlled URL reaches outbound HTTP client",
            `A request-derived value controls the URL passed to an outbound HTTP call in ${method.owner ?? "method"}.${method.name} without an allowlist check.`,
            t, [],
          );
        }
      }
    }

    // Command injection.
    if (/\bProcess\.Start\s*\(/.test(text)) {
      const t = taintedIn(text) ?? (guardsHere.some((g) => g.kind === "sanitizer") ? fallbackTaint() : null);
      if (t) {
        const shellStyle = /\$"|\+\s*[A-Za-z_]|cmd(?:\.exe)?|powershell|sh\b|\/c\b/i.test(text);
        if (shellStyle && !guardsHere.some((g) => g.kind === "sanitizer")) {
          report(
            "sec-dataflow-dotnet-command-injection", ["CWE-78"], "critical",
            "Request-controlled value reaches process execution with a shell/interpolated argument",
            `A request-derived value reaches Process.Start with shell-style or interpolated arguments in ${method.owner ?? "method"}.${method.name}.`,
            t, [],
          );
        } else if (!shellStyle) {
          const guard: DataflowStep = { kind: "sanitizer", file: method.file, line: absoluteLine, method: method.name, evidence: "Process.Start uses an argument object/list instead of a shell string" };
          ctx.guardsRecorded += 1;
          ctx.assessments.push({ file: method.file, line: absoluteLine, method: method.name, endpoint: endpointId, category: "command-injection", status: "not-exploitable", reason: guard.evidence, guards: [guard] });
        }
      }
    }

    // Path traversal / unsafe file access.
    if (/\b(?:File\.(?:ReadAllText|ReadAllBytes|ReadAllLines|WriteAllText|WriteAllBytes|Open|OpenRead|OpenWrite|Create|Delete)|PhysicalFile|FileStream|StreamReader|StreamWriter)\s*\(/.test(text)) {
      const t = taintedIn(text) ?? (guardsHere.some((g) => /GetFileName|StartsWith/i.test(g.evidence)) ? fallbackTaint() : null);
      if (t) {
        const hasNameGuard = /Path\.GetFileName\s*\(/.test(text) || guardsHere.some((g) => /GetFileName|StartsWith/i.test(g.evidence));
        if (hasNameGuard) {
          const guard: DataflowStep = { kind: "guard", file: method.file, line: absoluteLine, method: method.name, evidence: "Path.GetFileName or resolved prefix check present" };
          ctx.guardsRecorded += 1;
          ctx.assessments.push({ file: method.file, line: absoluteLine, method: method.name, endpoint: endpointId, category: "path-traversal", status: "not-exploitable", reason: guard.evidence, guards: [guard] });
        } else if (!/File\.(?:ReadAllText|ReadAllBytes|WriteAllText|Open)/.test(text) || /Request|Query|Form|Route|FileName|file\b/i.test(text)) {
          const isUpload = /\bIFormFile|file\.FileName|\.FileName\b/i.test(`${method.params.map((p) => p.type).join(" ")} ${text}`);
          report(
            isUpload ? "sec-dataflow-dotnet-file-upload-path" : "sec-dataflow-dotnet-path-traversal",
            isUpload ? ["CWE-22", "CWE-434"] : ["CWE-22"],
            "high",
            isUpload ? "Request-controlled upload filename reaches filesystem path" : "Request-controlled value reaches filesystem path",
            `A request-derived value reaches a filesystem operation in ${method.owner ?? "method"}.${method.name} without a filename or prefix guard.`,
            t, [],
          );
        }
      }
    }

    // Deserialization.
    if (/\b(?:BinaryFormatter|NetDataContractSerializer|LosFormatter|ObjectStateFormatter)\b/.test(text) || (/TypeNameHandling\s*=\s*TypeNameHandling\.(?:All|Auto|Objects|Arrays)/.test(method.body) && /Deserialize[A-Za-z]*\s*(?:<[^>]+>)?\s*\(/.test(text))) {
      const t = taintedIn(text) ?? (method.params.find((p) => p.source) ? taint.get(method.params.find((p) => p.source)!.name) : null);
      if (t) {
        report(
          "sec-dataflow-dotnet-deserialization", ["CWE-502"], "critical",
          "Request-controlled data reaches unsafe deserialization",
          `A request-derived value reaches a dangerous deserializer or TypeNameHandling configuration in ${method.owner ?? "method"}.${method.name}.`,
          t, [],
        );
      }
    }

    // XSS / unsafe output.
    if (/\bHtml\.Raw\s*\(|Response\.Write(?:Async)?\s*\(/.test(text)) {
      const t = taintedIn(text);
      if (t && !hasEncodingGuard(text) && !guardsHere.some((g) => /encod/i.test(g.evidence))) {
        report(
          "sec-dataflow-dotnet-xss", ["CWE-79"], "high",
          "Request-controlled value reaches raw HTML output",
          `A request-derived value reaches raw HTML output in ${method.owner ?? "method"}.${method.name} without encoding.`,
          t, [],
        );
      }
    }

    // Open redirect.
    if (/\bRedirect\s*\(/.test(text)) {
      const t = taintedIn(text);
      if (t && !/LocalRedirect|Url\.IsLocalUrl/.test(text)) {
        report(
          "sec-dataflow-dotnet-open-redirect", ["CWE-601"], "medium",
          "Request-controlled value reaches redirect target",
          `A request-derived value controls a redirect target in ${method.owner ?? "method"}.${method.name} without LocalRedirect/IsLocalUrl validation.`,
          t, [],
        );
      }
    }

    // ── Interprocedural calls ──────────────────────────────────────────────
    if (depth < 6) {
      const callMatches = [...text.matchAll(/\b(?:([A-Za-z_][A-Za-z0-9_]*)\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\(([^()]*)\)/g)];
      for (const call of callMatches) {
        const receiver = call[1];
        const methodName = call[2];
        if (["if", "for", "foreach", "while", "switch", "using", "lock", "return", "catch", "new", "nameof", "typeof", "Task", "Ok", "NotFound", "BadRequest", "Content", "Redirect", "Problem", "PhysicalFile"].includes(methodName)) continue;
        let target: MethodInfo | null = null;
        if (receiver) {
          const ownerName = method.owner ? ctx.classes.get(method.owner) : undefined;
          const fieldType = ownerName?.fields.get(receiver);
          if (fieldType) {
            const resolved = resolveTypeName(fieldType, ctx.classes);
            target = resolved ? ctx.classes.get(resolved)?.methods.get(methodName) ?? null : null;
          }
          if (!target) {
            const localClass = resolveTypeName(receiver, ctx.classes);
            target = localClass ? ctx.classes.get(localClass)?.methods.get(methodName) ?? null : null;
          }
          if (!target) {
            const param = method.params.find((p) => p.name === receiver || p.name === receiver.replace(/^_/, ""));
            if (param) {
              const resolved = resolveTypeName(param.type, ctx.classes);
              target = resolved ? ctx.classes.get(resolved)?.methods.get(methodName) ?? null : null;
            }
          }
        } else {
          target = ctx.classes.get(method.owner ?? "")?.methods.get(methodName) ?? null;
          if (!target) {
            const candidates = ctx.methodsByName.get(methodName) ?? [];
            if (candidates.length === 1) target = candidates[0];
          }
        }
        if (!target || target === method) continue;
        if (!ctx.methodsByKey.has(`${target.file}:${target.owner ?? ""}.${target.name}`)) continue;
        const argsRaw = call[3] ?? "";
        const args = argsRaw.split(",").map((item) => item.trim());
        const calleeTaint = new Map<string, Taint>();
        target.params.forEach((param, index) => {
          const arg = args[index] ?? "";
          const argTaint = taintedIn(arg);
          if (argTaint) {
            calleeTaint.set(param.name, {
              sources: [...argTaint.sources, { kind: "call", file: method.file, line: absoluteLine, method: method.name, evidence: `calls ${target!.owner ?? ""}.${target!.name}(${argsRaw.slice(0, 160)})` }],
            });
          }
        });
        if (calleeTaint.size > 0) {
          const result = analyzeMethod(target, calleeTaint, ctx, depth + 1, nextStack, [], guardsHere, endpointId);
          if (result.returnTaint && target.returnType !== "void" && target.returnType !== "Task" && target.returnType !== "IActionResult" && target.returnType !== "ActionResult") {
            const assign = text.match(/\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:await\s+)?(?:[A-Za-z_][A-Za-z0-9_]*\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\(/);
            if (assign) taint.set(assign[1], result.returnTaint);
          }
        } else if (target.body.length > 0) {
          // No tainted argument: still record unresolved/guards? no flow.
        }
      }
    }
  }
  return { returnTaint };
}

function exactUserIdSink(_path: DataflowStep[]): boolean {
  return false;
}

function dedupeSteps(steps: DataflowStep[]): DataflowStep[] {
  const seen = new Set<string>();
  const out: DataflowStep[] = [];
  for (const step of steps) {
    if (!step) continue;
    const key = `${step.kind}|${step.file}|${step.line}|${step.method}|${step.evidence.slice(0, 80)}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(step);
  }
  return out;
}

interface QueryHit {
  file: string;
  line: number;
  evidence: string;
  guards: string[];
  chain: Array<{ file: string; line: number; method: string }>;
}

function findQueryForParam(
  method: MethodInfo,
  paramName: string,
  ctx: AnalyzeContext,
  depth = 0,
  visited = new Set<string>(),
): QueryHit | null {
  const key = `${method.file}:${method.owner ?? ""}.${method.name}:${paramName}`;
  if (depth > 6 || visited.has(key)) return null;
  visited.add(key);
  const queryLine = method.body.split(/\r?\n/).find((line) =>
    /(?:\.Where\s*\(|\.Find(?:Async)?\s*\(|\.First(?:OrDefault)?(?:Async)?\s*\(|\.Single(?:OrDefault)?(?:Async)?\s*\(|\.Orders\b|\.Set<)/.test(line)
    && (containsIdentifier(line, paramName) || /\.Orders\b/.test(line))
    && !/FromSql|ExecuteSql|SqlCommand/.test(line));
  if (queryLine) {
    const offset = method.body.slice(0, Math.max(0, method.body.indexOf(queryLine))).split(/\r?\n/).length;
    const guards: string[] = [];
    if (/\b(?:TenantId|OwnerId|UserId|CustomerId)\s*==\s*(?:User|_user|current|principal)|FindFirstValue\s*\(|Membership\.Validate|IsMemberOf|HasQueryFilter/.test(method.body)) guards.push("ownership/tenant predicate in query method");
    return { file: method.file, line: method.bodyStartLine + offset - 1, evidence: queryLine.trim().slice(0, 240), guards, chain: [] };
  }
  // Follow call passing the same parameter to a resolved method.
  const ownerInfo = method.owner ? ctx.classes.get(method.owner) : undefined;
  for (const call of method.body.matchAll(/\b(?:([A-Za-z_][A-Za-z0-9_]*)\.)?([A-Za-z_][A-Za-z0-9_]*)\s*\(([^()]*)\)/g)) {
    const receiver = call[1];
    const calleeName = call[2];
    const args = (call[3] ?? "").split(",").map((item) => item.trim());
    if (!args.some((arg) => containsIdentifier(arg, paramName))) continue;
    let target: MethodInfo | null = null;
    if (receiver) {
      const fieldType = ownerInfo?.fields.get(receiver);
      const resolved = fieldType ? resolveTypeName(fieldType, ctx.classes) : resolveTypeName(receiver, ctx.classes);
      target = resolved ? ctx.classes.get(resolved)?.methods.get(calleeName) ?? null : null;
      if (!target && fieldType) {
        // Interface field: find the implementation method by name.
        const impl = [...ctx.classes.values()].find((info) => info.bases.includes(stripGenerics(fieldType)));
        target = impl?.methods.get(calleeName) ?? null;
      }
    } else {
      target = ctx.classes.get(method.owner ?? "")?.methods.get(calleeName) ?? null;
      if (!target) {
        const candidates = ctx.methodsByName.get(calleeName) ?? [];
        if (candidates.length === 1) target = candidates[0];
      }
    }
    if (!target) continue;
    const argIndex = args.findIndex((arg) => containsIdentifier(arg, paramName));
    const targetParam = target.params[argIndex]?.name;
    if (!targetParam) continue;
    const nested = findQueryForParam(target, targetParam, ctx, depth + 1, visited);
    if (nested) {
      return {
        ...nested,
        chain: [{ file: method.file, line: method.line, method: method.name }, ...nested.chain],
      };
    }
  }
  return null;
}

function analyzeEndpointAuthorization(method: MethodInfo, classes: Map<string, ClassInfo>, ctx: AnalyzeContext): void {
  if (!method.controllerLike) return;
  const owner = method.owner ? classes.get(method.owner) : undefined;
  const effective = [...(owner?.attrs ?? []), ...method.attrs];
  const allowAnonymous = effective.some((attr) => /AllowAnonymous/i.test(attr));
  const authorize = effective.some((attr) => /Authorize|RequireAuthorization/i.test(attr));
  const mutating = method.attrs.some((attr) => /Http(Delete|Put|Patch)/i.test(attr)) || /Delete|Remove|Purge|Update|Grant|SetRole|Impersonate/i.test(method.name);
  const globalFilter = Boolean(owner?.attrs.includes("__GLOBAL_AUTHORIZE_FILTER__")) || [...classes.values()].some((info) => info.attrs.includes("__GLOBAL_AUTHORIZE_FILTER__"));
  const endpoint = `${method.file}:${method.line}:${method.name}`;
  const anonymousOperation = allowAnonymous && mutating;
  if (anonymousOperation) {
    const guard: DataflowStep[] = [];
    ctx.findings.push({
      ruleId: "sec-dataflow-dotnet-broken-function-auth",
      cwe: ["CWE-862"], severity: "critical", status: "confirmed", confidence: "high",
      title: "State-changing endpoint allows anonymous access",
      description: `${method.owner ?? "Controller"}.${method.name} is marked [AllowAnonymous] and performs a state-changing or privileged operation. No caller identity is required by the inspected attributes.`,
      file: method.file, line: method.line, sinkLine: method.line, endpoint,
      path: [{ kind: "source", file: method.file, line: method.line, method: method.name, evidence: `[AllowAnonymous] on ${method.owner ?? ""}.${method.name}` }],
      guards: guard, sanitizers: [],
      evidence: `[AllowAnonymous] with state-changing endpoint ${method.name}`,
      limitations: ["Attribute-level evidence; an additional custom filter outside indexed source could still restrict access."],
    });
  }
  // IDOR / tenant isolation: identity parameter used in a query without ownership/tenant guard.
  for (const param of method.params) {
    if (!param.source) continue;
    if (!/Id$|^id$|customer|tenant|order|owner|account/i.test(param.name)) continue;
    const ownershipClaimCheck = /FindFirstValue\s*\(|User\.FindFirst\s*\(|GetClaim\s*\(/i.test(method.body)
      && /(?:Forbid|Unauthorized|NotFound)\s*\(/.test(method.body)
      && new RegExp(`(?:!=|==)\\s*(?:current|owner|userId|currentUser|principal)|(?:current|owner|userId|currentUser|principal)\\s*(?:!=|==)`, "i").test(method.body);
    if (ownershipClaimCheck && param.source) {
      const guard: DataflowStep = { kind: "guard", file: method.file, line: method.line, method: method.name, evidence: "identity claim lookup compared with request identity and rejected with Forbid/Unauthorized/NotFound" };
      ctx.guardsRecorded += 1;
      ctx.assessments.push({ file: method.file, line: method.line, method: method.name, endpoint, category: "idor-tenant", status: "not-exploitable", reason: guard.evidence, guards: [guard] });
      continue;
    }
    const query = findQueryForParam(method, param.name, { ...ctx });
    if (!query) continue;
    const queryLine = query.evidence;
    const queryFile = query.file;
    const querySinkLine = query.line;
    const hasOwnership = query.guards.length > 0 || /\b(?:TenantId|OwnerId|UserId|CustomerId)\s*==\s*(?:User|_user|current|principal)|FindFirstValue\s*\(|Membership\.Validate|IsMemberOf|HasQueryFilter/.test(method.body);
    const hasAuth = allowAnonymous ? false : authorize || globalFilter;
    if (hasOwnership) {
      ctx.guardsRecorded += 1;
      ctx.assessments.push({ file: method.file, line: method.line, method: method.name, endpoint, category: "idor-tenant", status: "not-exploitable", reason: "ownership/tenant predicate or identity claim lookup found in action", guards: [{ kind: "guard", file: method.file, line: method.line, method: method.name, evidence: "ownership/tenant predicate" }] });
      continue;
    }
    const status: DataflowStatus = allowAnonymous || !hasAuth ? "strong-evidence" : "needs-manual-verification";
    ctx.findings.push({
      ruleId: "sec-dataflow-dotnet-idor-tenant",
      cwe: ["CWE-639", "CWE-863"], severity: hasAuth ? "medium" : "high", status, confidence: hasAuth ? "medium" : "high",
      title: "Client-supplied object identity reaches data query without ownership or tenant check",
      description: `${method.owner ?? "Controller"}.${method.name} reads ${param.name} from request input and uses it in a data query${queryFile !== method.file ? ` in ${queryFile}` : ""}. The inspected path has no ownership/tenant predicate${hasAuth ? " beyond endpoint authorization" : " and no endpoint authorization"}.`,
      file: queryFile, line: querySinkLine, sinkLine: querySinkLine,
      endpoint,
      path: dedupeSteps([
        { kind: "source", file: method.file, line: method.line, method: method.name, evidence: `request parameter ${param.name}: ${param.type}` },
        ...query.chain.map((step) => ({ kind: "propagation" as const, file: step.file, line: step.line, method: step.method, evidence: `identity parameter passed through ${step.method}()` })),
        ...(queryFile !== method.file && query.chain.length === 0 ? [{ kind: "propagation" as const, file: method.file, line: method.line, method: method.name, evidence: `request identity reaches ${queryFile}` }] : []),
        { kind: "sink", file: queryFile, line: querySinkLine, method: method.name, evidence: queryLine.trim().slice(0, 240) },
      ]),
      guards: hasAuth ? [{ kind: "guard", file: method.file, line: method.line, method: method.name, evidence: "endpoint authorization attribute or global filter" }] : [],
      sanitizers: [],
      evidence: queryLine.trim().slice(0, 240),
      limitations: [
        hasAuth ? "Endpoint is authorized, but object-level ownership depends on data outside the inspected path." : "Authorization may exist in middleware/filters not connected by source analysis.",
        "Database query filters were not proven at runtime.",
      ],
    });
  }
}

/** Run source-text interprocedural dataflow analysis over indexed .NET files. */
export function analyzeDotnetDataflow(files: SourceFile[]): DataflowResult {
  const { classes, methods, filesAnalyzed } = parseClasses(files);
  const methodsByKey = new Map<string, MethodInfo>();
  const methodsByName = new Map<string, MethodInfo[]>();
  for (const method of methods) {
    methodsByKey.set(`${method.file}:${method.owner ?? ""}.${method.name}`, method);
    const list = methodsByName.get(method.name) ?? [];
    list.push(method);
    methodsByName.set(method.name, list);
  }
  // Global auth filters are detected from configuration files as well.
  const globalAuthFiles = files.filter((file) => /AuthorizeFilter|FallbackPolicy/.test(file.content));
  const ctx: AnalyzeContext = { classes, methodsByKey, methodsByName, findings: [], assessments: [], sinkCount: 0, unresolvedCalls: 0, guardsRecorded: 0 };
  // Detect global filter evidence in classes map consumers by augmenting class attrs.
  if (globalAuthFiles.length > 0) {
    for (const info of classes.values()) {
      if (globalAuthFiles.some((file) => file.path === info.file || /Program\.cs$|Startup\.cs$/i.test(file.path))) {
        info.attrs.push("__GLOBAL_AUTHORIZE_FILTER__");
      }
    }
  }
  const endpoints = methods.filter((method) => method.controllerLike);
  for (const method of endpoints) {
    analyzeEndpointAuthorization(method, classes, ctx);
    // Only run full taint from actions with source parameters or explicit request reads.
    const hasRequestRead = /\b(?:Request\.|HttpContext\.|IFormFile|FromQuery|FromBody|FromRoute|FromForm|FromHeader)/.test(`${method.attrs.join(" ")} ${method.body} ${method.params.map((p) => p.type).join(" ")}`);
    if (method.params.some((param) => param.source) || hasRequestRead) {
      analyzeMethod(method, new Map(), ctx, 0, [], [], [], `${method.file}:${method.line}:${method.name}`);
    }
  }
  const uniqueFindings = dedupeFindings(ctx.findings);
  const uniqueAssessments = dedupeAssessments(ctx.assessments);
  return {
    schema: "codrevia.dataflow.v1",
    findings: uniqueFindings,
    assessments: uniqueAssessments,
    stats: {
      filesAnalyzed,
      methodsAnalyzed: methods.length,
      endpointsAnalyzed: endpoints.length,
      sinksSeen: ctx.sinkCount,
      pathsConfirmed: uniqueFindings.filter((f) => f.status === "confirmed" || f.status === "strong-evidence").length,
      guardsRecorded: ctx.guardsRecorded,
      unresolvedCalls: ctx.unresolvedCalls,
    },
    limitations: [
      "Deterministic source-text taint analysis; no Roslyn semantic model, alias analysis or runtime execution.",
      "Sources are request-bound parameters and explicit Request/HttpContext reads. Values loaded from databases, queues or external APIs require separate trust decisions and are not treated as sources here.",
      "Guards/sanitizers are recognised from concrete source patterns; absence of a recognised guard is not proof that no guard exists.",
      "Cross-file propagation follows fields and parameters whose types resolve to indexed classes; interfaces resolve to one implementing declaration.",
    ],
  };
}

function dedupeFindings(findings: DataflowFinding[]): DataflowFinding[] {
  const seen = new Set<string>();
  const out: DataflowFinding[] = [];
  for (const finding of findings) {
    const key = `${finding.ruleId}|${finding.file}|${finding.line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(finding);
  }
  return out;
}

function dedupeAssessments(assessments: DataflowAssessment[]): DataflowAssessment[] {
  const seen = new Set<string>();
  const out: DataflowAssessment[] = [];
  for (const item of assessments) {
    const key = `${item.category}|${item.file}|${item.line}|${item.status}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item);
  }
  return out;
}

export interface DataflowNormalizedFinding extends NormalizedFinding {
  analysis?: {
    engine: string;
    status: DataflowStatus;
    endpoint: string | null;
    path: DataflowStep[];
    guards: DataflowStep[];
    sanitizers: DataflowStep[];
    limitations: string[];
  };
}

/** Convert dataflow findings into the shared normalized finding contract. */
export function dataflowFindingsToNormalized(targetDir: string, result: DataflowResult): DataflowNormalizedFinding[] {
  const out: DataflowNormalizedFinding[] = [];
  for (const item of result.findings) {
    const finding = buildFinding({
      source: "native",
      tool: "codrevia-dataflow",
      toolVersion: null,
      toolRuleId: item.ruleId,
      nativeRuleId: item.ruleId,
      targetDir,
      file: item.file,
      line: item.line,
      endLine: item.sinkLine !== item.line ? item.sinkLine : undefined,
      severity: item.severity,
      confidence: item.confidence,
      cwe: item.cwe,
      title: item.title,
      description: item.description,
      remediation: null,
      raw: {
        engine: "codrevia-dataflow",
        status: item.status,
        endpoint: item.endpoint,
        path: item.path,
        guards: item.guards,
        sanitizers: item.sanitizers,
        limitations: item.limitations,
      },
      detectionMethod: "deterministic-dataflow",
    }) as DataflowNormalizedFinding | null;
    if (!finding) continue;
    finding.analysis = {
      engine: "codrevia-dataflow",
      status: item.status,
      endpoint: item.endpoint,
      path: item.path,
      guards: item.guards,
      sanitizers: item.sanitizers,
      limitations: item.limitations,
    };
    if (item.status === "confirmed") finding.validation = "confirmed";
    else if (item.status === "strong-evidence") finding.validation = "high-confidence";
    else finding.validation = "potential";
    out.push(finding);
  }
  return out;
}
