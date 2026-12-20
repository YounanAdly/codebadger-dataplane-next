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
  endpoints?: any[];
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
  visibility: "public" | "private" | "protected" | "internal";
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
const ARCHIVE_PARAM = /ZipArchive(?:Entry)?|TarArchive|ArchiveEntry/i;
const DATABASE_TYPES = /(?:DbCommand|SqlCommand|NpgsqlCommand|MySqlCommand|OracleCommand|DbConnection|SqlConnection|NpgsqlConnection|MySqlConnection|OracleConnection|IDbConnection|DbContext|Database)/i;

function hasSecurityRelevantSink(body: string): boolean {
  return /(?:DbCommand|SqlCommand|CommandText|FromSql|ExecuteSql|QueryAsync|\b(?:ExecuteAsync|Execute)\s*\(|ProcessStartInfo|Process\.Start|HttpClient|HttpRequestMessage|GetStringAsync|GetAsync|SendAsync|new\s+Uri\s*\(|File\.(?:ReadAll|WriteAll|Open|Create|Delete)|ExtractToFile|PhysicalFile|FileStream|Html\.Raw|HtmlString|MarkupString|Response\.Write|\bContent\s*\()/i.test(body);
}

function isStandaloneExternalBoundary(method: MethodInfo): boolean {
  return method.visibility === "public"
    && !method.controllerLike
    && method.params.some((param) => param.source || ARCHIVE_PARAM.test(param.type))
    && (hasSecurityRelevantSink(method.body) || /ProcessStartInfo/i.test(method.returnType));
}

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
      out.push({ name: match[2], type, binding, source: Boolean(binding) || SOURCE_TYPES.test(stripGenerics(type)) || FILE_PARAM.test(type) || ARCHIVE_PARAM.test(type) });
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
      const visibility = (match[0].match(/\b(public|private|protected|internal)\b/)?.[1] ?? "private") as MethodInfo["visibility"];
      const method: MethodInfo = {
        file: file.path,
        owner,
        name: match[2],
        visibility,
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
      const visibility = (match[0].match(/\b(public|private|protected|internal)\b/)?.[1] ?? "private") as MethodInfo["visibility"];
      const method: MethodInfo = {
        file: file.path,
        owner,
        name: match[2],
        visibility,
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

function statements(body: string): Array<{ text: string; line: number; depth: number }> {
  const out: Array<{ text: string; line: number; depth: number }> = [];
  let buffer = "";
  let startIndex = -1;
  let startDepth = 0;
  let braceDepth = 0;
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
      if (startIndex < 0) { startIndex = i; startDepth = braceDepth; }
      quote = ch;
      buffer += ch;
      continue;
    }
    if (ch === "{") {
      if (startIndex < 0) { braceDepth += 1; continue; }
      braceDepth += 1;
      buffer += ch;
      continue;
    }
    if (ch === "}") {
      braceDepth = Math.max(0, braceDepth - 1);
      if (startIndex < 0) continue;
      buffer += ch;
      continue;
    }
    if (startIndex < 0) {
      if (/\s/.test(ch)) continue;
      startIndex = i;
      startDepth = braceDepth;
    }
    buffer += ch;
    if (ch === ";") {
      if (buffer.trim()) out.push({ text: buffer.trim(), line: body.slice(0, startIndex).split(/\r?\n/).length, depth: startDepth });
      buffer = "";
      startIndex = -1;
    }
  }
  if (buffer.trim()) out.push({ text: buffer.trim(), line: body.slice(0, Math.max(0, startIndex)).split(/\r?\n/).length, depth: startDepth });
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

function receiverType(receiver: string, method: MethodInfo, ctx: AnalyzeContext): string | null {
  const param = method.params.find((item) => item.name === receiver || item.name === receiver.replace(/^_/, ""));
  if (param) return param.type;
  const owner = method.owner ? ctx.classes.get(method.owner) : undefined;
  return owner?.fields.get(receiver) ?? owner?.fields.get(receiver.replace(/^_/, "")) ?? null;
}

function isDatabaseReceiver(receiver: string | null, method: MethodInfo, ctx: AnalyzeContext): boolean {
  if (!receiver) return false;
  const type = receiverType(receiver, method, ctx);
  if (type && DATABASE_TYPES.test(type)) return true;
  const declaration = new RegExp(`(?:DbCommand|SqlCommand|DbConnection|IDbConnection|DbContext|Database)\\s+${escapeRe(receiver)}\\b`, "i");
  return declaration.test(method.body);
}

function isTypedSqlCall(text: string, method: MethodInfo, ctx: AnalyzeContext): boolean {
  const match = text.match(/\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*(?:ExecuteAsync|Execute|QueryAsync|Query)\s*(?:<[^>]+>)?\s*\(/);
  return Boolean(match && isDatabaseReceiver(match[1], method, ctx));
}

function sqlAssignment(text: string, method: MethodInfo, ctx: AnalyzeContext): { receiver: string; expression: string } | null {
  const match = text.match(/\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*CommandText\s*=\s*([\s\S]+)$/);
  if (!match || !isDatabaseReceiver(match[1], method, ctx)) return null;
  return { receiver: match[1], expression: match[2] };
}

function sqlParameterBinding(method: MethodInfo, receiver: string, expression: string): boolean {
  const placeholders = [...expression.matchAll(/@([A-Za-z_][A-Za-z0-9_]*)/g)].map((match) => match[1]);
  if (placeholders.length === 0) return false;
  const addPattern = new RegExp(`\\b${escapeRe(receiver)}\\s*\\.\\s*Parameters\\s*\\.\\s*Add(?:WithValue)?\\s*\\(`, "i");
  if (!addPattern.test(method.body)) return false;
  return placeholders.every((name) => {
    const namePattern = new RegExp(`(?:ParameterName\\s*=\\s*["']@${escapeRe(name)}["']|ParameterName\\s*=\\s*nameof\\s*\\(\\s*${escapeRe(name)}\\s*\\))`, "i");
    const valuePattern = new RegExp(`\\bValue\\s*=\\s*[^;\\n]*\\b${escapeRe(name)}\\b`, "i");
    return namePattern.test(method.body) && valuePattern.test(method.body);
  });
}

function sqlEvidence(text: string, method: MethodInfo, ctx: AnalyzeContext): boolean {
  return /\b(?:SELECT|DELETE|UPDATE|INSERT|MERGE|WITH)\b/i.test(text)
    || Boolean(sqlAssignment(text, method, ctx))
    || /\b(?:FromSqlRaw|ExecuteSqlRaw(?:Async)?|SqlQueryRaw|SqlCommand)\b/.test(text)
    || isTypedSqlCall(text, method, ctx);
}

function mergeTaint(...values: Array<Taint | null | undefined>): Taint | null {
  const sources: DataflowStep[] = [];
  for (const value of values) {
    if (value) sources.push(...value.sources);
  }
  return sources.length > 0 ? { sources: dedupeSteps(sources) } : null;
}

interface ProcessInfoState {
  variable: string | null;
  fileNameExpr: string;
  argumentsExpr: string;
  argumentListExprs: string[];
  executableTaint: Taint | null;
  argumentsTaint: Taint | null;
  argumentListTaint: Taint | null;
  argumentsValueIds: string[];
  argumentListValueIds: string[];
  useShellExecute: boolean | null;
  argumentList: boolean;
  reported: boolean;
  line: number;
  creationEvidence: string;
  depth: number;
}

interface ParsedProcessInfo {
  variable: string | null;
  fileNameExpr: string;
  argumentsExpr: string;
  argumentListAddExpr: string | null;
  argumentListAddRangeExpr: string | null;
  useShellExecute: boolean | null;
}

function splitTopLevel(raw: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let quote: string | null = null;
  let escaped = false;
  let current = "";
  for (const ch of raw) {
    if (quote) {
      current += ch;
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "\"" || ch === "'") {
      quote = ch;
      current += ch;
      continue;
    }
    if ("([{<".includes(ch)) depth += 1;
    if (")]}>".includes(ch)) depth = Math.max(0, depth - 1);
    if (ch === "," && depth === 0) {
      out.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.trim() || raw.trim()) out.push(current.trim());
  return out;
}

function balancedContent(text: string, openIndex: number, open = "(", close = ")"): { raw: string; end: number } | null {
  let depth = 0;
  let quote: string | null = null;
  let escaped = false;
  for (let i = openIndex; i < text.length; i += 1) {
    const ch = text[i];
    if (quote) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "\"" || ch === "'") {
      quote = ch;
      continue;
    }
    if (ch === open) depth += 1;
    else if (ch === close) {
      depth -= 1;
      if (depth === 0) return { raw: text.slice(openIndex + 1, i), end: i };
    }
  }
  return null;
}

function parseProcessInfoStatement(text: string, targetTyped: boolean): ParsedProcessInfo | null {
  const marker = text.search(/\bnew\s+ProcessStartInfo\b/);
  const shortNew = targetTyped ? text.search(/\bnew\s*\(/) : -1;
  if (marker < 0 && shortNew < 0) return null;
  const newIndex = marker >= 0 ? marker : shortNew;
  const variable = text.match(/\b(?:var|ProcessStartInfo)\s+([A-Za-z_][A-Za-z0-9_]*)\s*=\s*new\b/)?.[1] ?? null;
  let cursor = newIndex + 3;
  while (cursor < text.length && /\s/.test(text[cursor])) cursor += 1;
  if (text.startsWith("ProcessStartInfo", cursor)) {
    cursor += "ProcessStartInfo".length;
    while (cursor < text.length && /\s/.test(text[cursor])) cursor += 1;
  }
  let ctorArgs: string[] = [];
  let initBody = "";
  if (text[cursor] === "(") {
    const extracted = balancedContent(text, cursor);
    if (extracted) {
      ctorArgs = splitTopLevel(extracted.raw);
      cursor = extracted.end + 1;
      while (cursor < text.length && /\s/.test(text[cursor])) cursor += 1;
      if (text[cursor] === "{") {
        const initExtracted = balancedContent(text, cursor, "{", "}");
        if (initExtracted) initBody = initExtracted.raw;
      }
    }
  } else if (text[cursor] === "{") {
    const extracted = balancedContent(text, cursor, "{", "}");
    if (extracted) initBody = extracted.raw;
  }
  const initEntries = initBody ? splitTopLevel(initBody) : [];
  const initValue = (name: string): string => {
    for (const entry of initEntries) {
      const match = entry.match(new RegExp(`^${name}\\s*=\\s*([\\s\\S]+)$`));
      if (match) return match[1].trim();
    }
    return "";
  };
  const useMatch = `${initBody}\n${text}`.match(/\bUseShellExecute\s*=\s*(true|false)\b/);
  const argumentAdd = text.match(/\bArgumentList\s*\.\s*Add\s*\(/);
  let argumentListAddExpr: string | null = null;
  if (argumentAdd && argumentAdd.index !== undefined) {
    const open = text.indexOf("(", argumentAdd.index);
    const extracted = balancedContent(text, open);
    if (extracted) argumentListAddExpr = extracted.raw.trim();
  }
  const addRange = text.match(/\bArgumentList\s*\.\s*AddRange\s*\(/);
  let argumentListAddRangeExpr: string | null = null;
  if (addRange && addRange.index !== undefined) {
    const open = text.indexOf("(", addRange.index);
    const extracted = balancedContent(text, open);
    if (extracted) argumentListAddRangeExpr = extracted.raw.trim();
  }
  return {
    variable,
    fileNameExpr: (ctorArgs[0] ?? initValue("FileName")).trim(),
    argumentsExpr: (ctorArgs.slice(1).join(", ") || initValue("Arguments")).trim(),
    argumentListAddExpr,
    argumentListAddRangeExpr,
    useShellExecute: useMatch ? useMatch[1] === "true" : null,
  };
}

function containsShellExecutable(expr: string): boolean {
  return /(?:cmd(?:\.exe)?|powershell(?:\.exe)?|pwsh|bash|\/bin\/sh|\bsh\b|\/bin\/zsh|\bzsh\b)/i.test(expr);
}

function containsShellFlag(expr: string): boolean {
  return /(?:^|[\s"'])(?:\/c|-c)(?:[\s"']|$)/i.test(expr);
}

function hasDirectoryBoundary(expr: string): boolean {
  return /DirectorySeparatorChar|AltDirectorySeparatorChar/.test(expr) || /["'][\\/]["']/.test(expr) || /["'][\\/]/.test(expr);
}

function sourceForParam(method: MethodInfo, param: Param, line: number, evidence: string): DataflowStep {
  return { kind: "source", file: method.file, line, method: method.name, evidence: evidence.slice(0, 240) };
}

function hasPathGuard(body: string): DataflowStep | null {
  const getFull = /Path\.GetFullPath\s*\(/.test(body);
  const startsWith = /\.StartsWith\s*\(/.test(body);
  const getFileName = /Path\.GetFileName\s*\(/.test(body);
  const relativeContainment = /Path\.GetRelativePath\s*\(/.test(body)
    && /Path\.IsPathRooted\s*\(/.test(body)
    && /(?:relative|relativePath)\s*==\s*["']\.\.["']|(?:relative|relativePath)\.StartsWith\s*\(\s*["']\.\.["']/.test(body);
  const boundaryPrefix = /\+\s*Path\.DirectorySeparatorChar|\+\s*["'][\\/]["']/.test(body);
  if (relativeContainment || (getFull && startsWith && boundaryPrefix) || (getFileName && startsWith)) {
    const lineOffset = body.split(/\r?\n/).findIndex((line) => /StartsWith\s*\(/.test(line));
    return { kind: "guard", file: "", line: lineOffset >= 0 ? lineOffset + 1 : 1, method: "", evidence: relativeContainment
      ? "canonical full path plus relative path boundary containment check"
      : "Path.GetFullPath/GetFileName combined with a directory-boundary check" };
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
  // Add sources for controller actions and explicitly recognized public external boundaries.
  // Public visibility alone is not enough: the method must also contain a modeled
  // security-relevant sink, keeping ordinary internal/public utilities untainted.
  const externalBoundary = isStandaloneExternalBoundary(method);
  if (method.controllerLike || method.attrs.some((attr) => /Http(Get|Post|Put|Delete|Patch)|Route/i.test(attr)) || externalBoundary) {
    for (const param of method.params) {
      if ((!param.source && !ARCHIVE_PARAM.test(param.type)) || taint.has(param.name)) continue;
      const attrs = method.attrs.find((attr) => attr.includes(param.name)) ?? "";
      const boundary = externalBoundary && !method.controllerLike ? " [inferred public external boundary]" : "";
      const step = sourceForParam(method, param, method.line, `${method.name} parameter ${param.name}: ${param.type}${param.binding ? ` [${param.binding}]` : attrs ? ` [${attrs}]` : ""}${boundary}`);
      taint.set(param.name, { sources: [...inheritedSteps, step] });
      // Fields of an object parameter are also reachable; register a prefix map.
      taint.set(`${param.name}.`, { sources: [...inheritedSteps, step] });
    }
  }
  const guardsHere: DataflowStep[] = [...guardsFromCaller];
  const tenantGuard = /\bTenantId\s*==|\bOwnerId\s*==|FindFirstValue\s*\(|Membership\.Validate|IsMemberOf|HasQueryFilter/.test(method.body)
    ? { kind: "guard" as const, file: method.file, line: method.line, method: method.name, evidence: "tenant/ownership predicate or identity claim lookup in method body" }
    : null;
  if (tenantGuard) {
    guardsHere.push(tenantGuard);
    ctx.guardsRecorded += 1;
  }
  const safeVars = new Set<string>();
  const processInfos = new Map<string, ProcessInfoState>();
  const pendingProcesses: ProcessInfoState[] = [];
  let returnTaint: Taint | null = null;

  let currentLine = method.line;
  let valueIdCounter = 0;
  const valueIds = new Map<string, string>();
  const ensureValueId = (name: string): string => {
    let id = valueIds.get(name);
    if (!id) {
      id = `v${++valueIdCounter}`;
      valueIds.set(name, id);
    }
    return id;
  };
  const newValueId = (name: string): string => {
    const id = `v${++valueIdCounter}`;
    valueIds.set(name, id);
    return id;
  };
  const relativePathParents = new Map<string, string>();
  const pathGuards: Array<{ ids: Set<string>; depth: number; line: number; evidence: string }> = [];
  const urlGuards: Array<{ ids: Set<string>; depth: number; line: number; evidence: string }> = [];
  const httpDestinations = new Map<string, string>();
  const validatedProcessArgs: Array<{ id: string; depth: number }> = [];
  const taintedValueIdsIn = (expr: string): string[] => {
    const ids = new Set<string>();
    for (const [name, value] of taint) {
      if (name.endsWith(".")) {
        const base = name.slice(0, -1);
        if (new RegExp(`\\b${escapeRe(base)}\\.[A-Za-z_][A-Za-z0-9_]*`).test(expr)) ids.add(ensureValueId(base));
        continue;
      }
      if (containsIdentifier(expr, name) && !safeVars.has(name)) ids.add(ensureValueId(name));
    }
    return [...ids];
  };
  const valueIdsInExpr = (expr: string): Set<string> => {
    const ids = new Set<string>();
    for (const match of expr.matchAll(/\b[A-Za-z_][A-Za-z0-9_]*\b/g)) {
      const id = valueIds.get(match[0]);
      if (id) ids.add(id);
    }
    return ids;
  };
  const destinationIdFromExpr = (expr: string): string | null => {
    const trimmed = expr.trim();
    const direct = trimmed.match(/^([A-Za-z_][A-Za-z0-9_]*)$/)?.[1];
    if (direct) return ensureValueId(direct);
    const uriArg = trimmed.match(/\bnew\s+Uri\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)/)?.[1];
    if (uriArg) return ensureValueId(uriArg);
    return null;
  };
  const guardHasAbort = (text: string): boolean => /^\s*if\b/.test(text) && /\b(?:throw|return|continue|break)\b/.test(text);

  const emitFinding = (
    atLine: number,
    atEvidence: string,
    ruleId: string,
    cwe: string[],
    severity: DataflowFinding["severity"],
    title: string,
    description: string,
    t: Taint,
    guardList: DataflowStep[],
  ) => {
    ctx.sinkCount += 1;
    const sinkStep: DataflowStep = { kind: "sink", file: method.file, line: atLine, method: method.name, evidence: atEvidence };
    const path = dedupeSteps([...t.sources, ...inheritedSteps.filter((step) => step.kind === "call"), sinkStep]);
    const matchingHere = guardsHere.filter((guard) => {
      const evidence = guard.evidence.toLowerCase();
      if (ruleId.includes("sql-injection")) return /parameterized|sql/.test(evidence);
      if (ruleId.includes("ssrf")) return /allowlist|approved uri/.test(evidence);
      if (ruleId.includes("command-injection")) return /arguments|useshelle|xecute\s*=\s*false|argumentlist|shell/i.test(evidence);
      if (ruleId.includes("path-traversal") || ruleId.includes("file-upload")) return /getfilename|startswith|prefix|relative path|containment/.test(evidence);
      if (ruleId.includes("xss")) return /encod/.test(evidence);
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
        file: method.file, line: atLine, method: method.name, category: ruleId,
        status, reason: `guard present: ${guards.map((g) => g.evidence).join("; ").slice(0, 240)}`, guards,
      });
      return;
    }
    ctx.findings.push({
      ruleId, cwe, severity, status,
      confidence: status === "confirmed" ? "high" : status === "strong-evidence" ? "high" : "medium",
      title, description,
      file: method.file, line: atLine, sinkLine: atLine, endpoint: endpointId,
      path, guards, sanitizers: guards.filter((g) => g.kind === "sanitizer"),
      evidence: atEvidence,
      limitations: [
        "Source-text interprocedural analysis; no compiler type resolution or runtime proof.",
        guards.length === 0 ? "No effective guard was recognised on the traced path; a guard in unindexed/dynamic code may exist." : "Guard presence is source evidence only.",
      ],
    });
  };

  const processArgumentTaint = (state: ProcessInfoState): Taint | null => {
    const merged = mergeTaint(state.argumentsTaint, state.argumentListTaint);
    return merged;
  };
  const processArgIds = (state: ProcessInfoState): string[] => [...state.argumentsValueIds, ...state.argumentListValueIds];
  const allProcessArgsValidated = (state: ProcessInfoState): boolean => {
    const ids = processArgIds(state);
    return ids.length > 0 && ids.every((id) => validatedProcessArgs.some((item) => item.id === id && item.depth <= state.depth));
  };
  const evaluateProcessState = (state: ProcessInfoState): { kind: "finding" | "safe" | "unresolved" | "clean"; reason: string; taint: Taint | null } => {
    const argTaint = processArgumentTaint(state);
    const execTaint = state.executableTaint;
    const shellExec = containsShellExecutable(state.fileNameExpr);
    const allArgsText = `${state.argumentsExpr} ${state.argumentListExprs.join(" ")}`;
    const shellFlag = containsShellFlag(allArgsText);
    if (execTaint) {
      return {
        kind: "finding",
        reason: "request-controlled executable reaches ProcessStartInfo",
        taint: mergeTaint(execTaint, argTaint) ?? execTaint,
      };
    }
    if (!argTaint) return { kind: "clean", reason: "no request-derived process value", taint: null };
    if (shellExec && (shellFlag || argTaint)) {
      return {
        kind: "finding",
        reason: "request-derived value reaches a shell executable with shell-style arguments",
        taint: argTaint,
      };
    }
    if (state.useShellExecute === true) {
      return {
        kind: "finding",
        reason: "UseShellExecute=true routes request-derived process arguments through the operating-system shell",
        taint: argTaint,
      };
    }
    if (allProcessArgsValidated(state)) {
      return {
        kind: "safe",
        reason: "fixed executable with validated argument values",
        taint: argTaint,
      };
    }
    if (state.useShellExecute === false && state.argumentList && !shellExec) {
      return {
        kind: "safe",
        reason: "fixed executable with separate ArgumentList arguments and UseShellExecute=false (shell metacharacter separation; executable is not request-controlled)",
        taint: argTaint,
      };
    }
    return {
      kind: "unresolved",
      reason: "fixed executable receives request-derived arguments without proven separate-argument safety or value validation",
      taint: argTaint,
    };
  };
  const emitProcessResult = (state: ProcessInfoState, atLine: number, atEvidence: string): void => {
    const verdict = evaluateProcessState(state);
    if (verdict.kind === "finding" && verdict.taint) {
      emitFinding(
        atLine, atEvidence,
        "sec-dataflow-dotnet-command-injection", ["CWE-78"], "critical",
        "Request-controlled value reaches process execution with a shell/interpolated or untrusted executable",
        `A request-derived value reaches ProcessStartInfo/process execution in ${method.owner ?? "method"}.${method.name}: ${verdict.reason}.`,
        verdict.taint, [],
      );
    } else if (verdict.kind === "safe") {
      const guard: DataflowStep = {
        kind: "sanitizer", file: method.file, line: atLine, method: method.name,
        evidence: `typed ProcessStartInfo guard: ${verdict.reason}`,
      };
      ctx.guardsRecorded += 1;
      ctx.assessments.push({
        file: method.file, line: atLine, method: method.name, endpoint: endpointId,
        category: "command-injection", status: "not-exploitable", reason: guard.evidence, guards: [guard],
      });
    } else if (verdict.kind === "unresolved") {
      ctx.assessments.push({
        file: method.file, line: atLine, method: method.name, endpoint: endpointId,
        category: "command-injection", status: "needs-manual-verification", reason: verdict.reason, guards: [],
      });
    }
    state.reported = true;
  };

  const activeGuard = (
    guards: Array<{ ids: Set<string>; depth: number; line: number; evidence: string }>,
    ids: Set<string>,
    sinkDepth: number,
  ): { ids: Set<string>; depth: number; line: number; evidence: string } | null => {
    for (let i = guards.length - 1; i >= 0; i -= 1) {
      const guard = guards[i];
      if (guard.depth > sinkDepth) continue;
      for (const id of ids) if (guard.ids.has(id)) return guard;
    }
    return null;
  };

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
    const text = stmt.text.replace(/;\s*$/, "");
    const lineEvidence = stmt.text.slice(0, 240);

    // Uri.TryCreate normalization/out variable and sequential validation state.
    const tryCreateIndex = text.search(/\bUri\.TryCreate\s*\(/);
    if (tryCreateIndex >= 0) {
      const open = text.indexOf("(", tryCreateIndex);
      const extracted = balancedContent(text, open);
      if (extracted) {
        const args = splitTopLevel(extracted.raw);
        const outVar = extracted.raw.match(/\bout\s+(?:var\s+)?([A-Za-z_][A-Za-z0-9_]*)/)?.[1];
        if (outVar) {
          newValueId(outVar);
          const sourceTaint = taintedIn(args[0] ?? "");
          if (sourceTaint) {
            taint.set(outVar, {
              sources: [...sourceTaint.sources, { kind: "propagation", file: method.file, line: absoluteLine, method: method.name, evidence: `Uri.TryCreate normalizes ${outVar}: ${lineEvidence}` }],
            });
          } else {
            taint.delete(outVar);
          }
        }
      }
    }

    if (guardHasAbort(text)) {
      const firstBrace = text.indexOf("{");
      const conditionText = firstBrace >= 0 ? text.slice(0, firstBrace) : text;
      // Value validation guards (for ProcessStartInfo arguments).
      if (conditionText.includes("!")) {
        const validatedVars = new Set<string>();
        for (const match of conditionText.matchAll(/\bTryParse\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\b/g)) validatedVars.add(match[1]);
        for (const match of conditionText.matchAll(/\bRegex\.IsMatch\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\b/g)) validatedVars.add(match[1]);
        for (const match of conditionText.matchAll(/\.Contains\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\b(?!\s*\.)/g)) validatedVars.add(match[1]);
        for (const match of conditionText.matchAll(/\.TryGetValue\s*\([^)]*out\s+(?:var\s+)?([A-Za-z_][A-Za-z0-9_]*)/g)) validatedVars.add(match[1]);
        for (const name of validatedVars) validatedProcessArgs.push({ id: ensureValueId(name), depth: stmt.depth });
      }

      // Pre-sink path containment guards tied to the validated path value.
      const relativeCheck = conditionText.match(/Path\.IsPathRooted\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*\)/);
      if (relativeCheck) {
        const relName = relativeCheck[1];
        const relId = ensureValueId(relName);
        const parentId = relativePathParents.get(relId);
        const rejectsParent = new RegExp(`\\b${escapeRe(relName)}\\s*==\\s*["']\\.\\.["']`).test(conditionText)
          || new RegExp(`\\b${escapeRe(relName)}\\.StartsWith\\s*\\(\\s*["']\\.\\.["']`).test(conditionText);
        if (parentId && rejectsParent) {
          pathGuards.push({ ids: new Set([parentId]), depth: stmt.depth, line: absoluteLine, evidence: "pre-sink canonical relative-path containment check on the validated path" });
          ctx.guardsRecorded += 1;
        }
      }
      for (const match of conditionText.matchAll(/!\s*(?:\(\s*)?([A-Za-z_][A-Za-z0-9_]*)\.StartsWith\s*\(([^)]*)\)/g)) {
        if (hasDirectoryBoundary(match[2])) {
          pathGuards.push({ ids: new Set([ensureValueId(match[1])]), depth: stmt.depth, line: absoluteLine, evidence: "pre-sink canonical directory-boundary containment check on the validated path" });
          ctx.guardsRecorded += 1;
        }
      }

      // Pre-request SSRF destination guards tied to the actual destination value.
      const urlGuardIds = new Set<string>();
      for (const match of conditionText.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\.Contains\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)\.Host\s*\)/g)) {
        if (/allowed|allowlist|approved|whitelist|permit|safe/i.test(match[1])) urlGuardIds.add(ensureValueId(match[2]));
      }
      for (const match of conditionText.matchAll(/\bIsAllowed(?:Host|Url|Uri)?\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)/g)) {
        urlGuardIds.add(ensureValueId(match[1]));
      }
      const allowDict = conditionText.match(/\b_?(?:allowed|allowlist|approved|whitelist)[A-Za-z0-9_]*\s*\.\s*TryGetValue\s*\([^)]*out\s+(?:var\s+)?([A-Za-z_][A-Za-z0-9_]*)/i);
      if (allowDict) urlGuardIds.add(ensureValueId(allowDict[1]));
      if (urlGuardIds.size > 0) {
        urlGuards.push({ ids: urlGuardIds, depth: stmt.depth, line: absoluteLine, evidence: "pre-request allowlist validation of the outbound destination" });
        ctx.guardsRecorded += 1;
      }
    }

    // Sanitizing/allowlist assignments. Trust belongs to the current value:
    // every assignment clears the target's previous trust and taint first.
    const assignment = text.match(/(?:^|[;{}])\s*(?:var|string|int|long|bool|Guid|[A-Z][A-Za-z0-9_<>?]*)?\s*([A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*)?)\s*=\s*(.+)$/);
    if (assignment && !/\b(?:if|for|foreach|while|return|using)\b\s*\(?/.test(assignment[1])) {
      const target = assignment[1];
      const expr = assignment[2];
      const exprTrim = expr.trim();
      const directIdent = exprTrim.match(/^([A-Za-z_][A-Za-z0-9_]*)$/)?.[1] ?? null;
      const sourceSafe = directIdent ? safeVars.has(directIdent) : false;
      const exprTaint = taintedIn(exprTrim);
      const oldTargetId = valueIds.get(target);
      if (!target.includes(".")) {
        const nextId = directIdent ? ensureValueId(directIdent) : `v${++valueIdCounter}`;
        valueIds.set(target, nextId);
        if (oldTargetId && oldTargetId !== nextId) relativePathParents.delete(oldTargetId);
      }
      httpDestinations.delete(target);
      safeVars.delete(target);
      taint.delete(target);
      if (/^(?:Path\.GetFileName|Path\.GetRandomFileName|Guid\.NewGuid|HtmlEncoder|UrlEncoder|WebUtility\.HtmlEncode)/.test(exprTrim)) {
        safeVars.add(target);
      } else if (/\bTryGetValue\s*\([^)]*out\s+(?:var\s+)?([A-Za-z_][A-Za-z0-9_]*)/.test(text) && /:\s*["']/.test(text)) {
        const outVar = text.match(/out\s+(?:var\s+)?([A-Za-z_][A-Za-z0-9_]*)/)?.[1];
        safeVars.add(target);
        if (outVar) {
          safeVars.add(outVar);
          taint.delete(outVar);
          newValueId(outVar);
        }
      } else if (sourceSafe) {
        safeVars.add(target);
      } else if (exprTaint) {
        taint.set(target, { sources: [...exprTaint.sources, { kind: "propagation", file: method.file, line: absoluteLine, method: method.name, evidence: `assignment to ${target}: ${lineEvidence}` }] });
      }
      if (!target.includes(".") && /Path\.GetRelativePath\s*\(/.test(exprTrim)) {
        const open = exprTrim.indexOf("(", exprTrim.indexOf("Path.GetRelativePath"));
        const extracted = balancedContent(exprTrim, open);
        if (extracted) {
          const args = splitTopLevel(extracted.raw);
          const pathArg = args[1] ?? "";
          const pathIdent = pathArg.trim().match(/^([A-Za-z_][A-Za-z0-9_]*)$/)?.[1] ?? pathArg.match(/\b([A-Za-z_][A-Za-z0-9_]*)\b/)?.[1];
          const relId = valueIds.get(target);
          if (pathIdent && relId) relativePathParents.set(relId, ensureValueId(pathIdent));
        }
      }
      if (!target.includes(".") && /\bnew\s+HttpRequestMessage\s*\(/.test(exprTrim)) {
        const open = exprTrim.indexOf("(", exprTrim.indexOf("HttpRequestMessage"));
        const extracted = balancedContent(exprTrim, open);
        if (extracted) {
          const args = splitTopLevel(extracted.raw);
          const destArg = args.length >= 2 ? args[args.length - 1] : "";
          const destId = destinationIdFromExpr(destArg);
          if (destId) httpDestinations.set(target, destId);
        }
      }
    }
    const propertyAssignment = text.match(/\b([A-Za-z_][A-Za-z0-9_]*)\.(RequestUri)\s*=\s*([\s\S]+)$/);
    if (propertyAssignment) {
      const requestVar = propertyAssignment[1];
      const expr = propertyAssignment[3].trim();
      const propertyTaint = taintedIn(expr);
      if (propertyTaint) {
        taint.set(requestVar, { sources: [...propertyTaint.sources, { kind: "propagation", file: method.file, line: absoluteLine, method: method.name, evidence: `${requestVar}.${propertyAssignment[2]} receives a tainted Uri` }] });
      }
      const destId = destinationIdFromExpr(expr);
      if (destId) httpDestinations.set(requestVar, destId);
      else httpDestinations.delete(requestVar);
    }

    // ProcessStartInfo configuration objects are tracked by object identity and
    // reported only on actual Process.Start execution or at method end if never started.
    let createdProcessState: ProcessInfoState | null = null;
    const parsedProcess = parseProcessInfoStatement(text, /ProcessStartInfo/i.test(method.returnType));
    if (parsedProcess) {
      const execTaint = parsedProcess.fileNameExpr ? taintedIn(parsedProcess.fileNameExpr) : null;
      const argsTaint = parsedProcess.argumentsExpr ? taintedIn(parsedProcess.argumentsExpr) : null;
      const argListSource = `${parsedProcess.argumentListAddExpr ?? ""} ${parsedProcess.argumentListAddRangeExpr ?? ""}`.trim();
      const argListTaint = argListSource ? taintedIn(argListSource) : null;
      const state: ProcessInfoState = {
        variable: parsedProcess.variable,
        fileNameExpr: parsedProcess.fileNameExpr,
        argumentsExpr: parsedProcess.argumentsExpr,
        argumentListExprs: [parsedProcess.argumentListAddExpr, parsedProcess.argumentListAddRangeExpr].filter((item): item is string => Boolean(item)),
        executableTaint: execTaint,
        argumentsTaint: argsTaint,
        argumentListTaint: argListTaint,
        argumentsValueIds: argsTaint ? taintedValueIdsIn(parsedProcess.argumentsExpr) : [],
        argumentListValueIds: argListTaint ? taintedValueIdsIn(argListSource) : [],
        useShellExecute: parsedProcess.useShellExecute,
        argumentList: Boolean(parsedProcess.argumentListAddExpr || parsedProcess.argumentListAddRangeExpr),
        reported: false,
        line: absoluteLine,
        creationEvidence: lineEvidence,
        depth: stmt.depth,
      };
      if (state.variable) processInfos.set(state.variable, state);
      pendingProcesses.push(state);
      createdProcessState = state;
    }
    const processProperty = text.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\.(FileName|Arguments|UseShellExecute)\s*=\s*([\s\S]+)$/);
    if (processProperty) {
      const state = processInfos.get(processProperty[1]);
      if (state) {
        const value = processProperty[3].trim();
        if (processProperty[2] === "FileName") {
          state.fileNameExpr = value;
          state.executableTaint = taintedIn(value);
        } else if (processProperty[2] === "Arguments") {
          state.argumentsExpr = value;
          state.argumentsTaint = taintedIn(value);
          state.argumentsValueIds = state.argumentsTaint ? taintedValueIdsIn(value) : [];
        } else {
          state.useShellExecute = value === "true" ? true : value === "false" ? false : state.useShellExecute;
        }
      }
    }
    const argumentListAdd = text.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\.ArgumentList\s*\.\s*(Add|AddRange)\s*\(/);
    if (argumentListAdd) {
      const state = processInfos.get(argumentListAdd[1]);
      if (state) {
        const open = text.indexOf("(", argumentListAdd.index ?? 0);
        const extracted = balancedContent(text, open);
        const rawArg = extracted?.raw.trim() ?? "";
        state.argumentList = true;
        state.argumentListExprs.push(rawArg);
        const itemTaint = taintedIn(rawArg);
        if (itemTaint) {
          state.argumentListTaint = mergeTaint(state.argumentListTaint, itemTaint);
          state.argumentListValueIds.push(...taintedValueIdsIn(rawArg));
        }
      }
    }
    if (/^return\s+/.test(text)) {
      const t = taintedIn(text.replace(/^return\s+/, ""));
      if (t) returnTaint = t;
    }

    // ── Sink checks ────────────────────────────────────────────────────────
    const report = (ruleId: string, cwe: string[], severity: DataflowFinding["severity"], title: string, description: string, t: Taint, guardList: DataflowStep[]) => {
      emitFinding(absoluteLine, lineEvidence, ruleId, cwe, severity, title, description, t, guardList);
    };

    // SQL sinks. Generic Execute/Query names are not sufficient: the receiver
    // must be a known database object, or the operation must be an explicit SQL API.
    const sqlAssignmentInfo = sqlAssignment(text, method, ctx);
    const explicitSqlCall = /\b(?:FromSqlRaw|FromSqlInterpolated|ExecuteSqlRawAsync|ExecuteSqlRaw|ExecuteSqlInterpolatedAsync|ExecuteSqlInterpolated|SqlQueryRaw|SqlCommand)\s*(?:<[^>]+>)?\s*\(|\.Database\.ExecuteSql/.test(text);
    const typedSqlCall = isTypedSqlCall(text, method, ctx);
    if ((sqlAssignmentInfo || explicitSqlCall || typedSqlCall) && sqlEvidence(text, method, ctx)) {
      const sqlText = sqlAssignmentInfo?.expression ?? text;
      const sqlValueExpression = sqlText.replace(/@[A-Za-z_][A-Za-z0-9_]*/g, "");
      const t = taintedIn(sqlValueExpression) ?? (sqlAssignmentInfo ? null : taintedIn(text));
      const parameterized = Boolean(sqlAssignmentInfo && sqlParameterBinding(method, sqlAssignmentInfo.receiver, sqlText))
        || /FromSqlInterpolated|ExecuteSqlInterpolated/.test(text)
        || (typedSqlCall && /\bnew\s*\{/.test(text) && !/\$\s*"|\+\s*[A-Za-z_]/.test(text));
      if (t && !parameterized) {
        report(
          "sec-dataflow-dotnet-sql-injection", ["CWE-89"], "critical",
          "Request-controlled value reaches raw SQL construction",
          `A request-derived value reaches a typed database SQL sink in ${method.owner ?? "method"}.${method.name}. The traced path is listed with source and sink locations.`,
          t, [],
        );
      } else if (parameterized) {
        const guard: DataflowStep = { kind: "sanitizer", file: method.file, line: absoluteLine, method: method.name, evidence: "typed SQL parameter binding or interpolated database API" };
        ctx.guardsRecorded += 1;
        ctx.assessments.push({ file: method.file, line: absoluteLine, method: method.name, endpoint: endpointId, category: "sql-injection", status: "not-exploitable", reason: guard.evidence, guards: [guard] });
      }
    }

    const fallbackTaint = (): Taint | null => (taint.size > 0 ? { sources: [...taint.values()].flatMap((value) => value.sources).slice(0, 3) } : null);
    // SSRF sinks. Uri and HttpRequestMessage assignments are propagation
    // steps; only the outbound HTTP operation is a sink. A guard applies only
    // when it was executed before the sink for the actual destination value.
    const ssrfCall = text.match(/\b(GetStringAsync|GetAsync|PostAsync|PutAsync|DeleteAsync|SendAsync|GetByteArrayAsync|DownloadString)\s*\(/);
    if (ssrfCall) {
      const open = text.indexOf("(", ssrfCall.index);
      const extracted = balancedContent(text, open);
      const args = splitTopLevel(extracted?.raw ?? "");
      let destinationIds = new Set<string>();
      if (/^SendAsync$/i.test(ssrfCall[1])) {
        const requestIdent = args[0]?.trim().match(/^([A-Za-z_][A-Za-z0-9_]*)$/)?.[1];
        if (requestIdent) {
          const trackedDestination = httpDestinations.get(requestIdent);
          destinationIds.add(trackedDestination ?? ensureValueId(requestIdent));
        } else {
          destinationIds = valueIdsInExpr(extracted?.raw ?? "");
        }
      } else {
        destinationIds = valueIdsInExpr(args[0] ?? "");
      }
      const matchedUrlGuard = activeGuard(urlGuards, destinationIds, stmt.depth);
      const t = taintedIn(text) ?? (matchedUrlGuard ? fallbackTaint() : null);
      if (matchedUrlGuard && (t || fallbackTaint())) {
        const guard: DataflowStep = { kind: "guard", file: method.file, line: matchedUrlGuard.line, method: method.name, evidence: matchedUrlGuard.evidence };
        ctx.assessments.push({
          file: method.file, line: absoluteLine, method: method.name, endpoint: endpointId,
          category: "ssrf", status: "not-exploitable", reason: guard.evidence, guards: [guard],
        });
      } else if (t) {
        report(
          "sec-dataflow-dotnet-ssrf", ["CWE-918"], "high",
          "Request-controlled URL reaches outbound HTTP client",
          `A request-derived value controls the URL passed to an outbound HTTP call in ${method.owner ?? "method"}.${method.name} without a pre-request allowlist check on that destination.`,
          t, [],
        );
      }
    }

    // Command injection. ProcessStartInfo construction is configuration of a
    // typed process object; it is associated with Process.Start for one finding
    // per actual vulnerable execution flow.
    const processStartIndex = text.search(/\bProcess\.Start\s*\(/);
    if (processStartIndex >= 0) {
      const open = text.indexOf("(", processStartIndex);
      const extracted = balancedContent(text, open);
      const args = splitTopLevel(extracted?.raw ?? "");
      const firstArg = args[0]?.trim() ?? "";
      const firstIdent = firstArg.match(/^([A-Za-z_][A-Za-z0-9_]*)$/)?.[1];
      const processState = firstIdent && processInfos.has(firstIdent)
        ? processInfos.get(firstIdent) ?? null
        : createdProcessState;
      if (processState) {
        emitProcessResult(processState, absoluteLine, lineEvidence);
      } else {
        const executableTaint = taintedIn(firstArg);
        const argumentText = args.slice(1).join(", ");
        const argumentTaint = argumentText ? taintedIn(argumentText) : null;
        const shellExec = containsShellExecutable(firstArg) || containsShellExecutable(text);
        const shellFlag = containsShellFlag(argumentText) || containsShellFlag(text);
        if (executableTaint) {
          report(
            "sec-dataflow-dotnet-command-injection", ["CWE-78"], "critical",
            "Request-controlled executable reaches process execution",
            `A request-derived value controls the executable passed to Process.Start in ${method.owner ?? "method"}.${method.name}.`,
            executableTaint, [],
          );
        } else if (argumentTaint && (shellExec || shellFlag)) {
          report(
            "sec-dataflow-dotnet-command-injection", ["CWE-78"], "critical",
            "Request-controlled value reaches process execution with a shell/interpolated argument",
            `A request-derived value reaches Process.Start with shell-style or interpolated arguments in ${method.owner ?? "method"}.${method.name}.`,
            argumentTaint, [],
          );
        } else if (argumentTaint) {
          ctx.assessments.push({
            file: method.file, line: absoluteLine, method: method.name, endpoint: endpointId,
            category: "command-injection", status: "needs-manual-verification",
            reason: "direct Process.Start argument string receives request-derived data without proven shell separation or validation",
            guards: [],
          });
        }
      }
    }

    // Path traversal / unsafe file access, including async and archive sinks.
    if (/\b(?:File\.(?:ReadAllText|ReadAllBytes|ReadAllLines|WriteAllText|WriteAllBytes|ReadAllTextAsync|ReadAllBytesAsync|ReadAllLinesAsync|WriteAllTextAsync|WriteAllBytesAsync|Open|OpenRead|OpenWrite|Create|Delete)|(?:ZipFile|ZipArchiveEntry|[A-Za-z_][A-Za-z0-9_]*)\.ExtractToFile|PhysicalFile|FileStream|StreamReader|StreamWriter)\s*\(/.test(text)) {
      const sinkIds = valueIdsInExpr(text);
      const matchedPathGuard = activeGuard(pathGuards, sinkIds, stmt.depth);
      const inlineFilenameGuard = /Path\.GetFileName\s*\(/.test(text);
      const hasNameGuard = inlineFilenameGuard || Boolean(matchedPathGuard);
      const t = taintedIn(text) ?? (hasNameGuard ? fallbackTaint() : null);
      if (t) {
        if (hasNameGuard) {
          const guard: DataflowStep = {
            kind: "guard", file: method.file,
            line: matchedPathGuard?.line ?? absoluteLine,
            method: method.name,
            evidence: matchedPathGuard?.evidence ?? "Path.GetFileName applied to the path passed to the filesystem sink",
          };
          ctx.guardsRecorded += 1;
          ctx.assessments.push({ file: method.file, line: absoluteLine, method: method.name, endpoint: endpointId, category: "path-traversal", status: "not-exploitable", reason: guard.evidence, guards: [guard] });
        } else if (!/File\.(?:ReadAllText|ReadAllBytes|WriteAllText|ReadAllTextAsync|ReadAllBytesAsync|WriteAllTextAsync|Open)/.test(text) || /Request|Query|Form|Route|FileName|file\b|FullName|ExtractToFile/i.test(text)) {
          const isUpload = /\bIFormFile|file\.FileName|\.FileName\b/i.test(`${method.params.map((p) => p.type).join(" ")} ${text}`);
          report(
            isUpload ? "sec-dataflow-dotnet-file-upload-path" : "sec-dataflow-dotnet-path-traversal",
            isUpload ? ["CWE-22", "CWE-434"] : ["CWE-22"],
            "high",
            isUpload ? "Request-controlled upload filename reaches filesystem path" : "Request-controlled value reaches filesystem path",
            `A request-derived value reaches a filesystem operation in ${method.owner ?? "method"}.${method.name} without a proven pre-sink filename or containment guard on that path.`,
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

    // XSS / unsafe output. Content is a sink only when the response is HTML;
    // ordinary JSON/plain-text Content calls are not HTML rendering.
    if (/\bHtml\.Raw\s*\(|Response\.Write(?:Async)?\s*\(|\bnew\s+HtmlString\s*\(|\bMarkupString\b|\bContent\s*\([^)]*(?:text\/html|MediaTypeNames\.Text\.Html)/i.test(text)) {
      const t = taintedIn(text);
      if (t && !hasEncodingGuard(text)) {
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
  for (const state of pendingProcesses) {
    if (state.reported) continue;
    const verdict = evaluateProcessState(state);
    if (verdict.kind === "clean") continue;
    emitProcessResult(state, state.line, state.creationEvidence);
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
  const endpoints = methods.filter((method) => method.controllerLike || isStandaloneExternalBoundary(method));
  for (const method of endpoints) {
    analyzeEndpointAuthorization(method, classes, ctx);
    // Only run full taint from actions with source parameters, explicit request
    // reads, or the constrained public external-boundary policy.
    const hasRequestRead = /\b(?:Request\.|HttpContext\.|IFormFile|FromQuery|FromBody|FromRoute|FromForm|FromHeader)/.test(`${method.attrs.join(" ")} ${method.body} ${method.params.map((p) => p.type).join(" ")}`);
    if (method.params.some((param) => param.source || ARCHIVE_PARAM.test(param.type)) || hasRequestRead || isStandaloneExternalBoundary(method)) {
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
      "Sources are request-bound parameters, explicit Request/HttpContext reads, and public methods with a recognized security-relevant sink under the inferred external-boundary policy. Values loaded from databases, queues or external APIs require separate trust decisions and are not treated as sources here.",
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
