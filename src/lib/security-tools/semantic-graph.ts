/**
 * Versioned semantic .NET project graph.
 *
 * This graph is derived from source text and project files. It is NOT a
 * compiler/Roslyn model. Every node and relationship carries provenance and an
 * explicit resolved/unresolved state; unresolved names are never turned into
 * invented links. The schema and fingerprints are stable so incremental
 * analysis can tell when the graph changed.
 */

import { createHash } from "node:crypto";
import { buildDotnetSecurityContext, type DotnetSecurityContext } from "./dotnet-context.ts";
import { analyzeEcosystemGraph } from "./ecosystem-dataflow.ts";

export const SEMANTIC_GRAPH_SCHEMA = "codrevia.semantic-project-graph.v1" as const;
export const SEMANTIC_GRAPH_VERSION = 1 as const;

export interface GraphProvenance {
  file: string;
  line: number;
  evidence: string;
}

export interface GraphProject {
  path: string;
  name: string;
  sdk: string | null;
  targetFrameworks: string[];
  assemblyName: string | null;
  rootNamespace: string | null;
  projectReferences: Array<{ include: string; resolvedPath: string | null; line: number }>;
  packageReferences: Array<{
    name: string;
    version: string | null;
    versionSource: "explicit" | "central" | "props" | "unknown";
    versionOverride: string | null;
    privateAssets: string | null;
    line: number;
  }>;
  packagesConfig: Array<{ name: string; version: string; targetFramework: string | null; line: number }>;
  lockFile: { path: string; packages: Array<{ name: string; version: string; resolved: string | null; dependencies: string[] }> } | null;
  buildProps: Array<{ path: string; key: string; value: string; line: number }>;
  unresolved: string[];
}

export interface GraphEndpoint {
  id: string;
  file: string;
  line: number;
  method: string;
  route: string | null;
  httpMethod: string | null;
  kind: "controller" | "minimal-api" | "python-route" | "express-route" | "nextjs-route";
  language?: "csharp" | "python" | "javascript" | "typescript";
  framework?: string | null;
  attributes: string[];
  inheritedAttributes: string[];
  effectiveAuthorization: "authorize" | "allow-anonymous" | "none" | "unknown";
  authEvidence: GraphProvenance[];
  parameters: Array<{ name: string; type: string; binding: string | null; source: boolean }>;
  project: string | null;
}

export interface GraphSymbol {
  id: string;
  kind: "class" | "interface" | "record" | "struct" | "enum" | "function";
  name: string;
  namespace: string | null;
  file: string;
  line: number;
  baseTypes: string[];
  attributes: string[];
  project: string | null;
}

export type GraphRelationType =
  | "project-reference"
  | "contains-file"
  | "inherits"
  | "implements"
  | "injects"
  | "calls"
  | "di-registration"
  | "route-to"
  | "binds-dto"
  | "returns-dto"
  | "uses-type"
  | "middleware"
  | "auth-attribute"
  | "auth-policy"
  | "uses-dbcontext"
  | "background-service"
  | "message-consumer"
  | "http-client"
  | "endpoint-to-service"
  | "service-to-repository";

export interface GraphRelationship {
  id: string;
  from: string;
  to: string | null;
  target: string;
  type: GraphRelationType;
  resolved: boolean;
  confidence: "high" | "medium" | "low";
  provenance: GraphProvenance;
  limitations: string[];
}

export interface SemanticGraph {
  schema: typeof SEMANTIC_GRAPH_SCHEMA;
  version: typeof SEMANTIC_GRAPH_VERSION;
  generatedAt: string;
  fingerprint: string;
  projects: GraphProject[];
  solutions: Array<{ path: string; projects: Array<{ name: string; path: string; resolvedPath: string | null }> }>;
  symbols: GraphSymbol[];
  endpoints: GraphEndpoint[];
  relationships: GraphRelationship[];
  diRegistrations: Array<{ file: string; line: number; lifetime: string; service: string; implementation: string; resolvedImplementation: string | null }>;
  middleware: Array<{ file: string; line: number; kind: string; evidence: string }>;
  backgroundServices: Array<{ file: string; line: number; class: string; kind: string; resolved: boolean }>;
  messageConsumers: Array<{ file: string; line: number; kind: string; evidence: string }>;
  dbContexts: Array<{ file: string; line: number; class: string; dbsets: string[]; queryFilters: string[] }>;
  dataAccess: Array<{ file: string; line: number; kind: string; evidence: string; parameterized: boolean | null }>;
  authConfiguration: Array<{ file: string; line: number; kind: string; evidence: string }>;
  configuration: Array<{ file: string; line: number; key: string; value: string | null }>;
  unresolved: Array<{ file: string; target: string; relation: string; reason: string; line?: number }>;
  stats: {
    files: number;
    projects: number;
    solutions: number;
    types: number;
    methods: number;
    endpoints: number;
    relationships: number;
    resolvedRelationships: number;
    unresolvedRelationships: number;
    authorizationControls: number;
  };
  limitations: string[];
}

interface SourceFile {
  path: string;
  content: string;
}

function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

function lineOfAt(content: string, index: number): number {
  return content.slice(0, index).split(/\r?\n/).length;
}

function lineAt(content: string, line: number): string {
  return (content.split(/\r?\n/)[line - 1] ?? "").trim().slice(0, 240);
}

function baseName(path: string): string {
  return path.split("/").pop() ?? path;
}

function dirName(path: string): string {
  const parts = path.split("/");
  parts.pop();
  return parts.join("/");
}

function normalizeJoin(dir: string, relativePath: string): string {
  const parts = `${dir ? `${dir}/` : ""}${relativePath.replace(/\\/g, "/")}`.split("/");
  const out: string[] = [];
  for (const part of parts) {
    if (!part || part === ".") continue;
    if (part === "..") out.pop();
    else out.push(part);
  }
  return out.join("/");
}

function deriveProjectPath(csprojPath: string, include: string): string {
  const joined = normalizeJoin(dirName(csprojPath), include);
  return joined.toLowerCase().endsWith(".csproj") ? joined : `${joined}.csproj`;
}

function xmlAttr(tag: string, name: string): string | null {
  const match = tag.match(new RegExp(`\\b${name}\\s*=\\s*"([^"]*)"`, "i")) ?? tag.match(new RegExp(`\\b${name}\\s*=\\s*'([^']*)'`, "i"));
  return match ? match[1].trim() : null;
}

function tagBody(content: string, tagName: string): Array<{ body: string; attrs: string; line: number }> {
  const out: Array<{ body: string; attrs: string; line: number }> = [];
  const pattern = new RegExp(`<${tagName}\\b([^>]*?)(?:/>|>([\\s\\S]*?)</${tagName}>)`, "gi");
  for (const match of content.matchAll(pattern)) {
    out.push({ body: match[2] ?? "", attrs: match[1] ?? "", line: lineOfAt(content, match.index ?? 0) });
  }
  return out;
}

function parseProps(files: SourceFile[]): {
  properties: Map<string, Array<{ path: string; value: string; line: number }>>;
  centralVersions: Map<string, Array<{ path: string; version: string; line: number }>>;
  buildProps: Map<string, Array<{ path: string; key: string; value: string; line: number }>>;
} {
  const properties = new Map<string, Array<{ path: string; value: string; line: number }>>();
  const centralVersions = new Map<string, Array<{ path: string; version: string; line: number }>>();
  const buildProps = new Map<string, Array<{ path: string; key: string; value: string; line: number }>>();
  for (const file of files) {
    if (!/(?:^|\/)(?:Directory\.(?:Packages|Build)\.props|[^/]+\.props)$/i.test(file.path)) continue;
    for (const match of file.content.matchAll(/<([A-Za-z][A-Za-z0-9_.]*)\s*>\s*([^<]+?)\s*<\/\1>/g)) {
      const key = match[1];
      const value = match[2].trim();
      const line = lineOfAt(file.content, match.index ?? 0);
      const prop = properties.get(key) ?? [];
      prop.push({ path: file.path, value, line });
      properties.set(key, prop);
      const dir = dirName(file.path);
      const list = buildProps.get(dir) ?? [];
      list.push({ path: file.path, key, value, line });
      buildProps.set(dir, list);
    }
    if (/Directory\.Packages\.props$/i.test(file.path)) {
      for (const tag of tagBody(file.content, "PackageVersion")) {
        const name = xmlAttr(tag.attrs, "Include");
        const version = xmlAttr(tag.attrs, "Version") ?? (tag.body.trim() || null);
        if (!name || !version) continue;
        const list = centralVersions.get(name) ?? [];
        list.push({ path: file.path, version, line: tag.line });
        centralVersions.set(name, list);
      }
    }
  }
  return { properties, centralVersions, buildProps };
}

function resolveProperty(value: string, properties: Map<string, Array<{ path: string; value: string; line: number }>>): string | null {
  const match = value.match(/^\$\(([^)]+)\)$/);
  if (!match) return value;
  return properties.get(match[1])?.[0]?.value ?? null;
}

function parseProjects(files: SourceFile[]): GraphProject[] {
  const paths = new Set(files.map((file) => file.path));
  const { properties, centralVersions, buildProps } = parseProps(files);
  const projects: GraphProject[] = [];
  for (const file of files) {
    if (!/\.(?:csproj|fsproj|vbproj)$/i.test(file.path)) continue;
    const unresolved: string[] = [];
    const frameworkMatches = [
      ...file.content.matchAll(/<TargetFrameworks?>\s*([^<]+?)\s*<\/TargetFrameworks?>/gi),
      ...file.content.matchAll(/<TargetFrameworkVersion>\s*([^<]+?)\s*<\/TargetFrameworkVersion>/gi),
    ];
    const targetFrameworks = frameworkMatches.flatMap((match) => match[1].split(";").map((value) => resolveProperty(value.trim(), properties) ?? value.trim())).filter(Boolean);
    const sdkMatch = file.content.match(/<Project\b[^>]*\bSdk\s*=\s*"([^"]+)"/i);
    const assemblyName = file.content.match(/<AssemblyName>\s*([^<]+?)\s*<\/AssemblyName>/i)?.[1]?.trim() ?? null;
    const rootNamespace = file.content.match(/<RootNamespace>\s*([^<]+?)\s*<\/RootNamespace>/i)?.[1]?.trim() ?? null;
    const projectReferences = tagBody(file.content, "ProjectReference").map((tag) => {
      const include = xmlAttr(tag.attrs, "Include") ?? "";
      const resolvedPath = include ? deriveProjectPath(file.path, include) : null;
      const exists = Boolean(resolvedPath && paths.has(resolvedPath));
      if (!exists && include) unresolved.push(`project reference ${include} was not present in indexed files`);
      return { include, resolvedPath: exists ? resolvedPath : null, line: tag.line };
    }).filter((entry) => entry.include);
    const packageReferences: GraphProject["packageReferences"] = [];
    for (const tag of tagBody(file.content, "PackageReference")) {
      const name = xmlAttr(tag.attrs, "Include") ?? xmlAttr(tag.attrs, "Update");
      if (!name) continue;
      const rawVersion = xmlAttr(tag.attrs, "Version") ?? xmlAttr(tag.attrs, "VersionOverride") ?? (tag.body.match(/<Version>\s*([^<]+?)\s*<\/Version>/i)?.[1]?.trim() ?? null);
      const versionOverride = xmlAttr(tag.attrs, "VersionOverride");
      let version: string | null = rawVersion ? resolveProperty(rawVersion, properties) ?? rawVersion : null;
      let versionSource: GraphProject["packageReferences"][number]["versionSource"] = version ? "explicit" : "unknown";
      if (!version) {
        const central = centralVersions.get(name)?.[0]?.version;
        if (central) { version = central; versionSource = "central"; }
      }
      if (!version) {
        const propKey = `${name.replace(/[.-]/g, "_")}_Version`;
        const fromProps = properties.get(propKey)?.[0]?.value ?? properties.get(`${name}Version`)?.[0]?.value;
        if (fromProps) { version = fromProps; versionSource = "props"; }
      }
      if (!version) unresolved.push(`package ${name} has no explicit, central or props version`);
      packageReferences.push({
        name, version, versionSource,
        versionOverride: versionOverride ? resolveProperty(versionOverride, properties) ?? versionOverride : null,
        privateAssets: xmlAttr(tag.attrs, "PrivateAssets"),
        line: tag.line,
      });
    }
    const packagesConfig: GraphProject["packagesConfig"] = [];
    const configPath = normalizeJoin(dirName(file.path), "packages.config");
    const configFile = files.find((entry) => entry.path === configPath);
    if (configFile) {
      for (const match of configFile.content.matchAll(/<package\b([^>]*)\/?>/gi)) {
        const name = xmlAttr(match[1], "id");
        const version = xmlAttr(match[1], "version");
        if (name && version) {
          packagesConfig.push({ name, version, targetFramework: xmlAttr(match[1], "targetFramework"), line: lineOfAt(configFile.content, match.index ?? 0) });
        }
      }
    }
    let lockFile: GraphProject["lockFile"] = null;
    const lockPath = normalizeJoin(dirName(file.path), "packages.lock.json");
    const lockEntry = files.find((entry) => entry.path === lockPath);
    if (lockEntry) {
      try {
        const parsed = JSON.parse(lockEntry.content) as { dependencies?: Record<string, Record<string, { type?: string; resolved?: string; contentHash?: string; dependencies?: Record<string, string> }>> };
        const packages: Array<{ name: string; version: string; resolved: string | null; dependencies: string[] }> = [];
        for (const framework of Object.values(parsed.dependencies ?? {})) {
          for (const [name, info] of Object.entries(framework ?? {})) {
            packages.push({ name, version: String(info?.resolved ?? "unknown"), resolved: info?.resolved ?? null, dependencies: Object.keys(info?.dependencies ?? {}) });
          }
        }
        lockFile = { path: lockEntry.path, packages };
      } catch {
        unresolved.push(`lock file ${lockEntry.path} is not valid JSON`);
      }
    }
    const dirProps = buildProps.get(dirName(file.path)) ?? [];
    projects.push({
      path: file.path,
      name: baseName(file.path).replace(/\.(?:csproj|fsproj|vbproj)$/i, ""),
      sdk: sdkMatch?.[1] ?? null,
      targetFrameworks,
      assemblyName,
      rootNamespace,
      projectReferences,
      packageReferences,
      packagesConfig,
      lockFile,
      buildProps: dirProps,
      unresolved,
    });
  }
  return projects;
}

function parseSolutions(files: SourceFile[]): SemanticGraph["solutions"] {
  const known = new Set(files.map((file) => file.path));
  const out: SemanticGraph["solutions"] = [];
  for (const file of files) {
    if (!file.path.toLowerCase().endsWith(".sln")) continue;
    const projects: SemanticGraph["solutions"][number]["projects"] = [];
    for (const match of file.content.matchAll(/Project\([^)]*\)\s*=\s*"([^"]+)"\s*,\s*"([^"]+)"\s*,\s*"\{[^}]+\}"/g)) {
      const projectPath = normalizeJoin(dirName(file.path), match[2].replace(/\\/g, "/"));
      projects.push({ name: match[1], path: projectPath, resolvedPath: known.has(projectPath) ? projectPath : null });
    }
    out.push({ path: file.path, projects });
  }
  return out;
}

interface ParsedType {
  name: string;
  kind: GraphSymbol["kind"];
  line: number;
  bases: string[];
  attrs: string[];
  content: string;
  start: number;
  end: number;
}

interface ParsedMethod {
  typeName: string | null;
  name: string;
  returnType: string;
  params: Array<{ name: string; type: string }>;
  rawParams: string;
  attributes: string[];
  line: number;
  body: string;
  bodyStartLine: number;
  start: number;
  end: number;
}

interface ParsedCsharp {
  path: string;
  content: string;
  namespace: string | null;
  types: ParsedType[];
  methods: ParsedMethod[];
  fields: Array<{ owner: string | null; name: string; type: string; line: number; inline: boolean }>;
}

/** Skip comments/strings when matching delimiters in source text. */
function skipStringOrComment(content: string, index: number): number {
  const ch = content[index];
  const next = content[index + 1];
  if (ch === "/" && next === "/") {
    const end = content.indexOf("\n", index + 2);
    return end < 0 ? content.length : end + 1;
  }
  if (ch === "/" && next === "*") {
    const end = content.indexOf("*/", index + 2);
    return end < 0 ? content.length : end + 2;
  }
  if (ch === "@" && next === "\"") {
    let i = index + 2;
    while (i < content.length) {
      if (content[i] === "\"" && content[i + 1] === "\"") { i += 2; continue; }
      if (content[i] === "\"") return i + 1;
      i += 1;
    }
    return content.length;
  }
  if (ch === "\"" || ch === "'") {
    let i = index + 1;
    while (i < content.length) {
      if (content[i] === "\\") { i += 2; continue; }
      if (content[i] === ch) return i + 1;
      i += 1;
    }
    return content.length;
  }
  return index;
}

function matchDelimiter(content: string, openIndex: number, open: string, close: string): number {
  if (content[openIndex] !== open) return -1;
  let depth = 0;
  let i = openIndex;
  while (i < content.length) {
    const skipped = skipStringOrComment(content, i);
    if (skipped > i) { i = skipped; continue; }
    if (content[i] === open) depth += 1;
    else if (content[i] === close) {
      depth -= 1;
      if (depth === 0) return i;
    }
    i += 1;
  }
  return -1;
}

function splitParamsWithBinding(raw: string): Array<{ name: string; type: string; binding: string | null }> {
  const out: Array<{ name: string; type: string; binding: string | null }> = [];
  let depth = 0;
  let current = "";
  const push = () => {
    const trimmed = current.trim();
    const attrs = [...trimmed.matchAll(/\[([^\]]*)\]/g)].map((m) => m[1]);
    const cleaned = trimmed.replace(/\[[^\]]*\]/g, "").replace(/=.*$/, "").trim();
    const match = cleaned.match(/^(?:(?:ref|out|in|params|this)\s+)?(.+?)\s+([A-Za-z_][A-Za-z0-9_]*)$/);
    if (match) {
      const attrText = attrs.join(" ");
      const binding = /FromQuery/i.test(attrText) ? "query"
        : /FromRoute/i.test(attrText) ? "route"
        : /FromBody/i.test(attrText) ? "body"
        : /FromHeader/i.test(attrText) ? "header"
        : /FromForm/i.test(attrText) ? "form"
        : null;
      out.push({ type: match[1].trim(), name: match[2], binding });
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

function splitParams(raw: string): Array<{ name: string; type: string }> {
  return splitParamsWithBinding(raw).map(({ name, type }) => ({ name, type }));
}

const maskedSourceCache = new Map<string, string>();

/**
 * Replace comments and string/character literal contents with spaces while
 * preserving every character index and newline. Attribute collection and
 * delimiter checks use the masked view so braces/quotes in literals such as
 * `[HttpDelete("users/{id}")]` never look like block boundaries.
 */
function maskedSource(content: string): string {
  const cached = maskedSourceCache.get(content);
  if (cached !== undefined) return cached;
  const out = content.split("");
  const blank = (start: number, end: number) => {
    for (let j = start; j < end; j += 1) {
      if (out[j] !== "\n" && out[j] !== "\r") out[j] = " ";
    }
  };
  let i = 0;
  while (i < content.length) {
    const ch = content[i];
    const next = content[i + 1];
    if (ch === "/" && next === "/") {
      let j = i;
      while (j < content.length && content[j] !== "\n") j += 1;
      blank(i, j);
      i = j;
      continue;
    }
    if (ch === "/" && next === "*") {
      let j = i;
      while (j < content.length && !(content[j] === "*" && content[j + 1] === "/")) j += 1;
      const end = Math.min(content.length, j + 2);
      blank(i, end);
      i = end;
      continue;
    }
    // Interpolated/verbatim prefixes immediately before a double quote.
    const isVerbatim = ch === "@" && next === "\""
      || (ch === "$" && next === "@" && content[i + 2] === "\"")
      || (ch === "@" && next === "$" && content[i + 2] === "\"");
    if (isVerbatim) {
      const quoteAt = content[i] === "$" ? i + 2 : i + 1;
      let j = quoteAt + 1;
      while (j < content.length) {
        if (content[j] === "\"" && content[j + 1] === "\"") { j += 2; continue; }
        if (content[j] === "\"") { j += 1; break; }
        j += 1;
      }
      blank(i, j);
      i = j;
      continue;
    }
    if (ch === "\"" || (ch === "$" && next === "\"")) {
      let j = (ch === "$" ? i + 1 : i) + 1;
      while (j < content.length) {
        if (content[j] === "\\") { j += 2; continue; }
        if (content[j] === "\"") { j += 1; break; }
        j += 1;
      }
      blank(i, j);
      i = j;
      continue;
    }
    if (ch === "'") {
      let j = i + 1;
      while (j < content.length) {
        if (content[j] === "\\") { j += 2; continue; }
        if (content[j] === "'") { j += 1; break; }
        j += 1;
      }
      blank(i, j);
      i = j;
      continue;
    }
    i += 1;
  }
  const masked = out.join("");
  if (maskedSourceCache.size > 64) maskedSourceCache.clear();
  maskedSourceCache.set(content, masked);
  return masked;
}

/**
 * Collect contiguous attribute blocks immediately before a declaration.
 * Supports multiline arguments, strings containing braces, and multiple
 * attributes per line; never crosses a statement boundary, brace, or another
 * declaration.
 */
function precedingAttributes(content: string, index: number): string[] {
  const mask = maskedSource(content);
  const out: string[] = [];
  let cursor = index;
  let guard = 0;
  while (cursor > 0 && guard < 24) {
    guard += 1;
    // Skip whitespace.
    while (cursor > 0 && /\s/.test(mask[cursor - 1])) cursor -= 1;
    if (cursor <= 0) break;
    if (mask[cursor - 1] !== "]") break;
    // Walk backwards to the matching '['; reject if we pass a statement boundary.
    let depth = 0;
    let start = -1;
    let i = cursor - 1;
    for (; i >= 0; i -= 1) {
      const ch = mask[i];
      if (ch === "]") depth += 1;
      else if (ch === "[") {
        depth -= 1;
        if (depth === 0) { start = i; break; }
      } else if (ch === ";" || ch === "{" || ch === "}") {
        break;
      }
    }
    if (start < 0) break;
    const inner = content.slice(start + 1, cursor - 1).trim();
    if (inner) out.unshift(inner.replace(/\s+/g, " "));
    cursor = start;
  }
  return out.slice(-12);
}

function typeOwnerAt(types: ParsedType[], index: number): ParsedType | null {
  let best: ParsedType | null = null;
  for (const type of types) {
    if (index < type.start || index > type.end) continue;
    if (!best || (type.end - type.start) < (best.end - best.start)) best = type;
  }
  return best;
}

function parseCsharp(file: SourceFile): ParsedCsharp {
  const content = file.content;
  const namespace = content.match(/\bnamespace\s+([A-Za-z0-9_.]+)/)?.[1] ?? null;
  const types: ParsedType[] = [];
  const typePattern = /\b(?:public|private|protected|internal)?\s*(?:static\s+|sealed\s+|abstract\s+|partial\s+|readonly\s+|unsafe\s+)*(class|interface|record(?:\s+(?:class|struct))?|struct|enum)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*<[^>{]*>)?(?:\s*:\s*([^\{;]+?))?(?=\s*(?:\{|where\b))/g;
  for (const match of content.matchAll(typePattern)) {
    const index = match.index ?? 0;
    const braceIndex = content.indexOf("{", index + match[0].length - 1);
    let end = braceIndex;
    if (braceIndex >= 0) {
      const closing = matchDelimiter(content, braceIndex, "{", "}");
      if (closing >= 0) end = closing;
    }
    const rawKind = match[1].trim();
    const kind: GraphSymbol["kind"] = rawKind.startsWith("record") ? "record"
      : rawKind === "interface" ? "interface"
      : rawKind === "struct" ? "struct"
      : rawKind === "enum" ? "enum" : "class";
    const bases = (match[3] ?? "").split(",").map((x) => x.trim().replace(/\s+/g, " ").split("<")[0].replace(/\?$/, "").trim()).filter(Boolean);
    types.push({
      name: match[2],
      kind,
      line: lineOfAt(content, index),
      bases,
      attrs: precedingAttributes(content, index),
      content: braceIndex >= 0 && end >= braceIndex ? content.slice(braceIndex, end + 1) : "",
      start: index,
      end: end >= 0 ? end : index,
    });
  }

  const methods: ParsedMethod[] = [];
  const methodStart = /\b(public|private|protected|internal)\s+(?:(?:static|async|virtual|override|sealed|new|partial|extern|unsafe|required)\s+)*([A-Za-z_][A-Za-z0-9_<>\[\],?.\s]*?)\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*<[^>]*>)?\s*\(/g;
  for (const match of content.matchAll(methodStart)) {
    const index = match.index ?? 0;
    const openParen = index + match[0].length - 1;
    const closeParen = matchDelimiter(content, openParen, "(", ")");
    if (closeParen < 0) continue;
    const rawParams = content.slice(openParen + 1, closeParen);
    // Find the body start or declaration terminator after optional constraints.
    let cursor = closeParen + 1;
    let parenDepth = 0;
    let bodyKind: "block" | "expression" | "declaration" | null = null;
    while (cursor < content.length) {
      const skipped = skipStringOrComment(content, cursor);
      if (skipped > cursor) { cursor = skipped; continue; }
      const ch = content[cursor];
      if (ch === "(") parenDepth += 1;
      else if (ch === ")") parenDepth = Math.max(0, parenDepth - 1);
      if (parenDepth === 0) {
        if (ch === "{") { bodyKind = "block"; break; }
        if (ch === "=" && content[cursor + 1] === ">") { bodyKind = "expression"; break; }
        if (ch === ";") { bodyKind = "declaration"; break; }
      }
      cursor += 1;
    }
    if (!bodyKind) continue;
    let body = "";
    let end = cursor;
    if (bodyKind === "block") {
      const closing = matchDelimiter(content, cursor, "{", "}");
      end = closing >= 0 ? closing : cursor;
      body = content.slice(cursor, end + 1);
    } else if (bodyKind === "expression") {
      const bodyStart = cursor;
      let pDepth = 0;
      let bDepth = 0;
      let kDepth = 0;
      let i = cursor + 2;
      while (i < content.length) {
        const skipped = skipStringOrComment(content, i);
        if (skipped > i) { i = skipped; continue; }
        const ch = content[i];
        if (ch === "(") pDepth += 1;
        else if (ch === ")") pDepth = Math.max(0, pDepth - 1);
        else if (ch === "{") bDepth += 1;
        else if (ch === "}") bDepth = Math.max(0, bDepth - 1);
        else if (ch === "[") kDepth += 1;
        else if (ch === "]") kDepth = Math.max(0, kDepth - 1);
        if (ch === ";" && pDepth === 0 && bDepth === 0 && kDepth === 0) break;
        i += 1;
      }
      end = Math.min(i, content.length - 1);
      body = content.slice(bodyStart, end + 1);
    } else {
      body = "";
    }
    const owner = typeOwnerAt(types, index);
    const returnType = match[2].replace(/\s+/g, " ").trim() || "void";
    methods.push({
      typeName: owner?.name ?? null,
      name: match[3],
      returnType,
      params: splitParams(rawParams),
      rawParams,
      attributes: precedingAttributes(content, index),
      line: lineOfAt(content, index),
      body,
      bodyStartLine: lineOfAt(content, cursor),
      start: index,
      end,
    });
  }

  const fields: ParsedCsharp["fields"] = [];
  const fieldPattern = /\b(?:private|protected|internal|public)\s+(?:static\s+)?(?:readonly\s+)?(?:volatile\s+)?([A-Z][A-Za-z0-9_<>\[\],?.]*)\s+(_?[a-z][A-Za-z0-9_]*)\s*(?:;|=|\{)/g;
  for (const match of content.matchAll(fieldPattern)) {
    const index = match.index ?? 0;
    const owner = typeOwnerAt(types, index);
    // Ignore auto-properties (`public Foo Bar { get; set; }`).
    const after = content.slice(index + match[0].length, index + match[0].length + 40);
    const inline = /\{\s*(?:get|set|init)\b/.test(after);
    fields.push({ owner: owner?.name ?? null, name: match[2], type: match[1], line: lineOfAt(content, index), inline });
  }
  return { path: file.path, content, namespace, types, methods, fields };
}

function attributeLine(content: string, declIndex: number, attr: string): number {
  const before = content.slice(0, declIndex);
  const needle = attr.slice(0, 40);
  const index = before.lastIndexOf(needle);
  return index >= 0 ? lineOfAt(content, index) : lineOfAt(content, declIndex);
}

function projectForFile(filePath: string, projects: GraphProject[]): string | null {
  let best: GraphProject | null = null;
  for (const project of projects) {
    const dir = dirName(project.path);
    if (filePath === project.path || (dir === "" ? true : filePath.startsWith(`${dir}/`))) {
      if (!best || dirName(project.path).length > dirName(best.path).length) best = project;
    }
  }
  return best?.path ?? null;
}

function isSourceBinding(type: string): boolean {
  return /^IFormFile|^IFormCollection|^HttpRequest|^HttpContext|^Stream$/.test(type.trim());
}

/** Build the versioned semantic project graph from indexed files. */
export function buildSemanticProjectGraph(files: SourceFile[], generatedAt = new Date().toISOString()): SemanticGraph {
  const projects = parseProjects(files);
  const solutions = parseSolutions(files);
  const csharpFiles = files.filter((file) => /\.(?:cs|razor|cshtml)$/i.test(file.path));
  const parsed = csharpFiles.map((file) => parseCsharp({ path: file.path, content: file.content }));
  const parsedByPath = new Map(parsed.map((entry) => [entry.path, entry]));
  const dotnetContext: DotnetSecurityContext = buildDotnetSecurityContext(files);

  const symbols: GraphSymbol[] = [];
  const typeByName = new Map<string, GraphSymbol>();
  for (const file of parsed) {
    for (const type of file.types) {
      const symbol: GraphSymbol = {
        id: `${file.path}::${type.name}`,
        kind: type.kind,
        name: type.name,
        namespace: file.namespace,
        file: file.path,
        line: type.line,
        baseTypes: type.bases,
        attributes: type.attrs,
        project: projectForFile(file.path, projects),
      };
      symbols.push(symbol);
      if (!typeByName.has(type.name)) typeByName.set(type.name, symbol);
    }
  }
  const typesByBase = new Map<string, GraphSymbol[]>();
  for (const symbol of symbols) {
    for (const base of symbol.baseTypes) {
      const list = typesByBase.get(base) ?? [];
      list.push(symbol);
      typesByBase.set(base, list);
    }
  }

  const diImplementationByService = new Map<string, string>();
  for (const file of files) {
    for (const match of file.content.matchAll(/\b(?:Add|TryAdd)(?:Scoped|Transient|Singleton)<\s*([A-Za-z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*>/g)) {
      diImplementationByService.set(match[1], match[2]);
    }
  }
  const resolveSymbolFor = (rawType: string): { symbol: GraphSymbol | null; reason: string | null; confidence: GraphRelationship["confidence"] } => {
    const bare = rawType.split("<")[0].replace(/\?$/, "").trim();
    const direct = typeByName.get(bare);
    if (direct && direct.kind !== "interface") return { symbol: direct, reason: null, confidence: "high" };
    if (direct?.kind === "interface") {
      const implName = diImplementationByService.get(bare);
      const impl = implName ? typeByName.get(implName) : undefined;
      if (impl) return { symbol: impl, reason: null, confidence: "high" };
      const candidates = [...new Set((typesByBase.get(bare) ?? []).filter((entry) => entry.kind !== "interface").map((entry) => entry.name))]
        .map((name) => typeByName.get(name)!)
        .filter(Boolean);
      if (candidates.length === 1) return { symbol: candidates[0], reason: null, confidence: "medium" };
      if (candidates.length > 1) return { symbol: null, reason: `interface ${bare} has ${candidates.length} implementations and no DI registration in indexed source`, confidence: "low" };
      return { symbol: null, reason: `interface ${bare} has no declaration or implementation in indexed source`, confidence: "low" };
    }
    const implementers = (typesByBase.get(bare) ?? []).filter((entry) => entry.kind !== "interface");
    if (implementers.length === 1) return { symbol: implementers[0], reason: null, confidence: "medium" };
    if (implementers.length > 1) return { symbol: null, reason: `type ${bare} has multiple candidate declarations and no registration`, confidence: "low" };
    return { symbol: null, reason: `type ${bare} was not found in indexed source`, confidence: "low" };
  };

  const relationships: GraphRelationship[] = [];
  const relationshipIds = new Set<string>();
  const addRel = (
    from: string, to: string | null, target: string, type: GraphRelationType,
    provenance: GraphProvenance, confidence: GraphRelationship["confidence"], limitations: string[] = [],
  ) => {
    const id = sha256(`${from}|${type}|${target}|${provenance.file}|${provenance.line}`).slice(0, 20);
    if (relationshipIds.has(id)) return;
    relationshipIds.add(id);
    const resolved = Boolean(to);
    const finalLimitations = resolved ? [] : (limitations.length > 0 ? limitations : ["target was not resolved in indexed source"]);
    relationships.push({ id, from, to: resolved ? to : null, target, type, resolved, confidence, provenance, limitations: finalLimitations });
  };

  for (const project of projects) {
    for (const reference of project.projectReferences) {
      addRel(project.path, reference.resolvedPath, reference.include, "project-reference", {
        file: project.path, line: reference.line, evidence: lineAt(files.find((f) => f.path === project.path)?.content ?? "", reference.line),
      }, reference.resolvedPath ? "high" : "low", reference.resolvedPath ? [] : ["referenced project file is not in the indexed repository"]);
    }
  }
  const sourceByPath = new Map(files.map((file) => [file.path, file]));
  for (const file of csharpFiles) {
    const project = projectForFile(file.path, projects);
    if (project) addRel(project, file.path, baseName(file.path), "contains-file", { file: project, line: 1, evidence: `${baseName(file.path)} is inside project directory` }, "high");
  }

  // Inheritance / implementation.
  for (const symbol of symbols) {
    for (const base of symbol.baseTypes) {
      const target = typeByName.get(base);
      addRel(symbol.file, target?.file ?? null, base, target?.kind === "interface" ? "implements" : "inherits", {
        file: symbol.file, line: symbol.line, evidence: `type ${symbol.name} : ${base}`,
      }, target ? "high" : "low", target ? [] : ["base or interface declaration not found in indexed files"]);
    }
  }

  // Field injection and cross-file calls.
  for (const file of parsed) {
    const fields = file.fields.filter((field) => field.owner && !field.inline);
    for (const field of fields) {
      const resolved = resolveSymbolFor(field.type);
      if (resolved.symbol) {
        addRel(file.path, resolved.symbol.file, field.type, "injects", {
          file: file.path, line: field.line, evidence: `field ${field.name}: ${field.type}`,
        }, resolved.confidence);
      } else {
        addRel(file.path, null, field.type, "injects", {
          file: file.path, line: field.line, evidence: `field ${field.name}: ${field.type}`,
        }, "low", [resolved.reason ?? "field type could not be resolved in indexed source"]);
      }
      // Calls through field
      const callRe = new RegExp(`\\b${field.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\.([A-Za-z_][A-Za-z0-9_]*)\\s*\\(`, "g");
      for (const call of file.content.matchAll(callRe)) {
        const callMethodName = call[1];
        const callLine = lineOfAt(file.content, call.index ?? 0);
        const targetParsed = parsedByPath.get(resolved.symbol?.file ?? "");
        const method = targetParsed?.methods.find((entry) => entry.name === callMethodName && entry.body.length > 0);
        if (!resolved.symbol) {
          addRel(file.path, null, `${field.name}.${callMethodName}`, "calls", {
            file: file.path, line: callLine, evidence: lineAt(file.content, callLine),
          }, "low", [resolved.reason ?? "receiver type is unresolved; call target cannot be confirmed"]);
          continue;
        }
        if (!method) {
          addRel(file.path, null, `${field.name}.${callMethodName}`, "calls", {
            file: file.path, line: callLine, evidence: lineAt(file.content, callLine),
          }, "low", [`called method ${callMethodName} was not found on resolved type ${resolved.symbol.name}`]);
          continue;
        }
        const relType: GraphRelationType = /repository|repo|store|db|context/i.test(field.type) || /repositories?\/|repository\.cs$/i.test(resolved.symbol.file)
          ? "service-to-repository"
          : /controller/i.test(field.owner ?? "") || /controllers?\//i.test(file.path)
            ? "endpoint-to-service"
            : "calls";
        addRel(file.path, resolved.symbol.file, `${field.name}.${callMethodName}`, relType, {
          file: file.path, line: callLine, evidence: lineAt(file.content, callLine),
        }, "high");
      }
    }
    // Calls through method parameters to resolved types.
    for (const method of file.methods) {
      for (const parameter of method.params) {
        const resolved = resolveSymbolFor(parameter.type);
        const target = resolved.symbol;
        if (!target) continue;
        const callRe = new RegExp(`\\b${parameter.name}\\.([A-Za-z_][A-Za-z0-9_]*)\\s*\\(`, "g");
        for (const call of method.body.matchAll(callRe)) {
          const targetParsed = parsedByPath.get(target.file);
          const targetMethod = targetParsed?.methods.find((entry) => entry.name === call[1] && entry.body.length > 0);
          if (!targetMethod) continue;
          const callLine = method.bodyStartLine + (method.body.slice(0, call.index ?? 0).split(/\r?\n/).length - 1);
          addRel(file.path, target.file, `${parameter.name}.${call[1]}`, "calls", {
            file: file.path, line: callLine, evidence: `method ${method.name} calls ${parameter.name}.${call[1]}() on ${parameter.type}`,
          }, "high");
        }
      }
    }
    // Calls between methods of the same class (receiver-less calls).
    for (const method of file.methods) {
      if (!method.typeName) continue;
      const ownerType = file.types.find((type) => type.name === method.typeName);
      if (!ownerType) continue;
      const siblingNames = new Set(file.methods.filter((entry) => entry.typeName === ownerType.name && entry.name !== method.name && entry.body.length > 0).map((entry) => entry.name));
      if (siblingNames.size === 0) continue;
      for (const call of method.body.matchAll(/\b([A-Za-z_][A-Za-z0-9_]*)\s*\(/g)) {
        const callee = call[1];
        if (!siblingNames.has(callee)) continue;
        const callLine = method.bodyStartLine + (method.body.slice(0, call.index ?? 0).split(/\r?\n/).length - 1);
        addRel(file.path, file.path, `${ownerType.name}.${callee}`, "calls", {
          file: file.path, line: callLine, evidence: lineAt(file.content, callLine),
        }, "high");
      }
    }
  }

  // DI registrations.
  const diRegistrations: SemanticGraph["diRegistrations"] = [];
  for (const file of files) {
    if (!/\.(?:cs|json)$/i.test(file.path)) continue;
    for (const match of file.content.matchAll(/\b(?:services|builder\.Services|serviceCollection)\.(Add|TryAdd)(Scoped|Transient|Singleton|DbContext|DbContextFactory|HttpClient|HostedService)<\s*([A-Za-z0-9_]+)(?:\s*,\s*([A-Za-z0-9_]+))?\s*>/g)) {
      const line = lineOfAt(file.content, match.index ?? 0);
      const lifetime = `${match[1]}${match[2]}`;
      const service = match[3];
      const implementation = match[4] ?? service;
      const implementationSymbol = typeByName.get(implementation);
      const serviceSymbol = typeByName.get(service);
      const resolved = implementationSymbol?.file ?? (serviceSymbol && serviceSymbol.kind !== "interface" ? serviceSymbol.file : null);
      diRegistrations.push({ file: file.path, line, lifetime, service, implementation, resolvedImplementation: resolved });
      addRel(file.path, resolved, `${service} -> ${implementation}`, "di-registration", {
        file: file.path, line, evidence: lineAt(file.content, line),
      }, resolved ? "high" : "low", resolved ? [] : ["registered implementation type is not declared in indexed source"]);
      if (match[2] === "DbContext") {
        const contextFile = serviceSymbol?.file ?? null;
        if (contextFile) addRel(file.path, contextFile, service, "uses-dbcontext", { file: file.path, line, evidence: lineAt(file.content, line) }, "high");
      }
    }
  }

  // Middleware, auth config, config keys, background services and consumers.
  const middleware: SemanticGraph["middleware"] = [];
  const authConfiguration: SemanticGraph["authConfiguration"] = [];
  const configuration: SemanticGraph["configuration"] = [];
  const backgroundServices: SemanticGraph["backgroundServices"] = [];
  const messageConsumers: SemanticGraph["messageConsumers"] = [];
  const dbContexts: SemanticGraph["dbContexts"] = [];
  const dataAccess: SemanticGraph["dataAccess"] = [];
  for (const file of files) {
    const lines = file.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const raw = lines[i];
      const line = raw.trim();
      if (!line) continue;
      if (/\bapp\.(?:UseRouting|UseAuthentication|UseAuthorization|UseMiddleware|UseEndpoints|UseHttpsRedirection|UseCors|UseSession|MapControllers|MapGet|MapPost|MapPut|MapDelete|MapGroup)\b/.test(line)) {
        const kind = line.match(/app\.(Use[A-Za-z]+|Map[a-z]?[A-Za-z]*)/)?.[1] ?? "middleware";
        middleware.push({ file: file.path, line: i + 1, kind, evidence: line.slice(0, 240) });
        const middlewareType = line.match(/UseMiddleware\s*<\s*([A-Za-z0-9_]+)/)?.[1];
        const targetFile = middlewareType ? typeByName.get(middlewareType)?.file ?? null : file.path;
        if (/UseAuthentication|UseAuthorization|UseMiddleware|UseRouting|UseEndpoints/.test(line)) {
          addRel(file.path, targetFile, middlewareType ?? kind, "middleware", { file: file.path, line: i + 1, evidence: line.slice(0, 240) }, targetFile ? "high" : "low",
            targetFile ? [] : [`middleware type ${middlewareType} is not declared in indexed source`]);
        }
      }
      if (/\b(?:AddAuthentication|AddAuthorization|AddJwtBearer|SetFallbackPolicy|FallbackPolicy\s*=|AddPolicy|RequireAuthorization|RequireHttpsMetadata|ValidateIssuerSigningKey|ValidateLifetime|ValidateIssuer|ValidateAudience|RequireSignedTokens|TokenValidationParameters)\b/.test(line)) {
        const kind = /AddJwtBearer|JwtBearer/.test(line) ? "jwt-bearer"
          : /TokenValidationParameters|Validate|RequireSignedTokens|RequireHttpsMetadata/.test(line) ? "token-validation"
          : /AddPolicy|FallbackPolicy|AddAuthorization/.test(line) ? "authorization-policy"
          : "authentication";
        authConfiguration.push({ file: file.path, line: i + 1, kind, evidence: line.slice(0, 240) });
        addRel(file.path, file.path, kind, "auth-policy", { file: file.path, line: i + 1, evidence: line.slice(0, 240) }, "medium");
      }
      if (/^\s*"[^"]+"\s*:\s*/.test(raw) && /\.json$/i.test(file.path)) {
        const keyMatch = raw.match(/^\s*"([^"]+)"\s*:\s*(.*?),?\s*$/);
        if (keyMatch) {
          const value = keyMatch[2].replace(/^"|",?$/g, "").trim();
          configuration.push({ file: file.path, line: i + 1, key: keyMatch[1], value: /secret|password|key|token/i.test(keyMatch[1]) ? "[REDACTED]" : value.slice(0, 120) });
        }
      }
    }
  }
  for (const file of parsed) {
    for (const method of file.methods) {
      const ownerSymbol = method.typeName ? typeByName.get(method.typeName) : undefined;
      for (const attr of method.attributes) {
        if (/Authorize|AllowAnonymous|RequireAuthorization|ApiController|Http(?:Get|Post|Put|Delete|Patch)|Route/i.test(attr)) {
          const line = attributeLine(file.content, method.start, attr);
          addRel(file.path, ownerSymbol?.id ?? null, attr.replace(/\s+/g, " ").slice(0, 120), attr.startsWith("Http") || /^Route/i.test(attr) ? "route-to" : "auth-attribute", {
            file: file.path, line, evidence: `method ${method.name} attribute [${attr}]`,
          }, ownerSymbol ? "high" : "low", ownerSymbol ? [] : ["declaring type symbol is not indexed"]);
        }
      }
    }
    for (const field of file.fields) {
      if (/^DbSet</.test(field.type) || /^I?DbSet</.test(field.type)) {
        continue;
      }
    }
    for (const type of file.types) {
      if (/BackgroundService|IHostedService/.test(type.bases.join(",")) || /\[(?:Hangfire|DisallowConcurrentExecution|Quartz)/.test(type.attrs.join(" "))) {
        const symbolId = `${file.path}::${type.name}`;
        backgroundServices.push({ file: file.path, line: type.line, class: type.name, kind: /BackgroundService|IHostedService/.test(type.bases.join(",")) ? "hosted-service" : "scheduled-job", resolved: true });
        addRel(file.path, symbolId, type.name, "background-service", { file: file.path, line: type.line, evidence: `type ${type.name} : ${type.bases.join(", ")}` }, "high");
      }
      if (/IConsumer<|IRequestHandler<|IEventHandler<|IFunction|ServiceBusProcessor|\[FunctionName/.test(`${type.bases.join(",")} ${type.attrs.join(" ")}`)) {
        const symbolId = `${file.path}::${type.name}`;
        messageConsumers.push({ file: file.path, line: type.line, kind: /FunctionName/.test(type.attrs.join(" ")) ? "function" : "message-handler", evidence: `${type.name} : ${type.bases.join(", ")}` });
        addRel(file.path, symbolId, type.name, "message-consumer", { file: file.path, line: type.line, evidence: `type ${type.name} consumes messages` }, "medium");
      }
      if (/DbContext/.test(type.bases.join(",")) || /:\s*DbContext\b/.test(type.content)) {
        const dbsets = [...type.content.matchAll(/\bDbSet<\s*([A-Za-z0-9_]+)\s*>\s+([A-Za-z0-9_]+)/g)].map((m) => `${m[1]} ${m[2]}`);
        const queryFilters = [...type.content.matchAll(/HasQueryFilter\s*\(([^;]+)\)/g)].map((m) => m[1].trim().slice(0, 160));
        dbContexts.push({ file: file.path, line: type.line, class: type.name, dbsets, queryFilters });
      }
    }
    for (let i = 0; i < linesOf(file.content).length; i += 1) {
      const line = linesOf(file.content)[i];
      if (/\b(?:FromSqlRaw|FromSqlInterpolated|ExecuteSqlRaw|ExecuteSqlRawAsync|ExecuteSqlInterpolated|ExecuteSqlInterpolatedAsync|SqlQueryRaw|SqlCommand|Dapper|\.QueryAsync\s*<|\.Query\s*<|\.ExecuteAsync\s*\(|\.Execute\s*\()/.test(line)) {
        const kind = /FromSqlRaw|ExecuteSqlRaw|SqlCommand|SqlQueryRaw/.test(line) ? "raw-sql"
          : /FromSqlInterpolated|ExecuteSqlInterpolated|SqlParameter|Parameters\.Add/.test(line) ? "parameterized-sql"
          : "query";
        const parameterized = kind === "parameterized-sql" ? true : kind === "raw-sql" ? !/@|\bParameters\b|ExecuteSqlInterpolated/.test(line) : null;
        dataAccess.push({ file: file.path, line: i + 1, kind, evidence: line.trim().slice(0, 240), parameterized });
        if (/HttpClient|GetStringAsync|GetAsync\(|PostAsync\(|SendAsync\(/.test(line) && /http/i.test(file.path + line)) {
          // handled below
        }
      }
      if (/\bHttpClient\b|\.GetStringAsync\s*\(|\.GetAsync\s*\(|\.PostAsync\s*\(|new\s+HttpClient\b|IHttpClientFactory/.test(line)) {
        addRel(file.path, null, "http-client", "http-client", { file: file.path, line: i + 1, evidence: line.trim().slice(0, 240) }, "medium", ["external endpoint identity is not resolved"]);
      }
    }
  }

  // Endpoints (controller + minimal API).
  const endpoints: GraphEndpoint[] = [];
  const globalAuth = dotnetContext.globalAuthorizationFilters.length > 0;
  const parsedTypeIndex = new Map<string, { file: ParsedCsharp; type: ParsedType }>();
  for (const entry of parsed) {
    for (const type of entry.types) {
      if (!parsedTypeIndex.has(type.name)) parsedTypeIndex.set(type.name, { file: entry, type });
    }
  }
  const classAttributeChain = (entry: ParsedCsharp, owner: ParsedType): Array<{ attr: string; file: string; line: number }> => {
    const chain: Array<{ file: ParsedCsharp; type: ParsedType }> = [];
    const seen = new Set<string>();
    let current: { file: ParsedCsharp; type: ParsedType } | undefined = { file: entry, type: owner };
    while (current && !seen.has(current.type.name)) {
      seen.add(current.type.name);
      chain.unshift(current);
      const baseName: string | undefined = current.type.bases[0];
      const next: { file: ParsedCsharp; type: ParsedType } | undefined = baseName ? parsedTypeIndex.get(baseName) : undefined;
      current = next && (next.type.kind === "class" || next.type.kind === "record") ? next : undefined;
    }
    const out: Array<{ attr: string; file: string; line: number }> = [];
    for (const item of chain) {
      for (const attr of item.type.attrs) {
        out.push({ attr, file: item.file.path, line: attributeLine(item.file.content, item.type.start, attr) });
      }
    }
    return out;
  };
  const globalAuthEvidence = (): GraphProvenance[] => {
    const seen = new Set<string>();
    const out: GraphProvenance[] = [];
    for (const control of dotnetContext.globalAuthorizationFilters) {
      const key = `${control.file}|${control.line}|${control.evidence}`;
      if (seen.has(key)) continue;
      seen.add(key);
      out.push({ file: control.file, line: control.line, evidence: control.evidence.slice(0, 240) });
    }
    return out;
  };
  for (const file of parsed) {
    for (const method of file.methods) {
      const owner = file.types.find((type) => type.name === method.typeName)
        ?? [...file.types].reverse().find((type) => type.start <= method.start && type.end >= method.start);
      if (!owner) continue;
      const controllerLike = owner.attrs.some((attr) => /ApiController|Controller/i.test(attr))
        || /controller\.cs$/i.test(file.path)
        || /Controller$/.test(owner.name);
      const httpAttrs = method.attributes.filter((attr) => /Http(?:Get|Post|Put|Delete|Patch|Head|Options)/i.test(attr));
      const routeAttr = method.attributes.find((attr) => /^Route\b/i.test(attr));
      if (!controllerLike || (httpAttrs.length === 0 && !routeAttr)) continue;
      const classAttrs = classAttributeChain(file, owner);
      const inheritedAttributes = classAttrs.map((entry) => entry.attr);
      const effective = [...inheritedAttributes, ...method.attributes];
      const allowAnonymous = effective.some((attr) => /AllowAnonymous/i.test(attr));
      const explicitAuthorize = effective.some((attr) => /Authorize|RequireAuthorization/i.test(attr));
      const effectiveAuthorization = allowAnonymous ? "allow-anonymous" : explicitAuthorize || globalAuth ? "authorize" : "none";
      const classTemplate = [...classAttrs].reverse().map((entry) => entry.attr.match(/Route\s*\(\s*"([^"]+)"/i)?.[1]).find(Boolean);
      const methodRouteTemplate = routeAttr?.match(/"([^"]+)"/)?.[1];
      const candidates = httpAttrs.length > 0 ? httpAttrs : [routeAttr!];
      const params = splitParamsWithBinding(method.rawParams).map((param) => {
        const simple = /^(?:int|long|short|string|Guid|bool|decimal|double|float|DateTime)(?:\?)?$/.test(param.type.trim());
        const source = Boolean(param.binding) || isSourceBinding(param.type) || simple;
        return { name: param.name, type: param.type, binding: param.binding, source };
      });
      const authEvidence: GraphProvenance[] = [];
      const authSeen = new Set<string>();
      const pushAuthEvidence = (entry: GraphProvenance) => {
        const key = `${entry.file}|${entry.line}|${entry.evidence}`;
        if (authSeen.has(key)) return;
        authSeen.add(key);
        authEvidence.push(entry);
      };
      for (const item of classAttrs) {
        if (/Authorize|AllowAnonymous|RequireAuthorization/i.test(item.attr)) {
          pushAuthEvidence({ file: item.file, line: item.line, evidence: `[${item.attr}] on ${owner.name}` });
        }
      }
      for (const attr of method.attributes) {
        if (/Authorize|AllowAnonymous|RequireAuthorization/i.test(attr)) {
          pushAuthEvidence({ file: file.path, line: attributeLine(file.content, method.start, attr), evidence: `[${attr}] on ${owner.name}.${method.name}` });
        }
      }
      for (const entry of globalAuthEvidence()) pushAuthEvidence(entry);
      candidates.forEach((attr, candidateIndex) => {
        const verb = attr.match(/Http(Get|Post|Put|Delete|Patch|Head|Options)/i)?.[1]?.toUpperCase() ?? null;
        const attrTemplate = attr.match(/Http(?:Get|Post|Put|Delete|Patch|Head|Options)\s*\(\s*"([^"]+)"/i)?.[1] ?? null;
        const actionTemplate = attrTemplate ?? methodRouteTemplate;
        const route = [classTemplate, actionTemplate].filter(Boolean).join("/").replace(/\/+/g, "/").replace(/^\/+|\/+$/g, "") || null;
        const idSuffix = candidates.length > 1 ? `:${verb ?? `route${candidateIndex}`}` : "";
        endpoints.push({
          id: `${file.path}:${method.line}:${method.name}${idSuffix}`,
          file: file.path, line: method.line, method: method.name, route, httpMethod: verb,
          kind: "controller", attributes: method.attributes, inheritedAttributes,
          effectiveAuthorization, authEvidence, parameters: params, project: projectForFile(file.path, projects),
        });
      });
    }
    const prefixMap = new Map<string, string>();
    for (const match of file.content.matchAll(/(?:var\s+|const\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(?:app|endpoints|routes)\.MapGroup\s*\(\s*"([^"]+)"/g)) {
      prefixMap.set(match[1], match[2]);
    }
    const minimalPattern = /\b([A-Za-z_][A-Za-z0-9_]*)\.Map(Get|Post|Put|Delete|Patch)\s*\(\s*"([^"]+)"/g;
    for (const match of file.content.matchAll(minimalPattern)) {
      const receiver = match[1];
      if (!["app", "endpoints", "routes"].includes(receiver) && !prefixMap.has(receiver)) continue;
      const startIndex = match.index ?? 0;
      let cursor = startIndex;
      let pDepth = 0;
      let bDepth = 0;
      let kDepth = 0;
      const limit = Math.min(file.content.length, startIndex + 4000);
      while (cursor < limit) {
        const skipped = skipStringOrComment(file.content, cursor);
        if (skipped > cursor) { cursor = skipped; continue; }
        const ch = file.content[cursor];
        if (ch === "(") pDepth += 1;
        else if (ch === ")") pDepth = Math.max(0, pDepth - 1);
        else if (ch === "{") bDepth += 1;
        else if (ch === "}") bDepth = Math.max(0, bDepth - 1);
        else if (ch === "[") kDepth += 1;
        else if (ch === "]") kDepth = Math.max(0, kDepth - 1);
        if (ch === ";" && pDepth === 0 && bDepth === 0 && kDepth === 0) break;
        cursor += 1;
      }
      const statement = file.content.slice(startIndex, Math.min(file.content.length, cursor + 1));
      const line = lineOfAt(file.content, startIndex);
      const routeText = [prefixMap.get(receiver), match[3]].filter(Boolean).join("/").replace(/\/+/g, "/").replace(/^\/+|\/+$/g, "");
      const lambdaMatch = statement.match(/,\s*(?:async\s+)?(?:\(([^)]*)\)|([A-Za-z_][A-Za-z0-9_]*))\s*=>/);
      const rawLambdaParams = lambdaMatch?.[1] ?? "";
      const parsedParams = lambdaMatch?.[2]
        ? [{ name: lambdaMatch[2], type: "string", binding: routeText.includes(`{${lambdaMatch[2]}}`) ? "route" : "query" }]
        : splitParamsWithBinding(rawLambdaParams).map((param) => {
            const simple = /^(?:int|long|string|Guid|bool|decimal|DateTime)(?:\?)?$/.test(param.type.trim());
            const binding = param.binding ?? (routeText.includes(`{${param.name}}`) ? "route" : simple ? "query" : "body");
            return { ...param, binding };
          });
      const minimalAllow = statement.indexOf(".AllowAnonymous");
      const minimalRequire = statement.indexOf(".RequireAuthorization");
      const effectiveAuthorization = minimalAllow >= 0 ? "allow-anonymous" : minimalRequire >= 0 || globalAuth ? "authorize" : "none";
      const authEvidence: GraphProvenance[] = [];
      if (minimalAllow >= 0) {
        const authLine = lineOfAt(file.content, startIndex + minimalAllow);
        authEvidence.push({ file: file.path, line: authLine, evidence: lineAt(file.content, authLine) });
      } else if (minimalRequire >= 0) {
        const authLine = lineOfAt(file.content, startIndex + minimalRequire);
        authEvidence.push({ file: file.path, line: authLine, evidence: lineAt(file.content, authLine) });
      }
      if (globalAuth) {
        for (const entry of globalAuthEvidence()) {
          if (!authEvidence.some((existing) => existing.file === entry.file && existing.line === entry.line)) authEvidence.push(entry);
        }
      }
      endpoints.push({
        id: `${file.path}:${line}:minimal-${match[2].toLowerCase()}:${startIndex}`,
        file: file.path, line, method: `minimal-${match[2].toLowerCase()}`, route: routeText || null, httpMethod: match[2].toUpperCase(),
        kind: "minimal-api", attributes: [], inheritedAttributes: [],
        effectiveAuthorization, authEvidence,
        parameters: parsedParams.map((param) => ({
          name: param.name, type: param.type, binding: param.binding,
          source: Boolean(param.binding) || isSourceBinding(param.type) || /^(?:int|long|short|string|Guid|bool|decimal|double|float|DateTime)(?:\?)?$/.test(param.type.trim()),
        })),
        project: projectForFile(file.path, projects),
      });
    }
  }

  // DTO tracing from controller methods/services.
  const fieldsByOwner = new Map<string, ParsedCsharp["fields"]>();
  for (const file of parsed) {
    for (const field of file.fields) {
      if (!field.owner) continue;
      const list = fieldsByOwner.get(field.owner) ?? [];
      list.push(field);
      fieldsByOwner.set(field.owner, list);
    }
  }
  void fieldsByOwner;
  // Reuse dotnet context DTO / type edges with provenance lines.
  for (const edge of dotnetContext.edges) {
    if (!["binds-dto", "returns-dto", "uses-type"].includes(edge.relation)) continue;
    const line = /line (\d+)/.exec(edge.evidence)?.[1];
    addRel(edge.from, edge.to, edge.target, edge.relation as GraphRelationType, {
      file: edge.from, line: line ? Number(line) : 1, evidence: edge.evidence,
    }, edge.confidence);
  }

  // Python and JavaScript/TypeScript additions (additive; .NET-only projects keep identical graph output).
  const ecosystemGraph = analyzeEcosystemGraph(files);
  for (const symbol of ecosystemGraph.symbols) {
    symbols.push({
      id: `${symbol.file}::${symbol.name}`,
      kind: symbol.kind === "class" ? "class" : "function",
      name: symbol.name,
      namespace: null,
      file: symbol.file,
      line: symbol.line,
      baseTypes: symbol.baseTypes,
      attributes: symbol.attributes,
      project: null,
    });
  }
  for (const endpoint of ecosystemGraph.endpoints) {
    endpoints.push({
      id: `${endpoint.file}:${endpoint.line}:${endpoint.method}`,
      file: endpoint.file,
      line: endpoint.line,
      method: endpoint.method,
      route: endpoint.route,
      httpMethod: endpoint.httpMethod,
      kind: endpoint.kind,
      language: endpoint.language,
      framework: endpoint.framework,
      attributes: [],
      inheritedAttributes: [],
      effectiveAuthorization: endpoint.effectiveAuthorization,
      authEvidence: endpoint.authEvidence,
      parameters: endpoint.parameters,
      project: null,
    });
  }
  for (const rel of ecosystemGraph.relationships) {
    addRel(rel.from, rel.to, rel.target, rel.type, rel.provenance, rel.confidence, rel.limitations);
  }

  // Unresolved relationships from the legacy context are preserved, never guessed.
  const unresolved: SemanticGraph["unresolved"] = [];
  for (const entry of ecosystemGraph.unresolved) unresolved.push(entry);
  for (const project of projects) {
    for (const note of project.unresolved) unresolved.push({ file: project.path, target: note, relation: "project-dependency", reason: note });
  }
  for (const solution of solutions) {
    for (const project of solution.projects) {
      if (!project.resolvedPath) unresolved.push({ file: solution.path, target: project.path, relation: "solution-project", reason: "solution entry was not found in indexed project files" });
    }
  }
  for (const entry of dotnetContext.unresolvedRelationships) {
    unresolved.push({ file: entry.file, target: entry.target, relation: "dotnet-context", reason: entry.reason });
  }
  for (const rel of relationships) {
    if (!rel.resolved) unresolved.push({ file: rel.provenance.file, line: rel.provenance.line, target: rel.target, relation: rel.type, reason: rel.limitations[0] ?? "target not resolved" });
  }
  // Deduplicate unresolved entries.
  const seenUnresolved = new Set<string>();
  const uniqueUnresolved = unresolved.filter((entry) => {
    const key = `${entry.file}|${entry.target}|${entry.relation}`;
    if (seenUnresolved.has(key)) return false;
    seenUnresolved.add(key);
    return true;
  });

  const methodCount = parsed.reduce((sum, file) => sum + file.methods.length, 0)
    + ecosystemGraph.symbols.filter((symbol) => symbol.kind === "function").length;
  const stats = {
    files: files.length,
    projects: projects.length,
    solutions: solutions.length,
    types: symbols.length,
    methods: methodCount,
    endpoints: endpoints.length,
    relationships: relationships.length,
    resolvedRelationships: relationships.filter((rel) => rel.resolved).length,
    unresolvedRelationships: relationships.filter((rel) => !rel.resolved).length,
    authorizationControls: authConfiguration.length + dotnetContext.authControls.length,
  };
  const limitations = [
    "Graph is derived from source text patterns and project XML, not a Roslyn compiler model; overload resolution, conditional MSBuild evaluation, DI container lifetime checks and dynamic dispatch are not proven.",
    "Unresolved relationships are listed explicitly and are never replaced by filename guesses.",
    "Method bodies and calls are matched lexically; extension methods, reflection, generated code and cross-assembly symbols may be missing.",
    "Middleware ordering and endpoint authorization effectiveness are recorded as evidence, not proven at runtime.",
    ...(ecosystemGraph.analyzedFiles > 0 ? ecosystemGraph.limitations : []),
  ];
  const fingerprint = sha256(JSON.stringify({
    version: SEMANTIC_GRAPH_VERSION,
    projects: projects.map((p) => ({ path: p.path, tfm: p.targetFrameworks, refs: p.projectReferences.map((r) => r.include), packages: p.packageReferences.map((r) => `${r.name}@${r.version ?? "?"}`) })),
    solutions: solutions.map((s) => ({ path: s.path, projects: s.projects.map((p) => p.path) })),
    symbols: symbols.map((s) => `${s.file}:${s.name}:${s.baseTypes.join(",")}`),
    endpoints: endpoints.map((e) => `${e.file}:${e.line}:${e.method}:${e.route}:${e.effectiveAuthorization}`),
    relationships: relationships.map((r) => `${r.from}|${r.type}|${r.target}|${r.resolved}|${r.provenance.file}:${r.provenance.line}`),
    di: diRegistrations,
    middleware,
    auth: authConfiguration.map((a) => `${a.file}:${a.line}:${a.kind}`),
    db: dbContexts,
    unresolved: uniqueUnresolved,
  }));
  return {
    schema: SEMANTIC_GRAPH_SCHEMA,
    version: SEMANTIC_GRAPH_VERSION,
    generatedAt,
    fingerprint,
    projects,
    solutions,
    symbols,
    endpoints,
    relationships,
    diRegistrations,
    middleware,
    backgroundServices,
    messageConsumers,
    dbContexts,
    dataAccess,
    authConfiguration,
    configuration,
    unresolved: uniqueUnresolved,
    stats,
    limitations,
  };
}

function linesOf(content: string): string[] {
  return content.split(/\r?\n/);
}
