/* eslint-disable @typescript-eslint/no-explicit-any -- scanner/AI JSON is untrusted and validated at runtime */
// src/lib/security-tools/ai-context.ts
/**
 * Repository context index for hybrid AI analysis.
 *
 * Every indexed file passes three gates before it can reach a prompt:
 *   1. path exclusion (secrets, keys, env files, build output, VCS metadata);
 *   2. size limit (large or binary files are listed but never sent);
 *   3. secret redaction (`redactSecrets`) applied to every transmitted line.
 *
 * The index records exact paths, content hashes and exclusion reasons so AI
 * coverage is auditable and stable caching cannot reuse stale source.
 */
import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync } from "node:fs";
import { extname, join, relative, resolve, sep } from "node:path";
import { redactSecrets } from "./normalize.ts";
import type { SemanticGraph, GraphEndpoint } from "./semantic-graph.ts";
import type { DataflowResult, DataflowFinding } from "./taint-analysis.ts";

const MAX_FILE_BYTES = 200_000;
const MAX_FILES = 10_000;

const EXCLUDED_DIRS = new Set([
  ".git", "node_modules", "dist", "build", "out", ".next", "coverage", "vendor",
  ".venv", "venv", "__pycache__", ".gradle", "target", "Pods", ".idea", ".vscode",
  ".codrevia-tools", "artifacts", ".nuget", ".cache",
]);

const EXCLUDED_FILE = /(?:^|\/)(?:.*\.env|\.env(?:\.[^/]*)?|\.npmrc|\.netrc|id_rsa|id_dsa|id_ecdsa|id_ed25519|.*\.pem|.*\.key|.*\.p12|.*\.pfx|.*\.keystore|.*\.jks|credentials\.json|secrets\.json|.*\.lock)$/i;

const CODE_EXTS = new Set([
  ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".rb", ".go", ".rs", ".java",
  ".kt", ".kts", ".cs", ".php", ".c", ".cc", ".cpp", ".h", ".hpp", ".sql", ".graphql",
  ".yaml", ".yml", ".json", ".toml", ".tf", ".sh", ".vue", ".svelte", ".dart", ".swift",
  ".razor", ".cshtml", ".csproj", ".fsproj", ".vbproj", ".sln", ".config", ".xml", ".props", ".targets",
]);
const DOTNET_NAMES = new Set(["Web.config", "App.config", "packages.config", "packages.lock.json", "Directory.Packages.props", "Directory.Build.props"]);

const LANG_BY_EXT: Record<string, string> = {
  ".ts": "typescript", ".tsx": "typescript", ".js": "javascript", ".jsx": "javascript",
  ".mjs": "javascript", ".cjs": "javascript", ".py": "python", ".rb": "ruby", ".go": "go",
  ".rs": "rust", ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".cs": "csharp",
  ".php": "php", ".c": "c", ".cc": "cpp", ".cpp": "cpp", ".h": "c", ".sql": "sql",
  ".dart": "dart", ".swift": "swift", ".vue": "vue", ".svelte": "svelte",
  ".csproj": "csharp-project", ".fsproj": "fsharp-project", ".vbproj": "vb-project",
  ".sln": "dotnet-solution", ".razor": "razor", ".cshtml": "cshtml", ".config": "xml-config",
  ".xml": "xml", ".props": "msbuild", ".targets": "msbuild", ".json": "json", ".yaml": "yaml", ".yml": "yaml",
};

export interface IndexedFile {
  path: string;
  bytes: number;
  content: string;
  isConfig: boolean;
  sha256: string;
  language: string;
  ecosystem: string | null;
  category: string;
  securityScore: number;
}

export interface RepositoryContextIndex {
  targetDir: string;
  files: IndexedFile[];
  excluded: Array<{ path: string; reason: "secret-file" | "too-large" | "binary" | "excluded-dir" | "unreadable" | "unsupported" | "limit" }>;
  languages: string[];
  frameworks: string[];
  entryPoints: string[];
  configFiles: string[];
  totals: { scanned: number; transmittedBytes: number };
  truncated: boolean;
}

function languageFor(path: string): string {
  const name = path.split("/").pop() ?? path;
  if (name === "Dockerfile" || /\.dockerfile$/i.test(name)) return "dockerfile";
  if (name === "Makefile") return "makefile";
  if (name === "Gemfile") return "ruby";
  return LANG_BY_EXT[extname(name).toLowerCase()] ?? "unknown";
}

function ecosystemFor(path: string): string | null {
  const name = path.split("/").pop() ?? path;
  if (name === "package.json" || /(?:^|\/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml)$/.test(path)) return "npm";
  if (/requirements.*\.txt$|pyproject\.toml$|Pipfile$|poetry\.lock$/.test(path)) return "pypi";
  if (/(?:^|\/)go\.(?:mod|sum)$/.test(path)) return "go";
  if (name === "Cargo.toml" || name === "Cargo.lock") return "cargo";
  if (name === "Gemfile" || name === "Gemfile.lock") return "rubygems";
  if (name === "composer.json" || name === "composer.lock") return "composer";
  if (name === "pubspec.yaml" || name === "pubspec.lock") return "pub";
  if (DOTNET_NAMES.has(name) || /\.(?:cs|csproj|fsproj|vbproj|sln|razor|cshtml)$/i.test(name)) return "nuget";
  return null;
}

function categoryFor(path: string): string {
  const lower = path.toLowerCase();
  if (/(?:^|\/)(?:controllers?|endpoints?|handlers?|routes?)\//.test(lower) || /controller\.cs$/.test(lower)) return "entrypoint";
  if (/(?:^|\/)(?:auth|security|identity|middleware|filters?|policies)\//.test(lower) || /(?:Security|Auth|Jwt|Program|Startup)\.cs$/.test(path)) return "security-control";
  if (/(?:^|\/)(?:repositories?|repos?|data|dal)\//.test(lower) || /repository\.cs$|DbContext\.cs$/i.test(lower)) return "repository";
  if (/(?:^|\/)(?:services?|managers?)\//.test(lower) || /service\.cs$|manager\.cs$/i.test(lower)) return "service";
  if (/packages?\.config$|packages\.lock\.json$|directory\.packages\.props$|directory\.build\.props$|\.csproj$|\.sln$|package\.json$|requirements.*\.txt$|go\.mod$|pom\.xml$/i.test(path)) return "dependency-manifest";
  if (/\.(?:config|json|ya?ml|toml|ini|props|targets|xml)$/i.test(lower)) return "configuration";
  if (/(?:^|\/)(?:tests?|specs?|__tests__)\//.test(lower) || /\.(?:test|spec)\./i.test(lower)) return "test";
  if (/\.(?:cs|razor|cshtml)$/i.test(lower)) return "source";
  return "other";
}

function securityScoreFor(path: string, category: string, language: string): number {
  let score = 10;
  if (category === "security-control") score = 100;
  else if (category === "entrypoint") score = 95;
  else if (category === "configuration" || category === "dependency-manifest") score = 85;
  else if (/auth|jwt|tenant|permission|policy|middleware|security/i.test(path)) score = 90;
  else if (category === "service" || category === "repository") score = 70;
  else if (category === "source" && /controller|handler|endpoint/i.test(path)) score = 80;
  else if (language === "csharp" || language === "csharp-project" || language === "razor" || language === "cshtml") score = 60;
  if (category === "test") score = 20;
  return score;
}

function detectLanguages(files: IndexedFile[]): string[] {
  return [...new Set(files.map((file) => file.language).filter((lang) => lang !== "unknown"))].sort();
}

function detectFrameworks(files: IndexedFile[]): string[] {
  const found = new Set<string>();
  const manifest = files.find((file) => file.path.endsWith("package.json"));
  if (manifest) {
    try {
      const pkg = JSON.parse(manifest.content);
      const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
      for (const name of Object.keys(deps)) {
        if (["next", "react", "vue", "svelte", "@angular/core", "express", "fastify", "nestjs", "@nestjs/core", "prisma", "@prisma/client", "sequelize", "typeorm", "mongoose", "jsonwebtoken", "passport", "stripe"].includes(name)) found.add(name);
      }
    } catch {
      // a malformed manifest is not a context failure
    }
  }
  const dotnetText = files.filter((f) => /(?:^|\/)(?:.*\.(?:csproj|config|props)|Web\.config)$/i.test(f.path)).map((f) => f.content).join("\n");
  if (dotnetText) {
    if (/Microsoft\.NET\.Sdk\.Web|<AspNetCore|AddAuthentication|AddControllers|MapControllers/i.test(dotnetText)) found.add("aspnet-core");
    if (/<system\.web\b|<compilation\b|<httpModules\b/i.test(dotnetText)) found.add("aspnet-classic");
    if (/Microsoft\.EntityFrameworkCore|FromSqlRaw|DbContext/i.test(dotnetText)) found.add("ef-core");
    if (/<PackageVersion\b/i.test(dotnetText)) found.add("central-package-management");
  }
  if (files.some((file) => /(?:^|\/)requirements\.txt$|(?:^|\/)(?:manage|settings)\.py$/.test(file.path))) found.add("python");
  if (files.some((file) => /(?:^|\/)Gemfile$/.test(file.path))) found.add("rails");
  if (files.some((file) => /(?:^|\/)go\.mod$/.test(file.path))) found.add("go-modules");
  return [...found].sort();
}

function detectEntryPoints(files: IndexedFile[]): string[] {
  const patterns = [
    /(?:^|\/)(?:app|server|index|main|route|routes|router|urls|middleware|handlers)\.(?:[cm]?[jt]sx?|py|rb|go|php)$/i,
    /(?:^|\/)(?:pages|app)\/api\/.*\.(?:[cm]?[jt]sx?)$/i,
    /(?:^|\/)controllers?\/.*\.(?:[cm]?[jt]sx?|py|rb|java|cs|php)$/i,
    /(?:^|\/)(?:Program|Startup)\.cs$|Controller\.cs$/i,
  ];
  return files.filter((file) => patterns.some((pattern) => pattern.test(file.path))).map((file) => file.path).slice(0, 200);
}

export function buildRepositoryContextIndex(targetDir: string): RepositoryContextIndex {
  const root = resolve(targetDir);
  const files: IndexedFile[] = [];
  const excluded: RepositoryContextIndex["excluded"] = [];
  let truncated = false;
  let discovered = 0;
  const addExcluded = (path: string, reason: RepositoryContextIndex["excluded"][number]["reason"]) => {
    if (excluded.length < 1000) excluded.push({ path, reason });
  };

  const walk = (dir: string) => {
    if (truncated) return;
    let entries: string[];
    try {
      entries = readdirSync(dir).sort();
    } catch {
      if (dir !== root) addExcluded(relative(root, dir).split(sep).join("/"), "unreadable");
      return;
    }
    for (const name of entries) {
      if (discovered >= MAX_FILES) {
        truncated = true;
        addExcluded(".", "limit");
        return;
      }
      const absolute = join(dir, name);
      const rel = relative(root, absolute).split(sep).join("/");
      let info;
      try {
        info = lstatSync(absolute);
      } catch {
        addExcluded(rel, "unreadable");
        continue;
      }
      if (info.isSymbolicLink()) {
        addExcluded(rel, "unreadable");
        continue;
      }
      if (info.isDirectory()) {
        if (EXCLUDED_DIRS.has(name)) {
          addExcluded(rel, "excluded-dir");
          continue;
        }
        walk(absolute);
        continue;
      }
      if (!info.isFile()) continue;
      discovered += 1;
      if (EXCLUDED_FILE.test(rel)) {
        addExcluded(rel, "secret-file");
        continue;
      }
      const ext = extname(name).toLowerCase();
      if (!CODE_EXTS.has(ext) && !DOTNET_NAMES.has(name) && !/^(?:Dockerfile|Makefile|Gemfile)$/.test(name)) {
        addExcluded(rel, "unsupported");
        continue;
      }
      if (info.size > MAX_FILE_BYTES) {
        addExcluded(rel, "too-large");
        continue;
      }
      let raw: string;
      try {
        raw = readFileSync(absolute, "utf8");
      } catch {
        addExcluded(rel, "unreadable");
        continue;
      }
      if (raw.includes("\u0000")) {
        addExcluded(rel, "binary");
        continue;
      }
      const language = languageFor(rel);
      const category = categoryFor(rel);
      files.push({
        path: rel,
        bytes: Buffer.byteLength(raw),
        content: redactSecrets(raw),
        isConfig: /\.(?:json|ya?ml|toml|ini|config|xml|csproj|props|targets|sln)$/i.test(name),
        sha256: createHash("sha256").update(raw).digest("hex"),
        language,
        ecosystem: ecosystemFor(rel),
        category,
        securityScore: securityScoreFor(rel, category, language),
      });
    }
  };

  walk(root);
  return {
    targetDir: root,
    files,
    excluded,
    languages: detectLanguages(files),
    frameworks: detectFrameworks(files),
    entryPoints: detectEntryPoints(files),
    configFiles: files.filter((file) => file.isConfig).map((file) => file.path).slice(0, 100),
    totals: { scanned: files.length, transmittedBytes: files.reduce((sum, file) => sum + file.bytes, 0) },
    truncated,
  };
}

export interface ContextRange {
  start: number;
  end: number;
}

export interface ContextFileEntry {
  file: string;
  ranges: ContextRange[];
  reason: string;
  role: string;
  estimatedTokens: number;
  truncated: boolean;
}

export interface ContextGroupInfo {
  id: string;
  kind: string;
  files: string[];
  reason: string;
}

export interface ContextBatch {
  id: string;
  /** Content-derived stable key for the selected file ranges in this batch. */
  contentKey: string;
  files: string[];
  entries: ContextFileEntry[];
  content: string;
  bytes: number;
  estimatedTokens: number;
  budgetTokens: number;
  truncated: boolean;
  groups: Array<{ id: string; kind: string; reason: string }>;
}

export interface ContextPlanOptions {
  maxFilesPerBatch?: number;
  maxCharsPerBatch?: number;
  maxBatches?: number;
  maxTotalFiles?: number;
  /** Repository relationship evidence used for dependency-aware grouping. */
  semanticGraph?: SemanticGraph | null;
  dataflow?: DataflowResult | null;
  /** Use semantic/dataflow evidence to group connected files into batches; default true. */
  useGraphForBatching?: boolean;
  /** Existing deterministic findings, used to prioritize and explain selection. */
  localFindings?: Array<{ file: string; line?: number; title?: string; cwe?: string[] }>;
  /** Model context window budget (input + reserved output). */
  maxContextTokens?: number;
  reservedOutputTokens?: number;
  promptOverheadTokens?: number;
  chunkOverlapLines?: number;
}

export type ContextDeferredReason = "file-exceeds-batch-budget" | "batch-budget" | "file-budget";

export interface ContextPlanCoverage {
  batches: ContextBatch[];
  selectedFiles: string[];
  deferredFiles: Array<{ file: string; reason: ContextDeferredReason }>;
  excludedFiles: Array<{ file: string; reason: string; bucket: "excluded" | "unsupported" }>;
  selectionReasons: Record<string, string>;
  groups: ContextGroupInfo[];
  unresolvedRelationships: Array<{ file: string; target: string; relation: string; reason: string }>;
  totalEligible: number;
  selectedCount: number;
  deferredCount: number;
  plannedCoveragePercent: number;
  limits: {
    maxFilesPerBatch: number;
    maxCharsPerBatch: number;
    maxBatches: number;
    maxTotalFiles: number;
    maxContextTokens: number;
    inputTokens: number;
    reservedOutputTokens: number;
    promptOverheadTokens: number;
  };
  budget: {
    maxContextTokens: number;
    inputTokens: number;
    reservedOutputTokens: number;
    promptOverheadTokens: number;
    maxCharsPerBatch: number;
    charsPerToken: number;
  };
  truncatedFiles: string[];
  indexTruncated: boolean;
}

const CHARS_PER_TOKEN = 4;

export function estimateContextTokens(chars: number): number {
  return Math.ceil(Math.max(0, chars) / CHARS_PER_TOKEN);
}

const ROLE_ORDER: Record<string, number> = {
  endpoint: 0, dto: 1, service: 2, repository: 3, "security-control": 4,
  configuration: 5, "http-client": 6, deserialization: 7, "file-process": 8,
  source: 9, other: 10, test: 11,
};

const ROLE_SCORE: Record<string, number> = {
  "security-control": 100, endpoint: 95, "http-client": 90, deserialization: 90,
  "file-process": 90, repository: 85, service: 75, configuration: 70,
  source: 50, dto: 50, other: 25, test: 10,
};

function normalizePathList(paths: string[]): string[] {
  return [...new Set(paths.filter(Boolean))].sort();
}

function buildRoleReason(
  file: IndexedFile,
  context: {
    endpoints: GraphEndpoint[];
    dataflow: DataflowFinding[];
    pathRuleIds: string[];
    localFindings: Array<{ file: string; line?: number; title?: string; cwe?: string[] }>;
    graphReasons: string[];
    authReasons: string[];
  },
): { role: string; reason: string; score: number } {
  const reasons: string[] = [];
  const lower = file.path.toLowerCase();
  let role = "other";
  if (file.category === "test" || /(?:^|\/)(?:tests?|specs?|__tests__)\//.test(lower) || /\.(?:test|spec)\./i.test(lower)) role = "test";
  else if (/contracts?|dto|viewmodels?|models?/i.test(lower)) role = "dto";
  else if (context.endpoints.length > 0 || file.category === "entrypoint") role = "endpoint";
  else if (file.category === "security-control" || /(?:auth|security|middleware|filters?|policies)/.test(lower)) role = "security-control";
  else if (file.category === "repository" || /repository|dbcontext/i.test(lower)) role = "repository";
  else if (file.category === "service" || /service\.cs$|manager\.cs$/i.test(lower)) role = "service";
  else if (file.category === "configuration" || file.category === "dependency-manifest" || /(?:program|startup)\.cs$/i.test(lower)) role = "configuration";
  else if (/HttpClient|SendAsync|HttpRequestMessage/.test(file.content)) role = "http-client";
  else if (/JsonConvert|TypeNameHandling|BinaryFormatter|XmlSerializer|DataContractSerializer|\.Deserialize/i.test(file.content)) role = "deserialization";
  else if (/ProcessStartInfo|Process\.Start|File\.(?:ReadAll|WriteAll|Open|Create|Delete)|FileStream/.test(file.content)) role = "file-process";
  else if (["csharp", "javascript", "typescript", "python", "go", "ruby", "java", "kotlin"].includes(file.language) || /controller|handler|endpoint/i.test(lower)) role = "source";

  for (const endpoint of context.endpoints.slice(0, 3)) {
    reasons.push(`endpoint ${endpoint.httpMethod ?? ""} ${endpoint.route ?? endpoint.method} (${endpoint.file}:${endpoint.line}) auth=${endpoint.effectiveAuthorization}`.replace(/\s+/g, " "));
  }
  for (const finding of context.dataflow.slice(0, 3)) {
    reasons.push(`deterministic dataflow ${finding.ruleId} ${finding.cwe.join(",")} at ${finding.file}:${finding.line} status=${finding.status}`);
  }
  for (const ruleId of context.pathRuleIds.slice(0, 3)) {
    reasons.push(`on deterministic dataflow path ${ruleId}`);
  }
  for (const finding of context.localFindings.slice(0, 3)) {
    reasons.push(`existing deterministic finding ${finding.cwe?.join(",") || finding.title || "finding"} at ${file.path}:${finding.line ?? "?"}`);
  }
  reasons.push(...context.graphReasons.slice(0, 3));
  reasons.push(...context.authReasons.slice(0, 2));
  if (reasons.length === 0) reasons.push(`role ${role} selected from category ${file.category} and path evidence`);

  let score = ROLE_SCORE[role] ?? 50;
  score += Math.min(60, context.dataflow.length * 30);
  score += Math.min(30, context.pathRuleIds.length * 15);
  score += Math.min(30, context.localFindings.length * 15);
  if (context.endpoints.length > 0) score += 10;
  if (context.authReasons.length > 0) score += 15;
  return { role, reason: reasons.join("; ").slice(0, 320), score };
}

export function planContextCoverage(
  index: RepositoryContextIndex,
  options: ContextPlanOptions = {},
): ContextPlanCoverage {
  const maxFiles = Math.max(1, options.maxFilesPerBatch ?? 8);
  const maxContextTokens = Math.max(512, Math.floor(options.maxContextTokens ?? 128_000));
  const reservedOutputTokens = Math.max(0, Math.floor(options.reservedOutputTokens ?? 8_192));
  const promptOverheadTokens = Math.max(0, Math.floor(options.promptOverheadTokens ?? 4_096));
  const inputTokens = Math.max(128, maxContextTokens - reservedOutputTokens - promptOverheadTokens);
  const maxChars = Math.max(200, Math.min(options.maxCharsPerBatch ?? 60_000, inputTokens * CHARS_PER_TOKEN));
  // No silent 12-batch truncation: 64 bounded batches is the default explicit budget.
  const maxBatches = Math.max(0, options.maxBatches ?? 64);
  const maxTotalFiles = Math.max(1, options.maxTotalFiles ?? 10_000);
  const overlap = Math.max(0, Math.min(64, Math.floor(options.chunkOverlapLines ?? 12)));

  const useGraphForBatching = options.useGraphForBatching !== false;
  const graph = useGraphForBatching ? (options.semanticGraph ?? null) : null;
  const dataflow = useGraphForBatching ? (options.dataflow ?? null) : null;
  const localFindings = options.localFindings ?? [];
  const filesByPath = new Map(index.files.map((file) => [file.path, file]));

  const endpointsByFile = new Map<string, GraphEndpoint[]>();
  for (const endpoint of graph?.endpoints ?? []) {
    const list = endpointsByFile.get(endpoint.file) ?? [];
    list.push(endpoint);
    endpointsByFile.set(endpoint.file, list);
  }
  const dataflowByFile = new Map<string, DataflowFinding[]>();
  const pathMembersByFile = new Map<string, Set<string>>();
  for (const finding of dataflow?.findings ?? []) {
    const list = dataflowByFile.get(finding.file) ?? [];
    list.push(finding);
    dataflowByFile.set(finding.file, list);
    for (const step of [...finding.path, { file: finding.file }]) {
      const set = pathMembersByFile.get(step.file) ?? new Set<string>();
      set.add(finding.ruleId);
      pathMembersByFile.set(step.file, set);
    }
  }
  const localByFile = new Map<string, Array<{ file: string; line?: number; title?: string; cwe?: string[] }>>();
  for (const finding of localFindings) {
    const list = localByFile.get(finding.file) ?? [];
    list.push(finding);
    localByFile.set(finding.file, list);
  }
  const relationsByFile = new Map<string, string[]>();
  const addRelationReason = (file: string, reason: string) => {
    const list = relationsByFile.get(file) ?? [];
    if (list.length < 8) list.push(reason);
    relationsByFile.set(file, list);
  };
  // Flow-oriented relations group files; global project/auth/di metadata links
  // are kept as evidence but do not merge unrelated services into one cluster.
  const GROUP_RELATIONS = new Set([
    "endpoint-to-service", "service-to-repository", "injects", "implements",
    "binds-dto", "returns-dto", "uses-type", "calls", "http-client",
  ]);
  for (const rel of graph?.relationships ?? []) {
    if (!rel.resolved || !rel.to || !GROUP_RELATIONS.has(rel.type)) continue;
    if (!filesByPath.has(rel.from) || !filesByPath.has(rel.to)) continue;
    addRelationReason(rel.from, `source-derived relationship ${rel.type} to ${rel.to} (${rel.provenance.file}:${rel.provenance.line})`);
    addRelationReason(rel.to, `source-derived relationship ${rel.type} from ${rel.from} (${rel.provenance.file}:${rel.provenance.line})`);
  }
  const authReasonsByFile = new Map<string, string[]>();
  const addAuthReason = (file: string, reason: string) => {
    const list = authReasonsByFile.get(file) ?? [];
    if (list.length < 4) list.push(reason);
    authReasonsByFile.set(file, list);
  };
  for (const control of graph?.authConfiguration ?? []) addAuthReason(control.file, `authentication/authorization configuration ${control.kind} at ${control.file}:${control.line}`);
  for (const entry of graph?.middleware ?? []) addAuthReason(entry.file, `middleware ${entry.kind} at ${entry.file}:${entry.line}`);
  for (const endpoint of graph?.endpoints ?? []) {
    for (const evidence of endpoint.authEvidence) addAuthReason(endpoint.file, `authorization evidence ${evidence.evidence} at ${evidence.file}:${evidence.line}`);
  }

  const infoByFile = new Map<string, { role: string; reason: string; score: number }>();
  for (const file of index.files) {
    infoByFile.set(file.path, buildRoleReason(file, {
      endpoints: endpointsByFile.get(file.path) ?? [],
      dataflow: dataflowByFile.get(file.path) ?? [],
      pathRuleIds: [...(pathMembersByFile.get(file.path) ?? [])],
      localFindings: localByFile.get(file.path) ?? [],
      graphReasons: relationsByFile.get(file.path) ?? [],
      authReasons: authReasonsByFile.get(file.path) ?? [],
    }));
  }

  // Union-find over real resolved file relationships and deterministic dataflow paths.
  const parent = new Map<string, string>();
  for (const file of index.files) parent.set(file.path, file.path);
  const find = (path: string): string => {
    let root = path;
    while (parent.get(root) !== root) root = parent.get(root) ?? root;
    let cursor = path;
    while (parent.get(cursor) !== cursor) {
      const next = parent.get(cursor) ?? cursor;
      parent.set(cursor, root);
      cursor = next;
    }
    return root;
  };
  const union = (a: string, b: string) => {
    if (!parent.has(a) || !parent.has(b)) return;
    const ra = find(a);
    const rb = find(b);
    if (ra !== rb) parent.set(rb, ra);
  };
  for (const rel of graph?.relationships ?? []) {
    if (!rel.resolved || !rel.to || !GROUP_RELATIONS.has(rel.type)) continue;
    // A shared DbContext is infrastructure, not a vulnerability flow: do not
    // merge unrelated controllers/services only because they inject it.
    if (rel.type === "injects" && /dbcontext/i.test(rel.to)) continue;
    if (parent.has(rel.from) && parent.has(rel.to)) union(rel.from, rel.to);
  }
  for (const finding of dataflow?.findings ?? []) {
    const flowFiles = normalizePathList([finding.file, ...finding.path.map((step) => step.file)]).filter((path) => parent.has(path));
    for (let i = 1; i < flowFiles.length; i += 1) union(flowFiles[0], flowFiles[i]);
  }

  const clusterPaths = new Map<string, string[]>();
  for (const file of index.files) {
    const root = find(file.path);
    const list = clusterPaths.get(root) ?? [];
    list.push(file.path);
    clusterPaths.set(root, list);
  }
  const clusters = [...clusterPaths.values()].map((paths) => {
    const ordered = [...paths].sort((a, b) => {
      const roleDelta = (ROLE_ORDER[infoByFile.get(a)?.role ?? "other"] ?? 10) - (ROLE_ORDER[infoByFile.get(b)?.role ?? "other"] ?? 10);
      if (roleDelta !== 0) return roleDelta;
      return a.localeCompare(b);
    });
    const dynamicScore = Math.max(...ordered.map((path) => infoByFile.get(path)?.score ?? 0));
    const topPath = ordered.find((path) => (infoByFile.get(path)?.score ?? 0) === dynamicScore) ?? ordered[0];
    // Batch ordering uses structural role priority only, so fixing a finding
    // does not shuffle stable batch IDs for unrelated groups on resume.
    const score = Math.max(...ordered.map((path) => ROLE_SCORE[infoByFile.get(path)?.role ?? "other"] ?? 50));
    const set = new Set(ordered);
    const relationTypes = new Set<string>();
    for (const rel of graph?.relationships ?? []) {
      if (!rel.resolved || !rel.to || !GROUP_RELATIONS.has(rel.type)) continue;
      if (set.has(rel.from) && set.has(rel.to)) relationTypes.add(rel.type);
    }
    if (relationTypes.size === 0 && ordered.length > 1) relationTypes.add("deterministic dataflow path");
    const kind = infoByFile.get(topPath)?.role ?? "other";
    const id = `group-${createHash("sha256").update(normalizePathList(ordered).join("|")).digest("hex").slice(0, 10)}`;
    const reason = ordered.length > 1
      ? `related files connected by ${[...relationTypes].join(", ")}`
      : `standalone ${kind} file`;
    return { id, kind, reason, ordered, score, minPath: normalizePathList(ordered)[0] ?? "" };
  }).sort((a, b) => b.score - a.score || a.minPath.localeCompare(b.minPath));

  interface ChunkDraft {
    file: IndexedFile;
    range: ContextRange;
    block: string;
    truncated: boolean;
    group: { id: string; kind: string; reason: string };
  }

  const makeChunks = (file: IndexedFile, role: string, reason: string, group: { id: string; kind: string; reason: string }): ChunkDraft[] => {
    const lines = file.content.split(/\r?\n/);
    while (lines.length > 0 && lines[lines.length - 1] === "" && lines.length > 1) lines.pop();
    const formatted = lines.map((line, index) => `L${index + 1}: ${line}`);
    const chunks: ChunkDraft[] = [];
    if (formatted.length === 0) {
      const header = `// file: ${file.path} (lines 1-1) [${role}]\n// why: ${reason.slice(0, 160)}\n`;
      chunks.push({ file, range: { start: 1, end: 1 }, block: header.slice(0, maxChars), truncated: header.length > maxChars, group });
      return chunks;
    }
    const headerReserve = Math.min(360, file.path.length + 280);
    const lineBudget = Math.max(24, maxChars - headerReserve);
    let start = 0;
    while (start < formatted.length) {
      let end = start;
      let chars = 0;
      while (end < formatted.length) {
        let lineText = formatted[end];
        const cost = lineText.length + 1;
        if (end === start && lineText.length > lineBudget) {
          lineText = `${lineText.slice(0, Math.max(8, lineBudget - 14))} ...[line truncated]`;
          formatted[end] = lineText;
        }
        if (end > start && chars + cost > lineBudget) break;
        chars += lineText.length + 1;
        end += 1;
      }
      const range = { start: start + 1, end };
      let block = `// file: ${file.path} (lines ${range.start}-${range.end}) [${role}]\n// why: ${reason.slice(0, 160)}\n${formatted.slice(start, end).join("\n")}`;
      let truncated = false;
      if (block.length > maxChars) {
        block = block.slice(0, maxChars);
        truncated = true;
      }
      chunks.push({ file, range, block, truncated, group });
      if (end >= formatted.length) break;
      start = Math.max(start + 1, end - overlap);
    }
    return chunks;
  };

  const batches: ContextBatch[] = [];
  const deferredFiles: ContextPlanCoverage["deferredFiles"] = [];
  const deferredSeen = new Set<string>();
  const truncatedFiles = new Set<string>();
  const selectedFilesSet = new Set<string>();
  const defer = (file: string, reason: ContextDeferredReason) => {
    if (deferredSeen.has(file)) return;
    deferredSeen.add(file);
    deferredFiles.push({ file, reason });
  };

  let currentChunks: ChunkDraft[] = [];
  let currentChars = 0;
  let batchBudgetReached = false;
  const flush = () => {
    if (currentChunks.length === 0) return;
    const entriesByFile = new Map<string, ContextFileEntry>();
    for (const chunk of currentChunks) {
      let entry = entriesByFile.get(chunk.file.path);
      if (!entry) {
        const info = infoByFile.get(chunk.file.path);
        entry = {
          file: chunk.file.path,
          ranges: [],
          reason: info?.reason ?? "selected file",
          role: info?.role ?? "other",
          estimatedTokens: 0,
          truncated: false,
        };
        entriesByFile.set(chunk.file.path, entry);
      }
      entry.ranges.push(chunk.range);
      entry.estimatedTokens += estimateContextTokens(chunk.block.length);
      if (chunk.truncated) entry.truncated = true;
      if (chunk.truncated) truncatedFiles.add(chunk.file.path);
    }
    const entries = [...entriesByFile.values()];
    const content = currentChunks.map((chunk) => chunk.block).join("\n\n");
    const contentKey = createHash("sha256")
      .update(currentChunks.map((chunk) => `${chunk.file.path}:${chunk.range.start}-${chunk.range.end}`).join("|"))
      .digest("hex")
      .slice(0, 16);
    const groups = new Map<string, { id: string; kind: string; reason: string }>();
    for (const chunk of currentChunks) groups.set(chunk.group.id, chunk.group);
    batches.push({
      id: `ai-module-${batches.length + 1}`,
      contentKey,
      files: entries.map((entry) => entry.file),
      entries,
      content,
      bytes: content.length,
      estimatedTokens: estimateContextTokens(content.length) + promptOverheadTokens,
      budgetTokens: maxContextTokens - reservedOutputTokens,
      truncated: currentChunks.some((chunk) => chunk.truncated),
      groups: [...groups.values()],
    });
    currentChunks = [];
    currentChars = 0;
  };

  for (const cluster of clusters) {
    if (batchBudgetReached) {
      for (const path of cluster.ordered) defer(path, "batch-budget");
      continue;
    }
    const group = { id: cluster.id, kind: cluster.kind, reason: cluster.reason };
    const clusterFiles: Array<{ path: string; chunks: ChunkDraft[] }> = [];
    for (const path of cluster.ordered) {
      if (!selectedFilesSet.has(path) && selectedFilesSet.size >= maxTotalFiles) {
        defer(path, "file-budget");
        continue;
      }
      const file = filesByPath.get(path);
      const info = infoByFile.get(path);
      if (!file || !info) continue;
      // A line that alone exceeds the batch budget would have to be truncated;
      // defer the file explicitly instead of losing source/sink evidence.
      const headerReserve = Math.min(360, file.path.length + 280);
      const longestLine = file.content.split(/\r?\n/).reduce((max, line) => Math.max(max, line.length), 0);
      if (longestLine + headerReserve + 4 > maxChars) {
        defer(path, "file-exceeds-batch-budget");
        continue;
      }
      clusterFiles.push({ path, chunks: makeChunks(file, info.role, info.reason, group) });
    }
    if (clusterFiles.length === 0) continue;
    const clusterChunkCount = clusterFiles.reduce((sum, entry) => sum + entry.chunks.length, 0);
    const clusterChars = clusterFiles.reduce((sum, entry) => sum + entry.chunks.reduce((chars, chunk) => chars + chunk.block.length + 2, 0), 0);
    // Keep a connected group together when it fits one batch; do not blindly
    // split controller/service/repository/DTO groups across batches.
    if (currentChunks.length > 0 && clusterChunkCount <= maxFiles && clusterChars <= maxChars) {
      if (currentChunks.length + clusterChunkCount > maxFiles || currentChars + clusterChars > maxChars) flush();
    }
    for (const entry of clusterFiles) {
      let fileDeferred = false;
      for (const chunk of entry.chunks) {
        if (fileDeferred) break;
        if (currentChunks.length > 0 && (currentChunks.length >= maxFiles || currentChars + chunk.block.length + 2 > maxChars)) {
          flush();
        }
        if (currentChunks.length === 0 && batches.length >= maxBatches) {
          batchBudgetReached = true;
          defer(entry.path, "batch-budget");
          fileDeferred = true;
          break;
        }
        currentChunks.push(chunk);
        currentChars += chunk.block.length + (currentChunks.length > 1 ? 2 : 0);
        selectedFilesSet.add(entry.path);
        if (currentChunks.length >= maxFiles) flush();
      }
    }
  }
  flush();

  const excludedFiles = index.excluded.map((entry) => {
    const bucket = entry.reason === "binary" || entry.reason === "unsupported" ? "unsupported" as const : "excluded" as const;
    const reason = entry.reason === "unsupported" ? "unsupported-extension" : entry.reason === "limit" ? "file-limit" : entry.reason;
    return { file: entry.path, reason, bucket };
  });
  const selectionReasons: Record<string, string> = {};
  for (const file of index.files) selectionReasons[file.path] = infoByFile.get(file.path)?.reason ?? "selected file";
  const selectedFiles = [...selectedFilesSet];
  const totalEligible = index.files.length;
  return {
    batches,
    selectedFiles,
    deferredFiles,
    excludedFiles,
    selectionReasons,
    groups: clusters.map((cluster) => ({ id: cluster.id, kind: cluster.kind, files: cluster.ordered, reason: cluster.reason })),
    unresolvedRelationships: (graph?.unresolved ?? []).map((item) => ({ file: item.file, target: item.target, relation: item.relation, reason: item.reason })),
    totalEligible,
    selectedCount: selectedFiles.length,
    deferredCount: deferredFiles.length,
    plannedCoveragePercent: totalEligible > 0 ? Math.round((selectedFiles.length / totalEligible) * 100) : 100,
    limits: {
      maxFilesPerBatch: maxFiles,
      maxCharsPerBatch: maxChars,
      maxBatches,
      maxTotalFiles,
      maxContextTokens,
      inputTokens,
      reservedOutputTokens,
      promptOverheadTokens,
    },
    budget: {
      maxContextTokens,
      inputTokens,
      reservedOutputTokens,
      promptOverheadTokens,
      maxCharsPerBatch: maxChars,
      charsPerToken: CHARS_PER_TOKEN,
    },
    truncatedFiles: [...truncatedFiles].sort(),
    indexTruncated: index.truncated,
  };
}

/**
 * Group files into bounded prompt batches, prioritizing security-sensitive
 * categories and keeping same-category directory neighbours together.
 * Use `planContextCoverage` to inspect deferred files and exact coverage.
 */
export function planContextBatches(
  index: RepositoryContextIndex,
  options: ContextPlanOptions = {},
): ContextBatch[] {
  return planContextCoverage(index, options).batches;
}
