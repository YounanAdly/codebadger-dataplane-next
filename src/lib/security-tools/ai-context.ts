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

export interface ContextBatch {
  id: string;
  files: string[];
  content: string;
  bytes: number;
}

export interface ContextPlanOptions {
  maxFilesPerBatch?: number;
  maxCharsPerBatch?: number;
  maxBatches?: number;
  maxTotalFiles?: number;
}

export interface ContextPlanCoverage {
  batches: ContextBatch[];
  selectedFiles: string[];
  deferredFiles: Array<{ file: string; reason: "file-exceeds-batch-budget" | "batch-budget" | "file-budget" }>;
  totalEligible: number;
  selectedCount: number;
  deferredCount: number;
  plannedCoveragePercent: number;
  limits: { maxFilesPerBatch: number; maxCharsPerBatch: number; maxBatches: number; maxTotalFiles: number };
  indexTruncated: boolean;
}

const CATEGORY_PRIORITY: Record<string, number> = {
  "security-control": 0, entrypoint: 1, configuration: 2, "dependency-manifest": 3,
  service: 4, repository: 5, source: 6, test: 8, other: 7,
};

export function planContextCoverage(
  index: RepositoryContextIndex,
  options: ContextPlanOptions = {},
): ContextPlanCoverage {
  const maxFiles = Math.max(1, options.maxFilesPerBatch ?? 8);
  const maxChars = Math.max(200, options.maxCharsPerBatch ?? 60_000);
  // No silent 12-batch truncation: 64 bounded batches is the default explicit budget.
  const maxBatches = Math.max(0, options.maxBatches ?? 64);
  const maxTotalFiles = Math.max(1, options.maxTotalFiles ?? 10_000);

  const ordered = [...index.files].sort((a, b) => {
    const priority = (CATEGORY_PRIORITY[a.category] ?? 7) - (CATEGORY_PRIORITY[b.category] ?? 7);
    if (priority !== 0) return priority;
    if (a.securityScore !== b.securityScore) return b.securityScore - a.securityScore;
    return a.path < b.path ? -1 : a.path > b.path ? 1 : 0;
  });

  // Keep deterministic category ordering; paths inside one category remain sorted.
  const batches: ContextBatch[] = [];
  const deferredFiles: ContextPlanCoverage["deferredFiles"] = [];
  let current: IndexedFile[] = [];
  let currentChars = 0;
  let selectedForPlan = 0;
  let batchBudgetReached = false;

  const flush = () => {
    if (current.length === 0) return;
    batches.push({
      id: `ai-module-${batches.length + 1}`,
      files: current.map((file) => file.path),
      content: current.map((file) => `// file: ${file.path}\n${file.content}`).join("\n\n"),
      bytes: currentChars,
    });
    current = [];
    currentChars = 0;
  };

  for (const file of ordered) {
    const cost = file.content.length + file.path.length + 12;
    if (selectedForPlan >= maxTotalFiles) {
      deferredFiles.push({ file: file.path, reason: "file-budget" });
      continue;
    }
    if (cost > maxChars) {
      deferredFiles.push({ file: file.path, reason: "file-exceeds-batch-budget" });
      continue;
    }
    if (batchBudgetReached || batches.length >= maxBatches) {
      batchBudgetReached = true;
      deferredFiles.push({ file: file.path, reason: "batch-budget" });
      continue;
    }
    if (current.length > 0 && (current.length >= maxFiles || currentChars + cost > maxChars)) {
      flush();
      if (batches.length >= maxBatches) {
        batchBudgetReached = true;
        deferredFiles.push({ file: file.path, reason: "batch-budget" });
        continue;
      }
    }
    current.push(file);
    currentChars += cost;
    selectedForPlan += 1;
    if (current.length >= maxFiles) flush();
  }
  flush();

  const selectedFiles = batches.flatMap((batch) => batch.files);
  const totalEligible = ordered.length;
  return {
    batches,
    selectedFiles,
    deferredFiles,
    totalEligible,
    selectedCount: selectedFiles.length,
    deferredCount: deferredFiles.length,
    plannedCoveragePercent: totalEligible > 0 ? Math.round((selectedFiles.length / totalEligible) * 100) : 100,
    limits: { maxFilesPerBatch: maxFiles, maxCharsPerBatch: maxChars, maxBatches, maxTotalFiles },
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
