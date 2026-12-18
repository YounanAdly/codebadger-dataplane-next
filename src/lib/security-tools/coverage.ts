/**
 * Unified scan coverage manifest.
 *
 * Every candidate path gets an explicit disposition for native rules, each
 * selected external engine and AI analysis. The manifest stores only path
 * metadata, hashes, sizes and reason codes -- never source snippets or secrets.
 */
import { createHash } from "node:crypto";
import { lstatSync, readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative, resolve, sep } from "node:path";
import { buildRepositoryContextIndex } from "./ai-context.ts";
import type {
  CoverageFileRecord,
  CoverageLayerSummary,
  CoverageReasonCode,
  CoverageStatus,
  ScanCoverageManifest,
  ToolId,
} from "./types.ts";

const EXCLUDED_DIRS = new Set([
  ".git", "node_modules", "dist", "build", "out", ".next", "coverage", "vendor",
  ".venv", "venv", "__pycache__", ".gradle", "target", "Pods", ".idea", ".vscode",
  ".codrevia-tools", "artifacts",
]);
const MAX_FILES = 20_000;
const MAX_HASH_BYTES = 10 * 1024 * 1024;
const SECRET_FILE = /(?:^|\/)(?:.*\.env|\.env(?:\.[^/]*)?|\.npmrc|\.netrc|id_rsa|id_dsa|id_ecdsa|id_ed25519|.*\.pem|.*\.key|.*\.p12|.*\.pfx|.*\.keystore|.*\.jks|credentials\.json|secrets\.json)$/i;

const CODE_EXTS = new Set([
  ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".rb", ".go", ".rs", ".java",
  ".kt", ".kts", ".cs", ".php", ".c", ".cc", ".cpp", ".h", ".hpp", ".sql", ".graphql",
  ".vue", ".svelte", ".dart", ".swift", ".razor", ".cshtml",
]);
const CONFIG_EXTS = new Set([
  ".json", ".yaml", ".yml", ".toml", ".ini", ".config", ".xml", ".props", ".targets",
  ".tf", ".tfvars", ".sh", ".csproj", ".fsproj", ".vbproj", ".sln", ".lock",
]);
const DOTNET_NAMES = new Set([
  "Web.config", "App.config", "packages.config", "packages.lock.json",
  "Directory.Packages.props", "Directory.Build.props",
]);

function languageFor(path: string): string {
  const name = path.split("/").pop() ?? path;
  if (name === "Dockerfile" || /\.dockerfile$/i.test(name)) return "dockerfile";
  const ext = extname(name).toLowerCase();
  const map: Record<string, string> = {
    ".cs": "csharp", ".csproj": "csharp-project", ".fsproj": "fsharp-project", ".vbproj": "vb-project",
    ".sln": "dotnet-solution", ".razor": "razor", ".cshtml": "cshtml", ".config": "xml-config",
    ".json": "json", ".xml": "xml", ".props": "msbuild", ".targets": "msbuild",
    ".ts": "typescript", ".tsx": "typescript", ".js": "javascript", ".jsx": "javascript",
    ".mjs": "javascript", ".cjs": "javascript", ".py": "python", ".go": "go", ".rb": "ruby",
    ".java": "java", ".kt": "kotlin", ".kts": "kotlin", ".php": "php", ".tf": "hcl",
    ".tfvars": "hcl", ".yaml": "yaml", ".yml": "yaml", ".sql": "sql", ".sh": "shell",
  };
  return map[ext] ?? "other";
}

function ecosystemFor(path: string): string | null {
  const name = path.split("/").pop() ?? path;
  if (name === "package.json" || /(?:^|\/)(?:package-lock\.json|yarn\.lock|pnpm-lock\.yaml)$/.test(path)) return "npm";
  if (/requirements.*\.txt$|pyproject\.toml$|Pipfile|poetry\.lock$/.test(path)) return "pypi";
  if (/(?:^|\/)go\.(?:mod|sum)$/.test(path)) return "go";
  if (/(?:^|\/)(?:pom\.xml|build\.gradle(?:\.kts)?|settings\.gradle(?:\.kts)?)$/.test(path)) return "maven-gradle";
  if (name === "Cargo.toml" || name === "Cargo.lock") return "cargo";
  if (name === "Gemfile" || name === "Gemfile.lock") return "rubygems";
  if (name === "composer.json" || name === "composer.lock") return "composer";
  if (name === "pubspec.yaml" || name === "pubspec.lock") return "pub";
  if ([".cs", ".csproj", ".fsproj", ".vbproj", ".sln", ".razor", ".cshtml"].includes(extname(name).toLowerCase()) || DOTNET_NAMES.has(name)) return "nuget";
  return null;
}

function categoryFor(path: string): string {
  const lower = path.toLowerCase();
  if (/(?:^|\/)(?:controllers?|endpoints?|handlers?|routes?)\//.test(lower) || /controller\.cs$/.test(lower)) return "entrypoint";
  if (/(?:^|\/)(?:services?|managers?)\//.test(lower) || /service\.cs$|manager\.cs$/.test(lower)) return "service";
  if (/(?:^|\/)(?:repositories?|repos?|data|dal)\//.test(lower) || /repository\.cs$/.test(lower)) return "repository";
  if (/(?:^|\/)(?:auth|security|identity|middleware|filters?)\//.test(lower)) return "security-control";
  if (/(?:^|\/)(?:controllers?|services?)\//.test(lower)) return "application";
  if (/packages?\.config$|packages\.lock\.json$|directory\.packages\.props$|\.csproj$|\.sln$|package\.json$|requirements.*\.txt$|go\.mod$|pom\.xml$/i.test(path)) return "dependency-manifest";
  if (/\.(?:config|json|ya?ml|toml|ini|props|targets|xml)$/i.test(lower)) return "configuration";
  if (/\.(?:cs|razor|cshtml)$/i.test(lower)) return "source";
  if (/(?:^|\/)(?:tests?|specs?|__tests__)\//.test(lower) || /\.(?:test|spec)\./i.test(lower)) return "test";
  return "other";
}

function eligibilityFor(path: string, language: string, category: string, reasonExcluded: CoverageReasonCode | null): CoverageFileRecord["eligible"] {
  const name = path.split("/").pop() ?? path;
  const ext = extname(name).toLowerCase();
  const source = CODE_EXTS.has(ext) || /^(?:Dockerfile|Makefile|Gemfile)$/.test(name);
  const config = CONFIG_EXTS.has(ext) || DOTNET_NAMES.has(name) || /\.(?:py|js|ts|json)$/.test(name) && name === "package.json";
  const candidate = source || config || DOTNET_NAMES.has(name);
  const excluded = reasonExcluded !== null;
  const engineEligible = (id: ToolId): boolean => {
    // Gitleaks is the secret scanner; secret-bearing text files are its targets.
    // They stay excluded from native/AI/other engines and only their hashes are stored.
    if (id === "gitleaks" && reasonExcluded === "secret-file") return true;
    if (excluded || !candidate) return false;
    if (id === "semgrep") return source && !["yaml", "json", "xml-config", "msbuild", "dockerfile"].includes(language);
    if (id === "trivy") return candidate || /\.(?:tf|ya?ml|json)$/i.test(path);
    if (id === "gitleaks") return candidate;
    if (id === "osv-scanner") return ecosystemFor(path) !== null && /(?:^|\/)(?:packages?\.config|packages\.lock\.json|directory\.packages\.props|\.csproj|package\.json|requirements.*\.txt|go\.mod|pom\.xml|composer\.json|gemfile|pubspec\.yaml|cargo\.toml|package-lock\.json|yarn\.lock|pnpm-lock\.yaml|poetry\.lock|pipfile\.lock)$/i.test(path);
    if (id === "bandit") return [".py"].includes(ext);
    if (id === "gosec") return ext === ".go";
    if (id === "eslint-plugin-security") return [".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"].includes(ext);
    if (id === "checkov") return /\.(?:tf|tfvars)$/i.test(path) || /(?:^|\/)(?:Dockerfile|docker-compose.*\.ya?ml)$/i.test(path) || /\.ya?ml$/i.test(path);
    return false;
  };
  return {
    native: !excluded && candidate,
    ai: !excluded && candidate && !["dockerfile"].includes(language),
    engineIds: {
      semgrep: engineEligible("semgrep"),
      trivy: engineEligible("trivy"),
      gitleaks: engineEligible("gitleaks"),
      "osv-scanner": engineEligible("osv-scanner"),
      bandit: engineEligible("bandit"),
      gosec: engineEligible("gosec"),
      "eslint-plugin-security": engineEligible("eslint-plugin-security"),
      checkov: engineEligible("checkov"),
    },
  };
}

function hashFor(path: string, size: number): string {
  try {
    const buffer = readFileSync(path);
    const digest = createHash("sha256");
    if (buffer.length <= MAX_HASH_BYTES) digest.update(buffer);
    else {
      digest.update(buffer.subarray(0, 1024 * 1024));
      digest.update(buffer.subarray(buffer.length - 1024 * 1024));
    }
    return digest.digest("hex");
  } catch {
    return `unreadable:${size}`;
  }
}

function notApplicable(reason: CoverageReasonCode): { status: CoverageStatus; reason: CoverageReasonCode } {
  return { status: "not-applicable", reason };
}

/** Excluded files get a layer disposition; unsupported content is distinct from an exclusion. */
function exclusionStatus(reason: CoverageReasonCode): { status: CoverageStatus; reason: CoverageReasonCode } {
  if (reason === "unsupported-extension" || reason === "binary") return { status: "unsupported", reason };
  return { status: "excluded", reason };
}

export function buildScanCoverageManifest(input: {
  targetDir: string;
  selectedEngines: ToolId[];
  aiRequested: boolean;
  aiConsent: boolean;
  skipNative: boolean;
}): ScanCoverageManifest {
  const root = resolve(input.targetDir);
  const records: CoverageFileRecord[] = [];
  const limitations: string[] = [];
  let truncated = false;
  const addRecord = (absolute: string, rel: string, info: NonNullable<ReturnType<typeof lstatSync>>, excludedReason: CoverageReasonCode | null, excludedDirectory?: string) => {
    const isDirectory = info.isDirectory();
    const size = isDirectory ? 0 : Number(info.size);
    const language = isDirectory ? "directory" : languageFor(rel);
    const category = isDirectory ? "other" : categoryFor(rel);
    const name = rel.split("/").pop() ?? rel;
    const ext = extname(name).toLowerCase();
    const isCodeOrConfig = !isDirectory && (CODE_EXTS.has(ext) || CONFIG_EXTS.has(ext) || DOTNET_NAMES.has(name) || /^(?:Dockerfile|Makefile|Gemfile)$/.test(name));
    const secret = !isDirectory && SECRET_FILE.test(rel);
    const binary = !isDirectory && size > 0 && !isCodeOrConfig && !/\.(?:md|txt|rst|csv|svg|html|css|map)$/i.test(name);
    const tooLarge = !isDirectory && size > 2_000_000 && !DOTNET_NAMES.has(name);
    let excluded = excludedReason;
    if (!excluded && secret) excluded = "secret-file";
    else if (!excluded && tooLarge) excluded = "oversized";
    else if (!excluded && isDirectory) excluded = "excluded-dir";
    else if (!excluded && !isCodeOrConfig) excluded = binary ? "binary" : "unsupported-extension";
    const eligible = isDirectory
      ? { native: false, ai: false, engineIds: Object.fromEntries(Object.keys(eligibilityFor(rel, language, category, null).engineIds).map((id) => [id, false])) }
      : eligibilityFor(rel, language, category, excluded);
    const statusReason = excluded ?? "discovered";
    const initial: { status: CoverageStatus; reason: CoverageReasonCode } = excluded
      ? exclusionStatus(excluded)
      : { status: "discovered", reason: "candidate" };
    const layerStatus = (isEligible: boolean, ineligibleReason: CoverageReasonCode) => {
      // An engine can be eligible for a file that is excluded from source
      // analysis (Gitleaks on secret files). Keep that engine "discovered".
      if (isEligible) return { status: "discovered" as const, reason: "candidate" as const };
      if (excluded) return { ...initial };
      return notApplicable(ineligibleReason);
    };
    const file: CoverageFileRecord = {
      path: rel + (isDirectory ? "/" : ""),
      kind: isDirectory ? "directory" : "file",
      sha256: isDirectory ? null : hashFor(absolute, size),
      bytes: size,
      language,
      ecosystem: isDirectory ? null : ecosystemFor(rel),
      category,
      eligible,
      status: {
        native: layerStatus(eligible.native, "native-not-applicable"),
        ai: layerStatus(eligible.ai, "ai-not-applicable"),
        engines: Object.fromEntries(Object.entries(eligible.engineIds).map(([id, value]) => [
          id, layerStatus(value, "engine-not-applicable"),
        ])),
      },
      statusReason,
      ...(excludedDirectory ? { excludedDirectory } : {}),
    };
    records.push(file);
  };

  const addSymlinkRecord = (rel: string, info: NonNullable<ReturnType<typeof lstatSync>>) => {
    records.push({
      path: rel, kind: "file", sha256: null, bytes: Number(info.size), language: languageFor(rel), ecosystem: ecosystemFor(rel), category: categoryFor(rel),
      eligible: { native: false, ai: false, engineIds: Object.fromEntries(["semgrep", "trivy", "gitleaks", "osv-scanner", "bandit", "gosec", "eslint-plugin-security", "checkov"].map((id) => [id, false])) },
      status: {
        native: { status: "excluded", reason: "symlink" }, ai: { status: "excluded", reason: "symlink" },
        engines: Object.fromEntries(["semgrep", "trivy", "gitleaks", "osv-scanner", "bandit", "gosec", "eslint-plugin-security", "checkov"].map((id) => [id, { status: "excluded", reason: "symlink" }])),
      },
      statusReason: "symlink",
    });
  };

  // Excluded directories keep a directory summary record, but their files are
  // still enumerated so every discovered candidate has its own disposition.
  const visitExcluded = (dir: string, excludedRoot: string) => {
    if (records.length >= MAX_FILES) { truncated = true; return; }
    let names: string[];
    try { names = readdirSync(dir).sort(); } catch { return; }
    for (const name of names) {
      if (records.length >= MAX_FILES) { truncated = true; return; }
      const absolute = join(dir, name);
      const rel = relative(root, absolute).split(sep).join("/");
      let info;
      try { info = lstatSync(absolute); } catch { continue; }
      if (info.isSymbolicLink()) { addSymlinkRecord(rel, info); continue; }
      if (info.isDirectory()) {
        addRecord(absolute, rel, info, "excluded-dir", excludedRoot);
        visitExcluded(absolute, excludedRoot);
        continue;
      }
      if (!info.isFile()) continue;
      addRecord(absolute, rel, info, "excluded-dir", excludedRoot);
    }
  };

  const visit = (dir: string) => {
    if (records.length >= MAX_FILES) {
      truncated = true;
      return;
    }
    let names: string[];
    try {
      names = readdirSync(dir).sort();
    } catch {
      return;
    }
    for (const name of names) {
      if (records.length >= MAX_FILES) {
        truncated = true;
        return;
      }
      const absolute = join(dir, name);
      const rel = relative(root, absolute).split(sep).join("/");
      let info;
      try {
        info = lstatSync(absolute);
      } catch {
        continue;
      }
      if (info.isSymbolicLink()) {
        addSymlinkRecord(rel, info);
        continue;
      }
      if (info.isDirectory()) {
        if (EXCLUDED_DIRS.has(name)) {
          addRecord(absolute, rel, info, "excluded-dir");
          visitExcluded(absolute, rel + "/");
          continue;
        }
        visit(absolute);
        continue;
      }
      if (!info.isFile()) continue;
      addRecord(absolute, rel, info, null);
    }
  };
  visit(root);
  if (truncated) limitations.push(`coverage inventory reached the ${MAX_FILES}-file safety cap; remaining paths were not enumerated`);
  if (input.aiRequested && !input.aiConsent) limitations.push("AI requested without explicit consent; no files were eligible for transmission");
  if (input.skipNative) limitations.push("native deterministic scanning was skipped for this run");

  // Align AI eligibility/status with the actual context-index exclusions (size/binary/secret).
  const index = buildRepositoryContextIndex(root);
  const indexByPath = new Map(index.files.map((file) => [file.path, file]));
  const excludedByPath = new Map(index.excluded.map((entry) => [entry.path, entry.reason]));
  for (const record of records) {
    if (record.kind !== "file") continue;
    if (record.eligible.ai && !indexByPath.has(record.path)) {
      const reason = excludedByPath.get(record.path);
      const mapped: CoverageReasonCode = reason === "secret-file" ? "secret-file" : reason === "too-large" ? "oversized" : reason === "binary" ? "binary" : "excluded-ai-context";
      record.eligible.ai = false;
      record.status.ai = exclusionStatus(mapped);
    }
  }
  if (index.truncated) limitations.push("AI context index reached its file limit; additional files are deferred");

  const manifest: ScanCoverageManifest = {
    schema: "codrevia.scan-coverage.v1",
    targetDir: root,
    generatedAt: new Date().toISOString(),
    snapshotId: null,
    files: records,
    totals: {
      discovered: records.length,
      files: records.filter((r) => r.kind === "file").length,
      directories: records.filter((r) => r.kind === "directory").length,
      excluded: records.filter((r) => r.kind === "file" && r.statusReason !== "discovered").length,
      truncated,
    },
    layers: {
      native: { layer: "native", eligible: 0, analyzed: 0, selected: 0, deferred: 0, failed: 0, excluded: 0, unsupported: 0, notApplicable: 0, discovered: 0, coveragePercent: 0 },
      ai: { layer: "ai", eligible: 0, analyzed: 0, selected: 0, deferred: 0, failed: 0, excluded: 0, unsupported: 0, notApplicable: 0, discovered: 0, coveragePercent: 0 },
      engines: {},
    },
    limitations,
  };
  return finalizeCoverage(manifest, input.selectedEngines);
}

function summarizeLayer(layer: string, statuses: Array<{ status: CoverageStatus }>, eligible: number): CoverageLayerSummary {
  const summary: CoverageLayerSummary = {
    layer, eligible, analyzed: 0, selected: 0, deferred: 0, failed: 0, excluded: 0,
    unsupported: 0, notApplicable: 0, discovered: statuses.length, coveragePercent: 0,
  };
  for (const entry of statuses) {
    if (entry.status === "indexed") continue;
    if (entry.status === "analyzed") summary.analyzed += 1;
    else if (entry.status === "selected") summary.selected += 1;
    else if (entry.status === "deferred") summary.deferred += 1;
    else if (entry.status === "failed") summary.failed += 1;
    else if (entry.status === "excluded") summary.excluded += 1;
    else if (entry.status === "unsupported") summary.unsupported += 1;
    else if (entry.status === "not-applicable") summary.notApplicable += 1;
  }
  summary.coveragePercent = eligible > 0 ? Math.round((summary.analyzed / eligible) * 100) : 100;
  return summary;
}

function finalizeCoverage(manifest: ScanCoverageManifest, selectedEngines: ToolId[]): ScanCoverageManifest {
  const files = manifest.files.filter((record) => record.kind === "file");
  const nativeEligible = files.filter((file) => file.eligible.native).length;
  const aiEligible = files.filter((file) => file.eligible.ai).length;
  // Every discovered candidate file is accounted for in each layer summary.
  manifest.layers.native = summarizeLayer("native", files.map((f) => f.status.native), nativeEligible);
  manifest.layers.ai = summarizeLayer("ai", files.map((f) => f.status.ai), aiEligible);
  const engines: Record<string, CoverageLayerSummary> = {};
  for (const tool of selectedEngines) {
    const eligible = files.filter((file) => file.eligible.engineIds[tool]);
    engines[tool] = summarizeLayer(tool, files.map((file) => file.status.engines[tool] ?? { status: "not-applicable", reason: "engine-not-selected" }), eligible.length);
  }
  manifest.layers.engines = engines;
  return manifest;
}

export interface CoverageOutcomeInput {
  native?: {
    status: "completed" | "failed" | "skipped";
    error?: string | null;
    /** Files the native engine explicitly skipped (generated/binary/oversized/symlink/unreadable). */
    skippedFiles?: Array<{ file: string; reason: string }>;
  };
  engines: Partial<Record<ToolId, { status: string; reason?: string | null }>>;
  ai?: {
    requested: boolean;
    consent: boolean;
    enabled: boolean;
    analyzedFiles: string[];
    failedFiles?: string[];
    deferredFiles?: Array<{ file: string; reason: string }>;
    pendingFiles?: Array<{ file: string; reason: string }>;
  };
}

/** Apply actual execution outcomes to initial manifest statuses. */
export function applyCoverageOutcome(
  manifest: ScanCoverageManifest,
  selectedEngines: ToolId[],
  outcome: CoverageOutcomeInput,
): ScanCoverageManifest {
  const analyzedAi = new Set(outcome.ai?.analyzedFiles ?? []);
  const failedAi = new Set(outcome.ai?.failedFiles ?? []);
  const deferredAi = new Map((outcome.ai?.deferredFiles ?? []).map((entry) => [entry.file, entry.reason]));
  const pendingAi = outcome.ai?.pendingFiles ?? [];
  const nativeSkipped = new Map((outcome.native?.skippedFiles ?? []).map((entry) => [entry.file, entry.reason]));
  for (const record of manifest.files) {
    if (record.kind !== "file") continue;
    if (record.eligible.native) {
      if (outcome.native?.status === "completed") record.status.native = { status: "analyzed", reason: "native-rule-catalog" };
      else if (outcome.native?.status === "failed") record.status.native = { status: "failed", reason: "native-scanner-failed" };
      else if (outcome.native?.status === "skipped") record.status.native = { status: "deferred", reason: "native-scan-skipped" };
      if (outcome.native?.status === "completed" && nativeSkipped.has(record.path)) {
        record.status.native = { status: "deferred", reason: `native-skipped-${nativeSkipped.get(record.path)}` };
      }
    }
    if (record.eligible.ai) {
      if (!outcome.ai?.requested) record.status.ai = { status: "deferred", reason: "ai-not-requested" };
      else if (!outcome.ai.consent) record.status.ai = { status: "deferred", reason: "ai-consent-missing" };
      else if (!outcome.ai.enabled) record.status.ai = { status: "deferred", reason: "ai-transport-unavailable" };
      else if (analyzedAi.has(record.path)) record.status.ai = { status: "analyzed", reason: "ai-stage-completed" };
      else if (failedAi.has(record.path)) record.status.ai = { status: "failed", reason: "ai-stage-failed" };
      else if (deferredAi.has(record.path)) {
        record.status.ai = { status: "deferred", reason: (deferredAi.get(record.path) as CoverageReasonCode) ?? "batch-budget" };
      } else record.status.ai = { status: "deferred", reason: "batch-budget" };
    }
    for (const tool of selectedEngines) {
      if (!record.eligible.engineIds[tool]) continue;
      const engine = outcome.engines[tool];
      if (!engine) {
        record.status.engines[tool] = { status: "not-applicable", reason: "engine-not-selected" };
        continue;
      }
      if (engine.status === "ok" || engine.status === "no-findings") {
        record.status.engines[tool] = { status: "analyzed", reason: "full-directory-scan-completed" };
      } else if (engine.status === "timeout") {
        record.status.engines[tool] = { status: "failed", reason: "engine-timeout" };
      } else if (engine.status === "unavailable" || engine.status === "skipped") {
        record.status.engines[tool] = { status: "deferred", reason: "engine-unavailable" };
      } else {
        record.status.engines[tool] = { status: "failed", reason: "engine-failed" };
      }
    }
  }
  // Recompute summaries after outcomes.
  manifest.generatedAt = new Date().toISOString();
  manifest.pendingFiles = pendingAi.map((entry) => ({ file: entry.file, reason: entry.reason })).sort((a, b) => a.file.localeCompare(b.file));
  return finalizeCoverage(manifest, selectedEngines);
}

export function coverageReasonLabel(reason: string): string {
  return reason.replace(/-/g, " ");
}

export { SECRET_FILE as COVERAGE_SECRET_FILE_PATTERN };
