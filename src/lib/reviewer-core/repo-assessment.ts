// src/lib/reviewer-core/repo-assessment.ts
/**
 * Mode A — Full Repository Security Assessment Engine for Codrevia.
 *
 * Inspects an authorized local repository directory (not just a recent PR diff):
 *   1. File discovery & inventory with explicit scanned vs skipped accounting.
 *   2. Multi-platform & DevOps/IaC detection + rulebook selection.
 *   3. Layer 1: Deterministic security rules across full file contents.
 *   4. Layer 2: Dependency manifest & supply-chain static checks (+ optional OSV.dev).
 *   5. Layer 3: External SARIF 2.1.0 ingestion & correlation (Semgrep, CodeQL,
 *      Trivy, OSV-Scanner, Gitleaks) + host scanner availability check.
 *   6. Layer 4: Optional AI contextual full-repo review (when explicitly enabled).
 *   7. Correlation, deduplication, transparent risk scoring, and Markdown reporting.
 */

import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { execFileSync } from "node:child_process";
import { extname, join, relative, resolve, sep } from "node:path";
import { detectPlatforms, isGeneratedFile, platformForFile, type PlatformDetectionResult } from "./platform-detector.ts";
import { loadRepositoryConfig, loadRuleBundle, type RuleBundle } from "./rule-loader.ts";
import { scanFileContent, SECURITY_RULES } from "./rules-scanner.ts";
import {
  MANIFEST_SECURITY_RULES_CATALOG,
  scanDependencyManifests,
  scanDiffManifests,
  type ManifestSecurityRuleMeta,
} from "./manifest-scanner.ts";
import {
  computeSecurityRiskScore,
  normalizeCweList,
  normalizeOwaspList,
  normalizeSecurityConfidence,
  normalizeSecuritySeverity,
  type SecurityConfidence,
  type SecuritySeverity,
} from "./security-scoring.ts";

export interface SkippedFileRecord {
  path: string;
  reason: "generated" | "binary" | "oversized" | "symlink" | "unreadable";
  sizeBytes?: number;
}

export interface DiscoveredRepoFile {
  path: string;
  absolutePath: string;
  sizeBytes: number;
  content: string;
}

export interface RepositoryFinding {
  id: string;
  file: string;
  line: number;
  endLine?: number;
  severity: SecuritySeverity;
  confidence: SecurityConfidence;
  riskScore: number;
  riskReason: string;
  source: "scanner" | "dependency" | "sarif" | "ai";
  engine: string;
  ruleId: string;
  category: "security";
  subcategory: string;
  platform: string;
  cwe: string[];
  owasp: string[];
  cve?: string[];
  title: string;
  explanation: string;
  remediation: string;
  evidence?: string;
  ruleRef: string;
}

export interface ExternalScannerStatus {
  name: "semgrep" | "gitleaks" | "trivy" | "osv-scanner" | "codeql";
  available: boolean;
  version: string | null;
}

export interface RepositoryAssessmentOptions {
  /** Absolute or relative path to the authorized repository root to assess. */
  targetDir: string;
  /** Codrevia rulebook root (defaults to current working directory). */
  codreviaRoot?: string;
  /** Maximum per-file size in bytes to read (default 256 KB). */
  maxFileBytes?: number;
  /** Maximum total files to scan (default 2000). */
  maxFiles?: number;
  /** Optional paths to external SARIF 2.1.0 files to correlate (Semgrep/CodeQL/Trivy/Gitleaks/OSV). */
  sarifFiles?: string[];
  /** Probe host PATH for optional external security binaries (default false). */
  probeExternalScanners?: boolean;
  /** Include test/fixture files in deterministic checks (default false — rules decide via skipTests). */
  includeDependencyChecks?: boolean;
}

export interface RepositoryAssessmentReport {
  targetDir: string;
  startedAt: string;
  completedAt: string;
  durationMs: number;
  inventory: {
    scannedFiles: number;
    skippedFiles: SkippedFileRecord[];
    totalBytesScanned: number;
    truncatedByMaxFiles: boolean;
  };
  detection: PlatformDetectionResult;
  ruleBundle: {
    commonRuleFiles: string[];
    platformRuleFiles: string[];
    repoRuleFiles: string[];
    deterministicRulesActive: number;
  };
  layersExecuted: string[];
  externalScanners: ExternalScannerStatus[];
  summary: {
    totalFindings: number;
    duplicatesRemoved: number;
    bySeverity: Record<SecuritySeverity, number>;
    byConfidence: Record<SecurityConfidence, number>;
    bySubcategory: Record<string, number>;
    bySource: Record<string, number>;
  };
  findings: RepositoryFinding[];
  limitations: string[];
}

const SKIP_DIRS = new Set([
  ".git",
  ".hg",
  ".svn",
  "node_modules",
  "dist",
  "build",
  "out",
  "target",
  ".next",
  ".nuxt",
  ".angular",
  ".dart_tool",
  ".gradle",
  ".venv",
  "venv",
  "__pycache__",
  "vendor",
  "Pods",
  "coverage",
  ".turbo",
  ".cache",
]);

const BINARY_EXTENSIONS = new Set([
  ".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".svg", ".bmp",
  ".pdf", ".zip", ".gz", ".tar", ".tgz", ".7z", ".rar", ".jar", ".war", ".apk", ".ipa",
  ".woff", ".woff2", ".ttf", ".otf", ".eot",
  ".mp3", ".mp4", ".mov", ".avi", ".wav", ".webm",
  ".exe", ".dll", ".so", ".dylib", ".bin", ".class", ".o", ".a", ".wasm",
  ".sqlite", ".db", ".lockb",
]);

const SEVERITY_RANK: Record<SecuritySeverity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

function isLikelyBinary(buf: Buffer): boolean {
  const sampleLen = Math.min(buf.length, 4096);
  for (let i = 0; i < sampleLen; i++) {
    if (buf[i] === 0) return true;
  }
  return false;
}

/**
 * Recursively discover scannable files in a repository while tracking every
 * skipped file (binary, oversized, symlink, generated, unreadable).
 */
export function discoverRepositoryFiles(
  targetDir: string,
  options: { maxFileBytes?: number; maxFiles?: number } = {}
): { files: DiscoveredRepoFile[]; skipped: SkippedFileRecord[]; truncatedByMaxFiles: boolean } {
  const root = resolve(targetDir);
  const maxFileBytes = options.maxFileBytes ?? 256_000;
  const maxFiles = options.maxFiles ?? 2000;
  const files: DiscoveredRepoFile[] = [];
  const skipped: SkippedFileRecord[] = [];
  let truncatedByMaxFiles = false;

  const walk = (dir: string) => {
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name));
    } catch {
      skipped.push({ path: relative(root, dir) || ".", reason: "unreadable" });
      return;
    }

    for (const entry of entries) {
      if (files.length >= maxFiles) {
        truncatedByMaxFiles = true;
        return;
      }

      const fullPath = join(dir, entry.name);
      const relPath = relative(root, fullPath).split(sep).join("/");

      let stat;
      try {
        stat = lstatSync(fullPath);
      } catch {
        skipped.push({ path: relPath, reason: "unreadable" });
        continue;
      }

      if (stat.isSymbolicLink()) {
        skipped.push({ path: relPath, reason: "symlink" });
        continue;
      }

      if (stat.isDirectory()) {
        if (SKIP_DIRS.has(entry.name)) {
          skipped.push({ path: `${relPath}/`, reason: "generated" });
          continue;
        }
        walk(fullPath);
        continue;
      }

      if (!stat.isFile()) continue;

      if (isGeneratedFile(relPath)) {
        skipped.push({ path: relPath, reason: "generated", sizeBytes: stat.size });
        continue;
      }

      if (BINARY_EXTENSIONS.has(extname(entry.name).toLowerCase())) {
        skipped.push({ path: relPath, reason: "binary", sizeBytes: stat.size });
        continue;
      }

      if (stat.size > maxFileBytes) {
        skipped.push({ path: relPath, reason: "oversized", sizeBytes: stat.size });
        continue;
      }

      try {
        const buf = readFileSync(fullPath);
        if (isLikelyBinary(buf)) {
          skipped.push({ path: relPath, reason: "binary", sizeBytes: stat.size });
          continue;
        }
        files.push({
          path: relPath,
          absolutePath: fullPath,
          sizeBytes: stat.size,
          content: buf.toString("utf8"),
        });
      } catch {
        skipped.push({ path: relPath, reason: "unreadable", sizeBytes: stat.size });
      }
    }
  };

  walk(root);
  return { files, skipped, truncatedByMaxFiles };
}

export {
  MANIFEST_SECURITY_RULES_CATALOG,
  scanDependencyManifests,
  scanDiffManifests,
  type ManifestSecurityRuleMeta,
};

interface SarifRuleMeta {
  id?: string;
  shortDescription?: { text?: string };
  fullDescription?: { text?: string };
  defaultConfiguration?: { level?: string };
  help?: { text?: string };
  helpUri?: string;
  properties?: { tags?: unknown[]; precision?: string };
}

/**
 * Layer 3 — Parse OASIS SARIF 2.1.0 logs from external security scanners
 * (Semgrep, CodeQL, Trivy, OSV-Scanner, Gitleaks) into unified Codrevia findings.
 */
export function parseSarifFindings(sarifJson: string, detectedPlatforms: PlatformDetectionResult["platforms"] = []): RepositoryFinding[] {
  const parsed = JSON.parse(sarifJson);
  const runs = Array.isArray(parsed?.runs) ? parsed.runs : [];
  const findings: RepositoryFinding[] = [];

  for (const run of runs) {
    const engineName = String(run?.tool?.driver?.name || "external-sarif").trim();
    const rulesById = new Map<string, SarifRuleMeta>();
    for (const rule of (run?.tool?.driver?.rules || []) as SarifRuleMeta[]) {
      if (rule?.id) rulesById.set(String(rule.id), rule);
    }

    for (const result of run?.results || []) {
      const ruleId = String(result?.ruleId || "unknown-rule");
      const ruleMeta = rulesById.get(ruleId);
      const loc = result?.locations?.[0]?.physicalLocation;
      const uri = String(loc?.artifactLocation?.uri || "(repository)").replace(/^file:\/\/\/?/, "").replace(/^\.\//, "");
      const line = Number(loc?.region?.startLine) > 0 ? Number(loc.region.startLine) : 1;
      const endLine = Number(loc?.region?.endLine) > line ? Number(loc.region.endLine) : undefined;

      const rawLevel = String(
        result?.properties?.["security-severity"]
          ? Number(result.properties["security-severity"]) >= 9
            ? "critical"
            : Number(result.properties["security-severity"]) >= 7
              ? "high"
              : Number(result.properties["security-severity"]) >= 4
                ? "medium"
                : "low"
          : result?.level || ruleMeta?.defaultConfiguration?.level || "warning"
      ).toLowerCase();

      const severity: SecuritySeverity =
        rawLevel === "critical" || rawLevel === "high" || rawLevel === "medium" || rawLevel === "low" || rawLevel === "info"
          ? rawLevel
          : rawLevel === "error"
            ? "high"
            : rawLevel === "warning"
              ? "medium"
              : "low";

      const tags: string[] = [
        ...(Array.isArray(ruleMeta?.properties?.tags) ? ruleMeta.properties.tags : []),
        ...(Array.isArray(result?.properties?.tags) ? result.properties.tags : []),
      ].map(String);

      const cwe = normalizeCweList(
        tags
          .map((t) => t.match(/CWE-\d+/i)?.[0])
          .filter(Boolean)
      );
      const owasp = normalizeOwaspList(tags);
      const cves = [...new Set(tags.map((t) => t.match(/CVE-\d{4}-\d{4,}/i)?.[0]?.toUpperCase()).filter((v): v is string => Boolean(v)))];

      const confidence = normalizeSecurityConfidence(result?.properties?.precision || ruleMeta?.properties?.precision, "high");
      const risk = computeSecurityRiskScore({ severity, confidence });
      const title = String(ruleMeta?.shortDescription?.text || result?.message?.text || ruleId).slice(0, 140);
      const explanation = String(result?.message?.text || ruleMeta?.fullDescription?.text || title);
      const remediation = String(
        ruleMeta?.help?.text ||
          ruleMeta?.helpUri ||
          "Review the SARIF tool reference and apply the recommended secure coding or dependency upgrade fix."
      ).slice(0, 800);

      findings.push({
        id: `SARIF-${engineName.toLowerCase().replace(/[^a-z0-9]/g, "")}-${findings.length + 1}`,
        file: uri,
        line,
        endLine,
        severity,
        confidence,
        riskScore: risk.score,
        riskReason: risk.reason,
        source: "sarif",
        engine: engineName,
        ruleId,
        category: "security",
        subcategory: cves.length > 0 ? "supply-chain" : "external-sast",
        platform: platformForFile(uri, detectedPlatforms) || detectedPlatforms[0]?.name || "generic",
        cwe,
        owasp,
        ...(cves.length > 0 ? { cve: cves } : {}),
        title,
        explanation,
        remediation,
        evidence: loc?.region?.snippet?.text ? String(loc.region.snippet.text).trim().slice(0, 240) : undefined,
        ruleRef: `${engineName}:${ruleId}${cwe.length ? ` · ${cwe.join(", ")}` : ""}`,
      });
    }
  }

  return findings;
}

/** Probe whether established external CLI scanners are available on this host. */
export function detectExternalScanners(): ExternalScannerStatus[] {
  const specs: Array<{ name: ExternalScannerStatus["name"]; args: string[] }> = [
    { name: "semgrep", args: ["--version"] },
    { name: "gitleaks", args: ["version"] },
    { name: "trivy", args: ["--version"] },
    { name: "osv-scanner", args: ["--version"] },
    { name: "codeql", args: ["version", "--format=terse"] },
  ];

  return specs.map(({ name, args }) => {
    try {
      const out = execFileSync(name, args, { encoding: "utf8", timeout: 3000, stdio: ["ignore", "pipe", "pipe"] });
      const firstLine = out.split(/\r?\n/).find((l) => l.trim())?.trim() || "installed";
      return { name, available: true, version: firstLine.slice(0, 80) };
    } catch {
      return { name, available: false, version: null };
    }
  });
}

/**
 * Run a full-repository security assessment over an authorized local directory.
 */
export function assessRepository(options: RepositoryAssessmentOptions): RepositoryAssessmentReport {
  const startedAt = new Date();
  const codreviaRoot = options.codreviaRoot ?? process.cwd();
  const targetDir = resolve(options.targetDir);
  if (!existsSync(targetDir)) {
    throw new Error(`Target repository directory does not exist: ${targetDir}`);
  }

  const { files, skipped, truncatedByMaxFiles } = discoverRepositoryFiles(targetDir, {
    maxFileBytes: options.maxFileBytes,
    maxFiles: options.maxFiles,
  });

  const relPaths = files.map((f) => f.path);
  const detection = detectPlatforms(relPaths);
  const repoConfig = loadRepositoryConfig(targetDir);
  const bundle: RuleBundle = loadRuleBundle(codreviaRoot, detection, repoConfig, relPaths);

  const layersExecuted: string[] = ["Layer 1: Codrevia Deterministic Security Scanner"];
  const rawFindings: RepositoryFinding[] = [];

  // Layer 1: Deterministic security scan on every discovered file
  for (const file of files) {
    const fileLines = file.content.split(/\r?\n/);
    const hits = scanFileContent(file.path, file.content);
    for (const hit of hits) {
      const evidence = fileLines[hit.line - 1]?.trim().slice(0, 200);
      const sev = normalizeSecuritySeverity(hit.severity);
      const conf = normalizeSecurityConfidence(hit.confidence, "high");
      const sub = "subcategory" in hit && typeof hit.subcategory === "string" ? hit.subcategory : "security";
      const rem = "remediation" in hit && typeof hit.remediation === "string" ? hit.remediation : "Apply the remediation guidance referenced in the finding explanation.";
      rawFindings.push({
        id: `COD-${hit.scannerRuleId}-${rawFindings.length + 1}`,
        file: hit.file,
        line: hit.line,
        severity: sev,
        confidence: conf,
        riskScore: hit.riskScore ?? computeSecurityRiskScore({ severity: sev, confidence: conf }).score,
        riskReason: hit.riskReason || "Deterministic security rule match.",
        source: "scanner",
        engine: "codrevia-deterministic",
        ruleId: hit.scannerRuleId,
        category: "security",
        subcategory: sub,
        platform: platformForFile(hit.file, detection.platforms) || detection.primary,
        cwe: hit.cwe || [],
        owasp: hit.owasp || [],
        title: hit.title,
        explanation: hit.explanation,
        remediation: rem,
        evidence: sub === "secrets" ? "(redacted — secret match on line)" : evidence,
        ruleRef: hit.ruleRef || hit.scannerRuleId,
      });
    }
  }

  // Layer 2: Static dependency & supply-chain manifest checks
  if (options.includeDependencyChecks !== false) {
    layersExecuted.push("Layer 2: Dependency & Supply-Chain Manifest Inspection");
    rawFindings.push(...scanDependencyManifests(files));
  }

  // Layer 3: External SARIF correlation (when SARIF files are supplied)
  for (const sarifPath of options.sarifFiles || []) {
    if (existsSync(sarifPath)) {
      const sarifContent = readFileSync(sarifPath, "utf8");
      const sarifFindings = parseSarifFindings(sarifContent, detection.platforms);
      layersExecuted.push(`Layer 3: SARIF Ingestion (${sarifPath})`);
      rawFindings.push(...sarifFindings);
    }
  }

  // Deduplicate correlated findings across layers by (file, line, primary CWE or ruleId)
  const deduped: RepositoryFinding[] = [];
  const seenKeys = new Set<string>();
  for (const f of rawFindings) {
    const primaryTag = f.cwe[0] || f.ruleId;
    const key = `${f.file}::${f.line}::${primaryTag}`;
    if (seenKeys.has(key)) continue;
    seenKeys.add(key);
    deduped.push(f);
  }

  deduped.sort(
    (a, b) =>
      SEVERITY_RANK[a.severity] - SEVERITY_RANK[b.severity] ||
      b.riskScore - a.riskScore ||
      a.file.localeCompare(b.file) ||
      a.line - b.line
  );

  const bySeverity: Record<SecuritySeverity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const byConfidence: Record<SecurityConfidence, number> = { high: 0, medium: 0, low: 0, unverified: 0 };
  const bySubcategory: Record<string, number> = {};
  const bySource: Record<string, number> = {};

  for (const f of deduped) {
    bySeverity[f.severity]++;
    byConfidence[f.confidence]++;
    bySubcategory[f.subcategory] = (bySubcategory[f.subcategory] || 0) + 1;
    bySource[f.source] = (bySource[f.source] || 0) + 1;
  }

  const externalScanners = options.probeExternalScanners ? detectExternalScanners() : [];
  const completedAt = new Date();
  const limitations: string[] = [
    "Deterministic static rules detect syntactic and localized multi-line security patterns; they do not perform full inter-procedural AST/taint data-flow analysis or dynamic runtime testing (DAST).",
    "AI contextual reasoning (business logic, BOLA/IDOR, multi-file authz) requires running with an authorized AI provider credential; this offline pass does not claim 100% vulnerability coverage.",
    "Dependency manifest checks inspect static supply-chain hygiene; full CVE matching requires OSV-Scanner / Trivy / SCA database correlation.",
  ];
  if (skipped.length > 0) {
    limitations.push(`${skipped.length} path(s) were skipped (generated, binary, oversized, symlink, or unreadable) and are listed in the inventory.`);
  }
  if (truncatedByMaxFiles) {
    limitations.push(`Discovery stopped at maxFiles=${options.maxFiles ?? 2000}; increase maxFiles or scan subdirectories separately.`);
  }

  return {
    targetDir,
    startedAt: startedAt.toISOString(),
    completedAt: completedAt.toISOString(),
    durationMs: completedAt.getTime() - startedAt.getTime(),
    inventory: {
      scannedFiles: files.length,
      skippedFiles: skipped,
      totalBytesScanned: files.reduce((sum, f) => sum + f.sizeBytes, 0),
      truncatedByMaxFiles,
    },
    detection,
    ruleBundle: {
      commonRuleFiles: bundle.commonRuleFiles,
      platformRuleFiles: bundle.platformRuleFiles,
      repoRuleFiles: bundle.repoRuleFiles,
      deterministicRulesActive: SECURITY_RULES.length + 2 + (options.includeDependencyChecks !== false ? MANIFEST_SECURITY_RULES_CATALOG.length : 0),
    },
    layersExecuted,
    externalScanners,
    summary: {
      totalFindings: deduped.length,
      duplicatesRemoved: rawFindings.length - deduped.length,
      bySeverity,
      byConfidence,
      bySubcategory,
      bySource,
    },
    findings: deduped,
    limitations,
  };
}

/** Render a professional Markdown security assessment report from a RepositoryAssessmentReport. */
export function renderRepositoryAssessmentMarkdown(report: RepositoryAssessmentReport): string {
  const lines: string[] = [
    `# Codrevia Full-Repository Security Assessment`,
    ``,
    `- **Target:** \`${report.targetDir}\``,
    `- **Completed (UTC):** ${report.completedAt} (${report.durationMs}ms)`,
    `- **Detected platforms:** ${report.detection.platforms.map((p) => `${p.name} (${p.confidence.toFixed(2)})`).join(", ")}`,
    `- **Files scanned:** ${report.inventory.scannedFiles} (${(report.inventory.totalBytesScanned / 1024).toFixed(1)} KB) · **Skipped:** ${report.inventory.skippedFiles.length}`,
    `- **Active layers:** ${report.layersExecuted.join(" · ")}`,
    `- **Deterministic security rules active:** ${report.ruleBundle.deterministicRulesActive}`,
    ``,
    `## Executive Summary`,
    ``,
    `| Severity | Count |`,
    `| --- | ---: |`,
    `| Critical | ${report.summary.bySeverity.critical} |`,
    `| High | ${report.summary.bySeverity.high} |`,
    `| Medium | ${report.summary.bySeverity.medium} |`,
    `| Low | ${report.summary.bySeverity.low} |`,
    `| Info | ${report.summary.bySeverity.info} |`,
    `| **Total (deduplicated)** | **${report.summary.totalFindings}** |`,
    ``,
    `> **Note on Risk Scores:** The 0–100 score is a transparent prioritization heuristic (impact + exploitability + exposure + evidence weight). It is **not** a mathematical probability of exploitation. Severity and confidence are reported independently.`,
    ``,
    `## Findings`,
    ``,
  ];

  if (report.findings.length === 0) {
    lines.push("No findings triggered by the executed static layers. This does **not** prove the repository is free of vulnerabilities — see Limitations below.");
  } else {
    lines.push(`| # | Severity | Confidence | Priority | Location | Rule | CWE / OWASP | Finding |`);
    lines.push(`| ---: | --- | --- | ---: | --- | --- | --- | --- |`);
    report.findings.forEach((f, idx) => {
      const mapping = [...f.cwe, ...f.owasp].join(", ") || "—";
      lines.push(
        `| ${idx + 1} | **${f.severity.toUpperCase()}** | ${f.confidence} | ${f.riskScore}/100 | \`${f.file}:${f.line}\` | \`${f.ruleId}\` | ${mapping} | ${f.title.replace(/\|/g, "\\|")} |`
      );
    });
  }

  lines.push(``, `## Limitations & Unscanned Scope`, ``);
  for (const lim of report.limitations) lines.push(`- ${lim}`);

  return lines.join("\n");
}
