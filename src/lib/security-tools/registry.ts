// src/lib/security-tools/registry.ts
/**
 * Static registry of the scanners Codrevia knows how to drive.
 *
 * Every descriptor carries the complete contract used by `tools list`,
 * `tools doctor`, the project-aware scan planner and the CLI `--plan` output:
 * licence (engine vs rules separately), language/project metadata, pinned
 * official source, version probe, offline/database/network behaviour, failure
 * policy, and whether it is enabled by a profile or only by explicit opt-in.
 *
 * Existing profile semantics are preserved exactly: `light` runs no external
 * engine and `standard|deep|hybrid|deep-hybrid` run the original four tools.
 * Phase 3 engines (bandit, gosec, eslint-plugin-security, checkov) are opt-in and
 * are never added to a profile implicitly.
 */

import type { ScanProfile, ToolDescriptor, ToolId } from "./types.ts";
import { getContentPolicy } from "./license-policy.ts";

function obligations(contentId: string): { license: string; classification: ToolDescriptor["licenseClassification"]; obligations: string[] } {
  const policy = getContentPolicy(contentId);
  if (!policy) throw new Error(`registry: missing licence policy record ${contentId}`);
  return {
    license: policy.license,
    classification: policy.classification,
    obligations: policy.obligations,
  };
}

function engineBase(
  contentId: string,
  rulesContentId: string,
): Pick<ToolDescriptor, "license" | "licenseClassification" | "rulesLicenseClassification" | "licenseObligations"> {
  const engine = obligations(contentId);
  const rules = obligations(rulesContentId);
  return {
    license: engine.license,
    licenseClassification: engine.classification,
    rulesLicenseClassification: rules.classification,
    licenseObligations: [...engine.obligations, ...rules.obligations],
  };
}

export const TOOL_DESCRIPTORS: ToolDescriptor[] = [
  {
    id: "semgrep",
    displayName: "Semgrep Community Edition",
    homepage: "https://github.com/semgrep/semgrep",
    ...engineBase("semgrep-ce", "codrevia-owned-semgrep-rules"),
    vendor: "Semgrep, Inc.",
    categories: ["SAST", "pattern matching", "source analysis"],
    languages: ["javascript", "typescript", "python", "java", "go", "php", "ruby", "c", "cpp", "csharp", "kotlin", "rust", "solidity"],
    frameworks: ["any"],
    projectTypes: ["javascript-typescript", "python", "go", "java", "kotlin", "csharp", "php", "ruby", "rust", "c"],
    requiredExecutable: "semgrep",
    versionArgs: ["--version"],
    minVersion: "1.90.0",
    pinnedVersion: "1.189.0",
    installSource: "https://github.com/semgrep/semgrep/releases (official GitHub release)",
    installInstructions: "Install the pinned official Semgrep CE release into the Codrevia tool directory; never install from an unpinned source.",
    osCompatibility: ["darwin", "linux"],
    cpuExpectation: "high",
    memoryExpectation: "high",
    defaultTimeoutMs: 600_000,
    networkRequirement: "none",
    offlineCapable: true,
    requiresDatabase: false,
    telemetry: "none",
    outputFormat: "json",
    normalizationAdapter: "adapters/semgrep.ts",
    engineConfig: { metrics: "off", versionCheck: "disabled", config: "local-rules-only" },
    profiles: ["standard", "deep", "hybrid", "deep-hybrid"],
    defaultEnablement: "profile",
    failureBehavior: "partial-result",
    skipBehavior: "mark batch skipped with a warning; coverage is incomplete and the run cannot be reported clean",
    commercialEligibility: "eligible",
    requiredUserActions: [],
    executesProjectCode: false,
  },
  {
    id: "trivy",
    displayName: "Trivy",
    homepage: "https://trivy.dev/",
    ...engineBase("trivy", "trivy"),
    vendor: "Aqua Security",
    categories: ["SCA", "secrets", "IaC misconfiguration", "container config"],
    languages: ["any"],
    frameworks: ["terraform", "kubernetes", "docker", "npm", "pypi", "maven", "go-modules"],
    projectTypes: ["sca", "iac", "container"],
    requiredExecutable: "trivy",
    versionArgs: ["--version"],
    minVersion: "0.50.0",
    pinnedVersion: "0.77.0",
    installSource: "https://github.com/aquasecurity/trivy/releases (official GitHub release)",
    installInstructions: "Install the pinned official Trivy release into the Codrevia tool directory and warm its local DB explicitly with tools update-db.",
    osCompatibility: ["darwin", "linux", "windows"],
    cpuExpectation: "medium",
    memoryExpectation: "high",
    defaultTimeoutMs: 900_000,
    networkRequirement: "database-update",
    offlineCapable: true,
    requiresDatabase: true,
    telemetry: "none",
    outputFormat: "json",
    normalizationAdapter: "adapters/trivy.ts",
    engineConfig: { scanners: "vuln,secret,misconfig", skipCheckUpdate: true, skipDbUpdateInOffline: true },
    profiles: ["standard", "deep", "hybrid", "deep-hybrid"],
    defaultEnablement: "profile",
    failureBehavior: "partial-result",
    skipBehavior: "report unavailable/skipped; missing database is explicitly reported as incomplete coverage",
    commercialEligibility: "eligible",
    requiredUserActions: [],
    executesProjectCode: false,
  },
  {
    id: "gitleaks",
    displayName: "Gitleaks",
    homepage: "https://github.com/gitleaks/gitleaks",
    ...engineBase("gitleaks", "gitleaks"),
    vendor: "Gitleaks",
    categories: ["secrets", "git history"],
    languages: ["any"],
    frameworks: ["git"],
    projectTypes: ["secrets", "git"],
    requiredExecutable: "gitleaks",
    versionArgs: ["version"],
    minVersion: "8.18.0",
    pinnedVersion: "8.30.1",
    installSource: "https://github.com/gitleaks/gitleaks/releases (official GitHub release)",
    installInstructions: "Install the pinned official Gitleaks release; it runs with --redact so secret values are never stored.",
    osCompatibility: ["darwin", "linux", "windows"],
    cpuExpectation: "medium",
    memoryExpectation: "medium",
    defaultTimeoutMs: 600_000,
    networkRequirement: "none",
    offlineCapable: true,
    requiresDatabase: false,
    telemetry: "none",
    outputFormat: "json",
    normalizationAdapter: "adapters/gitleaks.ts",
    engineConfig: { redact: true, reportFormat: "json", exitCode: 0, noGitUnlessHistory: true },
    profiles: ["standard", "deep", "hybrid", "deep-hybrid"],
    defaultEnablement: "profile",
    failureBehavior: "partial-result",
    skipBehavior: "report unavailable/skipped; secret coverage is incomplete",
    commercialEligibility: "eligible",
    requiredUserActions: [],
    executesProjectCode: false,
  },
  {
    id: "osv-scanner",
    displayName: "OSV-Scanner",
    homepage: "https://google.github.io/osv-scanner/",
    ...engineBase("osv-scanner", "osv-scanner"),
    vendor: "Google / OpenSSF",
    categories: ["SCA", "CVE advisory matching", "SBOM"],
    languages: ["any"],
    frameworks: ["lockfiles", "npm", "pypi", "go-modules", "maven", "nuget", "cargo", "rubygems"],
    projectTypes: ["sca"],
    requiredExecutable: "osv-scanner",
    versionArgs: ["--version"],
    minVersion: "2.0.0",
    pinnedVersion: "2.8.0",
    installSource: "https://github.com/google/osv-scanner/releases (official GitHub release)",
    installInstructions: "Install the pinned official OSV-Scanner release; offline runs need an existing local OSV database cache.",
    osCompatibility: ["darwin", "linux", "windows"],
    cpuExpectation: "medium",
    memoryExpectation: "high",
    defaultTimeoutMs: 600_000,
    networkRequirement: "database-update",
    offlineCapable: true,
    requiresDatabase: true,
    telemetry: "none",
    outputFormat: "json",
    normalizationAdapter: "adapters/osv-scanner.ts",
    engineConfig: { sourceScan: true, recursive: true, offlineVulnerabilitiesInOfflineMode: true },
    profiles: ["standard", "deep", "hybrid", "deep-hybrid"],
    defaultEnablement: "profile",
    failureBehavior: "partial-result",
    skipBehavior: "report unavailable/skipped and missing offline database as incomplete SCA coverage",
    commercialEligibility: "eligible",
    requiredUserActions: [],
    executesProjectCode: false,
  },
  // ── Phase 3 first-wave engines: explicit opt-in only ─────────────────────
  {
    id: "bandit",
    displayName: "Bandit",
    homepage: "https://bandit.readthedocs.io/",
    ...engineBase("bandit", "bandit-rules"),
    vendor: "PyCQA",
    categories: ["SAST", "Python security"],
    languages: ["python"],
    frameworks: ["django", "flask", "fastapi", "generic-python"],
    projectTypes: ["python"],
    requiredExecutable: "bandit",
    versionArgs: ["--version"],
    minVersion: "1.7.5",
    pinnedVersion: "1.9.4",
    installSource: "https://pypi.org/project/bandit/ / https://github.com/PyCQA/bandit/releases (official source)",
    installInstructions: "Install the pinned official Bandit release into an isolated Python environment exposed as `<toolDir>/bin/bandit`; never bundle the package.",
    osCompatibility: ["darwin", "linux", "windows"],
    cpuExpectation: "low",
    memoryExpectation: "low",
    defaultTimeoutMs: 300_000,
    networkRequirement: "none",
    offlineCapable: true,
    requiresDatabase: false,
    telemetry: "none",
    outputFormat: "json",
    normalizationAdapter: "adapters/bandit.ts",
    engineConfig: { format: "json", recursive: true, excludeDirs: [".git", "node_modules", ".venv", "venv", "dist", "build"] },
    profiles: [],
    defaultEnablement: "opt-in",
    failureBehavior: "partial-result",
    skipBehavior: "report not installed/skipped with a limitation; never treat silence as clean",
    commercialEligibility: "eligible",
    requiredUserActions: [],
    executesProjectCode: false,
  },
  {
    id: "gosec",
    displayName: "gosec (Go Security Checker)",
    homepage: "https://securego.io/",
    ...engineBase("gosec", "gosec-rules"),
    vendor: "securego",
    categories: ["SAST", "Go security"],
    languages: ["go"],
    frameworks: ["net/http", "database/sql", "generic-go"],
    projectTypes: ["go"],
    requiredExecutable: "gosec",
    versionArgs: ["-version"],
    minVersion: "2.18.0",
    pinnedVersion: "2.30.0",
    installSource: "https://github.com/securego/gosec/releases (official GitHub release with checksums)",
    installInstructions: "Install the pinned official gosec release into the Codrevia tool directory; verify the published checksum before enabling.",
    osCompatibility: ["darwin", "linux"],
    cpuExpectation: "medium",
    memoryExpectation: "medium",
    defaultTimeoutMs: 300_000,
    networkRequirement: "none",
    offlineCapable: true,
    requiresDatabase: false,
    telemetry: "none",
    outputFormat: "json",
    normalizationAdapter: "adapters/gosec.ts",
    engineConfig: { format: "json", quiet: false, target: "./..." },
    profiles: [],
    defaultEnablement: "opt-in",
    failureBehavior: "partial-result",
    skipBehavior: "report not installed/skipped with a limitation; never treat silence as clean",
    commercialEligibility: "eligible",
    requiredUserActions: [],
    executesProjectCode: false,
  },
  {
    id: "eslint-plugin-security",
    displayName: "ESLint Security Plugin runner",
    homepage: "https://github.com/eslint-community/eslint-plugin-security",
    ...engineBase("eslint-plugin-security", "eslint-plugin-security-rules"),
    vendor: "ESLint Community",
    categories: ["SAST-lint", "JavaScript/TypeScript security heuristics"],
    languages: ["javascript", "typescript"],
    frameworks: ["nodejs", "express", "react", "generic-js"],
    projectTypes: ["javascript-typescript"],
    requiredExecutable: "eslint-plugin-security",
    versionArgs: ["--version"],
    minVersion: "3.0.0",
    pinnedVersion: "4.2.1",
    installSource: "https://www.npmjs.com/package/eslint-plugin-security (pinned npm release; managed runner wrapper)",
    installInstructions:
      "Install the pinned eslint-plugin-security package and ESLint inside the isolated Codrevia tool directory with a Codrevia-managed runner exposed as bin/eslint-plugin-security; no binary is bundled in the CLI package.",
    osCompatibility: ["darwin", "linux", "windows"],
    cpuExpectation: "medium",
    memoryExpectation: "medium",
    defaultTimeoutMs: 300_000,
    networkRequirement: "none",
    offlineCapable: true,
    requiresDatabase: false,
    telemetry: "none",
    outputFormat: "eslint-json",
    normalizationAdapter: "adapters/eslint-plugin-security.ts",
    engineConfig: { rules: "plugin:security/recommended", flatConfigOnly: true, parser: "@typescript-eslint/parser", lintWarningsAreNotConfirmedVulnerabilities: true, managedWrapper: "wrappers/eslint-plugin-security-runner.mjs" },
    profiles: [],
    defaultEnablement: "opt-in",
    failureBehavior: "partial-result",
    skipBehavior: "report not installed/skipped with a limitation; lint findings are heuristics, never confirmed vulnerabilities",
    commercialEligibility: "eligible",
    requiredUserActions: [],
    executesProjectCode: false,
  },
  {
    id: "checkov",
    displayName: "Checkov (Open Source IaC scanner)",
    homepage: "https://www.checkov.io/",
    ...engineBase("checkov", "checkov-policies"),
    vendor: "Prisma Cloud by Palo Alto Networks (Bridgecrew)",
    categories: ["IaC misconfiguration", "Terraform", "Kubernetes", "Dockerfile"],
    languages: ["hcl", "yaml", "json", "dockerfile"],
    frameworks: ["terraform", "kubernetes", "dockerfile", "helm", "cloudformation"],
    projectTypes: ["iac", "terraform", "kubernetes", "docker"],
    requiredExecutable: "checkov",
    versionArgs: ["--version"],
    minVersion: "3.0.0",
    pinnedVersion: "3.4.15",
    installSource: "https://pypi.org/project/checkov/3.4.15/ (official PyPI release; Apache-2.0)",
    installInstructions: "Install pinned checkov 3.4.15 into an isolated Python environment exposed as `<toolDir>/bin/checkov`; verify the pinned distribution SHA-256 from PyPI before enabling. No package or policy pack is bundled.",
    osCompatibility: ["darwin", "linux", "windows"],
    cpuExpectation: "medium",
    memoryExpectation: "medium",
    defaultTimeoutMs: 600_000,
    networkRequirement: "none",
    offlineCapable: true,
    requiresDatabase: false,
    telemetry: "none",
    outputFormat: "json",
    normalizationAdapter: "adapters/checkov.ts",
    engineConfig: { framework: "terraform,kubernetes,dockerfile", output: "json", quiet: true, skipDownload: true },
    profiles: [],
    defaultEnablement: "opt-in",
    failureBehavior: "partial-result",
    skipBehavior: "report not installed/skipped with a limitation; IaC coverage is incomplete",
    commercialEligibility: "eligible",
    requiredUserActions: [],
    executesProjectCode: false,
  },
];

export const TOOL_IDS: ToolId[] = TOOL_DESCRIPTORS.map((descriptor) => descriptor.id);

/** Version probe arguments per tool, shared by `tools list` and the scan planner. */
export const TOOL_VERSION_PROBES: Record<ToolId, string[]> = Object.fromEntries(
  TOOL_DESCRIPTORS.map((descriptor) => [descriptor.id, descriptor.versionArgs]),
) as Record<ToolId, string[]>;

export function descriptorFor(id: ToolId): ToolDescriptor {
  const found = TOOL_DESCRIPTORS.find((descriptor) => descriptor.id === id);
  if (!found) throw new Error(`unknown tool: ${id}`);
  return found;
}

/** Profile-default external tools. `light` stays native-only. */
export function toolsForProfile(profile: ScanProfile): ToolId[] {
  if (profile === "light") return [];
  return ["semgrep", "trivy", "gitleaks", "osv-scanner"];
}

/** Engines that are only enabled by explicit selection or `--engines auto`. */
export function optInToolIds(): ToolId[] {
  return TOOL_DESCRIPTORS.filter((descriptor) => descriptor.defaultEnablement === "opt-in").map((descriptor) => descriptor.id);
}

/** True when an id is one of the original profile engines. */
export function isProfileEngine(id: ToolId): boolean {
  return toolsForProfile("standard").includes(id);
}

/** `deep*` profiles additionally scan git history for leaked credentials. */
export function runsHistoryScan(profile: ScanProfile): boolean {
  return profile === "deep" || profile === "deep-hybrid";
}

export function profileRequestsAi(profile: ScanProfile): boolean {
  return profile.startsWith("hybrid");
}

/** Validate a list of requested engine ids, returning an actionable error. */
export function parseEngineList(value: string | string[] | null | undefined): ToolId[] | "auto" | "none" | null {
  if (value === null || value === undefined) return null;
  if (Array.isArray(value)) {
    const ids = value.flatMap((entry) => String(entry).split(",")).map((entry) => entry.trim()).filter(Boolean);
    if (ids.length === 0) return null;
    if (ids.length === 1 && ids[0] === "auto") return "auto";
    if (ids.length === 1 && ids[0] === "none") return "none";
    return validateEngineIds(ids);
  }
  const parts = String(value).split(",").map((entry) => entry.trim()).filter(Boolean);
  if (parts.length === 0) return null;
  if (parts.length === 1 && parts[0] === "auto") return "auto";
  if (parts.length === 1 && parts[0] === "none") return "none";
  return validateEngineIds(parts);
}

export function validateEngineIds(ids: string[]): ToolId[] {
  const known = new Set<string>(TOOL_IDS);
  const unknown = ids.filter((id) => !known.has(id));
  if (unknown.length > 0) {
    throw new Error(`unknown engine(s): ${unknown.join(", ")}; known engines: ${TOOL_IDS.join(", ")}`);
  }
  return [...new Set(ids)] as ToolId[];
}
