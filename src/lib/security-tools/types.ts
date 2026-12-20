// src/lib/security-tools/types.ts
/**
 * Shared contract for the local CLI security orchestration layer.
 *
 * One normalized finding shape is used by every engine (native rules, external
 * scanner adapters, and later AI findings) so PR review, full-repository
 * assessment and CLI runs all speak the same language.
 */

import type { LicenseClassification } from "./license-policy.ts";

export type ScanProfile = "light" | "standard" | "deep" | "hybrid" | "deep-hybrid";

export type EngineId =
  | "semgrep"
  | "trivy"
  | "gitleaks"
  | "osv-scanner"
  | "bandit"
  | "gosec"
  | "eslint-plugin-security"
  | "checkov";

/** Back-compatible alias used by the existing four-tool pipeline. */
export type ToolId = EngineId;

export type ScannerRunStatus =
  | "ok"
  | "no-findings"
  | "failed"
  | "timeout"
  | "unavailable"
  | "skipped";

export type EvidenceConfidence = "confirmed" | "high-confidence" | "potential" | "informational";

export type FindingSource = "native" | "external-scanner" | "ai";

export interface ToolProvenance {
  tool: string;
  toolVersion: string | null;
  toolRuleId: string | null;
  /** Raw scanner payload for one finding (never contains secret values). */
  raw?: Record<string, unknown> | null;
}

export interface FindingPackage {
  name: string;
  version: string | null;
  fixedVersion: string | null;
  ecosystem?: string | null;
  purl?: string | null;
}

export interface FindingPackageIdentity {
  ecosystem: string | null;
  name: string;
  version: string | null;
  purl?: string | null;
}

export interface FindingSourceProvenance {
  contentId: string;
  license: string;
  classification: LicenseClassification;
  sourceUrl: string | null;
}

export interface FindingKevStatus {
  listed: boolean;
  source: string;
  catalogVersion: string;
  dateAdded?: string | null;
  vendorProject?: string | null;
  product?: string | null;
  knownRansomwareCampaignUse?: string | null;
}

export interface NormalizedFinding {
  /** Stable id derived from the finding fingerprint. */
  id: string;
  fingerprint: string;
  source: FindingSource;
  /** Native Codrevia rule id, when the finding came from the deterministic catalog. */
  nativeRuleId: string | null;
  provenance: ToolProvenance[];
  file: string;
  line: number;
  endLine?: number;
  severity: "critical" | "high" | "medium" | "low" | "info";
  confidence: "high" | "medium" | "low";
  cwe: string[];
  cve: string[];
  cvss?: number | null;
  title: string;
  description: string;
  evidence: string | null;
  remediation: string | null;
  references: string[];
  validation: EvidenceConfidence;
  // ── Schema v2 additive fields (all optional; existing v1 fields unchanged) ──
  schemaVersion?: 1 | 2;
  /** Engine identity/version (also present in provenance). */
  engineId?: EngineId | string | null;
  engineVersion?: string | null;
  /** Scanner's original rule id/severity/confidence before normalization. */
  originalRuleId?: string | null;
  originalSeverity?: string | null;
  originalConfidence?: string | null;
  /** Taxonomy mappings (only populated from reliable metadata). */
  owasp?: string[];
  capec?: string[];
  attack?: string[];
  /** Advisory aliases. */
  ghsa?: string[];
  /** Affected version ranges as reported by the scanner. */
  affectedRanges?: string[];
  detectionMethod?: string | null;
  /** Licence/source provenance for the engine or rule that produced this finding. */
  sourceProvenance?: FindingSourceProvenance | null;
  /** Dependency findings only. */
  package?: FindingPackage | null;
  packageIdentity?: FindingPackageIdentity | null;
  /** Stable key used by cross-tool correlation for this weakness. */
  correlationKey?: string | null;
  /** Safe reference to the evidence location instead of copied source. */
  evidenceRef?: { file: string; line: number; endLine?: number } | null;
  /** CISA KEV enrichment: membership only, never proof of exploitability. */
  kev?: FindingKevStatus | null;
  // ── Deep security analysis additive fields ──
  /** Deterministic dataflow or AI-proposed source-to-sink analysis metadata. */
  analysis?: FindingAnalysis;
  /** Distinct origin locations retained when multiple findings correlate. */
  relatedLocations?: FindingRelatedLocation[];
  /** AI investigation assessment metadata (never erases local findings). */
  aiAssessment?: FindingAiAssessment | null;
  /** NuGet dependency reachability metadata (lexical source-reference only). */
  dependencyContext?: FindingDependencyContext | null;
}

export interface FindingAnalysisStep {
  kind: string;
  file: string;
  line: number;
  method: string;
  evidence: string;
}

export interface FindingAnalysis {
  engine: string;
  status: string;
  endpoint: string | null;
  endpoints?: string[];
  path: FindingAnalysisStep[];
  paths?: FindingAnalysisStep[][];
  guards: FindingAnalysisStep[];
  sanitizers: FindingAnalysisStep[];
  limitations: string[];
  partial?: boolean;
  /** Distinguishes validated evidence from AI inference or unverified hypotheses. */
  evidenceStatus?: "confirmed" | "ai-inference" | "unverified-hypothesis";
  /** Context the investigator explicitly reported as missing or unverified. */
  missingContext?: string[];
  confirmedTraceSteps?: number;
  totalTraceSteps?: number;
}

export interface FindingRelatedLocation {
  file: string;
  line: number;
  endLine?: number;
  source?: string;
  toolRuleId?: string | null;
  role?: "dataflow" | "scanner" | string;
}

export interface FindingAiAssessment {
  status: string;
  reason: string;
  supportingEvidence: string[];
  contradictingEvidence: string[];
  /** True when AI disagrees with strong deterministic evidence; deterministic result is preserved. */
  conflict?: boolean;
  deterministicStatus?: string | null;
}

export interface FindingDependencyContext {
  declared: boolean;
  packageName: string;
  installedVersion: string | null;
  relationship: string;
  sourceReferenceFound: boolean;
  reachability: "source-reference-found" | "declared-only" | "unknown";
  exploitability: "not-demonstrated";
  evidence: unknown[];
  unresolvedReason: string | null;
}

export interface ScannerResult {
  tool: ToolId;
  status: ScannerRunStatus;
  version: string | null;
  exitCode: number | null;
  durationMs: number;
  invocation: string;
  findings: NormalizedFinding[];
  error: string | null;
  /** Non-fatal notes, e.g. "database missing, results incomplete". */
  warnings: string[];
}

export type EngineNetworkRequirement = "none" | "database-update" | "rules-download";
export type EngineTelemetry = "none" | "opt-in" | "unknown";
export type EngineOutputFormat = "json" | "eslint-json" | "sarif";
export type EngineFailureBehavior = "partial-result" | "skip" | "fail-run";
export type EngineDefaultEnablement = "profile" | "opt-in" | "disabled";
export type EngineResourceExpectation = "low" | "medium" | "high";

export interface ToolDescriptor {
  id: ToolId;
  displayName: string;
  /** Engine code licence expression (spdx or upstream description). */
  license: string;
  homepage: string;
  /** Licence classification of the engine code itself. */
  licenseClassification: LicenseClassification;
  /** Licence classification of the executable rules shipped inside the engine. */
  rulesLicenseClassification: LicenseClassification;
  licenseObligations: string[];
  vendor: string;
  /** Vulnerability classes the tool covers. */
  categories: string[];
  /** Languages the tool can analyse (empty = project-wide / language-agnostic). */
  languages: string[];
  frameworks: string[];
  /** Project types the engine is relevant to (e.g. python, go, javascript-typescript, iac). */
  projectTypes: string[];
  /** Binary/executable name expected in the Codrevia tool cache or PATH. */
  requiredExecutable: string;
  /** Version probe arguments shared by `tools list`, `doctor` and scans. */
  versionArgs: string[];
  minVersion: string | null;
  pinnedVersion: string | null;
  installSource: string;
  installInstructions: string;
  osCompatibility: string[];
  cpuExpectation: EngineResourceExpectation;
  memoryExpectation: EngineResourceExpectation;
  defaultTimeoutMs: number;
  networkRequirement: EngineNetworkRequirement;
  /** True when the tool can run with no network access. */
  offlineCapable: boolean;
  /** True when the tool needs a local vulnerability database. */
  requiresDatabase: boolean;
  telemetry: EngineTelemetry;
  outputFormat: EngineOutputFormat;
  normalizationAdapter: string;
  engineConfig: Record<string, unknown>;
  /** Profiles that include this tool by default (existing profile semantics). */
  profiles: ScanProfile[];
  defaultEnablement: EngineDefaultEnablement;
  failureBehavior: EngineFailureBehavior;
  skipBehavior: string;
  commercialEligibility: "eligible" | "requires-review" | "not-eligible";
  /** Actions a user must take before this engine may run (e.g. licence acceptance). */
  requiredUserActions: string[];
  /** Permission check before running: the scanner must never execute project code. */
  executesProjectCode: boolean;
}

export interface ToolAvailability {
  descriptor: ToolDescriptor;
  path: string | null;
  source: "cache" | "path" | "env" | "none";
  version: string | null;
  available: boolean;
  databaseStatus: "not-required" | "present" | "missing" | "unknown";
  detail: string | null;
}

export interface BatchRecord {
  id: string;
  kind: "native" | "external" | "ai" | "correlation";
  tool: ToolId | null;
  status: "pending" | "running" | "completed" | "failed" | "skipped";
  startedAt: string | null;
  completedAt: string | null;
  durationMs: number | null;
  findings: number;
  error: string | null;
  warnings: string[];
}

export type RunStatus =
  | "completed"
  | "completed_with_warnings"
  | "partially_completed"
  | "failed"
  | "cancelled";

export interface ScanFingerprint {
  commitSha: string | null;
  profile: ScanProfile;
  ruleCatalog: string;
  toolVersions: Record<string, string | null>;
  configHash: string;
  /** Content-addressed working-tree snapshot (includes modified/untracked/deleted state). */
  snapshotId?: string | null;
  /** Metadata revisions of local vulnerability databases, when present. */
  databaseRevisions?: Record<string, string | null>;
  /** AI prompt/context methodology version recorded for cache compatibility. */
  aiPromptVersion?: string | null;
  /** Fingerprint of the source-derived semantic project graph. */
  semanticGraphFingerprint?: string | null;
  /** Fingerprint of the parsed NuGet dependency graph. */
  dependencyGraphFingerprint?: string | null;
}

export type CoverageStatus =
  | "discovered"
  | "indexed"
  | "selected"
  | "analyzed"
  | "excluded"
  | "unsupported"
  | "deferred"
  | "failed"
  | "not-applicable";

export type CoverageReasonCode = string;

export interface CoverageStatusRecord {
  status: CoverageStatus;
  reason: CoverageReasonCode;
}

export interface CoverageFileEligibility {
  native: boolean;
  ai: boolean;
  engineIds: Record<string, boolean>;
}

export interface CoverageFileRecord {
  /** Relative path inside the scan target; directories end with "/". */
  path: string;
  kind: "file" | "directory";
  sha256: string | null;
  bytes: number;
  language: string;
  ecosystem: string | null;
  category: string;
  eligible: CoverageFileEligibility;
  status: {
    native: CoverageStatusRecord;
    ai: CoverageStatusRecord;
    engines: Record<string, CoverageStatusRecord>;
  };
  statusReason?: string;
  /** When statusReason is excluded-dir, the directory record that excludes this file. */
  excludedDirectory?: string;
}

export interface CoverageLayerSummary {
  layer: string;
  eligible: number;
  analyzed: number;
  selected: number;
  deferred: number;
  failed: number;
  excluded: number;
  unsupported: number;
  notApplicable: number;
  discovered: number;
  coveragePercent: number;
}

export interface ScanCoverageManifest {
  schema: "codrevia.scan-coverage.v1";
  targetDir: string;
  generatedAt: string;
  snapshotId: string | null;
  files: CoverageFileRecord[];
  totals: {
    discovered: number;
    files: number;
    directories: number;
    excluded: number;
    truncated: boolean;
  };
  layers: {
    native: CoverageLayerSummary;
    ai: CoverageLayerSummary;
    engines: Record<string, CoverageLayerSummary>;
  };
  /** Eligible AI files not yet processed because a continuation budget stopped the run. */
  pendingFiles?: Array<{ file: string; reason: string }>;
  limitations: string[];
}

export interface ScanRunSummary {
  runId: string;
  targetDir: string;
  startedAt: string;
  completedAt: string | null;
  status: RunStatus;
  profile: ScanProfile;
  offline: boolean;
  aiEnabled: boolean;
  fingerprint: ScanFingerprint;
  batches: BatchRecord[];
  scanners: ScannerResult[];
  /** Real inventory values from the native engine (0 when it was skipped). */
  filesScanned: number;
  nativeChecks: number;
  findings: NormalizedFinding[];
  limitations: string[];
  /** Where the durable local journal lives (null when disabled). */
  journalPath: string | null;
  /** Unified per-layer file coverage manifest (metadata only; no source code). */
  coverage?: ScanCoverageManifest;
  /** Additive intelligence enrichment metadata (e.g. CISA KEV cache state). */
  intelligence?: {
    kev?: {
      status: "not-loaded" | "loaded" | "discovered" | "error";
      source: string;
      catalogVersion: string | null;
      releasedAt: string | null;
      matchedFindings: number;
      cachePath: string | null;
      error: string | null;
    };
  };
  /** Source-derived semantic project graph (no Roslyn / .NET SDK required). */
  semanticGraph?: import("./semantic-graph.ts").SemanticGraph;
  /** Deterministic cross-file dataflow findings and guarded assessments. */
  dataflow?: import("./taint-analysis.ts").DataflowResult;
  /** Parsed NuGet dependency graph and lexical source-reference reachability. */
  dependencyGraph?: import("./nuget.ts").NuGetDependencyGraph;
  /** Bounded multi-stage AI investigator artifacts (when AI ran). */
  investigator?: {
    hypotheses: Array<Record<string, unknown>>;
    contextRetrievals: Array<Record<string, unknown>>;
    investigations: Array<Record<string, unknown>>;
    assessments?: Array<Record<string, unknown>>;
    coverage?: Record<string, unknown>;
    contextBatches?: Array<Record<string, unknown>>;
  };
  /** Transparent AI/deterministic reconciliation outcome (additive; deterministic findings preserved). */
  aiReconciliation?: import("./ai-reconciliation.ts").AiReconciliationResult;
}
