// src/lib/security-tools/types.ts
/**
 * Shared contract for the local CLI security orchestration layer.
 *
 * One normalized finding shape is used by every engine (native rules, external
 * scanner adapters, and later AI findings) so PR review, full-repository
 * assessment and CLI runs all speak the same language.
 */

export type ScanProfile = "light" | "standard" | "deep" | "hybrid" | "deep-hybrid";

export type ToolId = "semgrep" | "trivy" | "gitleaks" | "osv-scanner";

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
  /** Dependency findings only. */
  package?: { name: string; version: string | null; fixedVersion: string | null } | null;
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

export interface ToolDescriptor {
  id: ToolId;
  displayName: string;
  license: string;
  homepage: string;
  /** Vulnerability classes the tool covers. */
  categories: string[];
  /** Languages the tool can analyse (empty = project-wide). */
  languages: string[];
  /** True when the tool can run with no network access. */
  offlineCapable: boolean;
  /** True when the tool needs a local vulnerability database. */
  requiresDatabase: boolean;
  /** Profiles that include this tool. */
  profiles: ScanProfile[];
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
}
