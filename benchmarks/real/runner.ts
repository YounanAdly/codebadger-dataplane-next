// benchmarks/real/runner.ts
/**
 * Phase 3.1 real-engine benchmark runner.
 *
 * Runs the Codrevia native rules and the four pinned real engines against the
 * synthetic vulnerable/secure fixtures, compares normalized findings to the
 * explicit expectations in `expectations.ts`, and records execution and
 * performance metrics. No installs, no network and no customer source are used.
 */

import { createHash } from "node:crypto";
import { execFileSync } from "node:child_process";
import { copyFileSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync } from "node:fs";
import { cpus, homedir, platform, release, tmpdir, totalmem } from "node:os";
import { join, resolve } from "node:path";
import { performance } from "node:perf_hooks";
import { runLocalScan } from "../../src/lib/security-tools/orchestrator.ts";
import { correlateFindings } from "../../src/lib/security-tools/finding-correlator.ts";
import type { NormalizedFinding } from "../../src/lib/security-tools/types.ts";
import {
  REAL_ENGINE_BENCHMARK_CASES,
  benchmarkCaseFor,
  type ExpectedFinding,
  type RealEngineBenchmarkCase,
} from "./expectations.ts";
import { runFailureMatrix, type FailureMatrixRow } from "./failure-matrix.ts";

const REPO_ROOT = resolve(import.meta.dirname, "..", "..");

export interface RealBenchmarkOptions {
  /** Codrevia tool root. Defaults to CODREVIA_TOOL_ROOT or ~/.codrevia/tools-phase31. */
  toolRoot?: string;
  includeFailureMatrix?: boolean;
  /** Optional subset of case ids. */
  cases?: string[];
}

export interface FindingSummary extends ExpectedFinding {
  /** All rule ids represented by this (possibly correlated) finding. */
  ruleIds: string[];
  engineId: string | null;
  confidence: string | null;
  validation: string | null;
  secure: boolean;
}

export interface SubfixtureResult {
  id: string;
  target: string;
  fixtureFiles: number;
  fixtureHash: string;
  /** Raw normalized findings before correlation. */
  findings: number;
  /** Correlated findings returned in the scan summary. */
  correlatedFindings: number;
  expected: number;
  tp: number;
  fp: number;
  fn: number;
  advisory: number;
  missingAdvisories: number;
  secureFixtureFindings: number;
  secureUnexpectedFindings: number;
  flaggedSecureFiles: number;
  secureFiles: number;
  precision: number;
  recall: number;
  falsePositiveRate: number;
  coverage: number;
  ruleCoverage: number;
  unmatchedFindings: FindingSummary[];
  missingExpectations: ExpectedFinding[];
  missingAdvisoryExpectations: Array<ExpectedFinding & { reason: string }>;
  nearMisses: Array<{ expected: ExpectedFinding; actual: FindingSummary; kind: "severity" | "line" }>;
}

export interface RealEngineCaseResult {
  id: string;
  label: string;
  engine: string;
  kind: "native" | "real-engine";
  expectedVersion: string | null;
  actualVersion: string | null;
  versionMatches: boolean;
  fixtures: SubfixtureResult[];
  status: string;
  summaryStatus: string;
  scannerStatus: string | null;
  scannerExitCode: number | null;
  scannerDurationMs: number | null;
  scannerError: string | null;
  invocation: string | null;
  /** Raw normalized findings before correlation. */
  findings: number;
  /** Correlated findings returned in the scan summaries. */
  correlatedFindings: number;
  expected: number;
  tp: number;
  fp: number;
  fn: number;
  advisory: number;
  missingAdvisories: number;
  secureFixtureFindings: number;
  secureUnexpectedFindings: number;
  precision: number;
  recall: number;
  falsePositiveRate: number;
  coverage: number;
  ruleCoverage: number;
  normalizationOk: boolean;
  correlationOk: boolean;
  correlationBefore: number;
  correlationAfter: number;
  executionOk: boolean;
  passed: boolean;
  strictPassed: boolean;
  limitations: string[];
  performance: {
    wallMs: number;
    cpuUserMs: number;
    cpuSystemMs: number;
    rssBeforeBytes: number;
    rssAfterBytes: number;
    rssDeltaBytes: number;
    heapBeforeBytes: number;
    heapAfterBytes: number;
    heapDeltaBytes: number;
    maxRssBytes: number;
    scannerReportedDurationMs: number | null;
  };
}

export interface RealBenchmarkResult {
  schema: "codrevia.real-engine-benchmark.v1";
  generatedAt: string;
  environment: {
    platform: string;
    release: string;
    arch: string;
    node: string;
    cpuModel: string;
    cpuCount: number;
    totalMemoryBytes: number;
    toolRoot: string;
    repoRoot: string;
    dataplaneCommit: string | null;
    dataplaneDirty: boolean | null;
  };
  cases: RealEngineCaseResult[];
  failureMatrix: FailureMatrixRow[] | null;
  totals: {
    cases: number;
    executedCases: number;
    passedCases: number;
    strictPassedCases: number;
    findings: number;
    correlatedFindings: number;
    expected: number;
    tp: number;
    fp: number;
    fn: number;
    advisory: number;
    secureFixtureFindings: number;
    precision: number;
    recall: number;
    falsePositiveRate: number;
    coverage: number;
    failureMatrixRows: number;
    failureMatrixPassed: number;
  };
}

function sha256(data: string | Buffer): string {
  return createHash("sha256").update(data).digest("hex");
}

function listFilesRecursive(dir: string): string[] {
  const out: string[] = [];
  for (const entry of readdirSync(dir, { withFileTypes: true })) {
    if (entry.name === ".git" || entry.name === "node_modules") continue;
    const full = join(dir, entry.name);
    if (entry.isDirectory()) out.push(...listFilesRecursive(full));
    else if (entry.isFile()) out.push(full);
  }
  return out.sort();
}

function hashDirectory(dir: string): { files: number; hash: string } {
  const files = listFilesRecursive(dir);
  const hash = createHash("sha256");
  for (const file of files) {
    const rel = file.slice(dir.length + 1).replace(/\\/g, "/");
    hash.update(rel);
    hash.update("\0");
    hash.update(readFileSync(file));
    hash.update("\0");
  }
  return { files: files.length, hash: hash.digest("hex") };
}

function isNormalizedFinding(finding: NormalizedFinding): boolean {
  return (
    finding.schemaVersion === 2 &&
    typeof finding.engineId === "string" &&
    typeof finding.file === "string" &&
    !finding.file.startsWith("/") &&
    !finding.file.includes("..") &&
    typeof finding.line === "number" &&
    finding.evidenceRef?.file === finding.file &&
    finding.evidenceRef?.line === finding.line &&
    !!finding.sourceProvenance?.contentId &&
    !!finding.sourceProvenance?.classification &&
    !!finding.validation
  );
}

function summarizeFinding(finding: NormalizedFinding, secureFiles: string[]): FindingSummary {
  const primary = finding.originalRuleId ?? finding.nativeRuleId ?? "";
  const provenanceRules = Array.isArray(finding.provenance)
    ? finding.provenance.map((entry) => entry?.toolRuleId).filter((id): id is string => typeof id === "string" && id.length > 0)
    : [];
  const ruleIds = [...new Set([primary, ...provenanceRules].filter(Boolean))];
  return {
    ruleId: primary || ruleIds[0] || "",
    ruleIds,
    file: finding.file,
    line: finding.line,
    severity: finding.severity,
    engineId: finding.engineId ?? null,
    confidence: finding.confidence ?? null,
    validation: finding.validation ?? null,
    secure: secureFiles.includes(finding.file),
  };
}

function matches(expected: ExpectedFinding, actual: FindingSummary): boolean {
  return (
    actual.ruleIds.includes(expected.ruleId) &&
    expected.file === actual.file &&
    expected.line === actual.line &&
    expected.severity === actual.severity
  );
}

export function compareSubfixture(
  sub: RealEngineBenchmarkCase["subfixtures"][number],
  targetDir: string,
  findings: NormalizedFinding[],
  correlatedFindingsCount: number = findings.length,
): { result: SubfixtureResult; normalizedOk: boolean } {
  const expectedPool = sub.expected.map((entry) => ({ ...entry, matched: false }));
  const advisoryPool = (sub.advisories ?? []).map((entry) => ({ ...entry, matched: false }));
  const unmatched: FindingSummary[] = [];
  let tp = 0;
  let fp = 0;
  let advisory = 0;
  let secureFixtureFindings = 0;
  let secureUnexpectedFindings = 0;
  let normalizationOk = true;

  for (const finding of findings) {
    if (!isNormalizedFinding(finding)) normalizationOk = false;
    const actual = summarizeFinding(finding, sub.secureFiles);
    if (actual.secure) secureFixtureFindings += 1;
    // A correlated finding may carry provenance for more than one rule (for
    // example two Semgrep rules merged on the same file/line with shared CWE).
    // Every rule id represented by that finding may satisfy its expectation.
    const matchedExpected = expectedPool.filter((entry) => !entry.matched && matches(entry, actual));
    if (matchedExpected.length > 0) {
      for (const entry of matchedExpected) entry.matched = true;
      tp += matchedExpected.length;
      continue;
    }
    const matchedAdvisory = advisoryPool.filter((entry) => !entry.matched && matches(entry, actual));
    if (matchedAdvisory.length > 0) {
      for (const entry of matchedAdvisory) entry.matched = true;
      advisory += matchedAdvisory.length;
      continue;
    }
    unmatched.push(actual);
    fp += 1;
    if (actual.secure) secureUnexpectedFindings += 1;
  }

  const missingExpectations = expectedPool.filter((entry) => !entry.matched).map(({ matched: _matched, ...entry }) => entry);
  const missingAdvisoryExpectations = advisoryPool
    .filter((entry) => !entry.matched)
    .map(({ matched: _matched, ...entry }) => entry);
  const fn = missingExpectations.length;

  // Near misses help diagnose line/severity drift without hiding the failure.
  const nearMisses: SubfixtureResult["nearMisses"] = [];
  for (const actual of unmatched) {
    const wrongSeverity = expectedPool.find(
      (entry) =>
        !entry.matched &&
        actual.ruleIds.includes(entry.ruleId) &&
        entry.file === actual.file &&
        entry.line === actual.line &&
        entry.severity !== actual.severity,
    );
    if (wrongSeverity) {
      nearMisses.push({
        expected: { ruleId: wrongSeverity.ruleId, file: wrongSeverity.file, line: wrongSeverity.line, severity: wrongSeverity.severity },
        actual,
        kind: "severity",
      });
      continue;
    }
    const wrongLine = expectedPool.find(
      (entry) =>
        !entry.matched &&
        actual.ruleIds.includes(entry.ruleId) &&
        entry.file === actual.file &&
        entry.line !== actual.line,
    );
    if (wrongLine) {
      nearMisses.push({
        expected: { ruleId: wrongLine.ruleId, file: wrongLine.file, line: wrongLine.line, severity: wrongLine.severity },
        actual,
        kind: "line",
      });
    }
  }

  const flaggedSecure = new Set(unmatched.filter((entry) => entry.secure).map((entry) => entry.file));
  const expectedFiles = new Set(sub.expected.map((entry) => entry.file));
  const matchedFiles = new Set(
    expectedPool.filter((entry) => entry.matched).map((entry) => entry.file),
  );
  const expectedRules = new Set(sub.expected.map((entry) => entry.ruleId));
  const matchedRules = new Set(
    expectedPool.filter((entry) => entry.matched).map((entry) => entry.ruleId),
  );
  const allFindings = summaryTargetFiles(targetDir);
  return {
    result: {
      id: sub.id,
      target: sub.target,
      fixtureFiles: allFindings,
      fixtureHash: hashDirectory(targetDir).hash,
      findings: findings.length,
      correlatedFindings: correlatedFindingsCount,
      expected: sub.expected.length,
      tp,
      fp,
      fn,
      advisory,
      missingAdvisories: missingAdvisoryExpectations.length,
      secureFixtureFindings,
      secureUnexpectedFindings,
      flaggedSecureFiles: flaggedSecure.size,
      secureFiles: sub.secureFiles.length,
      precision: tp + fp > 0 ? Number((tp / (tp + fp)).toFixed(6)) : 0,
      recall: tp + fn > 0 ? Number((tp / (tp + fn)).toFixed(6)) : 1,
      falsePositiveRate:
        sub.secureFiles.length > 0 ? Number((flaggedSecure.size / sub.secureFiles.length).toFixed(6)) : 0,
      coverage: expectedFiles.size > 0 ? Number((matchedFiles.size / expectedFiles.size).toFixed(6)) : 1,
      ruleCoverage: expectedRules.size > 0 ? Number((matchedRules.size / expectedRules.size).toFixed(6)) : 1,
      unmatchedFindings: unmatched,
      missingExpectations,
      missingAdvisoryExpectations,
      nearMisses,
    },
    normalizedOk: normalizationOk,
  };
}

function summaryTargetFiles(targetDir: string): number {
  try {
    return listFilesRecursive(targetDir).length;
  } catch {
    return 0;
  }
}

function stageSemgrepFixtures(sourceDir: string): string {
  const stage = mkdtempSync(join(tmpdir(), "codrevia-real-semgrep-"));
  for (const entry of readdirSync(sourceDir)) {
    const full = join(sourceDir, entry);
    if (statSync(full).isFile()) copyFileSync(full, join(stage, entry));
  }
  return stage;
}

function gitState(repoRoot: string): { commit: string | null; dirty: boolean | null } {
  try {
    const commit = execFileSync("git", ["rev-parse", "HEAD"], { cwd: repoRoot, encoding: "utf8" }).trim();
    const status = execFileSync("git", ["status", "--porcelain"], { cwd: repoRoot, encoding: "utf8" });
    return { commit, dirty: status.trim().length > 0 };
  } catch {
    return { commit: null, dirty: null };
  }
}

function resolveToolRoot(options: RealBenchmarkOptions): string {
  return resolve(options.toolRoot ?? process.env.CODREVIA_TOOL_ROOT ?? join(homedir(), ".codrevia", "tools-phase31"));
}

export async function runRealEngineCase(
  caseOrId: RealEngineBenchmarkCase | string,
  options: RealBenchmarkOptions = {},
): Promise<RealEngineCaseResult> {
  const benchmarkCase = typeof caseOrId === "string" ? benchmarkCaseFor(caseOrId) : caseOrId;
  const repoRoot = REPO_ROOT;
  const toolRoot = resolveToolRoot(options);

  const cpuBefore = process.cpuUsage();
  const memBefore = process.memoryUsage();
  const maxRssBefore = process.resourceUsage().maxRSS;
  const started = performance.now();

  const subResults: SubfixtureResult[] = [];
  const caseFindings: NormalizedFinding[] = [];
  let summaryStatus = "not-run";
  let scannerStatus: string | null = null;
  let scannerExitCode: number | null = null;
  let scannerDurationMs: number | null = null;
  let scannerError: string | null = null;
  let invocation: string | null = null;
  let actualVersion: string | null = null;
  let normalizationOk = true;
  let correlationOk = true;
  let correlationBefore = 0;
  let correlationAfter = 0;
  let limitations: string[] = [];

  for (const sub of benchmarkCase.subfixtures) {
    const sourceDir = resolve(repoRoot, sub.target);
    let targetDir = sourceDir;
    let staged: string | null = null;
    if (benchmarkCase.stageFixturesFrom) {
      targetDir = stageSemgrepFixtures(sourceDir);
      staged = targetDir;
    }
    const journalRoot = mkdtempSync(join(tmpdir(), `codrevia-real-journal-${benchmarkCase.id}-`));
    try {
      const summary = await runLocalScan({
        targetDir,
        profile: benchmarkCase.selection.profile,
        engines: benchmarkCase.selection.engines,
        skipNative: benchmarkCase.selection.skipNative,
        offline: benchmarkCase.selection.offline,
        semgrepRules: benchmarkCase.semgrepRules ? resolve(repoRoot, benchmarkCase.semgrepRules) : null,
        toolRoot,
        journalRoot,
      });
      summaryStatus = summary.status;
      limitations = summary.limitations;
      const scanner = summary.scanners.find((entry) => entry.tool === benchmarkCase.engine);
      if (scanner) {
        scannerStatus = scanner.status;
        scannerExitCode = scanner.exitCode;
        scannerDurationMs = scanner.durationMs;
        scannerError = scanner.error;
        invocation = scanner.invocation;
        actualVersion = scanner.version;
      }
      // Evaluate precision/recall on raw normalized scanner findings before
      // correlation so one correlated finding cannot silently hide or absorb a
      // distinct rule hit. Correlation is verified separately below.
      const rawFindings =
        benchmarkCase.kind === "native"
          ? summary.findings
          : scanner?.findings ?? [];
      const compared = compareSubfixture(sub, targetDir, rawFindings, summary.findings.length);
      if (!compared.normalizedOk) normalizationOk = false;
      subResults.push(compared.result);
      caseFindings.push(...summary.findings);
      correlationBefore += rawFindings.length;
      correlationAfter += summary.findings.length;
      const recomputed = correlateFindings(rawFindings).findings;
      if (recomputed.length !== summary.findings.length) correlationOk = false;
      // Every raw rule identifier must still be reachable in the correlated
      // finding's provenance on the same file/line.
      if (benchmarkCase.kind === "real-engine") {
        for (const raw of rawFindings) {
          const ruleId = raw.originalRuleId ?? raw.nativeRuleId;
          if (!ruleId) continue;
          const preserved = summary.findings.some(
            (finding) =>
              finding.file === raw.file &&
              finding.line === raw.line &&
              ((finding.originalRuleId ?? finding.nativeRuleId) === ruleId ||
                (finding.provenance ?? []).some((entry) => entry.toolRuleId === ruleId)),
          );
          if (!preserved) correlationOk = false;
        }
      }
      if (!summary.batches.some((batch) => batch.id === "correlation:dedupe" && batch.status === "completed")) {
        correlationOk = false;
      }
    } finally {
      rmSync(journalRoot, { recursive: true, force: true });
      if (staged) rmSync(staged, { recursive: true, force: true });
    }
  }

  const wallMs = Number((performance.now() - started).toFixed(3));
  const cpu = process.cpuUsage(cpuBefore);
  const memAfter = process.memoryUsage();
  const maxRssAfter = process.resourceUsage().maxRSS;
  const peakRss = Math.max(maxRssBefore, maxRssAfter);

  const aggregate = subResults.reduce(
    (acc, entry) => ({
      findings: acc.findings + entry.findings,
      correlatedFindings: acc.correlatedFindings + entry.correlatedFindings,
      expected: acc.expected + entry.expected,
      tp: acc.tp + entry.tp,
      fp: acc.fp + entry.fp,
      fn: acc.fn + entry.fn,
      advisory: acc.advisory + entry.advisory,
      missingAdvisories: acc.missingAdvisories + entry.missingAdvisories,
      secureFixtureFindings: acc.secureFixtureFindings + entry.secureFixtureFindings,
      secureUnexpectedFindings: acc.secureUnexpectedFindings + entry.secureUnexpectedFindings,
    }),
    {
      findings: 0,
      correlatedFindings: 0,
      expected: 0,
      tp: 0,
      fp: 0,
      fn: 0,
      advisory: 0,
      missingAdvisories: 0,
      secureFixtureFindings: 0,
      secureUnexpectedFindings: 0,
    },
  );

  const secureFiles = subResults.reduce((sum, entry) => sum + entry.secureFiles, 0);
  const flaggedSecure = subResults.reduce((sum, entry) => sum + entry.flaggedSecureFiles, 0);
  const missingKeys = new Set(
    subResults.flatMap((entry) =>
      entry.missingExpectations.map(
        (missingEntry) => `${entry.id}|${missingEntry.ruleId}|${missingEntry.file}|${missingEntry.line}|${missingEntry.severity}`,
      ),
    ),
  );
  const expectedFiles = new Set(benchmarkCase.subfixtures.flatMap((sub) => sub.expected.map((entry) => entry.file)));
  const expectedRules = new Set(benchmarkCase.subfixtures.flatMap((sub) => sub.expected.map((entry) => entry.ruleId)));
  const matchedExpected = benchmarkCase.subfixtures.flatMap((sub) =>
    sub.expected.filter(
      (expected) =>
        !missingKeys.has(`${sub.id}|${expected.ruleId}|${expected.file}|${expected.line}|${expected.severity}`),
    ),
  );
  const matchedFiles = new Set(matchedExpected.map((entry) => entry.file));
  const matchedRules = new Set(matchedExpected.map((entry) => entry.ruleId));

  const versionMatches =
    benchmarkCase.expectedVersion === null ? true : actualVersion === benchmarkCase.expectedVersion;
  const executionOk =
    summaryStatus === "completed" &&
    (benchmarkCase.kind === "native"
      ? true
      : scannerStatus === "ok" || scannerStatus === "no-findings");

  const precision = aggregate.tp + aggregate.fp > 0 ? Number((aggregate.tp / (aggregate.tp + aggregate.fp)).toFixed(6)) : 0;
  const recall = aggregate.tp + aggregate.fn > 0 ? Number((aggregate.tp / (aggregate.tp + aggregate.fn)).toFixed(6)) : 1;
  const falsePositiveRate = secureFiles > 0 ? Number((flaggedSecure / secureFiles).toFixed(6)) : 0;
  const coverage = expectedFiles.size > 0 ? Number((matchedFiles.size / expectedFiles.size).toFixed(6)) : 1;
  const ruleCoverage = expectedRules.size > 0 ? Number((matchedRules.size / expectedRules.size).toFixed(6)) : 1;
  const passed =
    executionOk &&
    versionMatches &&
    aggregate.fn === 0 &&
    aggregate.fp === 0 &&
    normalizationOk &&
    correlationOk &&
    aggregate.missingAdvisories === 0;
  const strictPassed = passed && aggregate.advisory === 0;

  return {
    id: benchmarkCase.id,
    label: benchmarkCase.label,
    engine: benchmarkCase.engine,
    kind: benchmarkCase.kind,
    expectedVersion: benchmarkCase.expectedVersion,
    actualVersion,
    versionMatches,
    fixtures: subResults,
    status: benchmarkCase.kind === "native" ? summaryStatus : scannerStatus ?? summaryStatus,
    summaryStatus,
    scannerStatus,
    scannerExitCode,
    scannerDurationMs,
    scannerError,
    invocation,
    ...aggregate,
    precision,
    recall,
    falsePositiveRate,
    coverage,
    ruleCoverage,
    normalizationOk,
    correlationOk,
    correlationBefore,
    correlationAfter,
    executionOk,
    passed,
    strictPassed,
    limitations,
    performance: {
      wallMs,
      cpuUserMs: Number((cpu.user / 1000).toFixed(3)),
      cpuSystemMs: Number((cpu.system / 1000).toFixed(3)),
      rssBeforeBytes: memBefore.rss,
      rssAfterBytes: memAfter.rss,
      rssDeltaBytes: memAfter.rss - memBefore.rss,
      heapBeforeBytes: memBefore.heapUsed,
      heapAfterBytes: memAfter.heapUsed,
      heapDeltaBytes: memAfter.heapUsed - memBefore.heapUsed,
      maxRssBytes: peakRss * 1024,
      scannerReportedDurationMs: scannerDurationMs,
    },
  };
}

export async function runRealEngineBenchmark(options: RealBenchmarkOptions = {}): Promise<RealBenchmarkResult> {
  const selected = options.cases?.length
    ? options.cases.map((id) => benchmarkCaseFor(id))
    : REAL_ENGINE_BENCHMARK_CASES;
  const cases: RealEngineCaseResult[] = [];
  for (const benchmarkCase of selected) {
    cases.push(await runRealEngineCase(benchmarkCase, options));
  }
  const includeFailureMatrix = options.includeFailureMatrix ?? !options.cases?.length;
  const failureMatrix = includeFailureMatrix ? await runFailureMatrix() : null;
  const toolRoot = resolveToolRoot(options);
  const git = gitState(REPO_ROOT);

  const totalsBase = cases.reduce(
    (acc, entry) => ({
      findings: acc.findings + entry.findings,
      correlatedFindings: acc.correlatedFindings + entry.correlatedFindings,
      expected: acc.expected + entry.expected,
      tp: acc.tp + entry.tp,
      fp: acc.fp + entry.fp,
      fn: acc.fn + entry.fn,
      advisory: acc.advisory + entry.advisory,
      secureFixtureFindings: acc.secureFixtureFindings + entry.secureFixtureFindings,
    }),
    { findings: 0, correlatedFindings: 0, expected: 0, tp: 0, fp: 0, fn: 0, advisory: 0, secureFixtureFindings: 0 },
  );
  const totals = {
    cases: cases.length,
    executedCases: cases.filter((entry) => entry.executionOk).length,
    passedCases: cases.filter((entry) => entry.passed).length,
    strictPassedCases: cases.filter((entry) => entry.strictPassed).length,
    ...totalsBase,
    precision:
      totalsBase.tp + totalsBase.fp > 0 ? Number((totalsBase.tp / (totalsBase.tp + totalsBase.fp)).toFixed(6)) : 0,
    recall:
      totalsBase.tp + totalsBase.fn > 0 ? Number((totalsBase.tp / (totalsBase.tp + totalsBase.fn)).toFixed(6)) : 1,
    falsePositiveRate:
      cases.reduce((sum, entry) => sum + entry.fixtures.reduce((sub, fixture) => sub + fixture.secureFiles, 0), 0) > 0
        ? Number(
            (
              cases.reduce((sum, entry) => sum + entry.fixtures.reduce((sub, fixture) => sub + fixture.flaggedSecureFiles, 0), 0) /
              cases.reduce((sum, entry) => sum + entry.fixtures.reduce((sub, fixture) => sub + fixture.secureFiles, 0), 0)
            ).toFixed(6),
          )
        : 0,
    coverage:
      cases.length > 0 ? Number((cases.reduce((sum, entry) => sum + entry.coverage, 0) / cases.length).toFixed(6)) : 0,
    failureMatrixRows: failureMatrix?.length ?? 0,
    failureMatrixPassed: failureMatrix?.filter((row) => row.passed).length ?? 0,
  };

  return {
    schema: "codrevia.real-engine-benchmark.v1",
    generatedAt: new Date().toISOString(),
    environment: {
      platform: platform(),
      release: release(),
      arch: process.arch,
      node: process.version,
      cpuModel: cpus()[0]?.model ?? "unknown",
      cpuCount: cpus().length,
      totalMemoryBytes: totalmem(),
      toolRoot,
      repoRoot: REPO_ROOT,
      dataplaneCommit: git.commit,
      dataplaneDirty: git.dirty,
    },
    cases,
    failureMatrix,
    totals,
  };
}
