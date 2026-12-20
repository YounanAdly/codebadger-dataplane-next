/**
 * Offline Phase 5 ecosystem-expansion benchmark.
 *
 * Ground Truth lives outside the scanned project directories in
 * `expectations.json`. Every scan runs offline with AI disabled and external
 * engines disabled. Only native deterministic checks and the new Python /
 * JavaScript / TypeScript dataflow analyzer execute. Vulnerable applications
 * are never started.
 */

import { cpSync, existsSync, mkdirSync, mkdtempSync, readdirSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, relative, resolve } from "node:path";
import { runLocalScan } from "../../src/lib/security-tools/orchestrator.ts";
import { correlateFindings } from "../../src/lib/security-tools/finding-correlator.ts";
import type { NormalizedFinding } from "../../src/lib/security-tools/types.ts";

interface ExpectationVulnerability {
  id: string;
  category: string;
  cwe: string;
  file: string;
  ruleId: string;
  pathFiles: string[];
}

interface ExpectationGuard {
  category: string;
  file: string;
  guard: string;
}

interface EcosystemExpectation {
  name: string;
  vulnerableRoot: string;
  fixedRoot: string;
  vulnerabilities: ExpectationVulnerability[];
  fixedGuards: ExpectationGuard[];
}

interface ExpectationsFile {
  schema: string;
  ecosystems: EcosystemExpectation[];
}

export interface EcosystemCaseResult {
  id: string;
  category: string;
  expectedCwe: string;
  expectedFile: string;
  expectedRule: string;
  detected: boolean;
  correctCwe: boolean;
  matchedRule: string | null;
  matchedFile: string | null;
  matchedLine: number | null;
  pathFiles: string[];
  crossFilePath: boolean;
  exactFileLineEvidence: boolean;
  sinkLineEvidence: boolean;
  evidenceQuality: "strong" | "partial" | "missing";
  falseNegative: boolean;
  wrongCwePrevented: boolean;
  duplicatePrevented: boolean;
}

export interface EcosystemResult {
  ecosystem: string;
  sandbox: {
    offline: boolean;
    aiEnabled: boolean;
    engines: string;
    status: string;
    vulnerableRunId: string;
    fixedRunId: string;
  };
  vulnerable: {
    expected: number;
    tp: number;
    fp: number;
    fn: number;
    precision: number;
    recall: number;
    falsePositiveRate: number;
    rawFindings: number;
    correlatedFindings: number;
    dataflowFindings: number;
    unexpectedFindings: Array<{ rule: string | null; file: string; line: number; cwe: string[] }>;
    cases: EcosystemCaseResult[];
    duplicateFree: boolean;
    evidenceQuality: { strong: number; partial: number; missing: number };
  };
  fixed: {
    expectedFindings: 0;
    rawFindings: number;
    correlatedFindings: number;
    dataflowFindings: number;
    falsePositives: number;
    guardAssessments: Array<{ category: string; status: string; file: string; line: number; reason: string }>;
    guardsExpected: number;
    guardsMatched: number;
    allGuardsRecognized: boolean;
    duplicateFree: boolean;
  };
  limitations: string[];
}

export interface EcosystemBenchmarkResult {
  schema: "codrevia.ecosystem-expansion-benchmark.v1";
  generatedAt: string;
  expectationsSchema: string;
  offline: boolean;
  aiDisabled: boolean;
  externalEnginesDisabled: boolean;
  ecosystems: EcosystemResult[];
  totals: {
    ecosystems: number;
    expectedVulnerabilities: number;
    tp: number;
    fp: number;
    fn: number;
    precision: number;
    recall: number;
    fixedFalsePositives: number;
    strongEvidenceCases: number;
    guardsExpected: number;
    guardsMatched: number;
  };
  checks: {
    allVulnerableDetectedWithCorrectCwe: boolean;
    noFalseNegatives: boolean;
    allFixedClean: boolean;
    noFixedFalsePositives: boolean;
    allCrossFilePathsProven: boolean;
    allExactFileLineEvidence: boolean;
    allExpectedGuardsRecognized: boolean;
    duplicatePrevention: boolean;
    offline: boolean;
  };
}

function walkFiles(dir: string, base = dir): Array<{ path: string; content: string }> {
  const out: Array<{ path: string; content: string }> = [];
  for (const entry of readdirSync(dir).sort()) {
    const full = join(dir, entry);
    if (statSync(full).isDirectory()) out.push(...walkFiles(full, base));
    else out.push({ path: relative(base, full).split("\\").join("/"), content: readFileSync(full, "utf8") });
  }
  return out;
}

function ruleIdsOf(finding: NormalizedFinding): string[] {
  return [
    ...(finding.nativeRuleId ? [finding.nativeRuleId] : []),
    ...(finding.originalRuleId ? [finding.originalRuleId] : []),
    ...(finding.provenance ?? []).map((entry) => entry.toolRuleId).filter((id): id is string => typeof id === "string" && id.length > 0),
  ];
}

function normalizeGuardCategory(category: string): string {
  const normalized = category.toLowerCase().replace(/\s+/g, "-");
  if (/deseriali[sz]/.test(normalized)) return "deserialization";
  return normalized;
}

function evidencePath(finding: NormalizedFinding): Array<{ kind: string; file: string; line: number; method: string; evidence: string }> {
  return finding.analysis?.path ?? finding.analysis?.paths?.[0] ?? [];
}

function duplicateFree(dataflowKeys: string[], correlatedKeys: string[]): boolean {
  return new Set(dataflowKeys).size === dataflowKeys.length && new Set(correlatedKeys).size === correlatedKeys.length;
}

function buildCsv(result: EcosystemBenchmarkResult): string {
  const header = [
    "ecosystem", "side", "case_id", "category", "expected_cwe", "expected_file", "expected_rule",
    "detected", "correct_cwe", "matched_rule", "matched_file", "matched_line", "path_files",
    "cross_file_path", "exact_file_line_evidence", "evidence_quality", "guard_assessment", "status",
  ];
  const rows: string[][] = [header];
  const esc = (value: unknown) => `"${String(value ?? "").replace(/"/g, '""')}"`;
  for (const ecosystem of result.ecosystems) {
    for (const item of ecosystem.vulnerable.cases) {
      rows.push([
        ecosystem.ecosystem, "vulnerable", item.id, item.category, item.expectedCwe, item.expectedFile, item.expectedRule,
        String(item.detected), String(item.correctCwe), item.matchedRule ?? "", item.matchedFile ?? "", String(item.matchedLine ?? ""),
        item.pathFiles.join(" -> "), String(item.crossFilePath), String(item.exactFileLineEvidence), item.evidenceQuality, "",
        item.detected && item.correctCwe && item.crossFilePath ? "PASS" : "FAIL",
      ]);
    }
    for (const guard of ecosystem.fixed.guardAssessments) {
      rows.push([
        ecosystem.ecosystem, "fixed", `${ecosystem.ecosystem}-${guard.category}`, guard.category, "", guard.file, "",
        "false", "true", "", guard.file, String(guard.line), "", "", "true", "strong", `${guard.status}: ${guard.reason}`,
        "PASS",
      ]);
    }
    rows.push([
      ecosystem.ecosystem, "fixed-summary", `${ecosystem.ecosystem}-fixed-clean`, "clean", "", "", "",
      ecosystem.fixed.correlatedFindings === 0 ? "true" : "false", "true", "", "", "", "",
      "false", "false", "strong", `guards ${ecosystem.fixed.guardsMatched}/${ecosystem.fixed.guardsExpected}`,
      ecosystem.fixed.correlatedFindings === 0 && ecosystem.fixed.allGuardsRecognized ? "PASS" : "FAIL",
    ]);
  }
  return `${rows.map((row) => row.map(esc).join(",")).join("\n")}\n`;
}

export async function runEcosystemExpansionBenchmark(options: { outputDir?: string; csvPath?: string } = {}): Promise<EcosystemBenchmarkResult> {
  const benchmarkRoot = resolve(import.meta.dirname);
  const expectations = JSON.parse(readFileSync(join(benchmarkRoot, "expectations.json"), "utf8")) as ExpectationsFile;
  const outputRoot = options.outputDir ? resolve(options.outputDir) : null;
  if (outputRoot) mkdirSync(outputRoot, { recursive: true });

  const ecosystemResults: EcosystemResult[] = [];
  for (const expectation of expectations.ecosystems) {
    const vulnerableRoot = join(benchmarkRoot, expectation.vulnerableRoot);
    const fixedRoot = join(benchmarkRoot, expectation.fixedRoot);
    const tempRoot = mkdtempSync(join(tmpdir(), `codrevia-eco-${expectation.name}-`));
    const vulnerableJournal = outputRoot ? join(outputRoot, "raw", expectation.name, "vulnerable") : join(tempRoot, "vulnerable");
    const fixedJournal = outputRoot ? join(outputRoot, "raw", expectation.name, "fixed") : join(tempRoot, "fixed");
    try {
      mkdirSync(vulnerableJournal, { recursive: true });
      mkdirSync(fixedJournal, { recursive: true });
      const vulnerableScan = await runLocalScan({
        targetDir: vulnerableRoot,
        profile: "light",
        offline: true,
        engines: "none",
        journalRoot: vulnerableJournal,
      });
      const fixedScan = await runLocalScan({
        targetDir: fixedRoot,
        profile: "light",
        offline: true,
        engines: "none",
        journalRoot: fixedJournal,
      });
      if (outputRoot) {
        for (const [side, scan, journal] of [
          ["vulnerable", vulnerableScan, vulnerableJournal],
          ["fixed", fixedScan, fixedJournal],
        ] as const) {
          writeFileSync(join(outputRoot, "raw", expectation.name, `${side}-scan-summary.json`), JSON.stringify({
            runId: scan.runId,
            targetDir: scan.targetDir,
            status: scan.status,
            offline: scan.offline,
            aiEnabled: scan.aiEnabled,
            dataflow: scan.dataflow,
            findings: scan.findings,
            limitations: scan.limitations,
            journalPath: journal,
          }, null, 2));
          const journalPath = scan.journalPath;
          if (journalPath && existsSync(journalPath)) {
            const dir = join(outputRoot, "raw", expectation.name, `${side}-journal`);
            mkdirSync(dir, { recursive: true });
            for (const name of readdirSync(journalPath)) cpSync(join(journalPath, name), join(dir, name), { recursive: true });
          }
        }
      }

      const vulnerableCorrelated = correlateFindings(vulnerableScan.findings).findings;
      const fixedCorrelated = correlateFindings(fixedScan.findings).findings;

      const used = new Set<string>();
      const cases: EcosystemCaseResult[] = expectation.vulnerabilities.map((expected) => {
        const candidates = vulnerableCorrelated.filter((finding) =>
          finding.cwe.includes(expected.cwe)
          && finding.file === expected.file
          && ruleIdsOf(finding).includes(expected.ruleId)
          && !used.has(finding.fingerprint));
        const matched = candidates[0];
        if (matched) used.add(matched.fingerprint);
        const path = matched ? evidencePath(matched) : [];
        const pathFiles = [...new Set(path.map((step) => step.file))];
        const crossFilePath = expected.pathFiles.every((file) => pathFiles.includes(file));
        const exactFileLineEvidence = path.length > 0 && path.every((step) => typeof step.file === "string" && step.file.length > 0 && Number.isInteger(step.line) && step.line > 0 && typeof step.evidence === "string" && step.evidence.length > 0);
        const sink = path.find((step) => step.kind === "sink");
        const sinkLineEvidence = Boolean(sink && sink.file === expected.file && sink.line === matched?.line);
        const evidenceQuality: EcosystemCaseResult["evidenceQuality"] = matched && crossFilePath && exactFileLineEvidence && sinkLineEvidence ? "strong" : matched ? "partial" : "missing";
        return {
          id: expected.id,
          category: expected.category,
          expectedCwe: expected.cwe,
          expectedFile: expected.file,
          expectedRule: expected.ruleId,
          detected: Boolean(matched),
          correctCwe: Boolean(matched && matched.cwe.includes(expected.cwe) && matched.cwe.every((cwe) => cwe === expected.cwe)),
          matchedRule: matched ? (ruleIdsOf(matched).includes(expected.ruleId) ? expected.ruleId : ruleIdsOf(matched)[0] ?? null) : null,
          matchedFile: matched?.file ?? null,
          matchedLine: matched?.line ?? null,
          pathFiles,
          crossFilePath,
          exactFileLineEvidence,
          sinkLineEvidence,
          evidenceQuality,
          falseNegative: !matched,
          wrongCwePrevented: Boolean(matched && matched.cwe.includes(expected.cwe)),
          duplicatePrevented: new Set(vulnerableCorrelated.map((finding) => `${finding.file}|${finding.line}|${finding.cwe.join(",")}`)).size === vulnerableCorrelated.length,
        };
      });

      const unexpectedFindings = vulnerableCorrelated
        .filter((finding) => !used.has(finding.fingerprint))
        .map((finding) => ({ rule: ruleIdsOf(finding)[0] ?? null, file: finding.file, line: finding.line, cwe: finding.cwe }));
      const tf = cases.filter((item) => item.detected).length;
      const fn = cases.length - tf;
      const fp = unexpectedFindings.length + fixedCorrelated.length;
      const precision = tf + fp > 0 ? Number((tf / (tf + fp)).toFixed(4)) : 1;
      const recall = cases.length > 0 ? Number((tf / cases.length).toFixed(4)) : 1;
      const falsePositiveRate = fixedCorrelated.length > 0 ? 1 : 0;
      const dataflowKeys = (vulnerableScan.dataflow?.findings ?? []).map((finding) => `${finding.ruleId}|${finding.file}|${finding.line}`);
      const correlatedKeys = vulnerableCorrelated.map((finding) => `${finding.file}|${finding.line}|${finding.cwe.join(",")}`);
      const dataflowFindings = vulnerableScan.dataflow?.findings.length ?? 0;

      const guardAssessments = (fixedScan.dataflow?.assessments ?? []).map((assessment) => ({
        category: assessment.category,
        status: assessment.status,
        file: assessment.file,
        line: assessment.line,
        reason: assessment.reason,
      }));
      const expectedGuardCategories = expectation.fixedGuards.map((guard) => normalizeGuardCategory(guard.category));
      const matchedGuards = expectedGuardCategories.filter((category) =>
        guardAssessments.some((assessment) => normalizeGuardCategory(assessment.category) === category && assessment.status === "not-exploitable"));
      const fixed = {
        expectedFindings: 0 as const,
        rawFindings: fixedScan.findings.length,
        correlatedFindings: fixedCorrelated.length,
        dataflowFindings: fixedScan.dataflow?.findings.length ?? 0,
        falsePositives: fixedCorrelated.length,
        guardAssessments,
        guardsExpected: expectedGuardCategories.length,
        guardsMatched: matchedGuards.length,
        allGuardsRecognized: matchedGuards.length === expectedGuardCategories.length,
        duplicateFree: duplicateFree((fixedScan.dataflow?.findings ?? []).map((finding) => `${finding.ruleId}|${finding.file}|${finding.line}`), fixedCorrelated.map((finding) => `${finding.file}|${finding.line}|${finding.cwe.join(",")}`)),
      };

      const limitations = [...new Set([
        ...(vulnerableScan.limitations ?? []).filter((line) => /dataflow|semantic project graph/.test(line)),
        ...(vulnerableScan.dataflow?.limitations ?? []),
      ])];
      ecosystemResults.push({
        ecosystem: expectation.name,
        sandbox: {
          offline: vulnerableScan.offline && fixedScan.offline,
          aiEnabled: vulnerableScan.aiEnabled || fixedScan.aiEnabled,
          engines: "none",
          status: `${vulnerableScan.status}/${fixedScan.status}`,
          vulnerableRunId: vulnerableScan.runId,
          fixedRunId: fixedScan.runId,
        },
        vulnerable: {
          expected: cases.length,
          tp: tf,
          fp: fp - fixedCorrelated.length,
          fn,
          precision,
          recall,
          falsePositiveRate,
          rawFindings: vulnerableScan.findings.length,
          correlatedFindings: vulnerableCorrelated.length,
          dataflowFindings,
          unexpectedFindings,
          cases,
          duplicateFree: duplicateFree(dataflowKeys, correlatedKeys),
          evidenceQuality: {
            strong: cases.filter((item) => item.evidenceQuality === "strong").length,
            partial: cases.filter((item) => item.evidenceQuality === "partial").length,
            missing: cases.filter((item) => item.evidenceQuality === "missing").length,
          },
        },
        fixed,
        limitations,
      });
    } finally {
      rmSync(tempRoot, { recursive: true, force: true });
    }
  }

  const allCases = ecosystemResults.flatMap((ecosystem) => ecosystem.vulnerable.cases);
  const expectedVulnerabilities = allCases.length;
  const tp = allCases.filter((item) => item.detected).length;
  const fn = expectedVulnerabilities - tp;
  const fp = ecosystemResults.reduce((sum, ecosystem) => sum + ecosystem.vulnerable.unexpectedFindings.length + ecosystem.fixed.falsePositives, 0);
  const fixedFalsePositives = ecosystemResults.reduce((sum, ecosystem) => sum + ecosystem.fixed.falsePositives, 0);
  const guardsExpected = ecosystemResults.reduce((sum, ecosystem) => sum + ecosystem.fixed.guardsExpected, 0);
  const guardsMatched = ecosystemResults.reduce((sum, ecosystem) => sum + ecosystem.fixed.guardsMatched, 0);
  const result: EcosystemBenchmarkResult = {
    schema: "codrevia.ecosystem-expansion-benchmark.v1",
    generatedAt: new Date().toISOString(),
    expectationsSchema: expectations.schema,
    offline: ecosystemResults.every((ecosystem) => ecosystem.sandbox.offline),
    aiDisabled: ecosystemResults.every((ecosystem) => !ecosystem.sandbox.aiEnabled),
    externalEnginesDisabled: ecosystemResults.every((ecosystem) => ecosystem.sandbox.engines === "none"),
    ecosystems: ecosystemResults,
    totals: {
      ecosystems: ecosystemResults.length,
      expectedVulnerabilities,
      tp,
      fp,
      fn,
      precision: tp + fp > 0 ? Number((tp / (tp + fp)).toFixed(4)) : 1,
      recall: expectedVulnerabilities > 0 ? Number((tp / expectedVulnerabilities).toFixed(4)) : 1,
      fixedFalsePositives,
      strongEvidenceCases: allCases.filter((item) => item.evidenceQuality === "strong").length,
      guardsExpected,
      guardsMatched,
    },
    checks: {
      allVulnerableDetectedWithCorrectCwe: allCases.every((item) => item.detected && item.correctCwe),
      noFalseNegatives: fn === 0,
      allFixedClean: ecosystemResults.every((ecosystem) => ecosystem.fixed.rawFindings === 0 && ecosystem.fixed.correlatedFindings === 0),
      noFixedFalsePositives: fixedFalsePositives === 0 && ecosystemResults.every((ecosystem) => ecosystem.fixed.dataflowFindings === 0),
      allCrossFilePathsProven: allCases.every((item) => item.crossFilePath),
      allExactFileLineEvidence: allCases.every((item) => item.exactFileLineEvidence && item.sinkLineEvidence),
      allExpectedGuardsRecognized: guardsMatched === guardsExpected,
      duplicatePrevention: ecosystemResults.every((ecosystem) => ecosystem.vulnerable.duplicateFree && ecosystem.fixed.duplicateFree),
      offline: ecosystemResults.every((ecosystem) => ecosystem.sandbox.offline && !ecosystem.sandbox.aiEnabled && ecosystem.sandbox.engines === "none"),
    },
  };
  if (outputRoot) writeFileSync(join(outputRoot, "ecosystem-benchmark-results.json"), JSON.stringify(result, null, 2));
  if (options.csvPath) writeFileSync(resolve(options.csvPath), buildCsv(result));
  return result;
}

if (import.meta.url === `file://${process.argv[1]}`) {
  const args = process.argv.slice(2);
  const outputIndex = args.indexOf("--output");
  const csvIndex = args.indexOf("--csv");
  const outputDir = outputIndex >= 0 ? args[outputIndex + 1] : undefined;
  const csvPath = csvIndex >= 0 ? args[csvIndex + 1] : undefined;
  runEcosystemExpansionBenchmark({ outputDir, csvPath }).then((result) => {
    console.log(JSON.stringify({
      schema: result.schema,
      totals: result.totals,
      checks: result.checks,
      ecosystems: result.ecosystems.map((ecosystem) => ({
        ecosystem: ecosystem.ecosystem,
        runIds: ecosystem.sandbox,
        vulnerable: {
          expected: ecosystem.vulnerable.expected,
          tp: ecosystem.vulnerable.tp,
          fp: ecosystem.vulnerable.fp,
          fn: ecosystem.vulnerable.fn,
          precision: ecosystem.vulnerable.precision,
          recall: ecosystem.vulnerable.recall,
          evidenceQuality: ecosystem.vulnerable.evidenceQuality,
          duplicateFree: ecosystem.vulnerable.duplicateFree,
        },
        fixed: {
          rawFindings: ecosystem.fixed.rawFindings,
          correlatedFindings: ecosystem.fixed.correlatedFindings,
          guardsMatched: ecosystem.fixed.guardsMatched,
          guardsExpected: ecosystem.fixed.guardsExpected,
        },
      })),
    }, null, 2));
    if (!Object.values(result.checks).every(Boolean)) process.exitCode = 1;
  }).catch((error) => {
    console.error(error);
    process.exit(1);
  });
}

