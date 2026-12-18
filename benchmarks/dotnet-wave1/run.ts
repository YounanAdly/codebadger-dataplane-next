// benchmarks/dotnet-wave1/run.ts
/**
 * Separate .NET/ASP.NET Wave 1 benchmark.
 * Uses only synthetic fixtures, the installed native deterministic scanner and
 * the pinned local Semgrep 1.189.0 binary. Never updates databases or networks.
 */
import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, readdirSync, statSync, writeFileSync } from "node:fs";
import { homedir } from "node:os";
import { join, relative, resolve } from "node:path";
import { scanFileContent } from "../../src/lib/reviewer-core/rules-scanner.ts";
import { analyzeProject } from "../../src/lib/security-tools/project-intelligence.ts";

interface ExpectedVulnerability {
  id: string;
  file: string;
  line: number;
  cwe: string;
  severity: string;
  nativeRule: string;
  semgrepRule: string | null;
}
interface RawFinding {
  engine: "native" | "semgrep";
  ruleId: string;
  file: string;
  line: number;
  cwes: string[];
  severity: string;
}

const baseDir = resolve(import.meta.dirname);
const fixturesDir = resolve(baseDir, "..", "synthetic", "dotnet-wave1");
const repoRoot = resolve(baseDir, "..", "..");
const expectationsPath = join(fixturesDir, "expectations.json");
const expectations = JSON.parse(readFileSync(expectationsPath, "utf8")) as {
  vulnerabilities: ExpectedVulnerability[];
  secureRoot: string;
  vulnerableRoot: string;
};

function listFiles(dir: string): string[] {
  const files: string[] = [];
  for (const entry of readdirSync(dir)) {
    const absolute = join(dir, entry);
    if (statSync(absolute).isDirectory()) files.push(...listFiles(absolute));
    else if (/\.cs$/i.test(entry)) files.push(absolute);
  }
  return files.sort();
}

const rawFindings: RawFinding[] = [];

// Native deterministic findings (actual production scanner code).
for (const rootName of [expectations.vulnerableRoot, expectations.secureRoot]) {
  for (const absolute of listFiles(join(fixturesDir, rootName))) {
    const rel = relative(fixturesDir, absolute).split("\\").join("/");
    const content = readFileSync(absolute, "utf8");
    for (const finding of scanFileContent(rel, content)) {
      rawFindings.push({
        engine: "native",
        ruleId: finding.scannerRuleId,
        file: rel,
        line: finding.line,
        cwes: finding.cwe,
        severity: finding.severity,
      });
    }
  }
}

// Real pinned Semgrep C# rules.
const semgrepBinary = process.env.CODREVIA_SEMGREP_BIN ?? join(homedir(), ".codrevia", "tools-phase31", "bin", "semgrep");
const semgrepRegistryPin = "1.189.0";
const semgrepArgs = [
  "scan",
  "--json",
  "--quiet",
  "--metrics=off",
  "--disable-version-check",
  "--timeout",
  "60",
  "--config",
  join(repoRoot, "rules", "semgrep", "codrevia-local.yml"),
  join(fixturesDir, expectations.vulnerableRoot),
  join(fixturesDir, expectations.secureRoot),
];
const semgrepRun = spawnSync(semgrepBinary, semgrepArgs, { cwd: repoRoot, encoding: "utf8", maxBuffer: 20 * 1024 * 1024 });
const versionRun = spawnSync(semgrepBinary, ["--version"], { encoding: "utf8" });
if (semgrepRun.status !== 0) {
  throw new Error(`Semgrep failed (exit ${semgrepRun.status}): ${semgrepRun.stderr || semgrepRun.stdout}`);
}
const semgrepJson = JSON.parse(semgrepRun.stdout);
for (const hit of semgrepJson.results ?? []) {
  const absolute = resolve(repoRoot, hit.path);
  const rel = relative(fixturesDir, absolute).split("\\").join("/");
  const metadata = hit.extra?.metadata ?? {};
  const cwes: string[] = Array.isArray(metadata.cwe) ? metadata.cwe.map(String) : [];
  const rawCheckId = String(hit.check_id);
  const checkIndex = rawCheckId.lastIndexOf("codrevia-");
  const ruleId = checkIndex >= 0 ? rawCheckId.slice(checkIndex) : rawCheckId;
  rawFindings.push({
    engine: "semgrep",
    ruleId,
    file: rel,
    line: Number(hit.start?.line ?? 0),
    cwes,
    severity: String(hit.extra?.severity ?? "WARNING").toLowerCase(),
  });
}

const expectedByKey = new Map(expectations.vulnerabilities.map((item) => [`${item.file}|${item.line}|${item.cwe}`, item]));
function primaryCwe(finding: RawFinding): string {
  return finding.cwes[0] ?? "";
}
function matchesExpected(finding: RawFinding): boolean {
  return expectedByKey.has(`${finding.file}|${finding.line}|${primaryCwe(finding)}`);
}

const rawMatched = rawFindings.filter(matchesExpected);
const rawUnmatched = rawFindings.filter((item) => !matchesExpected(item));
const secureRawFindings = rawFindings.filter((item) => item.file.startsWith(`${expectations.secureRoot}/`));
const rawCoveredKeys = new Set(rawMatched.map((item) => `${item.file}|${item.line}|${primaryCwe(item)}`));
const rawMissing = expectations.vulnerabilities.filter((item) => !rawCoveredKeys.has(`${item.file}|${item.line}|${item.cwe}`));

type CorrelatedFinding = { file: string; line: number; cwe: string; engines: string[]; rules: string[] };
const correlatedMap = new Map<string, CorrelatedFinding>();
for (const finding of rawFindings) {
  const cwe = primaryCwe(finding);
  if (!cwe) continue;
  const key = `${finding.file}|${finding.line}|${cwe}`;
  const existing = correlatedMap.get(key) ?? { file: finding.file, line: finding.line, cwe, engines: [], rules: [] };
  if (!existing.engines.includes(finding.engine)) existing.engines.push(finding.engine);
  if (!existing.rules.includes(finding.ruleId)) existing.rules.push(finding.ruleId);
  correlatedMap.set(key, existing);
}
const correlatedRaw = [...correlatedMap.values()].sort((a, b) => a.file.localeCompare(b.file) || a.line - b.line || a.cwe.localeCompare(b.cwe));
const correlatedMatched = correlatedRaw.filter((item) => expectedByKey.has(`${item.file}|${item.line}|${item.cwe}`));
const correlatedUnexpected = correlatedRaw.filter((item) => !expectedByKey.has(`${item.file}|${item.line}|${item.cwe}`));
const correlatedSecure = correlatedRaw.filter((item) => item.file.startsWith(`${expectations.secureRoot}/`));
const correlatedMissing = expectations.vulnerabilities.filter((item) => !correlatedMap.has(`${item.file}|${item.line}|${item.cwe}`));

const legacyInfo = analyzeProject(join(fixturesDir, "legacy"));
const result = {
  schema: "codrevia.dotnet-wave1-benchmark.v1",
  generatedAt: new Date().toISOString(),
  tools: {
    native: "src/lib/reviewer-core/rules-scanner.ts",
    semgrep: (versionRun.stdout || versionRun.stderr || "unknown").trim(),
    semgrepVersion: (versionRun.stdout || versionRun.stderr || "unknown").trim(),
    semgrepBinary,
    semgrepBinaryPresent: existsSync(semgrepBinary),
    semgrepRegistryPin,
    semgrepPinStatus: (versionRun.stdout || versionRun.stderr || "").includes(semgrepRegistryPin) ? "match" : "mismatch-not-repinned",
    semgrepSelection: process.env.CODREVIA_SEMGREP_BIN ? "env:CODREVIA_SEMGREP_BIN" : "isolated-tools-phase31-default",
  },
  scope: {
    vulnerableFiles: listFiles(join(fixturesDir, expectations.vulnerableRoot)).length,
    secureFiles: listFiles(join(fixturesDir, expectations.secureRoot)).length,
    expectedUniqueVulnerabilities: expectations.vulnerabilities.length,
  },
  raw: {
    totalFindings: rawFindings.length,
    nativeFindings: rawFindings.filter((item) => item.engine === "native").length,
    semgrepFindings: rawFindings.filter((item) => item.engine === "semgrep").length,
    matchedExpectations: rawMatched.length,
    unmatchedFindings: rawUnmatched.length,
    secureFindings: secureRawFindings.length,
    coveredUniqueExpectations: rawCoveredKeys.size,
    missingExpectations: rawMissing.map((item) => item.id),
  },
  correlated: {
    totalFindings: correlatedRaw.length,
    matchedExpectations: correlatedMatched.length,
    unexpectedFindings: correlatedUnexpected.length,
    secureFindings: correlatedSecure.length,
    coveredUniqueExpectations: correlatedMatched.length,
    falseNegatives: correlatedMissing.length,
    missingExpectations: correlatedMissing.map((item) => item.id),
    findings: correlatedRaw,
  },
  rawFindings,
  unmatchedRawFindings: rawUnmatched,
  expectations: expectations.vulnerabilities.map((item) => ({
    ...item,
    nativeHits: rawFindings.filter((f) => f.engine === "native" && f.ruleId === item.nativeRule && f.file === item.file && f.line === item.line).length,
    semgrepHits: item.semgrepRule
      ? rawFindings.filter((f) => f.engine === "semgrep" && f.ruleId === item.semgrepRule && f.file === item.file && f.line === item.line).length
      : 0,
  })),
  projectIntelligenceLegacy: {
    languages: legacyInfo.languages.map((item) => item.id),
    projectTypes: legacyInfo.projectTypes.map((item) => item.id),
    frameworks: legacyInfo.frameworks.map((item) => item.id),
    packageManagers: legacyInfo.packageManagers,
    lockfiles: legacyInfo.lockfiles,
  },
};

const outDir = join(baseDir, "results");
mkdirSync(outDir, { recursive: true });
const outPath = join(outDir, "dotnet-wave1-validation.json");
writeFileSync(outPath, JSON.stringify(result, null, 2) + "\n");
console.log(JSON.stringify(result, null, 2));
