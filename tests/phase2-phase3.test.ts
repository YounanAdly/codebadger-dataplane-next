// tests/phase2-phase3.test.ts
/**
 * Phase 2 foundation hardening + Phase 3 first-wave engine contracts.
 * All fixtures are synthetic; no real credentials, customer source, network
 * calls or downloaded tools are used.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { execFileSync, spawnSync } from "node:child_process";
import { chmodSync, existsSync, mkdirSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  TOOL_DESCRIPTORS,
  TOOL_VERSION_PROBES,
  TOOL_IDS,
  descriptorFor,
  toolsForProfile,
  optInToolIds,
  parseEngineList,
  profileRequestsAi,
  runsHistoryScan,
} from "../src/lib/security-tools/registry.ts";
import {
  CONTENT_POLICY_REGISTRY,
  CLI_BUNDLE_CONTENT_IDS,
  ENGINE_CONTENT_POLICY,
  evaluateBundlePolicy,
  assertBundleAllowed,
  getContentPolicy,
  bundlePolicyManifest,
} from "../src/lib/security-tools/license-policy.ts";
import {
  FINDING_SCHEMA_VERSION,
  upgradeLegacyFinding,
  normalizeFindingRecord,
  upgradeFindingList,
  remoteAdditiveFields,
} from "../src/lib/security-tools/finding-schema.ts";
import { analyzeProject } from "../src/lib/security-tools/project-intelligence.ts";
import { planScan, resolveEnginesForScan } from "../src/lib/security-tools/scan-planner.ts";
import {
  CISA_KEV_URL,
  KEV_METADATA_SCHEMA,
  parseKevCatalog,
  readKevCatalog,
  readKevStatus,
  kevMetadataPath,
  enrichFindingsWithKev,
  updateKevCatalog,
} from "../src/lib/security-tools/kev-enrichment.ts";
import {
  CURATED_CWE_MAPPINGS,
  ESLINT_SECURITY_RULE_MAPPINGS,
  enrichTaxonomy,
  mappingForCwes,
  mappingForEslintRule,
} from "../src/lib/security-tools/intelligence-mappings.ts";
import { runLocalScan } from "../src/lib/security-tools/orchestrator.ts";
import { runPrScan } from "../src/lib/security-tools/pr-scan.ts";
import { correlateFindings } from "../src/lib/security-tools/finding-correlator.ts";
import { readJournal, LocalJournal } from "../src/lib/security-tools/local-journal.ts";
import { toRemoteFinding } from "../src/lib/security-tools/control-plane-sync.ts";
import { buildFinding } from "../src/lib/security-tools/normalize.ts";
import { assertExecutable } from "../src/lib/security-tools/process-runner.ts";
import type { NormalizedFinding, ToolDescriptor } from "../src/lib/security-tools/types.ts";

function tempDir(prefix = "codrevia-p23-"): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function writeExecutable(path: string, body: string): void {
  writeFileSync(path, body, "utf8");
  chmodSync(path, 0o755);
}

function sampleFinding(overrides: Partial<NormalizedFinding> = {}): NormalizedFinding {
  return {
    id: "id-1",
    fingerprint: "fp-123",
    source: "external-scanner",
    nativeRuleId: null,
    provenance: [{ tool: "trivy", toolVersion: "0.77.0", toolRuleId: "CVE-X" }],
    file: "src/a.js",
    line: 10,
    severity: "high",
    confidence: "high",
    cwe: ["CWE-79"],
    cve: ["CVE-2099-0001"],
    cvss: 7.5,
    title: "Test finding",
    description: "Synthetic finding.",
    evidence: null,
    remediation: "Fix it.",
    references: [],
    validation: "confirmed",
    ...overrides,
  };
}

// ── Licence / content policy ────────────────────────────────────────────────

test("content policy classifies every registry record with explicit booleans", () => {
  assert.ok(CONTENT_POLICY_REGISTRY.length >= 60);
  const ids = new Set<string>();
  for (const record of CONTENT_POLICY_REGISTRY) {
    assert.ok(!ids.has(record.id), `duplicate content id ${record.id}`);
    ids.add(record.id);
    assert.ok(["internal-approved", "commercial-approved", "license-review", "authorization-required", "blocked"].includes(record.classification));
    assert.equal(record.bundleAllowed, record.classification === "internal-approved" || record.classification === "commercial-approved");
    assert.equal(record.usable, record.bundleAllowed);
    assert.ok(record.obligations.length > 0);
    if (record.classification === "blocked") assert.equal(record.usable, false);
  }
  assert.equal(getContentPolicy("semgrep-rules")?.classification, "blocked");
  assert.equal(getContentPolicy("brakeman")?.classification, "blocked");
  assert.equal(getContentPolicy("trufflehog")?.classification, "blocked");
});

test("CLI bundle allowlist contains only Codrevia-owned or approved content", () => {
  assert.deepEqual(
    bundlePolicyManifest().map((entry) => entry.id),
    [...CLI_BUNDLE_CONTENT_IDS],
  );
  const rejected = evaluateBundlePolicy(["semgrep-rules"]);
  assert.equal(rejected.allowed, false);
  assert.equal(rejected.violations[0].classification, "blocked");
  assert.throws(() => assertBundleAllowed(["unknown-content"]), /not classified/);
  assert.throws(
    () => assertBundleAllowed([{ id: "looks-approved", classification: "commercial-approved", sourceUrl: "https://semgrep.dev/r" }]),
    /restricted list/,
  );
  // Approval cannot override the registry's classification.
  assert.equal(evaluateBundlePolicy([{ id: "trufflehog", classification: "commercial-approved" }]).allowed, false);
});

test("engine content policy covers all 8 engines and separates engine vs rules licences", () => {
  for (const descriptor of TOOL_DESCRIPTORS) {
    const mapping = ENGINE_CONTENT_POLICY[descriptor.id];
    assert.ok(mapping, `missing engine content mapping for ${descriptor.id}`);
    assert.equal(mapping.rules, mapping.rules);
    assert.ok(getContentPolicy(mapping.engine));
    assert.ok(getContentPolicy(mapping.rules));
    assert.ok(descriptor.licenseClassification);
    assert.ok(descriptor.rulesLicenseClassification);
    assert.ok(descriptor.licenseObligations.length > 0);
  }
  assert.notEqual(ENGINE_CONTENT_POLICY.semgrep.engine, ENGINE_CONTENT_POLICY.semgrep.rules);
  assert.equal(ENGINE_CONTENT_POLICY.checkov.engine, "checkov");
});

// ── Registry contract ───────────────────────────────────────────────────────

test("registry exposes the complete descriptor contract for all 8 engines", () => {
  assert.equal(TOOL_DESCRIPTORS.length, 8);
  assert.deepEqual([...TOOL_IDS].sort(), [
    "bandit", "checkov", "eslint-plugin-security", "gitleaks", "gosec", "osv-scanner", "semgrep", "trivy",
  ]);
  const requiredStringFields: Array<keyof ToolDescriptor> = [
    "displayName", "license", "homepage", "vendor", "requiredExecutable", "installSource",
    "installInstructions", "outputFormat", "normalizationAdapter", "failureBehavior", "skipBehavior",
  ];
  for (const descriptor of TOOL_DESCRIPTORS) {
    assert.equal(descriptorFor(descriptor.id).id, descriptor.id);
    for (const field of requiredStringFields) {
      assert.equal(typeof descriptor[field], "string", `${descriptor.id}.${field} must be a string`);
      assert.ok(String(descriptor[field]).length > 0, `${descriptor.id}.${field} must not be empty`);
    }
    assert.match(descriptor.pinnedVersion ?? "", /^\d+\.\d+\.\d+$/);
    assert.match(descriptor.minVersion ?? "", /^\d+\.\d+\.\d+$/);
    assert.ok(descriptor.versionArgs.length > 0);
    assert.deepEqual(TOOL_VERSION_PROBES[descriptor.id], descriptor.versionArgs);
    assert.ok(descriptor.categories.length > 0);
    assert.ok(descriptor.frameworks.length > 0);
    assert.ok(descriptor.projectTypes.length > 0);
    assert.ok(["low", "medium", "high"].includes(descriptor.cpuExpectation));
    assert.ok(["low", "medium", "high"].includes(descriptor.memoryExpectation));
    assert.ok(descriptor.defaultTimeoutMs >= 60_000);
    assert.ok(["none", "database-update", "rules-download"].includes(descriptor.networkRequirement));
    assert.ok(["none", "opt-in", "unknown"].includes(descriptor.telemetry));
    assert.ok(["json", "eslint-json", "sarif"].includes(descriptor.outputFormat));
    assert.equal(descriptor.executesProjectCode, false);
    assert.ok(descriptor.commercialEligibility === "eligible" || descriptor.commercialEligibility === "requires-review" || descriptor.commercialEligibility === "not-eligible");
    assert.ok(Array.isArray(descriptor.requiredUserActions));
    assert.ok(Array.isArray(descriptor.osCompatibility));
  }
});

test("existing profile semantics are preserved and Phase 3 engines stay opt-in", () => {
  assert.deepEqual(toolsForProfile("light"), []);
  for (const profile of ["standard", "deep", "hybrid", "deep-hybrid"] as const) {
    assert.deepEqual(toolsForProfile(profile), ["semgrep", "trivy", "gitleaks", "osv-scanner"]);
  }
  assert.deepEqual([...optInToolIds()].sort(), ["bandit", "checkov", "eslint-plugin-security", "gosec"]);
  for (const descriptor of TOOL_DESCRIPTORS) {
    if (descriptor.defaultEnablement === "opt-in") {
      assert.deepEqual(descriptor.profiles, []);
      assert.ok(!toolsForProfile("standard").includes(descriptor.id));
    }
  }
  assert.equal(runsHistoryScan("deep"), true);
  assert.equal(runsHistoryScan("deep-hybrid"), true);
  assert.equal(runsHistoryScan("standard"), false);
  assert.equal(profileRequestsAi("hybrid"), true);
  assert.equal(profileRequestsAi("hybrid"), true);
  assert.equal(profileRequestsAi("standard"), false);
});

test("parseEngineList validates ids and special modes", () => {
  assert.equal(parseEngineList(null), null);
  assert.equal(parseEngineList(undefined), null);
  assert.equal(parseEngineList("auto"), "auto");
  assert.equal(parseEngineList("none"), "none");
  assert.deepEqual(parseEngineList("bandit, gosec"), ["bandit", "gosec"]);
  assert.deepEqual(parseEngineList(["bandit", "checkov"]), ["bandit", "checkov"]);
  assert.throws(() => parseEngineList("bandit,unknown"), /unknown engine/i);
  assert.throws(() => parseEngineList("auto,bandit"), /auto|none/i);
});

// ── Explicit-evidence project intelligence ─────────────────────────────────

test("project intelligence detects languages/manifests with explicit evidence and excludes build/vendor output", () => {
  const root = tempDir();
  try {
    mkdirSync(join(root, "src"), { recursive: true });
    mkdirSync(join(root, "infra"), { recursive: true });
    mkdirSync(join(root, "k8s"), { recursive: true });
    mkdirSync(join(root, "node_modules", "pkg"), { recursive: true });
    mkdirSync(join(root, ".venv", "lib"), { recursive: true });
    mkdirSync(join(root, "dist"), { recursive: true });
    writeFileSync(join(root, "package.json"), JSON.stringify({ dependencies: { next: "16.0.0", react: "19.0.0" } }));
    writeFileSync(join(root, "src", "app.ts"), "export const a = 1;\n");
    writeFileSync(join(root, "src", "main.py"), "print('hello')\n");
    writeFileSync(join(root, "main.go"), "package main\nfunc main() {}\n");
    writeFileSync(join(root, "infra", "main.tf"), "resource \"aws_s3_bucket\" \"b\" {}\n");
    writeFileSync(join(root, "k8s", "deploy.yaml"), "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: demo\n");
    writeFileSync(join(root, "Dockerfile"), "FROM scratch\n");
    writeFileSync(join(root, "node_modules", "pkg", "index.js"), "x;\n");
    writeFileSync(join(root, ".venv", "lib", "x.py"), "x = 1\n");
    writeFileSync(join(root, "dist", "bundle.js"), "x;\n");
    writeFileSync(join(root, "src", "app.min.js"), "x;\n");

    const info = analyzeProject(root);
    assert.equal(info.schema, "codrevia.project-intelligence.v1");
    assert.ok(info.languages.some((item) => item.id === "python" && item.evidence.some((e) => e.kind === "source-extension")));
    assert.ok(info.languages.some((item) => item.id === "go"));
    assert.ok(info.languages.some((item) => item.id === "javascript"));
    assert.ok(info.languages.some((item) => item.id === "typescript"));
    assert.ok(info.frameworks.some((item) => item.id === "nextjs"));
    assert.ok(info.platforms.some((item) => item.id === "nextjs"));
    assert.ok(info.projectTypes.some((item) => item.id === "terraform"));
    assert.ok(info.projectTypes.some((item) => item.id === "kubernetes"));
    assert.ok(info.projectTypes.some((item) => item.id === "docker"));
    assert.equal(info.iac.terraform.length, 1);
    assert.equal(info.iac.kubernetes.length, 1);
    assert.equal(info.iac.docker.length, 1);
    assert.ok(info.recommendedEngines.includes("bandit"));
    assert.ok(info.recommendedEngines.includes("gosec"));
    assert.ok(info.recommendedEngines.includes("eslint-plugin-security"));
    assert.ok(info.recommendedEngines.includes("checkov"));
    assert.ok(info.excludedCounts["dependency-cache"] >= 2);
    assert.ok(info.excludedCounts["build-output"] >= 1);
    assert.ok(info.excludedCounts.generated >= 1);
    assert.ok(!info.excluded.some((entry) => entry.path.includes("node_modules/pkg/index.js") && entry.reason !== "dependency-cache"));
    assert.ok(info.engineReasons.checkov?.length);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("project intelligence detects .NET, Java/Kotlin/Android, Swift/iOS and Flutter/Dart evidence", () => {
  const cases: Array<{ files: Record<string, string>; expected: string; language: string }> = [
    { files: { "App.csproj": "<Project><PropertyGroup><TargetFramework>net8.0</TargetFramework></PropertyGroup></Project>", "Program.cs": "class P {}" }, expected: "dotnet-csharp", language: "csharp" },
    { files: { "pom.xml": "<project></project>", "Main.java": "class Main {}" }, expected: "java", language: "java" },
    { files: { "AndroidManifest.xml": "<manifest/>", "Main.kt": "fun main() {}" }, expected: "kotlin-android", language: "kotlin" },
    { files: { "Package.swift": "import PackageDescription", "App.swift": "struct App {}" }, expected: "swift-ios", language: "swift" },
    { files: { "pubspec.yaml": "name: demo\nenvironment:\n  sdk: flutter\n", "lib/main.dart": "void main() {}" }, expected: "flutter-dart", language: "dart" },
  ];
  for (const testCase of cases) {
    const root = tempDir("codrevia-intel-");
    try {
      for (const [path, content] of Object.entries(testCase.files)) {
        const absolute = join(root, path);
        mkdirSync(join(absolute, ".."), { recursive: true });
        writeFileSync(absolute, content);
      }
      const info = analyzeProject(root);
      assert.ok(info.projectTypes.some((item) => item.id === testCase.expected), `${testCase.expected} missing`);
      assert.ok(info.languages.some((item) => item.id === testCase.language), `${testCase.language} missing`);
    } finally {
      rmSync(root, { recursive: true, force: true });
    }
  }
});

test("project intelligence detects classic ASP.NET, NuGet manifests, TFM and Web.config evidence", () => {
  const root = tempDir("codrevia-dotnet-intel-");
  try {
    mkdirSync(join(root, "Views"), { recursive: true });
    writeFileSync(
      join(root, "Legacy.csproj"),
      '<Project ToolsVersion="15.0"><PropertyGroup><TargetFrameworkVersion>v4.8</TargetFrameworkVersion></PropertyGroup><ItemGroup><Reference Include="System.Web" /><PackageReference Include="Microsoft.EntityFrameworkCore" Version="6.0.0" /></ItemGroup></Project>',
    );
    writeFileSync(join(root, "Web.config"), '<configuration><system.web><compilation debug="false" /></system.web></configuration>');
    writeFileSync(join(root, "packages.config"), '<packages><package id="Newtonsoft.Json" version="12.0.1" targetFramework="net48" /></packages>');
    writeFileSync(join(root, "Directory.Packages.props"), '<Project><ItemGroup><PackageVersion Include="Serilog" Version="3.0.0" /></ItemGroup></Project>');
    writeFileSync(join(root, "packages.lock.json"), "{}");
    writeFileSync(join(root, "Views", "Home.cshtml"), "@model HomeModel");
    const info = analyzeProject(root);
    assert.ok(info.packageManagers.includes("nuget"));
    assert.ok(info.lockfiles.includes("packages.lock.json"));
    assert.ok(info.languages.some((item) => item.id === "csharp"));
    assert.ok(info.frameworks.some((item) => item.id === "aspnet-classic"));
    assert.ok(info.frameworks.some((item) => item.id === "ef-core"));
    assert.ok(info.frameworks.some((item) => item.id === "tfm:net48"));
    assert.ok(info.frameworks.some((item) => item.id === "central-package-management"));
    assert.ok(info.languages.some((item) => item.id === "csharp" && item.evidence.some((e) => e.kind === "lockfile")));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ── Scan planner: pure/no side effects ─────────────────────────────────────

test("planScan is side-effect free and preserves default profile engine selection", () => {
  const root = tempDir();
  try {
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "main.py"), "import os\n");
    writeFileSync(join(root, "package.json"), "{}");
    const before = readdirSync(root, { recursive: true }).sort();
    const beforeMtime = statSync(join(root, "main.py")).mtimeMs;
    const plan = planScan({ targetDir: root, profile: "standard", offline: true, toolRoot: join(root, "tools") });
    assert.equal(plan.schema, "codrevia.scan-plan.v1");
    assert.equal(plan.selectionMode, "profile");
    assert.deepEqual(plan.selectedEngineIds, ["semgrep", "trivy", "gitleaks", "osv-scanner"]);
    assert.deepEqual(readdirSync(root, { recursive: true }).sort(), before, "planning must not write files");
    assert.equal(statSync(join(root, "main.py")).mtimeMs, beforeMtime);
    assert.equal(plan.noSideEffects, true);
    assert.equal(plan.nativeChecks, true);
    // Phase 3 engines are not selected implicitly.
    assert.ok(plan.notSelectedOptInEngines.some((entry) => entry.id === "bandit"));
    assert.equal(plan.engines.some((engine) => engine.id === "bandit"), false);
    // Planning never probes binaries; missing binaries get install hints.
    assert.ok(plan.engines.every((engine) => engine.versionProbe === "not-executed-in-plan"));
    const optInPlan = planScan({ targetDir: root, profile: "light", engines: "bandit", toolRoot: join(root, "tools") });
    assert.equal(optInPlan.engines[0].id, "bandit");
    assert.equal(optInPlan.engines[0].binaryPresent, false);
    assert.match(optInPlan.engines[0].installHint ?? "", /tools install bandit/);
    // Offline mode warns about missing DBs instead of running updates.
    assert.ok(plan.limitations.some((line) => /vulnerability database/.test(line)));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("planScan --engines auto adds project-relevant engines and explains why", () => {
  const root = tempDir();
  try {
    writeFileSync(join(root, "service.py"), "import subprocess\n");
    const plan = planScan({ targetDir: root, profile: "light", engines: "auto", toolRoot: join(root, "tools") });
    assert.equal(plan.selectionMode, "auto");
    assert.ok(plan.selectedEngineIds.includes("bandit"));
    const bandit = plan.engines.find((engine) => engine.id === "bandit");
    assert.ok(bandit?.reason.includes("project evidence"));
    assert.equal(plan.engines.find((engine) => engine.id === "bandit")?.source, "auto");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("planScan refuses offline+AI and requires explicit consent for AI", () => {
  const root = tempDir();
  try {
    writeFileSync(join(root, "a.js"), "1;\n");
    const offlineAi = planScan({ targetDir: root, profile: "hybrid", offline: true, ai: true, aiConsent: true });
    assert.ok(offlineAi.limitations.some((line) => /offline mode refuses AI/.test(line)));
    assert.equal(offlineAi.ai.wouldEnable, false);
    const noConsent = planScan({ targetDir: root, profile: "hybrid", ai: true });
    assert.equal(noConsent.ai.wouldEnable, false);
    assert.ok(noConsent.ai.limitations.some((line) => /ai-consent/.test(line)));
    const onlyProfile = planScan({ targetDir: root, profile: "hybrid" });
    assert.equal(onlyProfile.ai.requested, false);
    assert.equal(onlyProfile.ai.wouldEnable, false);
    assert.ok(onlyProfile.ai.limitations.length > 0);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("resolveEnginesForScan keeps profile defaults unless --engines is provided", () => {
  const root = tempDir();
  try {
    writeFileSync(join(root, "main.go"), "package main\n");
    const defaults = resolveEnginesForScan({ targetDir: root, profile: "deep" });
    assert.deepEqual(defaults.engines, ["semgrep", "trivy", "gitleaks", "osv-scanner"]);
    assert.equal(defaults.selectionMode, "profile");
    const auto = resolveEnginesForScan({ targetDir: root, profile: "light", engines: "auto" });
    assert.deepEqual(auto.engines, ["gosec"]);
    const none = resolveEnginesForScan({ targetDir: root, profile: "deep", engines: "none" });
    assert.deepEqual(none.engines, []);
    const explicit = resolveEnginesForScan({ targetDir: root, profile: "deep", engines: "bandit,checkov" });
    assert.deepEqual(explicit.engines, ["bandit", "checkov"]);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ── Schema v2 / compatibility ──────────────────────────────────────────────

test("legacy v1 finding upgrades additively without changing id or fingerprint", () => {
  assert.equal(FINDING_SCHEMA_VERSION, 2);
  const legacy = {
    id: "legacy-id",
    fingerprint: "legacy-fp",
    source: "external-scanner",
    nativeRuleId: null,
    provenance: [{ tool: "trivy", toolVersion: "0.77.0", toolRuleId: "CVE-2099-0001" }],
    file: "package-lock.json",
    line: 12,
    severity: "high",
    confidence: "high",
    cwe: ["CWE-79"],
    cve: ["CVE-2099-0001"],
    title: "Legacy advisory",
    description: "Legacy record.",
    evidence: null,
    remediation: null,
    references: [],
    validation: "confirmed",
  } as unknown as NormalizedFinding;
  const upgraded = upgradeLegacyFinding(legacy);
  assert.equal(upgraded.id, "legacy-id");
  assert.equal(upgraded.fingerprint, "legacy-fp");
  assert.equal(upgraded.schemaVersion, 2);
  assert.equal(upgraded.engineId, "trivy");
  assert.equal(upgraded.originalRuleId, "CVE-2099-0001");
  assert.equal(upgraded.sourceProvenance?.contentId, "trivy");
  assert.deepEqual(upgraded.evidenceRef, { file: "package-lock.json", line: 12 });
  assert.deepEqual(upgraded.owasp, []);
  assert.equal(upgraded.package, null);
  // Input is not mutated.
  assert.equal((legacy as any).schemaVersion, undefined);

  const normalized = normalizeFindingRecord(legacy);
  assert.equal(normalized?.fingerprint, "legacy-fp");
  assert.equal(normalizeFindingRecord({ id: "x" }), null);
  assert.equal(upgradeFindingList([legacy, { bad: true }]).length, 1);
});

test("remote sync payload keeps compact v1 fields and additive v2 provenance", () => {
  const finding = sampleFinding({
    schemaVersion: 2,
    engineId: "bandit",
    engineVersion: "1.9.4",
    originalRuleId: "B303",
    originalSeverity: "HIGH",
    detectionMethod: "external-sast-ast",
    owasp: ["A08:2025"],
    kev: { listed: true, source: "CISA KEV", catalogVersion: "2099.01.01", dateAdded: "2099-01-01" },
  });
  const remote = toRemoteFinding(finding) as any;
  assert.equal(remote.fingerprint, "fp-123");
  assert.equal(remote.severity, "high");
  assert.equal(remote.cwe, "CWE-79");
  assert.equal(remote.cve, "CVE-2099-0001");
  assert.equal(remote.schemaVersion, 2);
  assert.equal(remote.engineId, "bandit");
  assert.equal(remote.originalRuleId, "B303");
  assert.equal(remote.owasp, "A08:2025");
  assert.equal(remote.kev.listed, true);
  const legacyRemote = toRemoteFinding(sampleFinding()) as any;
  assert.equal(legacyRemote.schemaVersion, 2);
  assert.equal(legacyRemote.fingerprint, "fp-123");
});

test("legacy v1 batch files are upgraded when read from the journal", () => {
  const root = tempDir();
  try {
    const journal = LocalJournal.start({
      root,
      targetDir: root,
      profile: "light",
      offline: true,
      aiEnabled: false,
      commitSha: null,
      fingerprint: {
        commitSha: null,
        profile: "light",
        ruleCatalog: "test",
        toolVersions: {},
        configHash: "cfg",
      },
      runId: "legacy-run",
    });
    const batch = { id: "native", kind: "native" as const, tool: null, status: "completed" as const, startedAt: null, completedAt: new Date().toISOString(), durationMs: 1, findings: 1, error: null, warnings: [] };
    journal.completeBatch(batch, [sampleFinding()]);
    // Simulate an older journal whose persisted batch record is schema v1.
    const batchPath = join(journal.dir, "batches", "native.json");
    const legacy = JSON.parse(readFileSync(batchPath, "utf8"));
    delete legacy[0].schemaVersion;
    delete legacy[0].sourceProvenance;
    delete legacy[0].evidenceRef;
    writeFileSync(batchPath, JSON.stringify(legacy));
    const loaded = readJournal("legacy-run", root);
    assert.ok(loaded);
    assert.equal(loaded.findings[0].fingerprint, "fp-123");
    assert.equal(loaded.findings[0].schemaVersion, 2);
    assert.equal(loaded.findings[0].sourceProvenance?.contentId, "trivy");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ── Correlation ────────────────────────────────────────────────────────────

test("correlation merges duplicates and preserves distinct dependency vulnerabilities", () => {
  const first = sampleFinding({ id: "a", fingerprint: "same", cve: ["CVE-2099-0001"], package: { name: "pkg", version: "1.0.0", fixedVersion: "1.0.1", ecosystem: "npm" } });
  const dup = sampleFinding({ id: "b", fingerprint: "other-fp", cve: ["CVE-2099-0001"], provenance: [{ tool: "osv-scanner", toolVersion: "2.3.0", toolRuleId: "CVE-2099-0001" }], severity: "medium", package: { name: "pkg", version: "1.0.0", fixedVersion: "1.0.1", ecosystem: "npm" } });
  const other = sampleFinding({ id: "c", fingerprint: "other", cve: ["CVE-2099-0002"], title: "Other vuln", package: { name: "pkg", version: "1.0.0", fixedVersion: "1.1.0", ecosystem: "npm" } });
  const correlated = correlateFindings([first, dup, other]);
  assert.equal(correlated.findings.length, 2);
  assert.equal(correlated.duplicateCount, 1);
  const merged = correlated.findings.find((finding) => finding.cve.includes("CVE-2099-0001"))!;
  assert.equal(merged.severity, "high");
  assert.equal(merged.provenance.length, 2);
  const second = correlated.findings.find((finding) => finding.cve.includes("CVE-2099-0002"))!;
  assert.notEqual(second.fingerprint, merged.fingerprint);
});

test("correlation preserves both Semgrep rule identities and raw provenance when two CWE-78 rules share a file and line", () => {
  const make = (ruleId: string, confidence: NormalizedFinding["confidence"], severity: NormalizedFinding["severity"]) =>
    sampleFinding({
      id: ruleId,
      fingerprint: `fp-${ruleId}`,
      source: "external-scanner",
      provenance: [
        {
          tool: "semgrep",
          toolVersion: "1.189.0",
          toolRuleId: ruleId,
          raw: { check_id: ruleId, severity: "ERROR" },
        },
      ],
      file: "codrevia-command-injection-request-input.positive.js",
      line: 1,
      severity,
      confidence,
      cwe: ["CWE-78"],
      cve: [],
      cvss: null,
      title: ruleId,
      description: `Semgrep rule ${ruleId}`,
      remediation: null,
      validation: "confirmed",
      originalRuleId: ruleId,
      engineId: "semgrep",
      engineVersion: "1.189.0",
    });
  const first = make("codrevia-child-process-shell-string", "medium", "medium");
  const second = make("codrevia-command-injection-request-input", "high", "high");
  const correlated = correlateFindings([first, second]);
  assert.equal(correlated.findings.length, 1);
  assert.equal(correlated.duplicateCount, 1);
  const merged = correlated.findings[0];
  // The first finding remains primary, but the merge keeps the strongest
  // severity/confidence and every contributing rule identity and raw record.
  assert.equal(merged.originalRuleId, "codrevia-child-process-shell-string");
  assert.equal(merged.title, "codrevia-child-process-shell-string");
  assert.equal(merged.severity, "high");
  assert.equal(merged.confidence, "high");
  assert.deepEqual(merged.cwe, ["CWE-78"]);
  assert.equal(merged.correlationKey, "loc|codrevia-command-injection-request-input.positive.js|1|cwe|CWE-78");
  assert.deepEqual(
    merged.provenance.map((entry) => entry.toolRuleId).sort(),
    ["codrevia-child-process-shell-string", "codrevia-command-injection-request-input"],
  );
  assert.deepEqual(
    merged.provenance.map((entry) => (entry.raw as { check_id: string }).check_id).sort(),
    ["codrevia-child-process-shell-string", "codrevia-command-injection-request-input"],
  );
  assert.equal(merged.provenance.length, 2);
  assert.equal(new Set(merged.provenance.map((entry) => entry.toolRuleId)).size, 2);
});

test("adversarial 1: adjacent SQLi findings with different sources/sinks stay separate", () => {
  const first = sampleFinding({
    id: "sqli-1",
    fingerprint: "fp-sqli-1",
    file: "src/Orders.cs",
    line: 10,
    cwe: ["CWE-89"],
    cve: [],
    originalRuleId: "sec-dataflow-dotnet-sql-injection",
    provenance: [{ tool: "codrevia-dataflow", toolVersion: null, toolRuleId: "sec-dataflow-dotnet-sql-injection" }],
    evidence: "ExecuteSqlRaw(customerQuery)",
    analysis: {
      engine: "codrevia-dataflow",
      status: "strong-evidence",
      endpoint: "src/Orders.cs:8:FindCustomer",
      path: [
        { kind: "source", file: "src/Orders.cs", line: 8, method: "FindCustomer", evidence: "customerQuery" },
        { kind: "sink", file: "src/Orders.cs", line: 10, method: "FindCustomer", evidence: "ExecuteSqlRaw(customerQuery)" },
      ],
      guards: [],
      sanitizers: [],
      limitations: [],
    },
  });
  const second = sampleFinding({
    id: "sqli-2",
    fingerprint: "fp-sqli-2",
    file: "src/Orders.cs",
    line: 12,
    cwe: ["CWE-89"],
    cve: [],
    originalRuleId: "sec-dataflow-dotnet-sql-injection",
    provenance: [{ tool: "codrevia-dataflow", toolVersion: null, toolRuleId: "sec-dataflow-dotnet-sql-injection" }],
    evidence: "ExecuteSqlRaw(invoiceFilter)",
    analysis: {
      engine: "codrevia-dataflow",
      status: "strong-evidence",
      endpoint: "src/Orders.cs:11:FindInvoice",
      path: [
        { kind: "source", file: "src/Orders.cs", line: 11, method: "FindInvoice", evidence: "invoiceFilter" },
        { kind: "sink", file: "src/Orders.cs", line: 12, method: "FindInvoice", evidence: "ExecuteSqlRaw(invoiceFilter)" },
      ],
      guards: [],
      sanitizers: [],
      limitations: [],
    },
  });
  const correlated = correlateFindings([first, second]);
  assert.equal(correlated.findings.length, 2);
  assert.equal(correlated.duplicateCount, 0);
});

test("adversarial 2: same-CWE vulnerabilities in different methods stay separate", () => {
  const first = sampleFinding({
    id: "cwe-m1",
    fingerprint: "fp-cwe-m1",
    file: "src/Repo.cs",
    line: 15,
    cwe: ["CWE-89"],
    cve: [],
    originalRuleId: "sec-dataflow-dotnet-sql-injection",
    provenance: [{ tool: "codrevia-dataflow", toolVersion: null, toolRuleId: "sec-dataflow-dotnet-sql-injection" }],
    analysis: {
      engine: "codrevia-dataflow",
      status: "strong-evidence",
      endpoint: null,
      path: [{ kind: "sink", file: "src/Repo.cs", line: 15, method: "DeleteById", evidence: "ExecuteSqlRaw(idSql)" }],
      guards: [],
      sanitizers: [],
      limitations: [],
    },
  });
  const second = sampleFinding({
    id: "cwe-m2",
    fingerprint: "fp-cwe-m2",
    file: "src/Repo.cs",
    line: 45,
    cwe: ["CWE-89"],
    cve: [],
    originalRuleId: "sec-dataflow-dotnet-sql-injection",
    provenance: [{ tool: "codrevia-dataflow", toolVersion: null, toolRuleId: "sec-dataflow-dotnet-sql-injection" }],
    analysis: {
      engine: "codrevia-dataflow",
      status: "strong-evidence",
      endpoint: null,
      path: [{ kind: "sink", file: "src/Repo.cs", line: 45, method: "SearchByName", evidence: "ExecuteSqlRaw(nameSql)" }],
      guards: [],
      sanitizers: [],
      limitations: [],
    },
  });
  const correlated = correlateFindings([first, second]);
  assert.equal(correlated.findings.length, 2);
  assert.equal(correlated.duplicateCount, 0);
});

test("adversarial 3: duplicate scanner evidence for the same operation merges", () => {
  const first = sampleFinding({
    id: "dup-op-1",
    fingerprint: "fp-dup-op-1",
    file: "src/Cmd.cs",
    line: 22,
    cwe: ["CWE-78"],
    cve: [],
    originalRuleId: "sec-injection-dotnet-process-shell",
    provenance: [{ tool: "codrevia-native", toolVersion: null, toolRuleId: "sec-injection-dotnet-process-shell" }],
    evidence: "Process.Start(userArgs)",
    severity: "medium",
  });
  const second = sampleFinding({
    id: "dup-op-2",
    fingerprint: "fp-dup-op-2",
    file: "src/Cmd.cs",
    line: 22,
    cwe: ["CWE-78"],
    cve: [],
    originalRuleId: "sec-injection-dotnet-process-shell",
    provenance: [{ tool: "semgrep", toolVersion: "1.189.0", toolRuleId: "sec-injection-dotnet-process-shell" }],
    evidence: "Process.Start(userArgs)",
    severity: "high",
  });
  const correlated = correlateFindings([first, second]);
  assert.equal(correlated.findings.length, 1);
  assert.equal(correlated.duplicateCount, 1);
  assert.equal(correlated.findings[0].severity, "high");
  assert.equal(correlated.findings[0].provenance.length, 2);
});

test("adversarial 4: native and Semgrep findings on the same operation preserve both rule IDs and provenance", () => {
  const native = sampleFinding({
    id: "nat-1",
    fingerprint: "fp-nat-1",
    source: "native",
    nativeRuleId: "sec-injection-dotnet-process-shell",
    originalRuleId: "sec-injection-dotnet-process-shell",
    provenance: [{ tool: "codrevia-native", toolVersion: null, toolRuleId: "sec-injection-dotnet-process-shell" }],
    file: "src/Exec.cs",
    line: 30,
    cwe: ["CWE-78"],
    cve: [],
    evidence: "Process.Start(cmdInput)",
  });
  const semgrep = sampleFinding({
    id: "sem-1",
    fingerprint: "fp-sem-1",
    source: "external-scanner",
    originalRuleId: "codrevia-command-injection-request-input",
    provenance: [{ tool: "semgrep", toolVersion: "1.189.0", toolRuleId: "codrevia-command-injection-request-input" }],
    file: "src/Exec.cs",
    line: 30,
    cwe: ["CWE-78"],
    cve: [],
    evidence: "Process.Start(cmdInput)",
  });
  const correlated = correlateFindings([native, semgrep]);
  assert.equal(correlated.findings.length, 1);
  assert.equal(correlated.duplicateCount, 1);
  const merged = correlated.findings[0];
  assert.deepEqual(
    merged.provenance.map((entry) => entry.toolRuleId).sort(),
    ["codrevia-command-injection-request-input", "sec-injection-dotnet-process-shell"],
  );
  assert.deepEqual(
    merged.provenance.map((entry) => entry.tool).sort(),
    ["codrevia-native", "semgrep"],
  );
});

test("adversarial 5: one vulnerability reached via multiple paths merges and retains all paths", () => {
  const pathA = sampleFinding({
    id: "mp-1",
    fingerprint: "fp-mp-1",
    file: "src/OrderRepo.cs",
    line: 13,
    cwe: ["CWE-89"],
    cve: [],
    originalRuleId: "sec-dataflow-dotnet-sql-injection",
    provenance: [{ tool: "codrevia-dataflow", toolVersion: null, toolRuleId: "sec-dataflow-dotnet-sql-injection" }],
    analysis: {
      engine: "codrevia-dataflow",
      status: "potential",
      endpoint: "src/OrdersController.cs:10:Create",
      path: [
        { kind: "source", file: "src/OrdersController.cs", line: 10, method: "Create", evidence: "dto.Notes" },
        { kind: "sink", file: "src/OrderRepo.cs", line: 13, method: "SaveRawAsync", evidence: "ExecuteSqlRawAsync(sql)" },
      ],
      guards: [],
      sanitizers: [],
      limitations: [],
    },
  });
  const pathB = sampleFinding({
    id: "mp-2",
    fingerprint: "fp-mp-2",
    file: "src/OrderRepo.cs",
    line: 13,
    cwe: ["CWE-89"],
    cve: [],
    originalRuleId: "sec-dataflow-dotnet-sql-injection",
    provenance: [{ tool: "codrevia-dataflow", toolVersion: null, toolRuleId: "sec-dataflow-dotnet-sql-injection" }],
    analysis: {
      engine: "codrevia-dataflow",
      status: "strong-evidence",
      endpoint: "src/AdminOrdersController.cs:14:Import",
      path: [
        { kind: "source", file: "src/AdminOrdersController.cs", line: 14, method: "Import", evidence: "batchDto.Notes" },
        { kind: "propagation", file: "src/OrderService.cs", line: 18, method: "ImportAsync", evidence: "SaveRawAsync(batchDto)" },
        { kind: "sink", file: "src/OrderRepo.cs", line: 13, method: "SaveRawAsync", evidence: "ExecuteSqlRawAsync(sql)" },
      ],
      guards: [],
      sanitizers: [],
      limitations: [],
    },
  });
  const correlated = correlateFindings([pathA, pathB]);
  assert.equal(correlated.findings.length, 1);
  assert.equal(correlated.duplicateCount, 1);
  const merged = correlated.findings[0];
  assert.equal(merged.analysis?.status, "strong-evidence");
  assert.equal(merged.analysis?.paths?.length, 2);
  assert.equal(merged.analysis?.endpoints?.length, 2);
});

test("adversarial 6: separate endpoints sharing a CWE stay separate", () => {
  const first = sampleFinding({
    id: "ep-1",
    fingerprint: "fp-ep-1",
    file: "src/AdminController.cs",
    line: 12,
    cwe: ["CWE-862"],
    cve: [],
    originalRuleId: "sec-authz-permit-all-sensitive",
    provenance: [{ tool: "codrevia-dataflow", toolVersion: null, toolRuleId: "sec-authz-permit-all-sensitive" }],
    analysis: {
      engine: "codrevia-dataflow",
      status: "strong-evidence",
      endpoint: "src/AdminController.cs:12:DeleteUser",
      path: [{ kind: "source", file: "src/AdminController.cs", line: 12, method: "DeleteUser", evidence: "[AllowAnonymous]" }],
      guards: [],
      sanitizers: [],
      limitations: [],
    },
  });
  const second = sampleFinding({
    id: "ep-2",
    fingerprint: "fp-ep-2",
    file: "src/AdminController.cs",
    line: 24,
    cwe: ["CWE-862"],
    cve: [],
    originalRuleId: "sec-authz-permit-all-sensitive",
    provenance: [{ tool: "codrevia-dataflow", toolVersion: null, toolRuleId: "sec-authz-permit-all-sensitive" }],
    analysis: {
      engine: "codrevia-dataflow",
      status: "strong-evidence",
      endpoint: "src/AdminController.cs:24:ExportAudit",
      path: [{ kind: "source", file: "src/AdminController.cs", line: 24, method: "ExportAudit", evidence: "[AllowAnonymous]" }],
      guards: [],
      sanitizers: [],
      limitations: [],
    },
  });
  const correlated = correlateFindings([first, second]);
  assert.equal(correlated.findings.length, 2);
  assert.equal(correlated.duplicateCount, 0);
});

test("adversarial 7: same file and adjacent lines without root-cause evidence stay separate", () => {
  const first = sampleFinding({
    id: "adj-1",
    fingerprint: "fp-adj-1",
    file: "src/Mixed.cs",
    line: 10,
    cwe: ["CWE-79"],
    cve: [],
    originalRuleId: "rule-alpha",
    provenance: [{ tool: "semgrep", toolVersion: "1.189.0", toolRuleId: "rule-alpha" }],
    evidence: "WriteAlpha(firstValue)",
  });
  const second = sampleFinding({
    id: "adj-2",
    fingerprint: "fp-adj-2",
    file: "src/Mixed.cs",
    line: 12,
    cwe: ["CWE-79"],
    cve: [],
    originalRuleId: "rule-beta",
    provenance: [{ tool: "semgrep", toolVersion: "1.189.0", toolRuleId: "rule-beta" }],
    evidence: "WriteBeta(secondValue)",
  });
  const correlated = correlateFindings([first, second]);
  assert.equal(correlated.findings.length, 2);
  assert.equal(correlated.duplicateCount, 0);
});

test("adversarial 8: correlated multi-scanner findings preserve all origin locations", () => {
  const dataflow = sampleFinding({
    id: "loc-df",
    fingerprint: "fp-loc-df",
    source: "native",
    nativeRuleId: "sec-dataflow-dotnet-deserialization",
    originalRuleId: "sec-dataflow-dotnet-deserialization",
    provenance: [{ tool: "codrevia-dataflow", toolVersion: null, toolRuleId: "sec-dataflow-dotnet-deserialization" }],
    file: "src/IntegrationService.cs",
    line: 18,
    cwe: ["CWE-502"],
    cve: [],
    evidence: "JsonConvert.DeserializeObject<object>(payload, settings)",
    analysis: {
      engine: "codrevia-dataflow",
      status: "strong-evidence",
      endpoint: null,
      path: [
        { kind: "propagation", file: "src/IntegrationService.cs", line: 17, method: "ParsePayload", evidence: "TypeNameHandling = TypeNameHandling.All" },
        { kind: "sink", file: "src/IntegrationService.cs", line: 18, method: "ParsePayload", evidence: "JsonConvert.DeserializeObject<object>(payload, settings)" },
      ],
      guards: [],
      sanitizers: [],
      limitations: [],
    },
  });
  const native = sampleFinding({
    id: "loc-nat",
    fingerprint: "fp-loc-nat",
    source: "native",
    nativeRuleId: "sec-deser-php-java-dotnet-ruby",
    originalRuleId: "sec-deser-php-java-dotnet-ruby",
    provenance: [{ tool: "codrevia-native", toolVersion: null, toolRuleId: "sec-deser-php-java-dotnet-ruby" }],
    file: "src/IntegrationService.cs",
    line: 17,
    cwe: ["CWE-502"],
    cve: [],
    evidence: "new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All }",
  });
  const correlated = correlateFindings([native, dataflow]);
  assert.equal(correlated.findings.length, 1);
  assert.equal(correlated.duplicateCount, 1);
  const merged = correlated.findings[0];
  const lines = (merged.relatedLocations ?? []).map((entry) => `${entry.file}:${entry.line}`).sort();
  assert.deepEqual(lines, ["src/IntegrationService.cs:17", "src/IntegrationService.cs:18"]);
  assert.equal(correlated.groups.length, 1);
  assert.equal(correlated.groups[0].locations.length, 2);
});

test("correlation never merges unrelated non-dependency findings that only share a CVE", () => {
  const first = sampleFinding({
    id: "no-pkg-1",
    fingerprint: "fp-no-pkg-1",
    file: "src/ServiceA.cs",
    line: 12,
    cwe: ["CWE-89"],
    cve: ["CVE-2099-0001"],
    ghsa: ["GHSA-2099-0001-aaaa"],
    package: null,
    packageIdentity: null,
    provenance: [{ tool: "scanner-a", toolVersion: "1.0.0", toolRuleId: "CVE-2099-0001" }],
  });
  const second = sampleFinding({
    id: "no-pkg-2",
    fingerprint: "fp-no-pkg-2",
    file: "src/ServiceB.cs",
    line: 44,
    cwe: ["CWE-89"],
    cve: ["CVE-2099-0001"],
    ghsa: ["GHSA-2099-0001-aaaa"],
    package: null,
    packageIdentity: null,
    provenance: [{ tool: "scanner-b", toolVersion: "2.0.0", toolRuleId: "CVE-2099-0001" }],
  });
  const correlated = correlateFindings([first, second]);
  assert.equal(correlated.findings.length, 2);
  assert.equal(correlated.duplicateCount, 0);
});

test("dependency correlation merges genuine duplicates across scanners and separates different versions/ecosystems", () => {
  const trivy = sampleFinding({
    id: "dep-trivy",
    fingerprint: "fp-dep-trivy",
    file: "src/App/App.csproj",
    line: 1,
    severity: "high",
    confidence: "medium",
    cvss: 8.1,
    cve: ["CVE-2099-1234"],
    ghsa: [],
    cwe: [],
    originalRuleId: "CVE-2099-1234",
    provenance: [{ tool: "trivy", toolVersion: "0.77.0", toolRuleId: "CVE-2099-1234" }],
    package: { name: "Newtonsoft.Json", version: "12.0.3", fixedVersion: "13.0.1", ecosystem: "nuget" },
    packageIdentity: { ecosystem: "nuget", name: "Newtonsoft.Json", version: "12.0.3", purl: "pkg:nuget/Newtonsoft.Json@12.0.3" },
  });
  const osv = sampleFinding({
    id: "dep-osv",
    fingerprint: "fp-dep-osv",
    file: "Directory.Packages.props",
    line: 5,
    severity: "critical",
    confidence: "high",
    cvss: 9.0,
    cve: ["CVE-2099-1234"],
    ghsa: ["GHSA-1234-5678-90ab"],
    cwe: [],
    originalRuleId: "GHSA-1234-5678-90ab",
    provenance: [{ tool: "osv-scanner", toolVersion: "2.3.0", toolRuleId: "GHSA-1234-5678-90ab" }],
    package: { name: "Newtonsoft.Json", version: "12.0.3", fixedVersion: "13.0.1", ecosystem: "nuget" },
    packageIdentity: { ecosystem: "nuget", name: "Newtonsoft.Json", version: "12.0.3", purl: "pkg:nuget/Newtonsoft.Json@12.0.3" },
  });
  const differentVersion = sampleFinding({
    id: "dep-ver",
    fingerprint: "fp-dep-ver",
    file: "src/Legacy/Legacy.csproj",
    line: 1,
    severity: "high",
    cve: ["CVE-2099-1234"],
    cwe: [],
    provenance: [{ tool: "trivy", toolVersion: "0.77.0", toolRuleId: "CVE-2099-1234" }],
    package: { name: "Newtonsoft.Json", version: "11.0.2", fixedVersion: "13.0.1", ecosystem: "nuget" },
    packageIdentity: { ecosystem: "nuget", name: "Newtonsoft.Json", version: "11.0.2" },
  });
  const differentEcosystem = sampleFinding({
    id: "dep-eco",
    fingerprint: "fp-dep-eco",
    file: "package-lock.json",
    line: 1,
    severity: "high",
    cve: ["CVE-2099-1234"],
    cwe: [],
    provenance: [{ tool: "trivy", toolVersion: "0.77.0", toolRuleId: "CVE-2099-1234" }],
    package: { name: "Newtonsoft.Json", version: "12.0.3", fixedVersion: "13.0.1", ecosystem: "npm" },
    packageIdentity: { ecosystem: "npm", name: "Newtonsoft.Json", version: "12.0.3" },
  });

  const correlated = correlateFindings([trivy, osv, differentVersion, differentEcosystem]);
  assert.equal(correlated.findings.length, 3);
  assert.equal(correlated.duplicateCount, 1);

  const merged = correlated.findings.find(
    (finding) => finding.package?.ecosystem === "nuget" && finding.package?.version === "12.0.3",
  )!;
  assert.ok(merged);
  assert.equal(merged.severity, "critical");
  assert.equal(merged.confidence, "high");
  assert.equal(merged.cvss, 9.0);
  assert.deepEqual(merged.cve, ["CVE-2099-1234"]);
  assert.deepEqual(merged.ghsa, ["GHSA-1234-5678-90ab"]);
  assert.deepEqual(merged.provenance.map((entry) => entry.tool).sort(), ["osv-scanner", "trivy"]);
  assert.deepEqual(merged.provenance.map((entry) => entry.toolRuleId).sort(), ["CVE-2099-1234", "GHSA-1234-5678-90ab"]);
  assert.equal(merged.packageIdentity?.purl, "pkg:nuget/Newtonsoft.Json@12.0.3");
  assert.equal(merged.correlationKey, "dep|nuget|Newtonsoft.Json|12.0.3|CVE-2099-1234+GHSA-1234-5678-90ab");
});

// ── KEV enrichment ─────────────────────────────────────────────────────────

test("KEV parser validates entries, drops prose and hashes the safe subset", () => {
  const raw = JSON.parse(readFileSync(join(import.meta.dirname, "fixtures", "kev-catalog.json"), "utf8"));
  const catalog = parseKevCatalog(raw);
  assert.ok(catalog);
  assert.equal(catalog.source, "CISA KEV");
  assert.equal(catalog.catalogVersion, "2099.01.01");
  assert.equal(catalog.entries.length, 2);
  assert.match(catalog.sha256, /^[0-9a-f]{64}$/);
  assert.equal((catalog.entries[0] as any).shortDescription, undefined);
  assert.equal(parseKevCatalog({ nope: true }), null);
});

test("KEV enrichment marks only listed CVEs and never changes severity/confidence/validation", () => {
  const raw = JSON.parse(readFileSync(join(import.meta.dirname, "fixtures", "kev-catalog.json"), "utf8"));
  const catalog = parseKevCatalog(raw)!;
  const listed = sampleFinding({ cve: ["CVE-2099-0001"] });
  const unlisted = sampleFinding({ id: "id-2", fingerprint: "fp-2", cve: ["CVE-2099-9999"] });
  const before = JSON.stringify({ severity: listed.severity, confidence: listed.confidence, validation: listed.validation, cve: listed.cve });
  const result = enrichFindingsWithKev([listed, unlisted], catalog);
  assert.equal(result.enrichedCount, 1);
  assert.equal(result.catalogVersion, "2099.01.01");
  const enriched = result.findings[0];
  assert.equal(enriched.kev?.listed, true);
  assert.equal(enriched.kev?.source, "CISA KEV");
  assert.equal(enriched.kev?.catalogVersion, "2099.01.01");
  assert.equal(enriched.kev?.vendorProject, "Synthetic Vendor");
  assert.equal(JSON.stringify({ severity: enriched.severity, confidence: enriched.confidence, validation: enriched.validation, cve: enriched.cve }), before);
  assert.equal(result.findings[1].kev ?? null, null);
  // Re-enrichment is deterministic.
  assert.deepEqual(enrichFindingsWithKev(result.findings, catalog).findings, result.findings);
});

test("KEV cache read rejects missing/invalid files and update refuses offline or non-official URLs", async () => {
  const root = tempDir();
  const savedCache = process.env.CODREVIA_KEV_CACHE;
  process.env.CODREVIA_KEV_CACHE = join(root, "kev.json");
  try {
    assert.equal(readKevCatalog(join(root, "missing.json")), null);
    writeFileSync(join(root, "invalid.json"), "{not json");
    assert.equal(readKevCatalog(join(root, "invalid.json")), null);
    assert.equal(readKevCatalog(join(root, "missing-dir", "kev.json")), null);

    let fetched = false;
    const fetchImpl = (async () => {
      fetched = true;
      return new Response("{}");
    }) as unknown as typeof fetch;
    const offline = await updateKevCatalog({ offline: true, fetchImpl });
    assert.equal(offline.ok, false);
    assert.match(offline.error ?? "", /offline/);
    assert.equal(fetched, false);

    const badHost = await updateKevCatalog({ url: "https://example.com/kev.json", fetchImpl });
    assert.equal(badHost.ok, false);
    assert.match(badHost.error ?? "", /official/);
    assert.equal(fetched, false);

    assert.equal(CISA_KEV_URL, "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json");
  } finally {
    if (savedCache === undefined) delete process.env.CODREVIA_KEV_CACHE;
    else process.env.CODREVIA_KEV_CACHE = savedCache;
    rmSync(root, { recursive: true, force: true });
  }
});

// ── Metadata mappings ──────────────────────────────────────────────────────

test("metadata mappings are curated, valid and conservative", () => {
  assert.ok(Object.keys(CURATED_CWE_MAPPINGS).length >= 15);
  for (const [cwe, entry] of Object.entries(CURATED_CWE_MAPPINGS)) {
    assert.match(cwe, /^CWE-\d+$/);
    for (const owasp of entry.owasp ?? []) assert.match(owasp, /^A\d{2}:20\d{2}$/);
    for (const capec of entry.capec ?? []) assert.match(capec, /^CAPEC-\d+$/);
    for (const attack of entry.attack ?? []) assert.match(attack, /^T\d{4}(?:\.\d{3})?$/);
  }
  for (const rule of Object.keys(ESLINT_SECURITY_RULE_MAPPINGS)) assert.ok(rule.startsWith("security/"));
  const mapped = mappingForCwes(["CWE-78", "CWE-9999", "garbage", "CWE-78"]);
  assert.deepEqual(mapped.cwe, ["CWE-78", "CWE-9999"]);
  assert.deepEqual(mapped.owasp, ["A03:2025"]);
  assert.deepEqual(mapped.attack, ["T1059"]);
  assert.deepEqual(mappingForCwes(["CWE-9999"]).owasp, []);
  assert.deepEqual(mappingForEslintRule("security/detect-child-process").cwe, ["CWE-78"]);
  assert.deepEqual(mappingForEslintRule("not/a-security-rule").cwe, []);
  const enriched = enrichTaxonomy({ cwe: ["CWE-78"], owasp: ["A03:2025", "invalid"], capec: ["bad"], attack: ["T1059", "nope"] });
  assert.deepEqual(enriched.owasp, ["A03:2025"]);
  assert.deepEqual(enriched.capec, ["CAPEC-88"]);
  assert.deepEqual(enriched.attack, ["T1059"]);
});

// ── Phase 3 adapters via fake binaries (no downloads, no real tools) ───────

function withFakeTool<T>(name: string, scriptBody: string, run: (binDir: string, root: string) => Promise<T>): Promise<T> {
  const root = tempDir("codrevia-fake-");
  const binDir = join(root, "bin");
  mkdirSync(binDir, { recursive: true });
  writeExecutable(join(binDir, name), `#!/bin/sh\n${scriptBody}\n`);
  const previous = process.env.CODREVIA_TOOL_DIR;
  process.env.CODREVIA_TOOL_DIR = binDir;
  return run(binDir, root).finally(() => {
    if (previous === undefined) delete process.env.CODREVIA_TOOL_DIR;
    else process.env.CODREVIA_TOOL_DIR = previous;
    rmSync(root, { recursive: true, force: true });
  });
}

test("bandit adapter normalizes a JSON report into schema v2 findings", async () => {
  const script = `if [ "$1" = "--version" ]; then echo "bandit 1.9.4"; exit 0; fi
cat <<'JSON'
{"results":[{"filename":"app.py","line_number":3,"test_id":"B602","test_name":"subprocess_popen_with_shell_equals_true","issue_severity":"HIGH","issue_confidence":"HIGH","issue_cwe":{"id":78},"issue_text":"Synthetic evaluator finding.","more_info":"https://bandit.readthedocs.io/en/latest/plugins/b602.html"}],"errors":[]}
JSON
exit 1`;
  await withFakeTool("bandit", script, async (_bin, root) => {
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "app.py"), "import subprocess\nx = 1\nsubprocess.Popen(cmd, shell=True)\n");
    const summary = await runLocalScan({ targetDir: target, profile: "light", engines: "bandit", skipNative: true, toolRoot: root, journalRoot: join(root, "runs") });
    assert.equal(summary.scanners.length, 1);
    assert.equal(summary.scanners[0].tool, "bandit");
    assert.equal(summary.scanners[0].status, "ok");
    assert.equal(summary.scanners[0].version, "1.9.4");
    assert.equal(summary.findings.length, 1);
    const finding = summary.findings[0];
    assert.equal(finding.schemaVersion, 2);
    assert.equal(finding.engineId, "bandit");
    assert.equal(finding.originalRuleId, "B602");
    assert.equal(finding.originalSeverity, "HIGH");
    assert.deepEqual(finding.cwe, ["CWE-78"]);
    assert.ok(finding.owasp?.includes("A03:2025"));
    assert.equal(finding.sourceProvenance?.contentId, "bandit-rules");
    assert.equal(finding.validation, "confirmed");
    assert.equal(summary.status, "completed");
  });
});

test("gosec adapter normalizes findings and does not run when unavailable", async () => {
  const script = `if [ "$1" = "-version" ]; then echo "Version: 2.30.0"; exit 0; fi
printf '{"Issues":[{"severity":"MEDIUM","confidence":"HIGH","rule_id":"G104","details":"Synthetic unchecked error","file":"%s/main.go","line":"7","column":"2","cwe":{"id":"703"}}],"GolangErrors":[]}\n' "$(pwd)"
exit 1`;
  await withFakeTool("gosec", script, async (_bin, root) => {
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "main.go"), "package main\nfunc main() {\n}\n");
    const summary = await runLocalScan({ targetDir: target, profile: "light", engines: "gosec", skipNative: true, toolRoot: root, journalRoot: join(root, "runs") });
    assert.equal(summary.scanners[0].status, "ok");
    assert.equal(summary.scanners[0].version, "2.30.0");
    assert.equal(summary.findings.length, 1);
    // Absolute scanner paths are re-anchored to the repo when inside the root.
    assert.equal(summary.findings[0].file, "main.go");
    assert.equal(summary.findings[0].originalRuleId, "G104");
    assert.deepEqual(summary.findings[0].cwe, ["CWE-703"]);
  });

  // Missing binary: reported as skipped/unavailable, never silently clean.
  const root = tempDir();
  try {
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "main.go"), "package main\n");
    const previous = process.env.CODREVIA_TOOL_DIR;
    process.env.CODREVIA_TOOL_DIR = join(root, "empty-bin");
    try {
      const summary = await runLocalScan({ targetDir: target, profile: "light", engines: "gosec", skipNative: true, toolRoot: root, journalRoot: join(root, "runs") });
      assert.equal(summary.scanners[0].status, "unavailable");
      assert.notEqual(summary.status, "completed");
      assert.ok(summary.limitations.some((line) => /gosec/.test(line)));
    } finally {
      if (previous === undefined) delete process.env.CODREVIA_TOOL_DIR;
      else process.env.CODREVIA_TOOL_DIR = previous;
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("eslint security lint warnings stay low-confidence potential heuristics", async () => {
  const script = `if [ "$1" = "--version" ]; then echo "eslint-plugin-security 4.2.1"; exit 0; fi
cat <<'JSON'
[{"filePath":"src/run.js","messages":[{"ruleId":"security/detect-child-process","severity":2,"message":"Synthetic child process warning","line":2,"column":1},{"ruleId":"security/detect-eval-with-expression","severity":1,"message":"Synthetic eval warning","line":3,"column":1}]}]
JSON
exit 1`;
  await withFakeTool("eslint-plugin-security", script, async (_bin, root) => {
    const target = join(root, "project");
    mkdirSync(join(target, "src"), { recursive: true });
    writeFileSync(join(target, "src", "run.js"), "const cp = require('child_process');\ncp.exec(x);\neval(y);\n");
    const summary = await runLocalScan({ targetDir: target, profile: "light", engines: "eslint-plugin-security", skipNative: true, toolRoot: root, journalRoot: join(root, "runs") });
    assert.equal(summary.findings.length, 2);
    for (const finding of summary.findings) {
      assert.equal(finding.validation, "potential");
      assert.equal(finding.confidence, "low");
      assert.ok(finding.severity === "low" || finding.severity === "medium");
      assert.notEqual(finding.severity, "high");
      assert.equal(finding.detectionMethod, "external-lint-heuristic");
    }
    const errorRule = summary.findings.find((finding) => finding.originalRuleId === "security/detect-child-process")!;
    assert.equal(errorRule.severity, "medium");
    assert.deepEqual(errorRule.cwe, ["CWE-78"]);
    const warnRule = summary.findings.find((finding) => finding.originalRuleId === "security/detect-eval-with-expression")!;
    assert.equal(warnRule.severity, "low");
  });
});

test("checkov adapter normalizes IaC failures and skips download flag is passed", async () => {
  const script = `if [ "$1" = "--version" ]; then echo "3.4.15"; exit 0; fi
if [ "$1" = "--check-saw" ]; then exit 0; fi
printf '%s\\n' "$@" > args.txt
cat <<'JSON'
{"results":{"failed_checks":[{"check_id":"CKV_DOCKER_2","check_name":"Ensure healthcheck exists","file_path":"/Dockerfile","file_line_range":[1,3],"resource":"FROM node:20","severity":"HIGH"}]}}
JSON
exit 1`;
  await withFakeTool("checkov", script, async (_bin, root) => {
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "Dockerfile"), "FROM node:20\nRUN npm install\nCMD node app.js\n");
    // The fake writes args.txt in its cwd (target); remove afterwards by temp dir cleanup.
    const summary = await runLocalScan({ targetDir: target, profile: "light", engines: "checkov", skipNative: true, toolRoot: root, journalRoot: join(root, "runs") });
    assert.equal(summary.scanners[0].tool, "checkov");
    assert.equal(summary.scanners[0].status, "ok");
    assert.equal(summary.scanners[0].version, "3.4.15");
    assert.equal(summary.findings.length, 1);
    const finding = summary.findings[0];
    assert.equal(finding.originalRuleId, "CKV_DOCKER_2");
    assert.equal(finding.file, "Dockerfile");
    assert.equal(finding.line, 1);
    assert.equal(finding.endLine, 3);
    assert.deepEqual(finding.cwe, []);
    assert.equal(finding.severity, "high");
    const args = readFileSync(join(target, "args.txt"), "utf8");
    assert.ok(args.includes("--skip-download"));
    assert.ok(args.includes("--framework"));
    assert.ok(args.includes("terraform,kubernetes,dockerfile"));
  });
});

test("scanner failures, timeouts and invalid output are never reported as clean success", async () => {
  // Invalid JSON: exits 1 but no parseable report.
  await withFakeTool("bandit", `if [ "$1" = "--version" ]; then echo "bandit 1.9.4"; exit 0; fi\necho "not json"\nexit 1`, async (_bin, root) => {
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "app.py"), "print('x')\n");
    const summary = await runLocalScan({ targetDir: target, profile: "light", engines: "bandit", skipNative: true, toolRoot: root, journalRoot: join(root, "runs") });
    assert.equal(summary.scanners[0].status, "failed");
    assert.notEqual(summary.status, "completed");
    assert.ok(summary.scanners[0].error);
  });

  // Timeout: slow fake binary.
  await withFakeTool("gosec", `if [ "$1" = "-version" ]; then echo "Version: 2.30.0"; exit 0; fi\nsleep 3\necho '{"Issues":[]}'`, async (_bin, root) => {
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "main.go"), "package main\n");
    const summary = await runLocalScan({ targetDir: target, profile: "light", engines: "gosec", skipNative: true, toolRoot: root, journalRoot: join(root, "runs"), timeoutMs: 250 });
    assert.equal(summary.scanners[0].status, "timeout");
    assert.equal(summary.status, "failed");
    assert.ok(summary.limitations.some((line) => /gosec timed out/.test(line)));
  });

  // Execution error exit code (>=2) with valid-looking JSON must still fail/partial.
  await withFakeTool("checkov", `if [ "$1" = "--version" ]; then echo "3.4.15"; exit 0; fi\necho '{"results":{"failed_checks":[]}}'\nexit 4`, async (_bin, root) => {
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "Dockerfile"), "FROM scratch\n");
    const summary = await runLocalScan({ targetDir: target, profile: "light", engines: "checkov", skipNative: true, toolRoot: root, journalRoot: join(root, "runs") });
    assert.equal(summary.scanners[0].status, "failed");
    assert.equal(summary.status, "failed");
  });

  // Partial failure: one good engine + one broken engine -> partially_completed.
  const root = tempDir();
  try {
    const binDir = join(root, "bin");
    mkdirSync(binDir);
    writeExecutable(join(binDir, "bandit"), `#!/bin/sh\nif [ "$1" = "--version" ]; then echo "bandit 1.9.4"; exit 0; fi\necho '{"results":[],"errors":[]}'\nexit 0\n`);
    writeExecutable(join(binDir, "gosec"), `#!/bin/sh\nif [ "$1" = "-version" ]; then echo "Version: 2.30.0"; exit 0; fi\necho 'broken'\nexit 3\n`);
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "a.py"), "print(1)\n");
    const previous = process.env.CODREVIA_TOOL_DIR;
    process.env.CODREVIA_TOOL_DIR = binDir;
    try {
      const summary = await runLocalScan({ targetDir: target, profile: "light", engines: "bandit,gosec", skipNative: true, toolRoot: root, journalRoot: join(root, "runs") });
      assert.equal(summary.status, "partially_completed");
      assert.equal(summary.scanners.find((scanner) => scanner.tool === "bandit")?.status, "no-findings");
      assert.equal(summary.scanners.find((scanner) => scanner.tool === "gosec")?.status, "failed");
      assert.ok(!summary.findings.some((finding) => /gosec/.test(finding.title)));
    } finally {
      if (previous === undefined) delete process.env.CODREVIA_TOOL_DIR;
      else process.env.CODREVIA_TOOL_DIR = previous;
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ── AI consent hardening ───────────────────────────────────────────────────

test("AI transport is never called without explicit consent", async () => {
  const root = tempDir();
  try {
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src", "a.js"), "const x = 1;\n");
    let calls = 0;
    const summary = await runLocalScan({
      targetDir: root,
      profile: "light",
      ai: true,
      aiConsent: false,
      skipNative: true,
      journalRoot: join(root, "runs"),
      aiTransport: async () => {
        calls += 1;
        return "should not be called";
      },
    });
    assert.equal(calls, 0);
    assert.ok(summary.limitations.some((line) => /without --ai-consent/.test(line)));
    assert.notEqual(summary.status, "completed");
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("KEV catalog enrichment integrates with scan summary without changing findings", async () => {
  const root = tempDir();
  try {
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "package-lock.json"), "{}\n");
    const kevPath = join(root, "kev.json");
    writeFileSync(kevPath, readFileSync(join(import.meta.dirname, "fixtures", "kev-catalog.json")));
    const binDir = join(root, "bin");
    mkdirSync(binDir);
    writeExecutable(join(binDir, "osv-scanner"), `#!/bin/sh\nif [ "$1" = "--version" ]; then echo "osv-scanner version: 2.3.0"; exit 0; fi
cat <<'JSON'
{"results":[{"packages":[{"package":{"name":"demo","version":"1.0.0","ecosystem":"npm"},"vulnerabilities":[{"id":"CVE-2099-0001","summary":"Synthetic advisory","severity":[{"type":"CVSS_V3","score":"7.5"}]}]}]}]}
JSON
exit 0`);
    const previous = process.env.CODREVIA_TOOL_DIR;
    process.env.CODREVIA_TOOL_DIR = binDir;
    try {
      const summary = await runLocalScan({ targetDir: target, profile: "light", engines: "osv-scanner", skipNative: true, offline: true, toolRoot: root, journalRoot: join(root, "runs"), kevCatalogPath: kevPath });
      const finding = summary.findings.find((item) => item.cve.includes("CVE-2099-0001"));
      assert.ok(finding);
      assert.equal(finding.kev?.listed, true);
      assert.equal(summary.intelligence?.kev?.matchedFindings, 1);
      assert.equal(summary.intelligence?.kev?.catalogVersion, "2099.01.01");
    } finally {
      if (previous === undefined) delete process.env.CODREVIA_TOOL_DIR;
      else process.env.CODREVIA_TOOL_DIR = previous;
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ── Codrevia-owned Semgrep rule catalog (structural checks; semgrep not installed) ──

test("Codrevia-owned Semgrep rule catalog has unique IDs, metadata and pos/neg fixtures", () => {
  const rulesPath = join(import.meta.dirname, "..", "rules", "semgrep", "codrevia-local.yml");
  const yaml = readFileSync(rulesPath, "utf8");
  const ids = [...yaml.matchAll(/^\s*-\s*id:\s*([a-z0-9-]+)\s*$/gm)].map((match) => match[1]);
  assert.ok(ids.length >= 13, `expected expanded rule catalog, got ${ids.length}`);
  assert.equal(new Set(ids).size, ids.length);
  const semgrepRoot = join(import.meta.dirname, "..", "rules", "semgrep");
  const fixtureFiles = ["tests", "csharp-tests"].flatMap((dir) => {
    const absolute = join(semgrepRoot, dir);
    return existsSync(absolute) ? readdirSync(absolute) : [];
  });
  for (const id of ids) {
    assert.match(id, /^codrevia-[a-z0-9-]+$/);
    assert.ok(yaml.includes("provenance: codrevia-owned"), `${id} needs Codrevia provenance`);
    assert.ok(yaml.includes("license: Codrevia proprietary/internal"));
    assert.ok(fixtureFiles.some((file) => file.startsWith(`${id}.positive.`)), `${id} positive fixture missing`);
    assert.ok(fixtureFiles.some((file) => file.startsWith(`${id}.negative.`)), `${id} negative fixture missing`);
  }
  for (const category of ["authentication", "authorization", "ssrf", "injection", "deserialization", "secret-exposure", "file-handling", "path-traversal", "unsafe-config", "business-logic"]) {
    assert.ok(yaml.includes(`category: ${category}`), `missing rule category ${category}`);
  }
  // YAML plain scalars cannot contain a mapping colon-space; require quotes.
  for (const line of yaml.split("\n")) {
    const match = line.match(/^\s*-\s*(?:pattern|pattern-not):\s+(\S.*)$/);
    if (!match) continue;
    const value = match[1].trim();
    if (value.startsWith('"') || value.startsWith("'")) continue;
    assert.equal(/: /.test(value), false, `pattern scalar must be quoted: ${line.trim()}`);
  }
});

// ── Version mismatch compatibility ─────────────────────────────────────────

test("engines below the descriptor minimum version are not run and never report clean success", async () => {
  await withFakeTool("bandit", `if [ "$1" = "--version" ]; then echo "bandit 1.0.0"; exit 0; fi\ncat <<'JSON'\n{"results":[]}\nJSON\nexit 0`, async (_bin, root) => {
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "app.py"), "print('x')\n");
    const summary = await runLocalScan({ targetDir: target, profile: "light", engines: "bandit", skipNative: true, toolRoot: root, journalRoot: join(root, "runs") });
    assert.equal(summary.scanners[0].status, "failed");
    assert.match(summary.scanners[0].error ?? "", /below the minimum supported version/);
    assert.equal(summary.status, "failed");
    assert.ok(summary.limitations.some((line) => /below the minimum supported version/.test(line)));
    assert.equal(summary.findings.length, 0);
  });
});

// ── Crash resilience + PR v2 contract ─────────────────────────────────────

test("a crashing scanner binary is reported as failed, not empty success", async () => {
  await withFakeTool("bandit", `if [ "$1" = "--version" ]; then echo "bandit 1.9.4"; exit 0; fi\nkill -9 $$`, async (_bin, root) => {
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "app.py"), "print('x')\n");
    const summary = await runLocalScan({ targetDir: target, profile: "light", engines: "bandit", skipNative: true, toolRoot: root, journalRoot: join(root, "runs") });
    assert.equal(summary.scanners[0].status, "failed");
    assert.notEqual(summary.status, "completed");
    assert.equal(summary.findings.length, 0);
  });
});

test("correlation handles empty results and PR scan emits schema v2 additive fields", async () => {
  assert.deepEqual(correlateFindings([]).findings, []);
  assert.equal(correlateFindings([]).duplicateCount, 0);
  const root = tempDir("codrevia-pr-");
  const git = (...args: string[]) => execFileSync("git", args, { cwd: root, encoding: "utf8" });
  try {
    git("init", "-b", "main");
    git("config", "user.name", "Synthetic Tester");
    git("config", "user.email", "tester@example.invalid");
    mkdirSync(join(root, "src"));
    writeFileSync(join(root, "src", "page.js"), "document.body.innerText = location.hash;\n");
    git("add", ".");
    git("commit", "-m", "base");
    writeFileSync(join(root, "src", "page.js"), "document.body.innerHTML = location.hash;\n");
    git("add", ".");
    git("commit", "-m", "introduce innerHTML sink");
    const summary = await runPrScan({ targetDir: root, base: "HEAD~1", head: "HEAD" });
    assert.equal(summary.schema, "codrevia.scan-pr.v2");
    assert.equal(summary.changedFiles, 1);
    assert.ok(summary.introduced.length >= 1);
    const finding = summary.introduced[0];
    assert.equal(finding.schemaVersion, 2);
    assert.equal(finding.engineId, "codrevia-native");
    assert.equal(finding.sourceProvenance.contentId, "codrevia-native");
    assert.equal(finding.sourceProvenance.classification, "internal-approved");
    assert.ok(finding.originalRuleId);
    assert.ok(Array.isArray(finding.cwe));
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

// ── Phase 3.1 real-engine adapter hardening ─────────────────────────────────

test("gosec handles clean runs, Go load errors, empty projects, malformed output and cancellation", async () => {
  const baseScript = `if [ "$1" = "-version" ]; then echo "Version: 2.30.0"; exit 0; fi\n`;

  await withFakeTool("gosec", `${baseScript}printf '%s\\n' '{"Issues":[],"Golang errors":{},"Stats":{"files":1}}'\nexit 0`, async (_bin, root) => {
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "main.go"), "package main\nfunc main() {}\n");
    const summary = await runLocalScan({ targetDir: target, profile: "light", engines: "gosec", skipNative: true, toolRoot: root, journalRoot: join(root, "runs") });
    assert.equal(summary.scanners[0].status, "no-findings");
    assert.equal(summary.status, "completed");
    assert.equal(summary.findings.length, 0);
  });

  await withFakeTool("gosec", `${baseScript}printf '%s\\n' '{"Issues":[],"Golang errors":{"":[{"line":0,"column":0,"error":"go command required, not found"}]}}'\nexit 1`, async (_bin, root) => {
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "main.go"), "package main\nfunc main() {}\n");
    const summary = await runLocalScan({ targetDir: target, profile: "light", engines: "gosec", skipNative: true, toolRoot: root, journalRoot: join(root, "runs") });
    assert.equal(summary.scanners[0].status, "failed");
    assert.match(summary.scanners[0].error ?? "", /could not load all Go packages/);
    assert.ok(summary.scanners[0].warnings.some((warning) => /Go load error/.test(warning)));
    assert.equal(summary.status, "failed");
    assert.ok(summary.limitations.some((line) => /gosec failed/.test(line)));
  });

  await withFakeTool("gosec", `${baseScript}printf '%s\\n' '{"Issues":[],"Golang errors":{"main.go":[{"line":1,"column":1,"error":"expected package declaration"}]}}'\nexit 1`, async (_bin, root) => {
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "main.go"), "this is not go\n");
    const summary = await runLocalScan({ targetDir: target, profile: "light", engines: "gosec", skipNative: true, toolRoot: root, journalRoot: join(root, "runs") });
    assert.equal(summary.scanners[0].status, "failed");
    assert.match(summary.scanners[0].error ?? "", /expected package declaration/);
    assert.notEqual(summary.status, "completed");
  });

  await withFakeTool("gosec", `${baseScript}echo "No packages found" >&2\nexit 1`, async (_bin, root) => {
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "notes.txt"), "no Go files here\n");
    const summary = await runLocalScan({ targetDir: target, profile: "light", engines: "gosec", skipNative: true, toolRoot: root, journalRoot: join(root, "runs") });
    assert.equal(summary.scanners[0].status, "skipped");
    assert.ok(summary.scanners[0].warnings.some((warning) => /no Go packages/.test(warning)));
    assert.notEqual(summary.status, "completed");
    assert.ok(summary.limitations.some((line) => /Go coverage is incomplete/.test(line)));
  });

  await withFakeTool("gosec", `${baseScript}echo "not json"\nexit 0`, async (_bin, root) => {
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "main.go"), "package main\nfunc main() {}\n");
    const summary = await runLocalScan({ targetDir: target, profile: "light", engines: "gosec", skipNative: true, toolRoot: root, journalRoot: join(root, "runs") });
    assert.equal(summary.scanners[0].status, "failed");
    assert.notEqual(summary.status, "completed");
  });

  await withFakeTool("gosec", `${baseScript}printf '%s\\n' '{"Issues":[],"Golang errors":{}}'\nexit 2`, async (_bin, root) => {
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "main.go"), "package main\nfunc main() {}\n");
    const summary = await runLocalScan({ targetDir: target, profile: "light", engines: "gosec", skipNative: true, toolRoot: root, journalRoot: join(root, "runs") });
    assert.equal(summary.scanners[0].status, "failed");
    assert.equal(summary.status, "failed");
  });

  await withFakeTool("gosec", `${baseScript}sleep 5\necho '{"Issues":[],"Golang errors":{}}'`, async (_bin, root) => {
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "main.go"), "package main\nfunc main() {}\n");
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), 150);
    try {
      const summary = await runLocalScan({
        targetDir: target,
        profile: "light",
        engines: "gosec",
        skipNative: true,
        toolRoot: root,
        journalRoot: join(root, "runs"),
        timeoutMs: 5000,
        signal: controller.signal,
      });
      assert.equal(summary.scanners[0].status, "failed");
      assert.match(summary.scanners[0].error ?? "", /cancelled/);
      assert.equal(summary.status, "failed");
    } finally {
      clearTimeout(timer);
    }
  });
});

test("managed ESLint wrapper validates its pinned isolated environment and rejects misuse", () => {
  const wrapperSource = join(import.meta.dirname, "..", "src", "lib", "security-tools", "wrappers", "eslint-plugin-security-runner.mjs");
  const root = tempDir("codrevia-eslint-wrapper-");
  try {
    const bin = join(root, "bin", "eslint-plugin-security");
    mkdirSync(join(root, "bin"), { recursive: true });
    writeExecutable(bin, readFileSync(wrapperSource, "utf8"));
    const base = join(root, "npm", "eslint-plugin-security");
    mkdirSync(join(base, "node_modules"), { recursive: true });
    writeFileSync(join(base, "package.json"), JSON.stringify({ name: "codrevia-eslint-env", private: true }));
    const pinned: Record<string, string> = {
      "eslint-plugin-security": "4.2.1",
      eslint: "9.39.5",
      "@typescript-eslint/parser": "8.76.0",
      typescript: "5.9.3",
    };
    for (const [name, version] of Object.entries(pinned)) {
      const dir = join(base, "node_modules", name);
      mkdirSync(dir, { recursive: true });
      writeFileSync(join(dir, "package.json"), JSON.stringify({ name, version }));
    }
    const env = { ...process.env };
    delete env.CODREVIA_ESLINT_HOME;
    const runWrapper = (args: string[], extraEnv: Record<string, string | undefined> = {}) => {
      const childEnv = { ...env, ...extraEnv };
      for (const [key, value] of Object.entries(childEnv)) {
        if (value === undefined) delete (childEnv as Record<string, string | undefined>)[key];
      }
      return spawnSync(process.execPath, [bin, ...args], { cwd: root, env: childEnv as NodeJS.ProcessEnv, encoding: "utf8" });
    };

    const ok = runWrapper(["--version"]);
    assert.equal(ok.status, 0, ok.stderr);
    assert.match(ok.stdout, /eslint-plugin-security 4\.2\.1 \(eslint 9\.39\.5, @typescript-eslint\/parser 8\.76\.0, typescript 5\.9\.3\)/);

    writeFileSync(join(base, "node_modules", "eslint", "package.json"), JSON.stringify({ name: "eslint", version: "9.39.4" }));
    const mismatch = runWrapper(["--version"]);
    assert.equal(mismatch.status, 2);
    assert.match(mismatch.stderr, /incompatible eslint version: expected 9\.39\.5, found 9\.39\.4/);
    writeFileSync(join(base, "node_modules", "eslint", "package.json"), JSON.stringify({ name: "eslint", version: "9.39.5" }));

    const badFormat = runWrapper(["--format", "xml"]);
    assert.equal(badFormat.status, 2);
    assert.match(badFormat.stderr, /unsupported --format xml/);

    const badOption = runWrapper(["--config", "anything"]);
    assert.equal(badOption.status, 2);
    assert.match(badOption.stderr, /unsupported option --config/);

    const isolated = tempDir("codrevia-eslint-empty-");
    try {
      const isolatedBin = join(isolated, "bin", "eslint-plugin-security");
      mkdirSync(join(isolated, "bin"), { recursive: true });
      writeExecutable(isolatedBin, readFileSync(wrapperSource, "utf8"));
      const missing = spawnSync(process.execPath, [isolatedBin, "--version"], {
        cwd: isolated,
        env: { ...env, CODREVIA_ESLINT_HOME: "" } as NodeJS.ProcessEnv,
        encoding: "utf8",
      });
      assert.equal(missing.status, 2);
      assert.match(missing.stderr, /no isolated ESLint environment found/);
    } finally {
      rmSync(isolated, { recursive: true, force: true });
    }
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("KEV update caches validated catalog metadata atomically and uses conditional requests", async () => {
  const root = tempDir("codrevia-kev-update-");
  try {
    const cachePath = join(root, "cache", "kev", "known_exploited_vulnerabilities.json");
    const payload = readFileSync(join(import.meta.dirname, "fixtures", "kev-catalog.json"), "utf8");
    const seenHeaders: Array<Record<string, string>> = [];
    let call = 0;
    const fetchImpl = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      call += 1;
      const headers = (init?.headers ?? {}) as Record<string, string>;
      seenHeaders.push(headers);
      if (call === 1) {
        return new Response(payload, { status: 200, headers: { etag: '"synthetic-v1"', "last-modified": "Wed, 01 Jan 2099 00:00:00 GMT" } });
      }
      if (headers["if-none-match"] === '"synthetic-v1"') return new Response(null, { status: 304 });
      return new Response(payload, { status: 200, headers: { etag: '"synthetic-v2"' } });
    }) as typeof fetch;

    const first = await updateKevCatalog({ cachePath, fetchImpl, now: () => new Date("2099-01-02T00:00:00.000Z") });
    assert.equal(first.ok, true);
    assert.equal(first.updated, true);
    assert.equal(first.notModified, false);
    assert.equal(first.catalogVersion, "2099.01.01");
    assert.equal(first.entries, 2);
    assert.equal(first.dateReleased, "2099-01-01T00:00:00Z");
    assert.match(first.sha256 ?? "", /^[0-9a-f]{64}$/);
    assert.match(first.cacheSha256 ?? "", /^[0-9a-f]{64}$/);
    const cachedBytes = readFileSync(cachePath);
    const cachedText = cachedBytes.toString("utf8");
    assert.ok(!cachedText.includes("shortDescription"));
    assert.ok(!cachedText.includes("requiredAction"));
    const metadataPath = kevMetadataPath(cachePath);
    const metadata = JSON.parse(readFileSync(metadataPath, "utf8"));
    assert.equal(metadata.schema, KEV_METADATA_SCHEMA);
    assert.equal(metadata.lastAttemptStatus, "success");
    assert.equal(metadata.lastSuccessAt, "2099-01-02T00:00:00.000Z");
    assert.equal(metadata.etag, '"synthetic-v1"');
    assert.equal(metadata.lastModified, "Wed, 01 Jan 2099 00:00:00 GMT");
    assert.equal(metadata.entries, 2);

    const fresh = readKevStatus(cachePath, { now: new Date("2099-01-10T00:00:00.000Z") });
    assert.equal(fresh.status, "valid");
    assert.equal(fresh.valid, true);
    assert.equal(fresh.stale, false);
    assert.equal(fresh.entries, 2);
    assert.equal(fresh.catalogVersion, "2099.01.01");
    assert.equal(fresh.cacheBytes, cachedBytes.byteLength);

    const second = await updateKevCatalog({ cachePath, fetchImpl, now: () => new Date("2099-01-03T00:00:00.000Z") });
    assert.equal(second.ok, true);
    assert.equal(second.updated, false);
    assert.equal(second.notModified, true);
    assert.equal(second.retrievedAt, "2099-01-02T00:00:00.000Z");
    assert.equal(seenHeaders[1]["if-none-match"], '"synthetic-v1"');
    assert.equal(seenHeaders[1]["if-modified-since"], "Wed, 01 Jan 2099 00:00:00 GMT");
    assert.deepEqual(readFileSync(cachePath), cachedBytes);
    const afterNotModified = JSON.parse(readFileSync(metadataPath, "utf8"));
    assert.equal(afterNotModified.lastAttemptStatus, "not-modified");
    assert.equal(afterNotModified.lastAttemptAt, "2099-01-03T00:00:00.000Z");
    assert.equal(afterNotModified.lastSuccessAt, "2099-01-02T00:00:00.000Z");
    assert.equal(afterNotModified.etag, '"synthetic-v1"');

    const failingFetch = (async () => new Response("server error", { status: 503 })) as typeof fetch;
    const httpFailure = await updateKevCatalog({ cachePath, fetchImpl: failingFetch, now: () => new Date("2099-01-04T00:00:00.000Z") });
    assert.equal(httpFailure.ok, false);
    assert.match(httpFailure.error ?? "", /HTTP 503/);
    assert.deepEqual(readFileSync(cachePath), cachedBytes, "failed update preserves prior valid cache");
    const afterFailure = JSON.parse(readFileSync(metadataPath, "utf8"));
    assert.equal(afterFailure.lastAttemptStatus, "failed");
    assert.match(afterFailure.lastAttemptError, /HTTP 503/);
    assert.equal(afterFailure.lastSuccessAt, "2099-01-02T00:00:00.000Z");
    assert.equal(readKevStatus(cachePath, { now: new Date("2099-01-05T00:00:00.000Z") }).valid, true);

    const invalidFetch = (async () => new Response("{}", { status: 200 })) as typeof fetch;
    const invalid = await updateKevCatalog({ cachePath, fetchImpl: invalidFetch, now: () => new Date("2099-01-04T00:00:01.000Z") });
    assert.equal(invalid.ok, false);
    assert.match(invalid.error ?? "", /failed validation/);
    assert.deepEqual(readFileSync(cachePath), cachedBytes, "invalid payload preserves prior valid cache");

    let timeoutFetches = 0;
    const timeoutFetch = (async (_input: RequestInfo | URL, init?: RequestInit) => {
      timeoutFetches += 1;
      return await new Promise<Response>((_resolve, reject) => {
        // Keep the event loop alive while AbortSignal.timeout's unref'd timer fires.
        const hold = setTimeout(() => reject(new Error("synthetic timeout signal never fired")), 250);
        const fail = () => {
          clearTimeout(hold);
          reject(new Error("synthetic timeout"));
        };
        if (init?.signal?.aborted) return fail();
        init?.signal?.addEventListener("abort", fail, { once: true });
      });
    }) as typeof fetch;
    const timedOut = await updateKevCatalog({ cachePath, fetchImpl: timeoutFetch, timeoutMs: 30, now: () => new Date("2099-01-04T00:00:02.000Z") });
    assert.equal(timeoutFetches, 1);
    assert.equal(timedOut.ok, false);
    assert.match(timedOut.error ?? "", /synthetic timeout/);
    assert.deepEqual(readFileSync(cachePath), cachedBytes, "timed out update preserves prior valid cache");

    const stale = readKevStatus(cachePath, { now: new Date("2099-03-01T00:00:00.000Z") });
    assert.equal(stale.status, "stale");
    assert.equal(stale.valid, true);
    assert.equal(stale.stale, true);

    assert.equal(readKevStatus(join(root, "missing.json")).status, "missing");
    const corrupt = join(root, "corrupt.json");
    writeFileSync(corrupt, "{broken");
    const invalidStatus = readKevStatus(corrupt);
    assert.equal(invalidStatus.status, "invalid");
    assert.equal(invalidStatus.valid, false);

    const noCache304 = await updateKevCatalog({
      cachePath: join(root, "fresh-cache.json"),
      fetchImpl: (async () => new Response(null, { status: 304 })) as typeof fetch,
    });
    assert.equal(noCache304.ok, false);
    assert.match(noCache304.error ?? "", /no valid local cache/);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("semgrep adapter normalizes local rule ids and never treats analysis errors as clean", async () => {
  await withFakeTool("semgrep", `if [ "$1" = "--version" ]; then echo "1.189.0"; exit 0; fi
cat <<'JSON'
{"results":[{"check_id":"Users.dev.rules.codrevia-eval-dynamic-input","path":"app.js","start":{"line":1},"end":{"line":1},"extra":{"severity":"ERROR","message":"Synthetic eval","metadata":{"confidence":"HIGH","cwe":["CWE-95"]}}}],"errors":[]}
JSON
exit 1`, async (_bin, root) => {
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "app.js"), "eval(userInput);\n");
    const rulesPath = join(root, "rules.yml");
    writeFileSync(rulesPath, "rules: []\n");
    const summary = await runLocalScan({
      targetDir: target,
      profile: "light",
      engines: "semgrep",
      skipNative: true,
      offline: true,
      semgrepRules: rulesPath,
      toolRoot: root,
      journalRoot: join(root, "runs"),
    });
    assert.equal(summary.scanners[0].status, "ok");
    assert.equal(summary.findings.length, 1);
    assert.equal(summary.findings[0].originalRuleId, "codrevia-eval-dynamic-input");
    assert.equal((summary.findings[0].provenance[0].raw as any)?.check_id, "codrevia-eval-dynamic-input");
    assert.equal(summary.findings[0].provenance[0].toolRuleId, "codrevia-eval-dynamic-input");
    assert.ok(!JSON.stringify(summary.findings[0]).includes("Users.dev"));
  });

  await withFakeTool("semgrep", `if [ "$1" = "--version" ]; then echo "1.189.0"; exit 0; fi
cat <<'JSON'
{"results":[],"errors":[{"level":"error","message":"Synthetic parse failure"}]}
JSON
exit 0`, async (_bin, root) => {
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "app.js"), "const x = 1;\n");
    const rulesPath = join(root, "rules.yml");
    writeFileSync(rulesPath, "rules: []\n");
    const summary = await runLocalScan({
      targetDir: target,
      profile: "light",
      engines: "semgrep",
      skipNative: true,
      offline: true,
      semgrepRules: rulesPath,
      toolRoot: root,
      journalRoot: join(root, "runs"),
    });
    assert.equal(summary.scanners[0].status, "failed");
    assert.match(summary.scanners[0].error ?? "", /analysis error/);
    assert.equal(summary.status, "failed");
  });

  await withFakeTool("semgrep", `if [ "$1" = "--version" ]; then echo "1.189.0"; exit 0; fi
printf '%s\\n' '{"results":[],"errors":[]}'
exit 1`, async (_bin, root) => {
    const target = join(root, "project");
    mkdirSync(target);
    writeFileSync(join(target, "app.js"), "const x = 1;\n");
    const rulesPath = join(root, "rules.yml");
    writeFileSync(rulesPath, "rules: []\n");
    const summary = await runLocalScan({
      targetDir: target,
      profile: "light",
      engines: "semgrep",
      skipNative: true,
      offline: true,
      semgrepRules: rulesPath,
      toolRoot: root,
      journalRoot: join(root, "runs"),
    });
    assert.equal(summary.scanners[0].status, "failed");
    assert.match(summary.scanners[0].error ?? "", /exited with 1/);
    assert.equal(summary.status, "failed");
  });
});
