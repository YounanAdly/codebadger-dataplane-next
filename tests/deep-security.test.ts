// tests/deep-security.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { buildSemanticProjectGraph } from "../src/lib/security-tools/semantic-graph.ts";
import { analyzeDotnetDataflow } from "../src/lib/security-tools/taint-analysis.ts";
import { buildNuGetDependencyGraph, applyNuGetReachability } from "../src/lib/security-tools/nuget.ts";
import { runAiAnalysis, type AiTransportRequest } from "../src/lib/security-tools/ai-analysis.ts";
import { readJournal } from "../src/lib/security-tools/local-journal.ts";
import { runLocalScan } from "../src/lib/security-tools/orchestrator.ts";
import type { NormalizedFinding } from "../src/lib/security-tools/types.ts";

const root = resolve(import.meta.dirname, "..");
const fixtureDir = join(root, "benchmarks", "synthetic", "deep-dotnet");
const expectations = JSON.parse(readFileSync(join(fixtureDir, "expectations.json"), "utf8"));

function walkFiles(dir: string, base = dir): Array<{ path: string; content: string }> {
  const out: Array<{ path: string; content: string }> = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...walkFiles(full, base));
    else out.push({ path: full.slice(base.length + 1).split("\\").join("/"), content: readFileSync(full, "utf8") });
  }
  return out;
}

const fixtureFiles = walkFiles(fixtureDir).filter((file) => file.path !== "expectations.json");

function findingIdentity(finding: NormalizedFinding): string {
  return `${finding.file}|${finding.nativeRuleId ?? finding.originalRuleId ?? ""}|${[...finding.cwe].sort().join(",")}`;
}

test("semantic project graph resolves cross-project relationships and keeps unresolved edges explicit", () => {
  const graph = buildSemanticProjectGraph(fixtureFiles);
  assert.equal(graph.schema, "codrevia.semantic-project-graph.v1");
  assert.match(graph.fingerprint, /^[0-9a-f]{16,}$/);
  assert.equal(graph.stats.projects, 2);
  assert.equal(graph.stats.solutions, 1);
  assert.ok(graph.projects.some((project) => project.path === "src/Deep.Api/Deep.Api.csproj" && project.targetFrameworks.includes("net8.0")));

  const projectRef = graph.relationships.find((rel) => rel.type === "project-reference" && rel.from === "src/Deep.Api/Deep.Api.csproj");
  assert.ok(projectRef);
  assert.equal(projectRef.resolved, true);
  assert.equal(projectRef.to, "src/Deep.Core/Deep.Core.csproj");

  const endpointToService = graph.relationships.find((rel) => rel.type === "endpoint-to-service" && rel.from.endsWith("OrdersController.cs"));
  assert.ok(endpointToService, "controller dependency on IOrderService must resolve to the concrete service");
  assert.equal(endpointToService.to, "src/Deep.Core/Services/OrderService.cs");

  const serviceToRepo = graph.relationships.find((rel) => rel.type === "service-to-repository" && rel.from.endsWith("OrderService.cs"));
  assert.ok(serviceToRepo);
  assert.equal(serviceToRepo.to, "src/Deep.Core/Repositories/OrderRepository.cs");

  const di = graph.diRegistrations.find((entry) => entry.service === "IOrderService");
  assert.ok(di);
  assert.equal(di.implementation, "OrderService");

  const endpointRoutes = graph.endpoints.map((endpoint) => `${endpoint.file.split("/").pop()}:${endpoint.method}:${endpoint.route}`);
  assert.ok(endpointRoutes.includes("DiagnosticsController.cs:Run:api/diagnostics/run"));
  assert.ok(endpointRoutes.includes("OrdersController.cs:Create:api/orders"));
  const deleteEndpoint = graph.endpoints.find((endpoint) => endpoint.method === "DeleteUser" && endpoint.file.endsWith("AdminController.cs"));
  assert.equal(deleteEndpoint?.effectiveAuthorization, "allow-anonymous");
  const statusEndpoint = graph.endpoints.find((endpoint) => endpoint.method === "Status" && endpoint.file.endsWith("AdminController.cs"));
  assert.notEqual(statusEndpoint?.effectiveAuthorization, "allow-anonymous", "previous method attribute must not leak to the next method");

  for (const rel of graph.relationships) {
    if (rel.resolved) {
      assert.ok(rel.to, `resolved relationship ${rel.type} ${rel.target} must have a target`);
      assert.equal(rel.limitations.length, 0);
    } else {
      assert.ok(rel.limitations.length > 0, "unresolved relationship must state why");
    }
  }
  assert.ok(graph.unresolved.length > 0);
  assert.ok(graph.unresolved.every((entry) => entry.reason.length > 0));
  assert.ok(graph.stats.unresolvedRelationships === graph.relationships.filter((rel) => !rel.resolved).length);
});

test("cross-file dataflow finds multi-file vulnerabilities, proves paths and records guarded cases", () => {
  const dataflow = analyzeDotnetDataflow(fixtureFiles);
  assert.equal(dataflow.schema, "codrevia.dataflow.v1");
  assert.equal(dataflow.findings.length, expectations.vulnerabilities.length);
  for (const expected of expectations.vulnerabilities) {
    const matches = dataflow.findings.filter((finding) => finding.cwe.includes(expected.cwe) && finding.file === expected.file);
    assert.ok(matches.length > 0, `expected finding for ${expected.id} (CWE-${expected.cwe}) in ${expected.file}`);
  }
  const guardedCategories = new Set(dataflow.assessments.filter((item) => item.status === "not-exploitable").map((item) => item.category));
  for (const category of ["sql-injection", "ssrf", "path-traversal", "command-injection", "idor-tenant"]) {
    assert.ok(guardedCategories.has(category), `guard assessment missing for ${category}`);
  }
  assert.equal(dataflow.findings.some((finding) => finding.file.endsWith("SecureController.cs") || finding.file.endsWith("SecureService.cs")), false);
});

test("NuGet dependency graph resolves explicit/central versions and keeps reachability honest", () => {
  const graph = buildNuGetDependencyGraph(fixtureFiles);
  assert.equal(graph.stats.projects, 2);
  assert.equal(graph.stats.distinctPackages, 3);
  const newtonsoft = graph.packages.find((pkg) => pkg.name === "Newtonsoft.Json");
  assert.ok(newtonsoft);
  assert.equal(newtonsoft.version, "12.0.3");
  assert.equal(newtonsoft.versionSource, "central");
  assert.equal(newtonsoft.reachability.status, "source-reference-found");

  const sqlClient = graph.packages.find((pkg) => pkg.name === "Microsoft.Data.SqlClient");
  assert.ok(sqlClient);
  assert.equal(sqlClient.version, "5.1.0");
  assert.equal(sqlClient.versionSource, "explicit");
  assert.equal(sqlClient.reachability.status, "declared-only");

  const annotated = applyNuGetReachability([
    {
      id: "dep-1",
      fingerprint: "dep-fp-1",
      source: "external-scanner",
      nativeRuleId: null,
      provenance: [{ tool: "osv-scanner", toolVersion: "2.3.0", toolRuleId: "GHSA-0000-0000-0001" }],
      file: "src/Deep.Api/Deep.Api.csproj",
      line: 1,
      severity: "high",
      confidence: "high",
      cwe: [],
      cve: [],
      ghsa: ["GHSA-0000-0000-0001"],
      title: "Synthetic NuGet advisory",
      description: "Synthetic.",
      evidence: null,
      remediation: null,
      references: [],
      validation: "confirmed",
      package: { name: "Newtonsoft.Json", version: "12.0.3", fixedVersion: "13.0.1", ecosystem: "NuGet" },
    },
  ], graph);
  assert.equal(annotated[0].dependencyContext?.reachability, "source-reference-found");
  assert.equal(annotated[0].dependencyContext?.sourceReferenceFound, true);
  assert.equal(annotated[0].dependencyContext?.exploitability, "not-demonstrated");
});

test("incremental resume transitions 10 -> 9 -> 9, invalidates changed AI module and reuses unchanged modules", async () => {
  const work = mkdtempSync(join(tmpdir(), "codrevia-incremental-"));
  const target = join(work, "repo");
  const journalRoot = join(work, "journals");
  const requestedStages: string[] = [];
  const fakeTransport = async (request: AiTransportRequest) => {
    requestedStages.push(request.stageId ?? request.stage);
    if (request.stage === "architecture") {
      return {
        text: JSON.stringify({ summary: "synthetic .NET app", trustBoundaries: ["http"], sensitiveOperations: ["sql"] }),
        provider: "fake",
        model: "fake-transport",
        usage: { reported: true, promptTokens: 20, outputTokens: 20, totalTokens: 40 },
      };
    }
    return {
      text: JSON.stringify({ findings: [], hypotheses: [], assessments: [], investigations: [] }),
      provider: "fake",
      model: "fake-transport",
      usage: { reported: true, promptTokens: 15, outputTokens: 15, totalTokens: 30 },
    };
  };

  try {
    cpSync(fixtureDir, target, { recursive: true });

    // 1. Initial scan: 10 unique vulnerabilities, snapshot + AI module hashes persisted.
    const first = await runLocalScan({
      targetDir: target,
      profile: "light",
      offline: false,
      ai: true,
      aiConsent: true,
      aiTransport: fakeTransport,
      aiCountInputTokens: async () => 10,
      engines: "none",
      journalRoot,
    });
    assert.equal(first.status, "completed");
    assert.equal(first.findings.length, 10);
    assert.equal(first.semanticGraph?.fingerprint, first.fingerprint.semanticGraphFingerprint);
    const firstSnapshotId = first.fingerprint.snapshotId;
    assert.ok(firstSnapshotId, "initial scan must record snapshot fingerprint");

    const sqliFinding = first.findings.find(
      (finding) => finding.file === "src/Deep.Core/Repositories/OrderRepository.cs" && finding.cwe.includes("CWE-89"),
    );
    assert.ok(sqliFinding, "initial scan must include the synthetic SQL injection finding");
    const firstIds = first.findings.map(findingIdentity).sort();
    const expectedRemainingIds = first.findings
      .filter((finding) => finding !== sqliFinding)
      .map(findingIdentity)
      .sort();
    assert.equal(expectedRemainingIds.length, 9);

    const firstJournal = readJournal(first.runId, journalRoot);
    assert.ok(firstJournal, "initial journal must exist");
    const firstModuleStages = Object.values(firstJournal.stages).filter(
      (stage) => stage.type === "module" && stage.status === "completed",
    );
    assert.ok(firstModuleStages.length >= 2, `expected multiple AI module batches, got ${firstModuleStages.length}`);
    const orderRepoStage = firstModuleStages.find((stage) =>
      stage.files.includes("src/Deep.Core/Repositories/OrderRepository.cs"),
    );
    assert.ok(orderRepoStage, "expected an AI module stage covering OrderRepository.cs");
    const originalRepoHash = orderRepoStage.fileHashes?.["src/Deep.Core/Repositories/OrderRepository.cs"];
    assert.match(String(originalRepoHash), /^[0-9a-f]{64}$/);
    const unaffectedModuleStages = firstModuleStages.filter((stage) => stage.id !== orderRepoStage.id);
    assert.ok(unaffectedModuleStages.length >= 1, "expected at least one unaffected AI module stage");

    // 2. Fix ONLY the synthetic SQL injection in OrderRepository.cs.
    const repoPath = join(target, "src/Deep.Core/Repositories/OrderRepository.cs");
    const originalRepoSource = readFileSync(repoPath, "utf8");
    const fixedRepoSource = originalRepoSource.replace(
      [
        '        var sql = "INSERT INTO Orders (CustomerId, Notes) VALUES (\'" + dto.CustomerId + "\', \'" + dto.Notes + "\')";',
        "        return _db.Database.ExecuteSqlRawAsync(sql);",
      ].join("\n"),
      '        return _db.Database.ExecuteSqlInterpolatedAsync($"INSERT INTO Orders (CustomerId, Notes) VALUES ({dto.CustomerId}, {dto.Notes})");',
    );
    assert.notEqual(fixedRepoSource, originalRepoSource, "SQLi replacement must modify OrderRepository.cs");
    writeFileSync(repoPath, fixedRepoSource, "utf8");

    // 3. Resume after fixing SQLi: must drop 10 -> 9, invalidate OrderRepository module, reuse unchanged modules.
    requestedStages.length = 0;
    const changed = await runLocalScan({
      targetDir: target,
      profile: "light",
      offline: false,
      ai: true,
      aiConsent: true,
      aiTransport: fakeTransport,
      aiCountInputTokens: async () => 10,
      engines: "none",
      journalRoot,
      runId: first.runId,
      resume: true,
    });
    assert.equal(changed.status, "completed");
    assert.notEqual(changed.fingerprint.snapshotId, firstSnapshotId, "snapshot fingerprint must change after source edit");
    assert.equal(changed.findings.length, 9, `expected 9 findings after SQLi fix, got ${changed.findings.length}`);
    assert.equal(
      changed.findings.some((finding) => finding.file === "src/Deep.Core/Repositories/OrderRepository.cs" && finding.cwe.includes("CWE-89")),
      false,
      "fixed SQL injection finding must be absent",
    );
    assert.deepEqual(
      changed.findings.map(findingIdentity).sort(),
      expectedRemainingIds,
      "exactly the other 9 findings must remain with no stale findings surviving",
    );
    assert.ok(requestedStages.includes(orderRepoStage.id), `affected module ${orderRepoStage.id} must be invalidated and reanalyzed`);
    for (const unaffected of unaffectedModuleStages) {
      assert.equal(
        requestedStages.includes(unaffected.id),
        false,
        `unchanged module ${unaffected.id} must be reused without calling AI transport`,
      );
    }
    assert.ok(
      changed.limitations.some((line) => line.includes("workspace snapshot changed")),
      "resume must disclose that snapshot drift reruns whole-tree scanners",
    );
    assert.ok(
      changed.limitations.some((line) => /resumed AI stages:/.test(line) && /reused/.test(line) && /invalidated by content hash/.test(line)),
      "resume must report reused and invalidated AI stage counts",
    );

    const changedJournal = readJournal(first.runId, journalRoot);
    assert.ok(changedJournal);
    const updatedRepoStage = changedJournal.stages[orderRepoStage.id];
    const updatedRepoHash = updatedRepoStage?.fileHashes?.["src/Deep.Core/Repositories/OrderRepository.cs"];
    assert.match(String(updatedRepoHash), /^[0-9a-f]{64}$/);
    assert.notEqual(updatedRepoHash, originalRepoHash, "persisted file hash for OrderRepository.cs must change");
    assert.equal(firstIds.length, 10);

    // 4. Repeat resume without source changes: all eligible completed stages reused, still exactly 9 findings.
    requestedStages.length = 0;
    const repeated = await runLocalScan({
      targetDir: target,
      profile: "light",
      offline: false,
      ai: true,
      aiConsent: true,
      aiTransport: fakeTransport,
      aiCountInputTokens: async () => 10,
      engines: "none",
      journalRoot,
      runId: first.runId,
      resume: true,
    });
    assert.equal(repeated.status, "completed");
    assert.equal(repeated.fingerprint.snapshotId, changed.fingerprint.snapshotId);
    assert.equal(repeated.findings.length, 9, "unchanged resume must remain at 9 findings with no duplicates");
    assert.deepEqual(repeated.findings.map(findingIdentity).sort(), expectedRemainingIds);
    assert.equal(requestedStages.length, 0, "unchanged resume must reuse every completed AI stage with zero transport calls");
    assert.ok(repeated.batches.some((batch) => batch.id === "native:rules" && batch.status === "completed"));
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("AI investigator captures hypotheses, bounded context retrieval and request accounting", async () => {
  const work = mkdtempSync(join(tmpdir(), "codrevia-ai-"));
  const target = join(work, "repo");
  try {
    cpSync(fixtureDir, target, { recursive: true });
    const result = await runAiAnalysis({
      targetDir: target,
      runId: "deep-" + Date.now(),
      consent: true,
      countInputTokens: async () => 5,
      transport: async (request) => {
        if (request.stage === "architecture") {
          return {
            text: JSON.stringify({
              summary: "synthetic multi-project .NET app",
              trustBoundaries: ["http"],
              sensitiveOperations: ["sql", "process"],
              hypotheses: [{ category: "Cross-project SQLi", endpoint: "POST /api/orders", source: "OrderDto", sink: "ExecuteSqlRawAsync", files: ["src/Deep.Core/Repositories/OrderRepository.cs"] }],
            }),
            provider: "fake",
            model: "fake-transport",
            usage: { reported: true, promptTokens: 50, outputTokens: 50, totalTokens: 100 },
          };
        }
        if (request.stage === "module" && !request.stageId?.endsWith(":context")) {
          return {
            text: JSON.stringify({
              findings: [],
              hypotheses: [{ category: "Tenant isolation", endpoint: "GET /api/orders", source: "customerId", sink: "Orders.Where", files: ["src/Deep.Core/Repositories/OrderRepository.cs"] }],
              investigations: [{ target: "SQLi", file: "src/Deep.Core/Repositories/OrderRepository.cs", line: 13, status: "strong-evidence", supportingEvidence: ["concatenation"], contradictingEvidence: [], explanation: "synthetic" }],
              assessments: [],
              contextRequests: [{ file: "src/Deep.Core/Data/AppDbContext.cs", line: 8, reason: "check query filter" }],
            }),
            provider: "fake",
            model: "fake-transport",
            usage: { reported: true, promptTokens: 40, outputTokens: 60, totalTokens: 100 },
          };
        }
        return {
          text: JSON.stringify({ findings: [], hypotheses: [], investigations: [], assessments: [] }),
          provider: "fake",
          model: "fake-transport",
          usage: { reported: true, promptTokens: 30, outputTokens: 20, totalTokens: 50 },
        };
      },
    });
    assert.equal(result.status, "completed");
    assert.ok(result.hypotheses.length >= 2, "should generate at least 2 hypotheses");
    assert.ok(result.investigations.length >= 1, "should have at least 1 investigation");
    assert.ok(result.contextRetrievals.length > 0, "should have at least 1 context retrieval");
    assert.equal(result.budget.tokensReported, true);
    assert.ok(result.budget.requestsUsed >= 4);
    assert.ok(result.budget.tokensUsed > 0);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});
