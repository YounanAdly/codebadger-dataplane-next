// tests/phase4-ai-investigation.test.ts
/* eslint-disable @typescript-eslint/no-explicit-any -- synthetic factory inputs are validated at runtime */
import { test } from "node:test";
import assert from "node:assert/strict";
import { cpSync, existsSync, mkdtempSync, mkdirSync, readFileSync, readdirSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { dirname, join, resolve } from "node:path";
import { buildRepositoryContextIndex, planContextCoverage } from "../src/lib/security-tools/ai-context.ts";
import { runAiAnalysis, validateAiFinding, AI_PROMPT_VERSION, type AiFindingContext, type AiTransportRequest } from "../src/lib/security-tools/ai-analysis.ts";
import { reconcileAiFindings } from "../src/lib/security-tools/ai-reconciliation.ts";
import { buildSemanticProjectGraph } from "../src/lib/security-tools/semantic-graph.ts";
import { analyzeDotnetDataflow } from "../src/lib/security-tools/taint-analysis.ts";
import { buildFinding } from "../src/lib/security-tools/normalize.ts";
import { readJournal } from "../src/lib/security-tools/local-journal.ts";
import { runLocalScan } from "../src/lib/security-tools/orchestrator.ts";
import type { NormalizedFinding } from "../src/lib/security-tools/types.ts";

const root = resolve(import.meta.dirname, "..");
const fixtureDir = join(root, "benchmarks", "synthetic", "deep-dotnet");

function walkFiles(dir: string, base = dir): Array<{ path: string; content: string }> {
  const out: Array<{ path: string; content: string }> = [];
  for (const name of readdirSync(dir)) {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) out.push(...walkFiles(full, base));
    else out.push({ path: full.slice(base.length + 1).split("\\").join("/"), content: readFileSync(full, "utf8") });
  }
  return out;
}

function tempRepo(prefix: string, files: Record<string, string>): string {
  const dir = mkdtempSync(join(tmpdir(), prefix));
  for (const [rel, content] of Object.entries(files)) {
    const full = join(dir, rel);
    mkdirSync(dirname(full), { recursive: true });
    writeFileSync(full, content);
  }
  return dir;
}

const emptyAiJson = JSON.stringify({ findings: [], hypotheses: [], assessments: [], investigations: [] });

test("Phase 4 planning groups related Controller/DTO/Service/Repository files with evidence-based reasons and explicit unresolved relationships", () => {
  const fixtureFiles = walkFiles(fixtureDir).filter((file) => file.path !== "expectations.json");
  const graph = buildSemanticProjectGraph(fixtureFiles);
  const dataflow = analyzeDotnetDataflow(fixtureFiles);
  const index = buildRepositoryContextIndex(fixtureDir);
  const plan = planContextCoverage(index, {
    maxFilesPerBatch: 8,
    maxCharsPerBatch: 60_000,
    maxBatches: 50,
    semanticGraph: graph,
    dataflow,
  });

  // 1/2/5: Controller -> Service -> Repository cluster and DTO relationship resolution.
  const ordersGroup = plan.groups.find((group) => group.files.includes("src/Deep.Api/Controllers/OrdersController.cs"));
  assert.ok(ordersGroup, "OrdersController must belong to a repository-aware group");
  for (const file of [
    "src/Deep.Api/Controllers/OrdersController.cs",
    "src/Deep.Core/Contracts/OrderDto.cs",
    "src/Deep.Core/Services/OrderService.cs",
    "src/Deep.Core/Repositories/OrderRepository.cs",
  ]) {
    assert.ok(ordersGroup!.files.includes(file), `Orders group must include ${file}`);
  }
  assert.match(ordersGroup!.reason, /relationship|connected/i);
  assert.ok(plan.groups.length > 1, "unrelated files must not be merged into one repository-wide cluster");
  assert.equal(new Set(plan.groups.flatMap((group) => group.files)).size, index.files.length, "every eligible file belongs to exactly one group");

  const ordersBatch = plan.batches.find((batch) => batch.files.includes("src/Deep.Core/Repositories/OrderRepository.cs"));
  assert.ok(ordersBatch, "a batch must include OrderRepository.cs");
  for (const file of [
    "src/Deep.Api/Controllers/OrdersController.cs",
    "src/Deep.Core/Contracts/OrderDto.cs",
    "src/Deep.Core/Services/OrderService.cs",
  ]) {
    assert.ok(ordersBatch!.files.includes(file), `connected file ${file} must be in the same batch`);
  }
  const dtoEntry = ordersBatch!.entries.find((entry) => entry.file === "src/Deep.Core/Contracts/OrderDto.cs");
  assert.ok(dtoEntry, "DTO entry must record selected ranges and reason");
  assert.ok(dtoEntry!.ranges.length > 0);
  assert.match(dtoEntry!.reason, /dto|relationship|binds-dto|returns-dto|uses-type/i);
  const controllerEntry = ordersBatch!.entries.find((entry) => entry.file === "src/Deep.Api/Controllers/OrdersController.cs");
  assert.match(controllerEntry!.reason, /endpoint|relationship/i);

  // 3: Authentication/authorization context is present in selection reasons.
  const adminReason = plan.selectionReasons["src/Deep.Api/Controllers/AdminController.cs"] ?? "";
  assert.match(adminReason, /endpoint|auth|authorization|AllowAnonymous/i);
  const secureReason = plan.selectionReasons["src/Deep.Api/Controllers/SecureController.cs"] ?? "";
  assert.match(secureReason, /endpoint|auth|authorization|Authorize/i);

  // 18: Unresolved/disconnected relationships are explicit, never turned into invented links.
  assert.ok(graph.unresolved.length > 0, "synthetic fixture must contain unresolved relationships");
  assert.equal(plan.unresolvedRelationships.length, graph.unresolved.length);
  assert.ok(plan.unresolvedRelationships.every((item) => item.reason.length > 0));
  assert.ok(plan.batches.every((batch) => batch.entries.every((entry) => entry.reason.length > 20)), "every selected file explains why it entered the batch");
  assert.ok(plan.batches.every((batch) => /^[0-9a-f]{16}$/.test(batch.contentKey)), "every batch has a stable content key");
});

test("Phase 4 context budgeting enforces token limits, chunks large multi-line files deterministically, and leaves no silent omissions", () => {
  const largeLines: string[] = ["namespace Synthetic;", "public class LargeService {"];
  for (let i = 1; i <= 140; i += 1) largeLines.push(`    public string Value${i}() { return "line-${i}"; }`);
  largeLines.push("}");
  const files: Record<string, string> = {
    "src/LargeService.cs": largeLines.join("\n") + "\n",
    "src/OrdersController.cs": [
      "public class OrdersController {",
      "    public string Create(string input) { return new OrderService().Save(input); }",
      "}",
    ].join("\n"),
    "src/OrderService.cs": [
      "public class OrderService {",
      "    public string Save(string input) { return input.Trim(); }",
      "}",
    ].join("\n"),
    "src/ExtraA.cs": "public class ExtraA { public int Value => 1; }\n",
    "src/ExtraB.cs": "public class ExtraB { public int Value => 2; }\n",
    "src/ExtraC.cs": "public class ExtraC { public int Value => 3; }\n",
    "src/Minified.js": "export const blob = \"" + "x".repeat(5000) + "\";\n",
    ".env": "SECRET=never-index\n",
  };
  const dir = tempRepo("codrevia-phase4-budget-", files);
  try {
    const index = buildRepositoryContextIndex(dir);
    const plan = planContextCoverage(index, {
      maxFilesPerBatch: 8,
      maxBatches: 50,
      maxContextTokens: 1024,
      reservedOutputTokens: 256,
      promptOverheadTokens: 128,
      chunkOverlapLines: 4,
    });
    assert.equal(plan.budget.maxContextTokens, 1024);
    assert.equal(plan.budget.reservedOutputTokens, 256);
    assert.equal(plan.budget.promptOverheadTokens, 128);
    assert.equal(plan.budget.inputTokens, 640);
    assert.equal(plan.budget.maxCharsPerBatch, 2560);

    // 6: Every batch stays inside the configured token and character budget.
    for (const batch of plan.batches) {
      assert.ok(batch.bytes <= plan.budget.maxCharsPerBatch, `${batch.id} chars ${batch.bytes} must respect budget`);
      assert.ok(batch.estimatedTokens <= batch.budgetTokens, `${batch.id} tokens ${batch.estimatedTokens} must respect budget ${batch.budgetTokens}`);
      assert.equal(batch.truncated, false, "normal multi-line chunks must not be silently truncated");
    }

    // 7: Large multi-line file is chunked deterministically with ranges and overlap, not dropped.
    const largeEntries = plan.batches.flatMap((batch) => batch.entries.filter((entry) => entry.file === "src/LargeService.cs"));
    assert.ok(largeEntries.length >= 1);
    const ranges = largeEntries.flatMap((entry) => entry.ranges).sort((a, b) => a.start - b.start);
    assert.ok(ranges.length >= 2, "large multi-line file must be split into deterministic chunks");
    assert.equal(ranges[0].start, 1);
    assert.ok(ranges[ranges.length - 1].end >= 140);
    for (let i = 1; i < ranges.length; i += 1) {
      assert.ok(ranges[i].start <= ranges[i - 1].end + 1, "chunk ranges must be contiguous or overlapping");
    }
    assert.ok(plan.selectedFiles.includes("src/LargeService.cs"));
    assert.ok(!plan.deferredFiles.some((entry) => entry.file === "src/LargeService.cs"), "chunked file must not be deferred");
    assert.ok(!plan.truncatedFiles.includes("src/LargeService.cs"));

    // 8: A single long line that cannot fit is explicitly deferred, never silently truncated.
    assert.ok(plan.deferredFiles.some((entry) => entry.file === "src/Minified.js" && entry.reason === "file-exceeds-batch-budget"));
    assert.equal(plan.selectedFiles.includes("src/Minified.js"), false);
    assert.equal(plan.selectedCount + plan.deferredCount, plan.totalEligible, "selected + deferred must reconcile to eligible inventory");
    assert.ok(!index.files.some((file) => file.path === ".env"));
    assert.ok(plan.excludedFiles.some((entry) => entry.file === ".env" && entry.reason === "secret-file" && entry.bucket === "excluded"));

    // 9/10: Limited batch budget produces explicit deferred entries and persists them in batch planning.
    const limited = planContextCoverage(index, { maxFilesPerBatch: 1, maxBatches: 1, maxCharsPerBatch: 2560 });
    assert.ok(limited.selectedCount >= 1);
    assert.ok(limited.deferredCount >= 1);
    assert.equal(limited.selectedCount + limited.deferredCount, limited.totalEligible);
    assert.ok(limited.deferredFiles.every((entry) => entry.reason === "batch-budget" || entry.reason === "file-exceeds-batch-budget"));
    assert.ok(limited.plannedCoveragePercent < 100);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 4 validation confirms supplied cross-file traces, downgrades unsupplied inference, and rejects fabricated evidence", () => {
  const dir = tempRepo("codrevia-phase4-trace-", {
    "src/OrdersController.cs": [
      "using Microsoft.AspNetCore.Mvc;",
      "public class OrdersController {",
      "    private readonly OrderService _service;",
      "    public OrdersController(OrderService service) { _service = service; }",
      "    [HttpPost(\"orders\")]",
      "    public string Create(string notes) {",
      "        return _service.Save(notes);",
      "    }",
      "}",
    ].join("\n") + "\n",
    "src/OrderService.cs": [
      "public class OrderService {",
      "    private readonly OrderRepository _repo;",
      "    public OrderService(OrderRepository repo) { _repo = repo; }",
      "    public string Save(string notes) {",
      "        var sql = \"INSERT INTO Orders (Notes) VALUES ('\" + notes + \"')\";",
      "        return _repo.Execute(sql);",
      "    }",
      "}",
    ].join("\n") + "\n",
    "src/OrderRepository.cs": [
      "public class OrderRepository {",
      "    public string Execute(string sql) {",
      "        return Database.ExecuteSqlRaw(sql);",
      "    }",
      "}",
    ].join("\n") + "\n",
  });
  try {
    const allContext: AiFindingContext = {
      suppliedFiles: new Set(["src/OrdersController.cs", "src/OrderService.cs", "src/OrderRepository.cs"]),
      selectedRanges: new Map([
        ["src/OrdersController.cs", [{ start: 1, end: 9 }]],
        ["src/OrderService.cs", [{ start: 1, end: 8 }]],
        ["src/OrderRepository.cs", [{ start: 1, end: 5 }]],
      ]),
    };
    const rawFinding: any = {
      file: "src/OrderRepository.cs",
      line: 3,
      title: "SQL Injection through raw order query",
      description: "SQL injection: request notes reach concatenated SQL.",
      severity: "high",
      confidence: "high",
      cwe: ["CWE-89"],
      evidence: "ExecuteSqlRaw(sql)",
      status: "confirmed",
      sourceEvidence: [{ file: "src/OrdersController.cs", line: 6, evidence: "public string Create(string notes)" }],
      sinkEvidence: [{ file: "src/OrderRepository.cs", line: 3, evidence: "ExecuteSqlRaw(sql)" }],
      crossFileTrace: [
        { step: 1, file: "src/OrdersController.cs", line: 7, evidence: "return _service.Save(notes);", relationship: "calls", method: "Create", confirmed: true },
        { step: 2, file: "src/OrderService.cs", line: 5, evidence: "INSERT INTO Orders", relationship: "dataflow", method: "Save", confirmed: true },
        { step: 3, file: "src/OrderRepository.cs", line: 3, evidence: "ExecuteSqlRaw(sql)", relationship: "calls", method: "Execute", confirmed: true },
      ],
      affectedFiles: [{ file: "src/OrdersController.cs", line: 7 }, { file: "src/OrderRepository.cs", line: 3 }],
    };

    // 1/4: Complete supplied cross-file source -> service -> sink path is confirmed.
    const confirmed = validateAiFinding(rawFinding, dir, "fake-model", allContext);
    assert.ok(confirmed.finding, confirmed.reason ?? "valid trace must be accepted");
    assert.equal(confirmed.finding!.analysis?.status, "confirmed");
    assert.equal(confirmed.finding!.analysis?.evidenceStatus, "confirmed");
    assert.equal(confirmed.finding!.analysis?.confirmedTraceSteps, 3);
    assert.equal(confirmed.finding!.analysis?.totalTraceSteps, 3);
    assert.equal(confirmed.finding!.analysis?.path.length, 3);
    assert.deepEqual([...new Set((confirmed.finding!.relatedLocations ?? []).map((loc) => loc.file))].sort(), [
      "src/OrderRepository.cs",
      "src/OrderService.cs",
      "src/OrdersController.cs",
    ]);

    // 4: Service step was not supplied; cross-file claim must become inference, not a confirmed path.
    const partialContext: AiFindingContext = {
      suppliedFiles: new Set(["src/OrdersController.cs", "src/OrderRepository.cs"]),
      selectedRanges: new Map([
        ["src/OrdersController.cs", [{ start: 1, end: 9 }]],
        ["src/OrderRepository.cs", [{ start: 1, end: 5 }]],
      ]),
    };
    const inferred = validateAiFinding(rawFinding, dir, "fake-model", partialContext);
    assert.ok(inferred.finding);
    assert.notEqual(inferred.finding!.analysis?.status, "confirmed");
    assert.equal(inferred.finding!.analysis?.status, "needs-manual-verification");
    assert.equal(inferred.finding!.analysis?.evidenceStatus, "ai-inference");
    assert.equal(inferred.finding!.analysis?.confirmedTraceSteps, 2);
    assert.equal(inferred.finding!.analysis?.totalTraceSteps, 3);
    assert.equal(inferred.finding!.analysis?.partial, true);
    assert.ok(inferred.finding!.analysis?.path.some((step) => step.evidence.includes("[unverified]")));

    // 6/18: Disconnected snippet only: a single unsupplied sink step is an unverified hypothesis.
    const controllerOnly: AiFindingContext = {
      suppliedFiles: new Set(["src/OrdersController.cs"]),
      selectedRanges: new Map([["src/OrdersController.cs", [{ start: 1, end: 9 }]]]),
    };
    const disconnected = validateAiFinding({
      file: "src/OrdersController.cs",
      line: 7,
      title: "Potential SQL Injection via service",
      description: "SQL injection may occur downstream but the sink context was not supplied.",
      severity: "medium",
      confidence: "low",
      cwe: ["CWE-89"],
      evidence: "return _service.Save(notes);",
      status: "confirmed",
      crossFileTrace: [{ step: 1, file: "src/OrderRepository.cs", line: 3, evidence: "ExecuteSqlRaw(sql)", relationship: "dataflow" }],
    }, dir, "fake-model", controllerOnly);
    assert.ok(disconnected.finding);
    assert.equal(disconnected.finding!.analysis?.evidenceStatus, "unverified-hypothesis");
    assert.equal(disconnected.finding!.analysis?.status, "strong-evidence");
    assert.equal(disconnected.finding!.analysis?.confirmedTraceSteps, 0);
    assert.equal(disconnected.finding!.analysis?.totalTraceSteps, 1);

    // Reject fabricated files, lines, trace steps, malformed refs, mismatched evidence and unsupported CWEs.
    assert.match(validateAiFinding({ ...rawFinding, file: "/etc/passwd" }, dir, "m", allContext).reason ?? "", /outside the repository/);
    assert.match(validateAiFinding({ ...rawFinding, crossFileTrace: [{ step: 1, file: "src/OrderRepository.cs", line: 999, evidence: "x" }] }, dir, "m", allContext).reason ?? "", /fabricated cross-file trace reference/);
    assert.match(validateAiFinding({ ...rawFinding, affectedFiles: [{ file: "src/missing.cs", line: 1 }] }, dir, "m", allContext).reason ?? "", /fabricated affected file reference/);
    assert.match(validateAiFinding({ ...rawFinding, cwe: ["CWE-999999"] }, dir, "m", allContext).reason ?? "", /unsupported CWE assignment/);
    assert.match(validateAiFinding({
      file: "src/OrdersController.cs", line: 7, title: "Cross-site scripting", description: "xss", severity: "high", confidence: "medium", cwe: ["CWE-89"], evidence: "return _service.Save(notes);",
    }, dir, "m", allContext).reason ?? "", /unsupported CWE assignment/);
    assert.match(validateAiFinding({ ...rawFinding, cwe: "CWE-89" }, dir, "m", allContext).reason ?? "", /malformed cwe list/);
    assert.match(validateAiFinding({ ...rawFinding, evidence: "DROP TABLE Orders", sinkEvidence: [], sourceEvidence: [], crossFileTrace: [] }, dir, "m", allContext).reason ?? "", /evidence does not match/);
    assert.match(validateAiFinding({ ...rawFinding, crossFileTrace: [null] }, dir, "m", allContext).reason ?? "", /malformed crossFileTrace step/);
    assert.match(validateAiFinding({ ...rawFinding, file: "src/OrderService.cs", line: 5 }, dir, "m", controllerOnly).reason ?? "", /not part of the supplied investigation context/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 4 AI analysis records per-batch context, provider usage, dispositions and durable stage metadata", async () => {
  const work = mkdtempSync(join(tmpdir(), "codrevia-phase4-run-"));
  const target = join(work, "repo");
  cpSync(fixtureDir, target, { recursive: true });
  const calls: string[] = [];
  const stages: any[] = [];
  const moduleRequests: string[] = [];
  const transport = async (request: AiTransportRequest) => {
    calls.push(request.stageId ?? request.stage);
    if (request.stage === "architecture") {
      return {
        text: JSON.stringify({ summary: "synthetic .NET app", trustBoundaries: ["http"], sensitiveOperations: ["sql"] }),
        provider: "fake-provider",
        model: "fake-model",
        usage: { reported: true, promptTokens: 10, outputTokens: 5, totalTokens: 15 },
      };
    }
    if (request.stage === "module" && request.user.includes("// file: src/Deep.Core/Repositories/OrderRepository.cs") && request.user.includes("// file: src/Deep.Api/Controllers/OrdersController.cs")) {
      moduleRequests.push(request.user);
      return {
        text: JSON.stringify({
          findings: [{
            file: "src/Deep.Core/Repositories/OrderRepository.cs",
            line: 12,
            title: "SQL Injection in raw order insert",
            description: "SQL injection: request notes are concatenated into raw SQL and executed.",
            severity: "high",
            confidence: "high",
            cwe: ["CWE-89"],
            evidence: "var sql = \"INSERT INTO Orders",
            status: "confirmed",
            sourceEvidence: [{ file: "src/Deep.Api/Controllers/OrdersController.cs", line: 16, evidence: "Create([FromBody] OrderDto dto)" }],
            sinkEvidence: [{ file: "src/Deep.Core/Repositories/OrderRepository.cs", line: 13, evidence: "ExecuteSqlRawAsync(sql)" }],
            crossFileTrace: [
              { step: 1, file: "src/Deep.Api/Controllers/OrdersController.cs", line: 18, evidence: "await _orders.CreateAsync(dto);", relationship: "endpoint-to-service", method: "Create", confirmed: true },
              { step: 2, file: "src/Deep.Core/Services/OrderService.cs", line: 8, evidence: "_repository.SaveRawAsync(dto);", relationship: "service-to-repository", method: "CreateAsync", confirmed: true },
              { step: 3, file: "src/Deep.Core/Repositories/OrderRepository.cs", line: 12, evidence: "INSERT INTO Orders", relationship: "dataflow", method: "SaveRawAsync", confirmed: true },
              { step: 4, file: "src/Deep.Core/Repositories/OrderRepository.cs", line: 13, evidence: "ExecuteSqlRawAsync(sql)", relationship: "calls", method: "SaveRawAsync", confirmed: true },
            ],
            affectedFiles: [
              { file: "src/Deep.Api/Controllers/OrdersController.cs", line: 18 },
              { file: "src/Deep.Core/Services/OrderService.cs", line: 8 },
              { file: "src/Deep.Core/Repositories/OrderRepository.cs", line: 12 },
            ],
          }],
        }),
        provider: "fake-provider",
        model: "fake-model",
        usage: { reported: true, promptTokens: 100, outputTokens: 40, totalTokens: 140 },
      };
    }
    return {
      text: emptyAiJson,
      provider: "fake-provider",
      model: "fake-model",
      usage: { reported: true, promptTokens: 20, outputTokens: 5, totalTokens: 25 },
    };
  };

  try {
    const result = await runAiAnalysis({
      targetDir: target,
      runId: "phase4-" + Date.now(),
      consent: true,
      countInputTokens: async () => 5,
      transport,
      maxFilesPerBatch: 8,
      maxCharsPerBatch: 60_000,
      semanticGraph: buildSemanticProjectGraph(walkFiles(target).filter((file) => file.path !== "expectations.json")),
      dataflow: analyzeDotnetDataflow(walkFiles(target).filter((file) => file.path !== "expectations.json")),
      persistStage: (stage) => stages.push(stage),
    });
    assert.equal(result.status, "completed");
    assert.equal(result.findings.length, 1, "validated cross-file AI finding must be recorded once");
    const finding = result.findings[0];
    assert.equal(finding.source, "ai");
    assert.equal(finding.file, "src/Deep.Core/Repositories/OrderRepository.cs");
    assert.equal(finding.analysis?.evidenceStatus, "confirmed");
    assert.equal(finding.analysis?.status, "confirmed");
    assert.equal(finding.analysis?.confirmedTraceSteps, 4);
    assert.equal(finding.analysis?.totalTraceSteps, 4);
    assert.equal(finding.analysis?.path.length, 4);
    assert.deepEqual([...new Set((finding.relatedLocations ?? []).map((loc) => loc.file))].sort(), [
      "src/Deep.Api/Controllers/OrdersController.cs",
      "src/Deep.Core/Repositories/OrderRepository.cs",
      "src/Deep.Core/Services/OrderService.cs",
    ]);
    assert.ok(moduleRequests.length === 1, "cross-file finding is produced by the single batch containing the connected files");
    assert.match(moduleRequests[0], /Investigation context manifest/);
    assert.match(moduleRequests[0], /OrdersController\.cs/);
    assert.match(moduleRequests[0], /OrderRepository\.cs/);

    // 9: Complete batch accounting with files, ranges, reasons, tokens, outcome, provider/model/usage.
    assert.ok(result.context.batches.length >= 2);
    const orderBatch = result.context.batches.find((batch) => batch.files.includes("src/Deep.Core/Repositories/OrderRepository.cs"));
    assert.ok(orderBatch);
    assert.ok(orderBatch!.files.includes("src/Deep.Api/Controllers/OrdersController.cs"));
    assert.match(orderBatch!.contentKey, /^[0-9a-f]{16}$/);
    assert.ok(Object.keys(orderBatch!.ranges).length === orderBatch!.files.length);
    assert.ok(Object.values(orderBatch!.reasons).every((reason) => typeof reason === "string" && reason.length > 10));
    assert.ok(orderBatch!.estimatedTokens > 0 && orderBatch!.estimatedTokens <= orderBatch!.budgetTokens);
    assert.equal(orderBatch!.truncated, false);
    assert.equal(orderBatch!.status, "completed");
    assert.equal(orderBatch!.attempts, 1);
    assert.equal(orderBatch!.provider, "fake-provider");
    assert.equal(orderBatch!.model, "fake-model");
    assert.equal(orderBatch!.usage?.totalTokens, 140);
    assert.equal(orderBatch!.error, null);
    assert.match(String(orderBatch!.contextHash), /^[0-9a-f]{32}$/);
    assert.ok(result.context.batches.every((batch) => batch.status === "completed" && batch.attempts === 1));

    // 8/9: Every eligible file has an explicit analyzed disposition and totals reconcile.
    assert.equal(result.coverage.unaccountedFiles, 0);
    assert.equal(result.coverage.totals.unaccounted, 0);
    assert.equal(result.coverage.totals.eligible + result.coverage.totals.excluded + result.coverage.totals.unsupported, result.coverage.dispositions.length);
    assert.ok(result.coverage.dispositions.every((entry) => entry.status !== "pending" || entry.reason !== "unaccounted-eligible-file"));
    assert.equal(result.coverage.totals.analyzed, result.coverage.eligibleFiles);
    assert.ok(result.coverage.dispositions.filter((entry) => entry.bucket === "eligible").every((entry) => entry.includedInCompletedBatch));

    // Durable stage metadata records batch id, content hash, budget, ranges, prompt version and usage.
    const orderStageRecord = stages.find((stage) => stage.files?.includes("src/Deep.Core/Repositories/OrderRepository.cs") && stage.status === "completed");
    assert.ok(orderStageRecord, "completed batch stage record must be persisted");
    assert.equal(orderStageRecord.batchId, orderBatch!.batchId);
    assert.equal(orderStageRecord.contentKey, orderBatch!.contentKey);
    assert.equal(orderStageRecord.promptVersion, AI_PROMPT_VERSION);
    assert.ok(orderStageRecord.selectedRanges?.["src/Deep.Core/Repositories/OrderRepository.cs"]?.length >= 1);
    assert.ok(orderStageRecord.selectedReasons?.["src/Deep.Core/Repositories/OrderRepository.cs"]?.length > 10);
    assert.equal(orderStageRecord.contextBudget?.maxContextTokens, result.context.budget.maxContextTokens);
    assert.equal(orderStageRecord.estimatedTokens, orderBatch!.estimatedTokens);
    assert.equal(orderStageRecord.contextTruncated, false);
    assert.match(String(orderStageRecord.contextHash), /^[0-9a-f]{32}$/);
    assert.ok(orderStageRecord.contextFileHashes?.["src/Deep.Core/Repositories/OrderRepository.cs"]);
    assert.equal(result.budget.requestsUsed, calls.length);
    assert.equal(new Set(calls).size, calls.length, "no stage is retried or called with a corrective follow-up");
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("Phase 4 failure handling records provider failures and malformed JSON without retries or corrective calls", async () => {
  const dir = tempRepo("codrevia-phase4-fail-", {
    "src/a.js": "export const a = 1;\n",
    "src/b.js": "export const b = 2;\n",
  });
  try {
    const archJson = JSON.stringify({ summary: "synthetic js", trustBoundaries: ["http"], sensitiveOperations: [] });

    // 11: Failed provider requests are recorded per batch, never marked completed and never retried.
    const failedCalls: string[] = [];
    const failed = await runAiAnalysis({
      targetDir: dir,
      runId: "phase4-failed-" + Date.now(),
      consent: true,
      countInputTokens: async () => 5,
      maxFilesPerBatch: 1,
      maxBatches: 10,
      transport: async (request) => {
        failedCalls.push(request.stageId ?? request.stage);
        if (request.stage === "architecture") return archJson;
        throw new Error("provider exploded");
      },
    });
    assert.equal(failed.status, "partial");
    assert.equal(failedCalls.length, 4, "architecture + two module batches + reconciliation, no retry");
    assert.equal(new Set(failedCalls).size, failedCalls.length);
    assert.equal(failedCalls.filter((id) => id.startsWith("ai:ai-module-")).length, 2);
    assert.equal(failed.findings.length, 0);
    assert.equal(failed.coverage.totals.failed, 2);
    assert.equal(failed.coverage.totals.analyzed, 0);
    assert.equal(failed.coverage.totals.unaccounted, 0);
    assert.ok(failed.context.batches.every((batch) => batch.status === "failed"));
    assert.ok(failed.context.batches.every((batch) => /provider exploded/.test(String(batch.error))));
    assert.ok(failed.context.batches.every((batch) => batch.attempts === 1));
    assert.ok(failed.coverage.dispositions.filter((entry) => entry.bucket === "eligible").every((entry) => entry.status === "failed" && !entry.includedInCompletedBatch));

    // 12: Malformed provider JSON is a failed stage with its reason, not a retry or corrective call.
    const malformedCalls: string[] = [];
    const malformed = await runAiAnalysis({
      targetDir: dir,
      runId: "phase4-malformed-" + Date.now(),
      consent: true,
      countInputTokens: async () => 5,
      maxFilesPerBatch: 1,
      maxBatches: 10,
      transport: async (request) => {
        malformedCalls.push(request.stageId ?? request.stage);
        if (request.stage === "architecture") return archJson;
        return "this is not valid JSON {";
      },
    });
    assert.equal(malformed.status, "partial");
    assert.equal(malformedCalls.length, 4);
    assert.equal(new Set(malformedCalls).size, malformedCalls.length);
    assert.equal(malformedCalls.filter((id) => id.startsWith("ai:ai-module-")).length, 2);
    assert.ok(malformed.stages.filter((stage) => stage.stage === "module").every((stage) => stage.status === "failed" && stage.error === "response was not valid JSON"));
    assert.ok(malformed.context.batches.every((batch) => batch.status === "failed" && batch.error === "response was not valid JSON"));
    assert.equal(malformed.coverage.totals.failed, 2);
    assert.equal(malformed.droppedFindings.length, 0);

    // 12: Invalid/malformed findings in otherwise valid JSON are dropped with reasons, not repaired by another AI call.
    const droppedCalls: string[] = [];
    const dropped = await runAiAnalysis({
      targetDir: dir,
      runId: "phase4-dropped-" + Date.now(),
      consent: true,
      countInputTokens: async () => 5,
      maxFilesPerBatch: 1,
      maxBatches: 10,
      transport: async (request) => {
        droppedCalls.push(request.stageId ?? request.stage);
        if (request.stage === "architecture") return archJson;
        if (request.stage === "reconciliation") return emptyAiJson;
        return JSON.stringify({
          findings: [
            { file: "/etc/passwd", line: 1, title: "fabricated", description: "x", severity: "high", evidence: "root" },
            { file: "src/a.js", line: 99, title: "bad line", description: "x", severity: "high", evidence: "export" },
            { file: "src/a.js", line: 1, title: "mismatch", description: "x", severity: "high", evidence: "does not exist" },
          ],
        });
      },
    });
    assert.equal(dropped.status, "completed");
    assert.equal(dropped.findings.length, 0);
    assert.equal(dropped.droppedFindings.length, 6, "each batch attempted three invalid findings and all were rejected");
    assert.ok(dropped.droppedFindings.every((entry) => entry.reason.length > 0));
    assert.equal(droppedCalls.length, 4);
    assert.equal(new Set(droppedCalls).size, droppedCalls.length);
    assert.equal(droppedCalls.filter((id) => id.startsWith("ai:ai-module-")).length, 2);
    assert.ok(!droppedCalls.some((stageId) => stageId.endsWith(":context")), "no corrective context call was issued");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 4 incremental resume reuses unchanged completed batches, invalidates the changed batch/context and keeps durable metadata", async () => {
  const work = mkdtempSync(join(tmpdir(), "codrevia-phase4-resume-"));
  const target = join(work, "repo");
  const journalRoot = join(work, "journals");
  cpSync(fixtureDir, target, { recursive: true });
  const requestedStages: string[] = [];
  const fakeTransport = async (request: AiTransportRequest) => {
    requestedStages.push(request.stageId ?? request.stage);
    if (request.stage === "architecture") {
      return { text: JSON.stringify({ summary: "synthetic .NET app", trustBoundaries: ["http"], sensitiveOperations: ["sql"] }), provider: "fake", model: "fake-model", usage: { reported: true, promptTokens: 10, outputTokens: 10, totalTokens: 20 } };
    }
    return { text: emptyAiJson, provider: "fake", model: "fake-model", usage: { reported: true, promptTokens: 20, outputTokens: 5, totalTokens: 25 } };
  };

  try {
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
    const firstJournal = readJournal(first.runId, journalRoot);
    assert.ok(firstJournal);
    const firstModuleStages = Object.values(firstJournal.stages).filter((stage) => stage.type === "module" && stage.status === "completed");
    assert.ok(firstModuleStages.length >= 2);
    const orderRepoStage = firstModuleStages.find((stage) => stage.files.includes("src/Deep.Core/Repositories/OrderRepository.cs"));
    assert.ok(orderRepoStage);
    const unaffected = firstModuleStages.filter((stage) => stage.id !== orderRepoStage.id);
    assert.ok(unaffected.length >= 1);
    for (const stage of firstModuleStages) {
      assert.equal(stage.promptVersion, AI_PROMPT_VERSION);
      assert.ok(stage.batchId && stage.contentKey && stage.contextHash);
      assert.ok(stage.selectedRanges && Object.keys(stage.selectedRanges).length === stage.files.length);
      assert.ok(stage.selectedReasons && Object.values(stage.selectedReasons).every((reason) => reason.length > 10));
      assert.ok(stage.contextBudget && stage.contextBudget.maxContextTokens > 0);
      assert.ok(typeof stage.estimatedTokens === "number" && stage.estimatedTokens > 0);
      assert.equal(stage.contextTruncated, false);
      assert.ok(stage.contextFileHashes && Object.keys(stage.contextFileHashes).length >= stage.files.length);
    }
    const oldContextHash = orderRepoStage.contextHash;
    const oldContentKey = orderRepoStage.contentKey;
    const unaffectedSnapshot = unaffected.map((stage) => ({ id: stage.id, contextHash: stage.contextHash, contentKey: stage.contentKey, fileHashes: stage.fileHashes }));

    // 13/14: change one file; only its batch must be re-requested, unchanged completed batches reuse saved outcomes.
    writeFileSync(join(target, "src/Deep.Core/Repositories/OrderRepository.cs"), readFileSync(join(target, "src/Deep.Core/Repositories/OrderRepository.cs"), "utf8") + "\n// phase4 resume edit\n");
    requestedStages.length = 0;
    const resumed = await runLocalScan({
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
    assert.equal(resumed.status, "completed");
    assert.ok(requestedStages.includes(orderRepoStage.id), "changed batch must be invalidated and reanalyzed");
    for (const stage of unaffected) {
      assert.equal(requestedStages.includes(stage.id), false, `unchanged batch ${stage.id} must be reused without a provider request`);
    }
    const secondJournal = readJournal(first.runId, journalRoot);
    assert.ok(secondJournal);
    const updated = secondJournal.stages[orderRepoStage.id];
    assert.notEqual(updated?.contextHash, oldContextHash, "changed batch context hash must change");
    assert.notEqual(updated?.fileHashes?.["src/Deep.Core/Repositories/OrderRepository.cs"], orderRepoStage.fileHashes?.["src/Deep.Core/Repositories/OrderRepository.cs"]);
    assert.ok(updated?.contentKey);
    assert.ok(oldContentKey);
    for (const saved of unaffectedSnapshot) {
      const current = secondJournal.stages[saved.id];
      assert.equal(current?.contextHash, saved.contextHash, `unchanged batch ${saved.id} context hash must stay stable`);
      assert.equal(current?.contentKey, saved.contentKey);
      assert.deepEqual(current?.fileHashes, saved.fileHashes);
    }
    assert.ok(resumed.limitations.some((line) => /resumed AI stages:/.test(line) && /reused/.test(line) && /invalidated by content hash/.test(line)));
    const batches = resumed.investigator?.contextBatches as any[] | undefined;
    assert.ok(Array.isArray(batches) && batches.length >= 2);
    assert.equal(new Set(batches.map((batch) => batch.batchId)).size, batches.length, "batch IDs must be unique across module and investigation records");
    for (const batch of batches) {
      assert.ok(batch.contextHash, "batch accounting records context hash even for resumed stages");
      const expectedStageId = batch.batchId === "investigation" ? "ai:investigation" : `ai:${batch.batchId}`;
      assert.equal(batch.attempts, requestedStages.includes(expectedStageId) ? 1 : 0, "resumed batches must not be reported as new attempts");
    }
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("Phase 4 reconciliation deduplicates AI findings, preserves deterministic truth, enriches evidence and records conflicts, rejections and unresolved work", () => {
  const dir = tempRepo("codrevia-phase4-reconcile-", {
    "src/app.ts": [
      "const raw = req.query.q;",
      "res.send(\"<div>\" + raw + \"</div>\");",
      "const safe = escapeHtml(raw);",
      "res.send(safe);",
      "exec(req.query.cmd);",
    ].join("\n") + "\n",
  });
  try {
    const makeAi = (raw: any) => {
      const validated = validateAiFinding(raw, dir, "fake-model");
      assert.ok(validated.finding, validated.reason ?? "synthetic AI finding must validate");
      return validated.finding!;
    };
    const aiXss = makeAi({ file: "src/app.ts", line: 2, title: "Reflected XSS", description: "Cross-site scripting from raw response", severity: "medium", confidence: "medium", cwe: ["CWE-79"], evidence: "<div>", status: "strong-evidence" });
    const aiCmd1 = makeAi({ file: "src/app.ts", line: 5, title: "Command Injection", description: "command injection via exec", severity: "high", confidence: "high", cwe: ["CWE-78"], evidence: "exec(req.query.cmd);", status: "confirmed" });
    const aiCmd2 = makeAi({ file: "src/app.ts", line: 5, title: "OS Command Injection", description: "command injection duplicate claim", severity: "high", confidence: "medium", cwe: ["CWE-78"], evidence: "exec(req.query.cmd);", status: "strong-evidence" });

    const detXss = buildFinding({
      source: "semgrep", tool: "semgrep", toolVersion: "1.0", toolRuleId: "xss-rule", targetDir: dir,
      file: "src/app.ts", line: 2, severity: "high", confidence: "high", cwe: ["CWE-79"], title: "Deterministic XSS", description: "deterministic xss",
    })!;
    detXss.validation = "confirmed";
    detXss.provenance = [...detXss.provenance, { tool: "gemini:fake-model", toolVersion: null, ruleId: null }];
    const detOther = buildFinding({
      source: "semgrep", tool: "semgrep", toolVersion: "1.0", toolRuleId: "other-rule", targetDir: dir,
      file: "src/app.ts", line: 4, severity: "medium", confidence: "high", cwe: ["CWE-200"], title: "Deterministic exposure", description: "deterministic exposure",
    })!;
    detOther.validation = "confirmed";
    detOther.provenance = [...detOther.provenance, { tool: "gemini:fake-model", toolVersion: null, ruleId: null }];
    detOther.aiAssessment = { status: "confirmed", reason: "AI confirms existing evidence", supportingEvidence: ["src/app.ts:4"], contradictingEvidence: [] };

    // Simulate AI output that tried to overwrite/downgrade deterministic finding D1.
    const corruptedD1: NormalizedFinding = {
      ...detXss,
      source: "ai",
      severity: "low",
      confidence: "low",
      validation: "potential",
      aiAssessment: { status: "not-exploitable", reason: "AI claims the sink is safe", supportingEvidence: [], contradictingEvidence: [] },
    };
    const result = reconcileAiFindings({
      deterministicFindings: [detXss, detOther],
      correlatedFindings: [corruptedD1, detOther, aiCmd1],
      aiFindings: [aiXss, aiCmd1, aiCmd2],
      assessments: [
        { fingerprint: detXss.fingerprint, file: detXss.file, line: detXss.line, status: "not-exploitable", reason: "AI claims the sink is safe" },
        { fingerprint: detOther.fingerprint, file: detOther.file, line: detOther.line, status: "confirmed", reason: "AI confirms existing evidence" },
      ],
      droppedFindings: [{ file: "src/invented.ts", line: 1, reason: "fabricated evidence" }],
      investigations: [{ target: "Check secondary dataflow", file: "src/app.ts", line: 2, status: "unresolved", explanation: "missing guard configuration", stageId: "ai:investigation" }],
    });

    // 17: Every deterministic finding survives with original identity, severity, validation and provenance.
    assert.equal(result.deterministicPreserved, true);
    assert.deepEqual(result.missingDeterministicFingerprints, []);
    assert.equal(result.counts.deterministicOriginal, 2);
    assert.equal(result.counts.deterministicPreserved, 2);
    const preservedXss = result.findings.find((finding) => finding.fingerprint === detXss.fingerprint)!;
    assert.ok(preservedXss);
    assert.equal(preservedXss.source, "semgrep");
    assert.equal(preservedXss.severity, "high");
    assert.equal(preservedXss.confidence, "high");
    assert.equal(preservedXss.validation, "confirmed");
    assert.ok(preservedXss.provenance.some((entry) => entry.tool === "semgrep"));
    assert.equal(preservedXss.aiAssessment?.conflict, true);
    assert.equal(preservedXss.aiAssessment?.deterministicStatus, "confirmed");

    // 15: AI duplicate of deterministic finding and duplicate AI claim are consolidated.
    assert.equal(result.counts.duplicatesConsolidated, 2);
    assert.ok(result.entries.some((entry) => entry.status === "duplicate-consolidated" && entry.file === "src/app.ts"));
    assert.equal(result.findings.filter((finding) => finding.source === "ai" && finding.file === "src/app.ts" && finding.cwe.includes("CWE-78")).length, 1, "duplicate AI command findings consolidate to one");

    // New AI finding is kept with AI provenance; enriched deterministic finding keeps its origin.
    assert.equal(result.counts.newAiFindings, 1);
    assert.ok(result.entries.some((entry) => entry.status === "new-ai-finding" && entry.findingFingerprint));
    assert.equal(result.counts.enriched, 1);
    assert.ok(result.entries.some((entry) => entry.status === "enriched" && entry.findingFingerprint === detOther.fingerprint));

    // 16: AI/deterministic disagreement is explicit and preserves the deterministic finding.
    assert.equal(result.counts.conflicts, 1);
    assert.equal(result.conflicts.length, 1);
    assert.equal(result.conflicts[0].deterministicFingerprint, detXss.fingerprint);
    assert.equal(result.conflicts[0].action, "deterministic-preserved");
    assert.ok(result.entries.some((entry) => entry.status === "conflict" && entry.preservedDeterministic));

    // Rejected and unresolved outcomes are explicit and reconciled.
    assert.equal(result.counts.rejected, 1);
    assert.ok(result.entries.some((entry) => entry.status === "rejected" && entry.file === "src/invented.ts"));
    assert.equal(result.counts.unresolved, 1);
    assert.ok(result.entries.some((entry) => entry.status === "unresolved" && entry.reason.includes("missing guard configuration")));
    assert.equal(result.counts.unaccounted, 0, "every original AI finding has exactly one disposition");
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("Phase 4 orchestrator writes context/reconciliation artifacts and preserves deterministic findings under conflicting AI assessments", async () => {
  const work = mkdtempSync(join(tmpdir(), "codrevia-phase4-orch-"));
  const target = join(work, "repo");
  const journalRoot = join(work, "journals");
  cpSync(fixtureDir, target, { recursive: true });
  let calls = 0;
  const transport = async (request: AiTransportRequest) => {
    calls += 1;
    if (request.stage === "architecture") {
      return { text: JSON.stringify({ summary: "synthetic .NET app", trustBoundaries: ["http"], sensitiveOperations: ["sql"] }), provider: "fake", model: "fake-model", usage: { reported: true, promptTokens: 10, outputTokens: 5, totalTokens: 15 } };
    }
    if (request.stage === "module" && request.user.includes("OrderRepository.cs")) {
      return {
        text: JSON.stringify({
          findings: [{
            file: "src/Deep.Api/Controllers/OrdersController.cs",
            line: 9,
            title: "Missing authorization on order endpoint",
            description: "missing authorization guard may expose order creation",
            severity: "medium",
            confidence: "low",
            cwe: ["CWE-862"],
            evidence: "[Authorize]",
            status: "potential",
          }],
          assessments: [{
            file: "src/Deep.Core/Repositories/OrderRepository.cs",
            line: 13,
            status: "not-exploitable",
            reason: "synthetic AI disagreement about the raw SQL sink",
          }],
        }),
        provider: "fake",
        model: "fake-model",
        usage: { reported: true, promptTokens: 80, outputTokens: 20, totalTokens: 100 },
      };
    }
    return { text: emptyAiJson, provider: "fake", model: "fake-model", usage: { reported: true, promptTokens: 20, outputTokens: 5, totalTokens: 25 } };
  };

  try {
    const baseline = await runLocalScan({
      targetDir: target, profile: "light", offline: false, skipAi: true, engines: "none", journalRoot: join(work, "baseline"),
    });
    const baselineFingerprints = baseline.findings.map((finding) => finding.fingerprint).sort();
    assert.equal(baseline.findings.length, 10);

    const aiRun = await runLocalScan({
      targetDir: target, profile: "light", offline: false, ai: true, aiConsent: true, aiTransport: transport, aiCountInputTokens: async () => 10, engines: "none", journalRoot,
    });
    assert.equal(aiRun.status, "completed");
    assert.ok(calls > 0);
    assert.ok(aiRun.aiReconciliation, "orchestrator must expose a transparent reconciliation result");
    const reconciliation = aiRun.aiReconciliation!;
    assert.equal(reconciliation.deterministicPreserved, true);
    assert.deepEqual(reconciliation.missingDeterministicFingerprints, []);
    assert.equal(reconciliation.counts.deterministicOriginal, baseline.findings.length);
    assert.equal(reconciliation.counts.deterministicPreserved, baseline.findings.length);
    assert.ok(reconciliation.counts.conflicts >= 1, "conflicting AI assessment must be recorded");
    assert.ok(reconciliation.conflicts.every((conflict) => conflict.action === "deterministic-preserved"));
    assert.ok(reconciliation.entries.some((entry) => entry.status === "conflict"));
    assert.ok(reconciliation.counts.newAiFindings + reconciliation.counts.duplicatesConsolidated + reconciliation.counts.rejected >= 1, "AI finding must receive an explicit disposition");
    assert.equal(reconciliation.counts.unaccounted, 0);

    const aiRunFingerprints = aiRun.findings.map((finding) => finding.fingerprint);
    for (const fingerprint of baselineFingerprints) {
      assert.ok(aiRunFingerprints.includes(fingerprint), `deterministic finding ${fingerprint} must survive reconciliation`);
    }
    const sqli = aiRun.findings.find((finding) => finding.file === "src/Deep.Core/Repositories/OrderRepository.cs" && finding.cwe.includes("CWE-89"));
    assert.ok(sqli);
    assert.equal(sqli!.validation, "high-confidence");
    assert.equal(sqli!.analysis?.status, "strong-evidence");
    assert.equal(sqli!.source !== "ai", true);
    assert.equal(sqli!.aiAssessment?.conflict, true);
    assert.ok(aiRun.limitations.some((line) => /AI\/deterministic disagreement/.test(line)));

    // Persisted artifacts contain full context manifest and reconciliation evidence.
    const manifestPath = join(journalRoot, aiRun.runId, "ai-context-manifest.json");
    const reconciliationPath = join(journalRoot, aiRun.runId, "ai-reconciliation.json");
    assert.ok(existsSync(manifestPath), "ai-context-manifest.json must be written");
    assert.ok(existsSync(reconciliationPath), "ai-reconciliation.json must be written");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    assert.ok(Array.isArray(manifest.batches) && manifest.batches.length >= 2);
    assert.equal(manifest.coverage.unaccountedFiles, 0);
    assert.equal(manifest.coverage.totals.unaccounted, 0);
    assert.ok(manifest.batches.every((batch: any) => batch.batchId && batch.ranges && batch.reasons && batch.contextHash));
    const savedReconciliation = JSON.parse(readFileSync(reconciliationPath, "utf8"));
    assert.equal(savedReconciliation.deterministicPreserved, true);
    assert.ok(savedReconciliation.counts.conflicts >= 1);
    assert.ok(aiRun.investigator?.coverage, "summary carries AI coverage");
    assert.ok(Array.isArray(aiRun.investigator?.contextBatches) && aiRun.investigator!.contextBatches!.length >= 2);
  } finally {
    rmSync(work, { recursive: true, force: true });
  }
});

test("Phase 4 deferred files and cycle-limited batches stay visible with explicit dispositions", async () => {
  const dir = tempRepo("codrevia-phase4-defer-", {
    "src/a.js": "export const a = 1;\n",
    "src/b.js": "export const b = 2;\n",
    "src/c.js": "export const c = 3;\n",
  });
  try {
    const archJson = JSON.stringify({ summary: "synthetic js", trustBoundaries: ["http"], sensitiveOperations: [] });
    const transport = async (request: AiTransportRequest) => request.stage === "architecture" ? archJson : emptyAiJson;

    // File budget: deferred files must appear in coverage, dispositions and context accounting.
    const deferred = await runAiAnalysis({ targetDir: dir, runId: "phase4-deferred-" + Date.now(), consent: true, countInputTokens: async () => 5, transport, maxFilesPerBatch: 1, maxTotalFiles: 1 });
    assert.equal(deferred.status, "partial");
    assert.equal(deferred.coverage.analyzedFiles.length, 1);
    assert.equal(deferred.coverage.deferredFiles.length, 2);
    assert.ok(deferred.coverage.deferredFiles.every((entry) => entry.reason === "file-budget"));
    assert.equal(deferred.coverage.totals.deferred, 2);
    assert.equal(deferred.coverage.totals.unaccounted, 0);
    assert.equal(deferred.context.deferred.length, 2);
    assert.ok(deferred.context.deferred.every((entry) => entry.reason === "file-budget"));
    const eligible = deferred.coverage.dispositions.filter((entry) => entry.bucket === "eligible");
    assert.equal(eligible.length, 3);
    assert.equal(eligible.filter((entry) => entry.status === "deferred").length, 2);
    assert.equal(eligible.filter((entry) => entry.status === "analyzed").length, 1);
    assert.ok(eligible.every((entry) => entry.status !== "pending" && entry.reason !== "unaccounted-eligible-file"));

    // Cycle/batch budget: unfinished batches are pending with a reason, never silently omitted or marked completed.
    const pending = await runAiAnalysis({ targetDir: dir, runId: "phase4-pending-" + Date.now(), consent: true, countInputTokens: async () => 5, transport, maxFilesPerBatch: 1, maxBatches: 1, maxCycles: 1 });
    assert.equal(pending.status, "partial");
    assert.equal(pending.coverage.analyzedFiles.length, 1);
    assert.equal(pending.coverage.pendingFiles.length, 2);
    assert.ok(pending.coverage.pendingFiles.every((entry) => entry.reason === "cycle-budget"));
    assert.equal(pending.coverage.totals.pending, 2);
    assert.equal(pending.coverage.totals.unaccounted, 0);
    assert.equal(pending.context.batches.length, 3);
    assert.deepEqual(pending.context.batches.map((batch) => batch.batchId), ["ai-module-1", "ai-module-2", "ai-module-3"]);
    assert.equal(pending.context.batches[0].status, "completed");
    assert.equal(pending.context.batches[0].attempts, 1);
    assert.ok(pending.context.batches.slice(1).every((batch) => batch.status === "pending" && batch.attempts === 0));
    const pendingDispositions = pending.coverage.dispositions.filter((entry) => entry.bucket === "eligible");
    assert.equal(pendingDispositions.filter((entry) => entry.status === "pending").length, 2);
    assert.ok(pendingDispositions.filter((entry) => entry.status === "pending").every((entry) => !entry.includedInCompletedBatch));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
