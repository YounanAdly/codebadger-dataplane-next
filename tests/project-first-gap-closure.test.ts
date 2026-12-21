// tests/project-first-gap-closure.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { chmodSync, lstatSync, mkdirSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { runAiAnalysis } from "../src/lib/security-tools/ai-analysis.ts";
import { buildDotnetSecurityContext, relatedContextSnippets } from "../src/lib/security-tools/dotnet-context.ts";
import { buildScanCoverageManifest, applyCoverageOutcome } from "../src/lib/security-tools/coverage.ts";
import { runGitleaks } from "../src/lib/security-tools/adapters/gitleaks.ts";
import { runLocalScan } from "../src/lib/security-tools/orchestrator.ts";
import { readJournal } from "../src/lib/security-tools/local-journal.ts";

function tempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

function writeFiles(dir: string, count: number): void {
  for (let i = 0; i < count; i += 1) {
    writeFileSync(join(dir, `file-${String(i).padStart(2, "0")}.js`), `export const value${i} = ${i};\n`);
  }
}

test("AI continuation processes all eligible files across bounded cycles without duplicate requests", async () => {
  const dir = tempDir("codrevia-cont-");
  try {
    writeFiles(dir, 23);
    const requests: Array<{ stage: string; stageId?: string; user: string }> = [];
    const persisted: any[] = [];
    const transport = async (request: { stage: string; stageId?: string; user: string }) => {
      requests.push({ stage: request.stage, stageId: request.stageId, user: request.user });
      if (request.stage === "architecture") return JSON.stringify({ summary: "synthetic", trustBoundaries: [], sensitiveOperations: [] });
      if (request.stage === "reconciliation") return JSON.stringify({ findings: [], assessments: [] });
      return JSON.stringify({ findings: [] });
    };
    const result = await runAiAnalysis({
      targetDir: dir,
      runId: "cont-" + Date.now(),
      consent: true,
      countInputTokens: async () => 5,
      maxOutputTokens: 4096,
      transport: transport as any,
      maxFilesPerBatch: 2,
      maxBatches: 3,
      maxCycles: 10,
      persistStage: (stage) => persisted.push(stage),
    });
    assert.equal(result.coverage.eligibleFiles, 23);
    assert.equal(result.coverage.plannedBatches, 12);
    assert.equal(result.coverage.analyzedFiles.length, 23);
    assert.equal(result.coverage.pendingFiles.length, 0);
    assert.equal(result.coverage.deferredFiles.length, 0);
    assert.equal(result.coverage.coveragePercent, 100);
    assert.equal(result.status, "completed");
    assert.equal(result.budget.cyclesRun, 4);
    assert.equal(result.budget.maxBatchesPerCycle, 3);
    assert.ok(result.budget.requestsUsed <= result.budget.maxRequests);
    assert.equal(requests.filter((r) => r.stage === "architecture").length, 1);
    const moduleStageIds = requests.filter((r) => r.stage === "module").map((r) => r.stageId);
    assert.equal(moduleStageIds.length, 12);
    assert.equal(new Set(moduleStageIds).size, 12);
    const completedStages = persisted.filter((stage) => stage.status === "completed" && stage.type === "module");
    assert.equal(completedStages.length, 12);
    for (const stage of completedStages) {
      assert.equal(Object.keys(stage.fileHashes).length, stage.files.length);
      for (const file of stage.files) {
        const content = readFileSync(join(dir, file), "utf8");
        assert.match(String(stage.fileHashes[file]), /^[0-9a-f]{64}$/);
        assert.ok(content.length > 0);
      }
      assert.ok(Number(stage.cycle) >= 1 && Number(stage.cycle) <= 4);
      assert.equal(stage.promptVersion, "codrevia-ai-stage-v4");
    }
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("AI continuation reports pending honestly unless the user explicitly defers, and enforces request/token budgets", async () => {
  const dir = tempDir("codrevia-budget-");
  try {
    writeFiles(dir, 6);
    const baseTransport = async (stage: string) => {
      if (stage === "architecture") return JSON.stringify({ summary: "s", trustBoundaries: [], sensitiveOperations: [] });
      return JSON.stringify({ findings: [], assessments: [] });
    };
    const partial = await runAiAnalysis({
      targetDir: dir, runId: "partial-" + Date.now(), consent: true, countInputTokens: async () => 5, transport: (async (r: any) => baseTransport(r.stage)) as any,
      maxFilesPerBatch: 1, maxBatches: 2, maxCycles: 1,
    });
    assert.equal(partial.coverage.analyzedFiles.length, 2);
    assert.equal(partial.coverage.pendingFiles.length, 4);
    assert.ok(partial.coverage.pendingFiles.every((entry) => entry.reason === "cycle-budget"));
    assert.equal(partial.status, "partial");
    assert.equal(partial.budget.exhaustedBy, "cycle-budget");

    const deferred = await runAiAnalysis({
      targetDir: dir, runId: "deferred-" + Date.now(), consent: true, countInputTokens: async () => 5, transport: (async (r: any) => baseTransport(r.stage)) as any,
      maxFilesPerBatch: 1, maxBatches: 2, maxCycles: 1, explicitDeferRemaining: true,
    });
    assert.equal(deferred.coverage.pendingFiles.length, 0);
    assert.equal(deferred.coverage.analyzedFiles.length, 2);
    assert.ok(deferred.coverage.deferredFiles.every((entry) => entry.reason === "user-deferred"));
    assert.equal(deferred.status, "completed");

    const requestLimited = await runAiAnalysis({
      targetDir: dir, runId: "req-" + Date.now(), consent: true, countInputTokens: async () => 5, transport: (async (r: any) => baseTransport(r.stage)) as any,
      maxFilesPerBatch: 1, maxRequests: 2,
    });
    assert.equal(requestLimited.budget.requestsUsed, 2);
    assert.equal(requestLimited.budget.exhaustedBy, "request-budget");
    assert.equal(requestLimited.coverage.analyzedFiles.length, 1);
    assert.equal(requestLimited.coverage.pendingFiles.length, 5);
    assert.equal(requestLimited.status, "partial");

    const tokenLimited = await runAiAnalysis({
      targetDir: dir, runId: "tok-" + Date.now(), consent: true, countInputTokens: async () => 5, maxTokens: 15, maxFilesPerBatch: 1,
      transport: (async (r: any) => ({
        text: baseTransport(r.stage) ? JSON.stringify({ summary: "s", findings: [], assessments: [] }) : "{}",
        usage: { reported: true, promptTokens: 5, outputTokens: 5, totalTokens: 10 },
      })) as any,
    });
    assert.equal(tokenLimited.budget.tokensReported, true);
    assert.equal(tokenLimited.budget.tokensUsed, 20);
    assert.equal(tokenLimited.budget.exhaustedBy, "token-budget");
    assert.equal(tokenLimited.status, "partial");
    assert.ok(tokenLimited.coverage.pendingFiles.length > 0);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("granular resume reuses unchanged module stages, invalidates only changed modules and reruns scanners", async () => {
  const dir = tempDir("codrevia-granular-");
  const journalRoot = tempDir("codrevia-granular-journal-");
  try {
    writeFiles(dir, 9); // default 8 files/batch => 2 AI module batches
    const calls: string[] = [];
    const transport = async (request: { stage: string; stageId?: string }) => {
      calls.push(request.stageId ?? request.stage);
      if (request.stage === "architecture") return JSON.stringify({ summary: "s", trustBoundaries: [], sensitiveOperations: [] });
      if (request.stage === "reconciliation") return JSON.stringify({ findings: [], assessments: [] });
      return JSON.stringify({ findings: [] });
    };
    const base = { targetDir: dir, journalRoot, runId: "granular-test", profile: "light" as const, engines: "none", ai: true, aiConsent: true, aiTransport: transport as any, aiCountInputTokens: async () => 10 };
    const run1 = await runLocalScan(base);
    assert.equal(run1.status === "failed", false);
    assert.equal(calls.filter((id) => id.startsWith("ai:ai-module-")).length, 2);
    assert.equal(run1.coverage?.layers.ai.analyzed, 9);
    const stages1 = readJournal("granular-test", journalRoot)!.stages;
    const moduleStageIds = Object.keys(stages1).filter((id) => id.startsWith("ai:ai-module-")).sort();
    assert.equal(moduleStageIds.length, 2);
    assert.ok(Object.keys(stages1).includes("ai:architecture"));
    assert.equal(stages1["ai:architecture"].fileHashes && Object.keys(stages1["ai:architecture"].fileHashes).length, 0);

    calls.length = 0;
    writeFileSync(join(dir, "file-00.js"), "export const value0 = 999;\n");
    const run2 = await runLocalScan({ ...base, resume: true });
    assert.equal(run2.status === "failed", false);
    const stageCallsRun2 = calls.filter((id) => id.startsWith("ai:ai-module-"));
    assert.equal(stageCallsRun2.length, 1);
    assert.equal(stageCallsRun2[0], moduleStageIds[0]);
    assert.notEqual(stageCallsRun2[0], moduleStageIds[1]);
    assert.ok(calls.includes("ai:architecture"), "architecture reruns on snapshot drift");
    assert.ok(run2.limitations.some((line) => /whole-tree scanner batches will rerun/.test(line)));
    assert.ok(run2.limitations.some((line) => /invalidated by content hash/.test(line)));
    assert.equal(run2.coverage?.layers.ai.analyzed, 9);
    assert.equal(run2.coverage?.layers.ai.deferred, 0);
    const stage2Records = readJournal("granular-test", journalRoot)!.stages;
    assert.ok(stage2Records[moduleStageIds[0]].fileHashes?.["file-00.js"]);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(journalRoot, { recursive: true, force: true });
  }
});

test("gitleaks adapter uses modern dir command, preserves redacted findings and provenance", async () => {
  const dir = tempDir("codrevia-gitleaks-adapter-");
  try {
    const reportPath = join(dir, "report.json");
    const fakeBinary = join(dir, "fake-gitleaks.mjs");
    writeFileSync(fakeBinary, `#!/usr/bin/env node
import { writeFileSync } from "node:fs";
const args = process.argv.slice(2);
const reportIndex = args.indexOf("--report-path");
const report = reportIndex >= 0 ? args[reportIndex + 1] : "";
if (!args.includes("--redact") || !args.includes("dir")) { process.stderr.write("bad flags"); process.exit(2); }
writeFileSync(report, JSON.stringify([{ RuleID: "github-pat", Description: "fake", StartLine: 2, EndLine: 2, Match: "REDACTED", Secret: "REDACTED", File: "canary.env" }]));
`);
    chmodSync(fakeBinary, 0o755);
    const result = await runGitleaks({ binary: fakeBinary, version: "8.30.1", targetDir: dir, reportPath });
    assert.equal(result.status, "ok");
    assert.equal(result.findings.length, 1);
    const finding = result.findings[0];
    assert.equal(finding.file, "canary.env");
    assert.equal(finding.provenance[0].tool, "gitleaks");
    assert.equal(finding.provenance[0].toolVersion, "8.30.1");
    assert.equal(finding.provenance[0].toolRuleId, "github-pat");
    assert.equal(finding.engineId, "gitleaks");
    assert.equal(finding.evidence, "[REDACTED SECRET]");
    assert.equal(result.invocation?.includes(" dir "), true);
    assert.equal(result.invocation?.includes("--redact"), true);
    assert.ok(!JSON.stringify(finding).includes("ghp_"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("dotnet context extracts DTO binding, EF/Dapper contracts, inherited/global authorization and keeps unresolved explicit", () => {
  const files = [
    { path: "src/Program.cs", content: `builder.Services.AddControllers(options => options.Filters.Add(new AuthorizeFilter()));\n` },
    { path: "src/Controllers/OrdersController.cs", content: `[ApiController]\n[Authorize]\npublic class OrdersController : ControllerBase\n{\n  private readonly IOrderService _orders;\n  public OrdersController(IOrderService orders) { _orders = orders; }\n  [HttpPost]\n  public async Task<ActionResult<OrderDto>> Create([FromBody] OrderDto dto) { return await _orders.CreateOrderAsync(dto); }\n  [HttpGet]\n  [AllowAnonymous]\n  public Task<OrderDto> Get(int id) { return _orders.GetOrder(id); }\n}\n` },
    { path: "src/Services/OrderService.cs", content: `public class OrderService : IOrderService\n{\n  private readonly OrderRepository _repo;\n  public OrderService(OrderRepository repo) { _repo = repo; }\n  public Task<OrderDto> CreateOrderAsync(OrderDto dto) { return _repo.Add(dto); }\n  public Task<OrderDto> GetOrder(int id) { return _repo.Find(id); }\n}\n` },
    { path: "src/Repositories/OrderRepository.cs", content: `public class OrderRepository\n{\n  private readonly AppDbContext _db;\n  public Task<OrderDto> Add(OrderDto dto) { return Task.FromResult(dto); }
  public IQueryable<OrderDto> Query() { return _db.Orders.Where(o => o.TenantId == _tenant); }\n  public IQueryable<OrderDto> Unsafe(string id) { return _db.Orders.FromSqlRaw("SELECT * FROM Orders WHERE Id = " + id); }\n}\n` },
    { path: "src/Data/AppDbContext.cs", content: `public class AppDbContext : DbContext { protected override void OnModelCreating(ModelBuilder b) { b.Entity<Order>().HasQueryFilter(o => o.TenantId == "current"); } }\n` },
    { path: "src/Data/OrderQueryRunner.cs", content: `public class OrderQueryRunner\n{\n  private readonly IDbConnection _connection;\n  public Task<IEnumerable<OrderDto>> QueryAsyncScoped(string tenantId) { return _connection.QueryAsync<OrderDto>("SELECT * FROM Orders WHERE TenantId = @TenantId", new { TenantId = tenantId }); }\n  public IQueryable<OrderDto> EfScoped(AppDbContext db, string tenantId) { return db.Orders.Where(o => o.TenantId == tenantId); }\n}\n` },
    { path: "src/Contracts/OrderDto.cs", content: `public class OrderDto { public int Id { get; set; } public string TenantId { get; set; } = ""; }\n` },
    { path: "src/Contracts/MissingDto.cs", content: `public class MissingDtoHandler { public void Handle(UnresolvedDto dto) { } }\n` },
  ];
  const ctx = buildDotnetSecurityContext(files);
  const binder = ctx.edges.find((edge) => edge.from.includes("OrdersController") && edge.relation === "binds-dto");
  assert.ok(binder && binder.to?.includes("OrderDto") && /parameter dto references OrderDto/.test(binder.evidence));
  const returns = ctx.edges.find((edge) => edge.from.includes("OrdersController") && edge.relation === "returns-dto");
  assert.ok(returns && returns.to?.includes("OrderDto") && /return type/.test(returns.evidence));
  const serviceCall = ctx.edges.find((edge) => edge.from.includes("OrderService") && edge.relation === "calls" && edge.target === "_repo.Add");
  assert.ok(serviceCall && serviceCall.confidence === "high" && serviceCall.to?.includes("OrderRepository"));
  const runnerDto = ctx.edges.find((edge) => edge.from.includes("OrderQueryRunner") && edge.to?.includes("OrderDto"));
  const runnerDb = ctx.edges.find((edge) => edge.from.includes("OrderQueryRunner") && edge.to?.includes("AppDbContext"));
  assert.ok(runnerDto && runnerDto.evidence.includes("OrderDto"));
  assert.ok(runnerDb && runnerDb.evidence.includes("AppDbContext"));
  const runnerData = ctx.files.find((file) => file.path.includes("OrderQueryRunner"))?.dataAccess ?? [];
  assert.ok(runnerData.some((line) => /\.Where\(/.test(line)) && runnerData.some((line) => /QueryAsync<OrderDto>/.test(line)));
  const repoData = ctx.files.find((file) => file.path.includes("OrderRepository"))?.dataAccess ?? [];
  assert.ok(repoData.some((line) => line.includes("FromSqlRaw")) && repoData.some((line) => /\.Where\(/.test(line)));
  const endpoints = ctx.endpoints.filter((endpoint) => endpoint.file.includes("OrdersController"));
  const create = endpoints.find((endpoint) => endpoint.method === "Create");
  const get = endpoints.find((endpoint) => endpoint.method === "Get");
  assert.ok(create && create.inheritedAttributes.some((attr) => /Authorize/.test(attr)) && create.effectiveAuthorization === "authorize");
  assert.ok(get && get.effectiveAuthorization === "allow-anonymous");
  assert.ok(ctx.globalAuthorizationFilters.some((control) => /AuthorizeFilter/.test(control.evidence)));
  assert.ok(ctx.authControls.some((control) => control.kind === "authorization-attribute"));
  assert.ok(ctx.unresolvedRelationships.some((item) => /UnresolvedDto/.test(item.target)), "unresolved DTO stays explicit");
  assert.ok(!ctx.edges.some((edge) => edge.target === "UnresolvedDto"), "no fabricated edge");
  const dtoSnippets = relatedContextSnippets(ctx, ["src/Contracts/OrderDto.cs"]);
  assert.ok(dtoSnippets.some((entry) => entry.path.includes("OrdersController")) || dtoSnippets.some((entry) => entry.path.includes("OrderQueryRunner")));
  const efSnippets = relatedContextSnippets(ctx, ["src/Data/OrderQueryRunner.cs"]);
  assert.ok(efSnippets.some((entry) => entry.path.includes("OrderDto")) && efSnippets.some((entry) => entry.path.includes("AppDbContext")));
});

test("coverage manifest gives every excluded-directory child its own disposition and Gitleaks eligibility", () => {
  const dir = tempDir("codrevia-cov-dir-");
  try {
    mkdirSync(join(dir, "vendor", "pkg"), { recursive: true });
    writeFileSync(join(dir, "vendor", "pkg", "third.js"), "export const v = 1;\n");
    writeFileSync(join(dir, ".env"), "API_KEY=CODREVIA_SAFE_PLACEHOLDER\n");
    writeFileSync(join(dir, "app.ts"), "export const x = 1;\n");
    const manifest = buildScanCoverageManifest({ targetDir: dir, selectedEngines: ["gitleaks"], aiRequested: false, aiConsent: false, skipNative: false });
    const vendorDir = manifest.files.find((entry) => entry.path === "vendor/");
    const child = manifest.files.find((entry) => entry.path === "vendor/pkg/third.js");
    assert.ok(vendorDir?.kind === "directory");
    assert.ok(child?.kind === "file" && child.statusReason === "excluded-dir" && child.excludedDirectory === "vendor/");
    assert.ok(child.sha256 && /^[0-9a-f]{64}$/.test(child.sha256));
    const secret = manifest.files.find((entry) => entry.path === ".env");
    assert.equal(secret?.statusReason, "secret-file");
    assert.equal(secret?.eligible.ai, false);
    assert.equal(secret?.eligible.native, false);
    assert.equal(secret?.eligible.engineIds.gitleaks, true);
    assert.equal(secret?.status.engines.gitleaks.status, "discovered");
    const applied = applyCoverageOutcome(manifest, ["gitleaks"], { native: { status: "completed" }, engines: { gitleaks: { status: "ok" } } });
    assert.equal(applied.files.find((entry) => entry.path === ".env")?.status.engines.gitleaks.status, "analyzed");
    const layer = applied.layers.engines.gitleaks;
    assert.equal(layer.discovered, manifest.totals.files);
    assert.equal(layer.analyzed + layer.deferred + layer.failed + layer.excluded + layer.unsupported + layer.notApplicable, layer.discovered);
    assert.ok(layer.eligible >= 2);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
