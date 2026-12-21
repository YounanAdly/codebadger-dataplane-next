// tests/project-first-upgrade.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { mkdtempSync, mkdirSync, writeFileSync, rmSync, unlinkSync, appendFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { buildRepositoryContextIndex, planContextCoverage } from "../src/lib/security-tools/ai-context.ts";
import { runAiAnalysis } from "../src/lib/security-tools/ai-analysis.ts";
import { computeWorkspaceSnapshot, databaseRevisionFingerprint } from "../src/lib/security-tools/scan-snapshot.ts";
import { buildScanCoverageManifest, applyCoverageOutcome } from "../src/lib/security-tools/coverage.ts";
import { buildDotnetSecurityContext, relatedContextSnippets } from "../src/lib/security-tools/dotnet-context.ts";
import { checkResumeCompatibility } from "../src/lib/security-tools/local-journal.ts";
import type { ScanFingerprint } from "../src/lib/security-tools/types.ts";

function tempDir(prefix: string): string {
  return mkdtempSync(join(tmpdir(), prefix));
}

test("coverage planner covers more than 96 files without the old 12-batch cap and reports budget deferrals", () => {
  const dir = tempDir("codrevia-plan-");
  try {
    mkdirSync(join(dir, "src"), { recursive: true });
    for (let i = 0; i < 100; i += 1) {
      writeFileSync(join(dir, "src", `file-${String(i).padStart(3, "0")}.js`), `export const value${i} = ${i};\n`);
    }
    writeFileSync(join(dir, ".env"), "SECRET=never-index\n");
    const index = buildRepositoryContextIndex(dir);
    const full = planContextCoverage(index, { maxFilesPerBatch: 8, maxCharsPerBatch: 5000, maxBatches: 64 });
    assert.equal(full.selectedCount, 100);
    assert.equal(full.deferredCount, 0);
    assert.equal(full.batches.length, 13);
    assert.ok(!full.selectedFiles.includes(".env"));

    const limited = planContextCoverage(index, { maxFilesPerBatch: 8, maxCharsPerBatch: 5000, maxBatches: 2 });
    assert.equal(limited.selectedCount, 16);
    assert.equal(limited.deferredCount, 84);
    assert.ok(limited.deferredFiles.every((entry) => entry.reason === "batch-budget"));
    assert.ok(limited.plannedCoveragePercent < 100);

    mkdirSync(join(dir, "src"), { recursive: true });
    writeFileSync(join(dir, "src", "oversized.js"), `export const big = "${"x".repeat(4000)}";\n`);
    const indexed = buildRepositoryContextIndex(dir);
    const tight = planContextCoverage(indexed, { maxFilesPerBatch: 8, maxCharsPerBatch: 500, maxBatches: 64 });
    assert.ok(tight.deferredFiles.some((entry) => entry.file === "src/oversized.js" && entry.reason === "file-exceeds-batch-budget"));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("workspace snapshot changes on modify, create, delete and database revisions; resume rejects drift", () => {
  const dir = tempDir("codrevia-snap-");
  const toolRoot = tempDir("codrevia-db-");
  try {
    const file = join(dir, "app.ts");
    writeFileSync(file, "export const a = 1;\n");
    const first = computeWorkspaceSnapshot(dir);
    appendFileSync(file, "export const b = 2;\n");
    const modified = computeWorkspaceSnapshot(dir);
    assert.notEqual(first.snapshotId, modified.snapshotId);
    writeFileSync(join(dir, "untracked.ts"), "export const c = 3;\n");
    const created = computeWorkspaceSnapshot(dir);
    assert.notEqual(modified.snapshotId, created.snapshotId);
    unlinkSync(file);
    const deleted = computeWorkspaceSnapshot(dir);
    assert.notEqual(created.snapshotId, deleted.snapshotId);

    const dbDir = join(toolRoot, ".codrevia-tools", "cache", "trivy", "db");
    mkdirSync(dbDir, { recursive: true });
    writeFileSync(join(dbDir, "trivy.db"), "db1");
    const rev1 = databaseRevisionFingerprint(toolRoot);
    appendFileSync(join(dbDir, "trivy.db"), "db2");
    const rev2 = databaseRevisionFingerprint(toolRoot);
    assert.ok(rev1.trivy);
    assert.notEqual(rev1.trivy, rev2.trivy);

    const base: ScanFingerprint = {
      commitSha: "abc", profile: "standard", ruleCatalog: "rules-1", toolVersions: { trivy: "0.77.0" }, configHash: "cfg",
      snapshotId: modified.snapshotId, databaseRevisions: rev1, aiPromptVersion: "v2",
    };
    const journal = { meta: { commitSha: "abc", fingerprint: base }, batches: {} } as any;
    assert.equal(checkResumeCompatibility(journal, base).compatible, true);
    assert.match(checkResumeCompatibility(journal, { ...base, snapshotId: created.snapshotId }).reasons.join(";"), /workspace snapshot changed/);
    assert.match(checkResumeCompatibility(journal, { ...base, configHash: "cfg2" }).reasons.join(";"), /configuration fingerprint changed/);
    assert.match(checkResumeCompatibility(journal, { ...base, databaseRevisions: rev2 }).reasons.join(";"), /database revision changed/);
    assert.match(checkResumeCompatibility(journal, { ...base, aiPromptVersion: "v3" }).reasons.join(";"), /prompt\/context version changed/);
    assert.match(checkResumeCompatibility(journal, { ...base, ruleCatalog: "rules-2" }).reasons.join(";"), /rule catalog/);
    assert.match(checkResumeCompatibility(journal, { ...base, toolVersions: { trivy: "0.78.0" } }).reasons.join(";"), /tool version changed/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
    rmSync(toolRoot, { recursive: true, force: true });
  }
});

test("coverage manifest applies native, engine and AI outcomes explicitly", () => {
  const dir = tempDir("codrevia-cov-");
  try {
    mkdirSync(join(dir, "node_modules"), { recursive: true });
    writeFileSync(join(dir, "node_modules", "ignored.js"), "x\n");
    writeFileSync(join(dir, ".env"), "TOKEN=secret\n");
    writeFileSync(join(dir, "app.ts"), "export const x = 1;\n");
    writeFileSync(join(dir, "app.py"), "print(1)\n");
    writeFileSync(join(dir, "Web.config"), "<configuration />\n");
    const manifest = buildScanCoverageManifest({ targetDir: dir, selectedEngines: ["semgrep", "gitleaks"], aiRequested: true, aiConsent: true, skipNative: false });
    const byPath = new Map(manifest.files.map((entry) => [entry.path, entry]));
    assert.equal(byPath.get(".env")?.statusReason, "secret-file");
    assert.equal(byPath.get("node_modules/")?.statusReason, "excluded-dir");
    assert.ok(byPath.get("app.ts")?.eligible.native);
    assert.ok(byPath.get("app.py")?.eligible.engineIds.semgrep);
    assert.ok(byPath.get("app.ts")?.eligible.engineIds.semgrep);
    const applied = applyCoverageOutcome(manifest, ["semgrep", "gitleaks"], {
      native: { status: "completed" },
      engines: { semgrep: { status: "ok" }, gitleaks: { status: "ok" } },
      ai: { requested: true, consent: true, enabled: true, analyzedFiles: ["app.ts"], failedFiles: [], deferredFiles: [{ file: "app.py", reason: "batch-budget" }] },
    });
    assert.equal(applied.files.find((entry) => entry.path === "app.ts")?.status.ai.status, "analyzed");
    assert.equal(applied.files.find((entry) => entry.path === "app.py")?.status.ai.status, "deferred");
    assert.ok(applied.layers.ai.analyzed >= 1);
    assert.ok(applied.layers.engines.semgrep.analyzed >= 1);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

test("dotnet context resolves controller to service/repository edges and records authorization evidence", () => {
  const files = [
    { path: "src/Program.cs", content: `var builder = WebApplication.CreateBuilder(args);\nbuilder.Services.AddAuthentication().AddJwtBearer(o => { o.RequireHttpsMetadata = false; });\n` },
    { path: "src/Controllers/OrdersController.cs", content: `[ApiController]\n[Authorize]\npublic class OrdersController : ControllerBase\n{\n  private readonly IOrderService _orders;\n  public OrdersController(IOrderService orders) { _orders = orders; }\n  [HttpGet]\n  public Task<Order> Get(int id) { return _orders.GetOrder(id); }\n}\n` },
    { path: "src/Services/OrderService.cs", content: `public class OrderService : IOrderService\n{\n  private readonly OrderRepository _repo;\n  public OrderService(OrderRepository repo) { _repo = repo; }\n  public Task<Order> GetOrder(int id) { return _repo.Find(id); }\n}\n` },
    { path: "src/Repositories/OrderRepository.cs", content: `public class OrderRepository\n{\n  public Order Find(int id) { return _db.Orders.FromSqlRaw("SELECT * FROM Orders WHERE Id = " + id).First(); }\n}\n` },
  ];
  const ctx = buildDotnetSecurityContext(files);
  assert.ok(ctx.files.some((file) => file.kind === "controller"));
  assert.ok(ctx.files.some((file) => file.kind === "service"));
  assert.ok(ctx.files.some((file) => file.kind === "repository"));
  assert.ok(ctx.edges.some((edge) => edge.from.includes("OrdersController") && edge.to?.includes("OrderService")));
  assert.ok(ctx.edges.some((edge) => edge.from.includes("OrdersController") && edge.relation === "route-to"));
  assert.ok(ctx.authControls.some((control) => /AddJwtBearer|Authorize/.test(control.evidence) || control.kind === "authentication-policy"));
  assert.ok(ctx.files.find((file) => file.path.includes("OrderRepository"))?.dataAccess.length);
  const snippets = relatedContextSnippets(ctx, ["src/Services/OrderService.cs"]);
  assert.ok(snippets.some((entry) => entry.path.includes("OrdersController") || entry.path.includes("OrderRepository")));
});

test("AI analysis reconciles multiple batches and marks budget deferrals partial", async () => {
  const dir = tempDir("codrevia-ai-multi-");
  try {
    for (let i = 0; i < 5; i += 1) {
      writeFileSync(join(dir, `f${i}.js`), i === 0 ? "const tls = { rejectUnauthorized: false };\n" : `const v${i} = ${i};\n`);
    }
    const calls: string[] = [];
    const transport = async (request: { stage: string }) => {
      calls.push(request.stage);
      if (request.stage === "architecture") return JSON.stringify({ summary: "synthetic", trustBoundaries: ["http"], sensitiveOperations: [] });
      if (request.stage === "reconciliation") {
        return JSON.stringify({ assessments: [{ file: "f1.js", line: 1, assessment: "uncertain", reason: "cross-batch guard missing" }], findings: [] });
      }
      return JSON.stringify({ findings: [] });
    };
    const result = await runAiAnalysis({ targetDir: dir, runId: "upgrade-" + Date.now(), consent: true, countInputTokens: async () => 5, transport: transport as any, maxBatches: 3, maxCycles: 1, maxFilesPerBatch: 1 });
    assert.ok(calls.includes("reconciliation"));
    assert.equal(result.coverage.plannedBatches, 5);
    assert.equal(result.coverage.analyzedFiles.length, 3);
    assert.equal(result.coverage.pendingFiles.length, 2);
    assert.equal(result.coverage.deferredFiles.length, 2);
    assert.ok(result.coverage.deferredFiles.every((entry) => entry.reason === "cycle-budget"));
    assert.equal(result.status, "partial");
    assert.equal(result.budget.cyclesRun, 1);
    assert.ok(result.assessments.some((entry) => entry.assessment.includes("uncertain")));
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});
