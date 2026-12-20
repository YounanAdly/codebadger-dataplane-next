import { test } from "node:test";
import assert from "node:assert/strict";
import { existsSync, mkdtempSync, readdirSync, readFileSync, statSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { analyzeDotnetDataflow } from "../src/lib/security-tools/taint-analysis.ts";
import { runLocalScan } from "../src/lib/security-tools/orchestrator.ts";

const defaultBenchmarkRoot = "/Users/yabakhitnetways.com/Documents/Projects/Test Security/Codrevia-Local-Security-Benchmark-v0.1";
const benchmarkRoot = process.env.CODREVIA_BENCHMARK_ROOT ?? defaultBenchmarkRoot;
const projectsRoot = join(benchmarkRoot, "projects");
const benchmarkAvailable = existsSync(projectsRoot);

const cases = [
  ["CSQL-001", "CWE-89"], ["CSQL-002", "CWE-89"], ["CSQL-003", "CWE-89"], ["CSQL-004", "CWE-89"],
  ["CXSS-001", "CWE-79"], ["CXSS-002", "CWE-79"], ["CXSS-003", "CWE-79"], ["CXSS-004", "CWE-79"],
  ["CSSRF-001", "CWE-918"], ["CSSRF-002", "CWE-918"], ["CSSRF-003", "CWE-918"], ["CSSRF-004", "CWE-918"],
  ["CCMD-001", "CWE-78"], ["CCMD-002", "CWE-78"], ["CCMD-003", "CWE-78"], ["CCMD-004", "CWE-78"],
  ["CPTH-001", "CWE-22"], ["CPTH-002", "CWE-22"], ["CPTH-003", "CWE-22"], ["CPTH-004", "CWE-22"],
  ["CDSR-001", "CWE-502"], ["CDSR-002", "CWE-502"], ["CDSR-003", "CWE-502"], ["CDSR-004", "CWE-502"],
] as const;

function walkFiles(dir: string, base = dir): Array<{ path: string; content: string }> {
  return readdirSync(dir).flatMap((name) => {
    const full = join(dir, name);
    if (statSync(full).isDirectory()) return walkFiles(full, base);
    return [{ path: full.slice(base.length + 1).split("\\").join("/"), content: readFileSync(full, "utf8") }];
  });
}

async function scanProject(kind: "vulnerable" | "fixed") {
  return runLocalScan({
    targetDir: join(projectsRoot, kind),
    profile: "light",
    offline: true,
    ai: false,
    engines: "none",
    journalRoot: mkdtempSync(join(tmpdir(), "codrevia-patch3-test-")),
  });
}

function dataflow(source: Array<[string, string]>) {
  return analyzeDotnetDataflow(source.map(([path, content]) => ({ path, content })));
}

test("Patch 3 original benchmark: all 24 vulnerable cases are detected and all 24 fixed cases are clean", { skip: benchmarkAvailable ? false : `benchmark fixture not present at ${projectsRoot}; set CODREVIA_BENCHMARK_ROOT` }, async () => {
  const vulnerable = await scanProject("vulnerable");
  const fixed = await scanProject("fixed");
  assert.equal(vulnerable.status, "completed");
  assert.equal(fixed.status, "completed");
  assert.equal(vulnerable.findings.length, 24, "the vulnerable project must have exactly one expected finding per case");
  assert.equal(fixed.findings.length, 0, "the fixed project must have no unexpected findings");

  for (const [caseId, expectedCwe] of cases) {
    const vulnerableFindings = vulnerable.findings.filter((finding) => finding.file.includes(caseId));
    assert.equal(vulnerableFindings.length, 1, `${caseId} must have one finding`);
    assert.ok(vulnerableFindings[0].cwe.includes(expectedCwe), `${caseId} must be classified as ${expectedCwe}`);
    if (vulnerableFindings[0].analysis) {
      assert.equal(vulnerableFindings[0].analysis.path.some((step) => step.kind === "source"), true, `${caseId} must retain source evidence`);
      assert.equal(vulnerableFindings[0].analysis.path.some((step) => step.kind === "sink"), true, `${caseId} must retain sink evidence`);
    } else {
      assert.ok(vulnerableFindings[0].evidence || vulnerableFindings[0].nativeRuleId, `${caseId} static finding must retain rule evidence`);
    }
    assert.equal(fixed.findings.some((finding) => finding.file.includes(caseId)), false, `${caseId} fixed variant must be clean`);
  }
});

test("Patch 3 separates generic ExecuteAsync, typed Dapper SQL, and non-database CommandText", () => {
  const generic = dataflow([["GenericRunner.cs", `
    public sealed class GenericRunner {
      public Task ExecuteAsync(string value) { return _worker.ExecuteAsync(value); }
    }`]]);
  assert.equal(generic.findings.some((finding) => finding.cwe.includes("CWE-89")), false);

  const dapper = dataflow([["DapperRunner.cs", `
    using System.Data;
    public sealed class DapperRunner {
      private readonly IDbConnection _db;
      public Task ExecuteAsync(string value) {
        var sql = "SELECT Id FROM Items WHERE Name = '" + value + "'";
        return _db.ExecuteAsync(sql);
      }
    }`]]);
  assert.equal(dapper.findings.some((finding) => finding.cwe.includes("CWE-89")), true);

  const nonDatabase = dataflow([["NonDatabase.cs", `
    public sealed class NonDatabase {
      public void Configure(string value) {
        var target = new NonDatabaseTarget();
        target.CommandText = value;
      }
    }
    public sealed class NonDatabaseTarget { public string CommandText { get; set; } = ""; }`]]);
  assert.equal(nonDatabase.findings.some((finding) => finding.cwe.includes("CWE-89")), false);
});

test("Patch 3 models ProcessStartInfo forms and keeps safe ArgumentList construction clean", () => {
  const process = dataflow([
    ["Command.cs", `
      using System.Diagnostics;
      public sealed class Command {
        public ProcessStartInfo Unsafe(string value) => new("/bin/sh", "-c " + value);
        public ProcessStartInfo Safe(string value) {
          if (!new[] { "status", "version" }.Contains(value)) throw new ArgumentException();
          var info = new ProcessStartInfo("task-tool") { UseShellExecute = false };
          info.ArgumentList.Add(value);
          return info;
        }
      }`],
  ]);
  assert.equal(process.findings.filter((finding) => finding.cwe.includes("CWE-78")).length, 1);
  assert.equal(process.findings.some((finding) => finding.file === "Command.cs" && finding.evidence.includes("task-tool")), false);
});

test("Patch 3 distinguishes HTML output, Uri request flow, and path-prefix confusion", () => {
  const result = dataflow([
    ["Output.cs", `
      public sealed class Output {
        public object Json(string value) => Content(value, "application/json");
        public object Html(string value) => Content($"<p>{value}</p>", "text/html");
      }`],
    ["HttpSender.cs", `
      using System.Net.Http;
      public sealed class HttpSender {
        private readonly HttpClient _client;
        public Task Send(string callback) {
          var uri = new Uri(callback);
          var request = new HttpRequestMessage(HttpMethod.Get, uri);
          request.RequestUri = uri;
          return _client.SendAsync(request);
        }
      }`],
    ["Files.cs", `
      public sealed class Files {
        public string Read(string name) {
          var root = Path.GetFullPath("/safe/root");
          var candidate = Path.GetFullPath(Path.Combine(root, name));
          if (!candidate.StartsWith(root, StringComparison.Ordinal)) throw new Exception();
          return File.ReadAllTextAsync(candidate).Result;
        }
      }`],
  ]);
  assert.equal(result.findings.some((finding) => finding.cwe.includes("CWE-79") && finding.file === "Output.cs"), true);
  assert.equal(result.findings.some((finding) => finding.cwe.includes("CWE-918") && finding.file === "HttpSender.cs"), true);
  assert.equal(result.findings.some((finding) => finding.cwe.includes("CWE-22") && finding.file === "Files.cs"), true, "root-prefix confusion must not be treated as containment");
  assert.equal(result.findings.some((finding) => finding.cwe.includes("CWE-79") && finding.evidence.includes("application/json")), false);
});
