import { test } from "node:test";
import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { analyzeEcosystemDataflow, analyzeEcosystemGraph } from "../src/lib/security-tools/ecosystem-dataflow.ts";
import { runEcosystemExpansionBenchmark } from "../benchmarks/ecosystem-expansion/runner.ts";

const fixtureBase = join(import.meta.dirname, "..", "benchmarks", "ecosystem-expansion", "fixtures");
const expectations = JSON.parse(readFileSync(join(import.meta.dirname, "..", "benchmarks", "ecosystem-expansion", "expectations.json"), "utf8"));

function projectFiles(root: string, files: string[]): Array<{ path: string; content: string }> {
  return files.map((path) => ({ path, content: readFileSync(join(root, path), "utf8") }));
}

const pythonVulnerableFiles = [
  "controllers/order_controller.py",
  "services/order_service.py",
  "services/report_repository.py",
];
const pythonFixedFiles = pythonVulnerableFiles;
const jsVulnerableFiles = [
  "src/controllers/orderController.ts",
  "src/services/orderService.ts",
  "src/services/reportRepository.ts",
];
const jsFixedFiles = jsVulnerableFiles;

test("Phase 5 analyzer detects cross-file Python Flask vulnerabilities with exact CWE, file/line and source-to-sink paths", () => {
  const files = projectFiles(join(fixtureBase, "python", "vulnerable"), pythonVulnerableFiles);
  const result = analyzeEcosystemDataflow(files);
  const expected = expectations.ecosystems.find((item: { name: string }) => item.name === "python").vulnerabilities;
  assert.equal(result.schema, "codrevia.dataflow.v1");
  assert.equal(result.findings.length, expected.length, "one finding per expected vulnerability, no duplicates");
  const keys = result.findings.map((finding) => `${finding.ruleId}|${finding.file}|${finding.line}`);
  assert.equal(new Set(keys).size, keys.length, "duplicate findings are prevented");
  for (const item of expected) {
    const finding = result.findings.find((candidate) => candidate.ruleId === item.ruleId);
    assert.ok(finding, `${item.id} detected`);
    assert.equal(finding.file, item.file);
    assert.deepEqual(finding.cwe, [item.cwe], "correct CWE only");
    assert.equal(finding.status, "strong-evidence");
    assert.ok(finding.line > 0);
    assert.ok(finding.evidence.length > 0);
    const pathFiles = [...new Set(finding.path.map((step) => step.file))];
    for (const pathFile of item.pathFiles) assert.ok(pathFiles.includes(pathFile), `${item.id} path includes ${pathFile}`);
    assert.ok(finding.path.some((step) => step.kind === "source"), "source step present");
    assert.ok(finding.path.some((step) => step.kind === "call"), "interprocedural call step present");
    assert.ok(finding.path.some((step) => step.kind === "sink" && step.file === item.file && step.line === finding.line), "sink file/line present");
    assert.ok(finding.path.every((step) => step.line > 0 && step.evidence.length > 0), "exact line evidence present");
  }
  assert.equal(result.stats.filesAnalyzed, 3);
  assert.ok(result.stats.methodsAnalyzed >= 5);
  assert.ok(result.stats.unresolvedCalls >= 1, "external framework calls stay unresolved and explicit");
  assert.ok(result.limitations.some((line) => /lexical source-text analysis/.test(line)));
  assert.ok(result.limitations.some((line) => /other sink APIs remain pattern-rule only/.test(line)));
});

test("Phase 5 analyzer reports zero findings for fixed Python controls and records guard assessments", () => {
  const files = projectFiles(join(fixtureBase, "python", "fixed"), pythonFixedFiles);
  const result = analyzeEcosystemDataflow(files);
  assert.equal(result.findings.length, 0);
  assert.equal(result.stats.pathsConfirmed, 0);
  assert.ok(result.stats.guardsRecorded >= 5);
  const categories = result.assessments.filter((item) => item.status === "not-exploitable").map((item) => item.category);
  assert.deepEqual([...new Set(categories)].sort(), ["command-injection", "deserialization", "path-traversal", "sql-injection", "ssrf"]);
  for (const assessment of result.assessments) {
    assert.equal(assessment.status, "not-exploitable");
    assert.ok(assessment.reason.length > 0);
  }
  const graph = analyzeEcosystemGraph(files);
  const guarded = graph.endpoints.find((endpoint) => endpoint.route === "/orders/report");
  assert.ok(guarded);
  assert.equal(guarded.effectiveAuthorization, "authorize");
  assert.ok(guarded.authEvidence.some((entry) => /login_required/.test(entry.evidence)));
});

test("Phase 5 analyzer detects cross-file JavaScript/TypeScript Express vulnerabilities and keeps graph relationships", () => {
  const files = projectFiles(join(fixtureBase, "js-ts", "vulnerable"), jsVulnerableFiles);
  const result = analyzeEcosystemDataflow(files);
  const expected = expectations.ecosystems.find((item: { name: string }) => item.name === "js-ts").vulnerabilities;
  assert.equal(result.findings.length, expected.length);
  const keys = result.findings.map((finding) => `${finding.ruleId}|${finding.file}|${finding.line}`);
  assert.equal(new Set(keys).size, keys.length);
  for (const item of expected) {
    const finding = result.findings.find((candidate) => candidate.ruleId === item.ruleId);
    assert.ok(finding, `${item.id} detected`);
    assert.equal(finding.file, item.file);
    assert.deepEqual(finding.cwe, [item.cwe]);
    assert.equal(finding.status, "strong-evidence");
    const pathFiles = [...new Set(finding.path.map((step) => step.file))];
    for (const pathFile of item.pathFiles) assert.ok(pathFiles.includes(pathFile), `${item.id} path includes ${pathFile}`);
    assert.ok(finding.path.some((step) => step.kind === "source"));
    assert.ok(finding.path.some((step) => step.kind === "call"));
    assert.ok(finding.path.some((step) => step.kind === "sink" && step.file === item.file && step.line === finding.line));
  }
  const graph = analyzeEcosystemGraph(files);
  assert.equal(graph.endpoints.length, 5);
  assert.ok(graph.endpoints.some((endpoint) => endpoint.route === "/orders/fetch" && endpoint.framework === "express" && endpoint.httpMethod === "POST"));
  assert.ok(graph.endpoints.every((endpoint) => endpoint.language === "typescript"));
  const protectedEndpoint = graph.endpoints.find((endpoint) => endpoint.route === "/orders/diagnostic");
  assert.equal(protectedEndpoint?.effectiveAuthorization, "authorize");
  assert.ok(protectedEndpoint?.authEvidence.some((entry) => /requireAuth/.test(entry.evidence)));
  assert.ok(graph.relationships.some((relationship) => relationship.type === "endpoint-to-service" && relationship.from === "src/controllers/orderController.ts" && relationship.to === "src/services/orderService.ts"));
  assert.ok(graph.relationships.some((relationship) => relationship.type === "service-to-repository" && relationship.from === "src/services/orderService.ts" && relationship.to === "src/services/reportRepository.ts"));
  assert.ok(graph.relationships.some((relationship) => relationship.type === "http-client" && relationship.from === "src/services/orderService.ts"));
  assert.ok(graph.unresolved.some((entry) => /axios|node:child_process|middleware\/auth|express/.test(`${entry.target} ${entry.reason}`)), "unresolved imports are explicit");
  assert.ok(!graph.relationships.some((relationship) => relationship.to === null && relationship.type === "endpoint-to-service"), "no invented links");
});

test("Phase 5 analyzer reports zero findings for fixed JS/TS controls and records all guards", () => {
  const files = projectFiles(join(fixtureBase, "js-ts", "fixed"), jsFixedFiles);
  const result = analyzeEcosystemDataflow(files);
  assert.equal(result.findings.length, 0);
  assert.ok(result.stats.guardsRecorded >= 5);
  assert.deepEqual(
    [...new Set(result.assessments.filter((item) => item.status === "not-exploitable").map((item) => item.category))].sort(),
    ["command-injection", "deserialization", "path-traversal", "sql-injection", "ssrf"],
  );
  const graph = analyzeEcosystemGraph(files);
  assert.equal(graph.endpoints.find((endpoint) => endpoint.route === "/orders/report")?.effectiveAuthorization, "authorize");
  assert.equal(graph.endpoints.find((endpoint) => endpoint.route === "/orders/search")?.effectiveAuthorization, "none");
});

test("Phase 5 supports FastAPI Query/Depends endpoints with auth evidence and cross-file path sinks", () => {
  const files = [
    {
      path: "api/routes.py",
      content: [
        "from fastapi import APIRouter, Depends, Query",
        "from services.file_service import read_file",
        "router = APIRouter()",
        "def get_current_user():",
        "    return {\"id\": 1}",
        "@router.get(\"/files\")",
        "def get_file(path: str = Query(...), user=Depends(get_current_user)):",
        "    return read_file(path)",
        "",
      ].join("\n"),
    },
    { path: "services/file_service.py", content: "def read_file(path):\n    return open(path).read()\n" },
  ];
  const graph = analyzeEcosystemGraph(files);
  assert.equal(graph.endpoints.length, 1);
  const endpoint = graph.endpoints[0];
  assert.equal(endpoint.framework, "fastapi");
  assert.equal(endpoint.route, "/files");
  assert.equal(endpoint.effectiveAuthorization, "authorize");
  assert.ok(endpoint.authEvidence.some((entry) => /Depends\(get_current_user\)/.test(entry.evidence)));
  const pathParam = endpoint.parameters.find((param) => param.name === "path");
  const userParam = endpoint.parameters.find((param) => param.name === "user");
  assert.equal(pathParam?.binding, "query");
  assert.equal(pathParam?.source, true);
  assert.equal(userParam?.binding, "dependency");
  assert.equal(userParam?.source, false);
  assert.ok(graph.unresolved.some((entry) => /fastapi/.test(entry.reason)));
  const result = analyzeEcosystemDataflow(files);
  assert.equal(result.findings.length, 1);
  assert.equal(result.findings[0].ruleId, "sec-dataflow-python-path-traversal");
  assert.deepEqual(result.findings[0].cwe, ["CWE-22"]);
  assert.equal(result.findings[0].file, "services/file_service.py");
  assert.deepEqual([...new Set(result.findings[0].path.map((step) => step.file))], ["api/routes.py", "services/file_service.py"]);
});

test("Phase 5 supports Next.js route handlers and Django views with framework-aware sources", () => {
  const nextFiles = [
    {
      path: "app/api/orders/route.ts",
      content: [
        "import { fetchRemote } from \"../../../services/fetchService\";",
        "export async function GET(request: Request) {",
        "  const url = new URL(request.url).searchParams.get(\"url\");",
        "  return fetchRemote(url);",
        "}",
        "",
      ].join("\n"),
    },
    {
      path: "services/fetchService.ts",
      content: "import axios from \"axios\";\nexport async function fetchRemote(url: string) {\n  return axios.get(url);\n}\n",
    },
  ];
  const nextGraph = analyzeEcosystemGraph(nextFiles);
  assert.equal(nextGraph.endpoints.length, 1);
  assert.equal(nextGraph.endpoints[0].framework, "next");
  assert.equal(nextGraph.endpoints[0].kind, "nextjs-route");
  assert.equal(nextGraph.endpoints[0].route, "/api/orders");
  assert.equal(nextGraph.endpoints[0].httpMethod, "GET");
  assert.ok(nextGraph.unresolved.some((entry) => /axios/.test(entry.reason)));
  const nextResult = analyzeEcosystemDataflow(nextFiles);
  assert.equal(nextResult.findings.length, 1);
  assert.equal(nextResult.findings[0].ruleId, "sec-dataflow-javascript-ssrf");
  assert.deepEqual(nextResult.findings[0].cwe, ["CWE-918"]);
  assert.deepEqual([...new Set(nextResult.findings[0].path.map((step) => step.file))], ["app/api/orders/route.ts", "services/fetchService.ts"]);

  const djangoResult = analyzeEcosystemDataflow([
    {
      path: "views.py",
      content: [
        "from django.http import HttpResponse",
        "from django.contrib.auth.decorators import login_required",
        "@login_required",
        "def download(request):",
        "    path = request.GET.get(\"path\")",
        "    with open(path) as handle:",
        "        return HttpResponse(handle.read())",
        "",
      ].join("\n"),
    },
  ]);
  assert.equal(djangoResult.findings.length, 1);
  assert.equal(djangoResult.findings[0].ruleId, "sec-dataflow-python-path-traversal");
  assert.deepEqual(djangoResult.findings[0].cwe, ["CWE-22"]);
  const djangoGraph = analyzeEcosystemGraph([
    {
      path: "views.py",
      content: [
        "from django.http import HttpResponse",
        "from django.contrib.auth.decorators import login_required",
        "@login_required",
        "def download(request):",
        "    path = request.GET.get(\"path\")",
        "    with open(path) as handle:",
        "        return HttpResponse(handle.read())",
        "",
      ].join("\n"),
    },
  ]);
  assert.equal(djangoGraph.endpoints[0].framework, "django");
  assert.equal(djangoGraph.endpoints[0].effectiveAuthorization, "authorize");
});

test("Phase 5 rejects post-sink, wrong-variable and prefix-confusion guards and resolves cross-method service calls", () => {
  const pythonGuards = analyzeEcosystemDataflow([
    {
      path: "controllers/guard_edges.py",
      content: [
        "import os",
        "import requests",
        "from flask import Blueprint, request",
        "from services.class_service import OrderService",
        "bp = Blueprint(\"edges\", __name__)",
        "ROOT = \"/srv/reports\"",
        "@bp.get(\"/post-sink\")",
        "def post_sink():",
        "    path = request.args.get(\"path\")",
        "    data = open(path).read()",
        "    if not path.startswith(ROOT + os.sep):",
        "        raise ValueError(\"blocked\")",
        "    return data",
        "@bp.get(\"/prefix\")",
        "def prefix_confusion():",
        "    path = request.args.get(\"path\")",
        "    candidate = os.path.realpath(os.path.join(ROOT, path))",
        "    if not candidate.startswith(ROOT):",
        "        raise ValueError(\"blocked\")",
        "    return open(candidate).read()",
        "@bp.get(\"/wrong-var\")",
        "def wrong_var():",
        "    path = request.args.get(\"path\")",
        "    candidate = os.path.realpath(os.path.join(ROOT, \"fixed.txt\"))",
        "    if not candidate.startswith(ROOT + os.sep):",
        "        raise ValueError(\"blocked\")",
        "    return open(path).read()",
        "@bp.post(\"/class-flow\")",
        "def class_flow():",
        "    url = request.args.get(\"url\")",
        "    service = OrderService()",
        "    return service.fetch(url)",
        "",
      ].join("\n"),
    },
    {
      path: "services/class_service.py",
      content: [
        "import requests",
        "class OrderService:",
        "    def fetch(self, url):",
        "        return requests.get(url, timeout=5).text",
        "",
      ].join("\n"),
    },
  ]);
  const pathFindings = pythonGuards.findings.filter((finding) => finding.cwe.includes("CWE-22"));
  assert.equal(pathFindings.length, 3, "all three guard edge cases remain confirmed path findings");
  for (const finding of pathFindings) {
    assert.deepEqual(finding.cwe, ["CWE-22"]);
    assert.equal(finding.status, "strong-evidence");
    assert.equal((finding.guards ?? []).length, 0);
  }
  const classFlow = pythonGuards.findings.find((finding) => finding.cwe.includes("CWE-918"));
  assert.ok(classFlow, "cross-method service call is traced");
  assert.deepEqual(classFlow.cwe, ["CWE-918"]);
  assert.equal(classFlow.file, "services/class_service.py");
  assert.ok(classFlow.path.some((step) => step.kind === "call" && /OrderService\.fetch/.test(step.evidence)));
  assert.deepEqual([...new Set(classFlow.path.map((step) => step.file))], ["controllers/guard_edges.py", "services/class_service.py"]);

  const jsGuards = analyzeEcosystemDataflow([
    {
      path: "src/controllers/guardEdges.ts",
      content: [
        "import { Router } from \"express\";",
        "import axios from \"axios\";",
        "import * as fs from \"node:fs\";",
        "import path from \"node:path\";",
        "const router = Router();",
        "const ALLOWED_HOSTS = new Set([\"api.example.test\"]);",
        "const REPORTS_ROOT = path.resolve(process.cwd(), \"reports\");",
        "router.post(\"/post-allowlist\", async (req, res) => {",
        "  const url = req.body.url;",
        "  const response = await axios.get(url);",
        "  if (!ALLOWED_HOSTS.has(new URL(url).hostname)) { throw new Error(\"blocked\"); }",
        "  res.json(response.data);",
        "});",
        "router.get(\"/prefix-confusion\", async (req, res) => {",
        "  const relativePath = req.query.path as string;",
        "  const candidate = path.resolve(REPORTS_ROOT, relativePath);",
        "  if (!candidate.startsWith(REPORTS_ROOT)) { throw new Error(\"blocked\"); }",
        "  res.send(fs.readFileSync(candidate, \"utf8\"));",
        "});",
        "",
      ].join("\n"),
    },
  ]);
  assert.equal(jsGuards.findings.length, 2, "post-sink allowlist and prefix-confusion guards do not suppress findings");
  assert.deepEqual(jsGuards.findings.map((finding) => finding.cwe[0]).sort(), ["CWE-22", "CWE-918"]);
  for (const finding of jsGuards.findings) {
    assert.equal(finding.status, "strong-evidence");
    assert.equal((finding.guards ?? []).length, 0);
  }
});

test("Phase 5 offline benchmark passes Python and JS/TS vulnerable/fixed fixtures", async () => {
  const result = await runEcosystemExpansionBenchmark();
  assert.equal(result.schema, "codrevia.ecosystem-expansion-benchmark.v1");
  assert.equal(result.totals.ecosystems, 2);
  assert.equal(result.totals.expectedVulnerabilities, 10);
  assert.equal(result.totals.tp, 10);
  assert.equal(result.totals.fn, 0);
  assert.equal(result.totals.fp, 0);
  assert.equal(result.totals.precision, 1);
  assert.equal(result.totals.recall, 1);
  assert.equal(result.totals.fixedFalsePositives, 0);
  assert.equal(result.totals.guardsExpected, 10);
  assert.equal(result.totals.guardsMatched, 10);
  assert.equal(result.totals.strongEvidenceCases, 10);
  assert.deepEqual(result.checks, {
    allVulnerableDetectedWithCorrectCwe: true,
    noFalseNegatives: true,
    allFixedClean: true,
    noFixedFalsePositives: true,
    allCrossFilePathsProven: true,
    allExactFileLineEvidence: true,
    allExpectedGuardsRecognized: true,
    duplicatePrevention: true,
    offline: true,
  });
  assert.equal(result.offline, true);
  assert.equal(result.aiDisabled, true);
  assert.equal(result.externalEnginesDisabled, true);
  for (const ecosystem of result.ecosystems) {
    assert.equal(ecosystem.sandbox.offline, true);
    assert.equal(ecosystem.sandbox.aiEnabled, false);
    assert.equal(ecosystem.sandbox.engines, "none");
    assert.equal(ecosystem.sandbox.status, "completed/completed");
    assert.match(ecosystem.sandbox.vulnerableRunId, /^crv-/);
    assert.match(ecosystem.sandbox.fixedRunId, /^crv-/);
    assert.equal(ecosystem.vulnerable.dataflowFindings, 5);
    assert.equal(ecosystem.fixed.rawFindings, 0);
    assert.equal(ecosystem.fixed.dataflowFindings, 0);
    assert.ok(ecosystem.fixed.guardAssessments.length >= 5);
    assert.ok(ecosystem.limitations.some((line) => /source-text analysis|lexical/i.test(line)));
  }
});
