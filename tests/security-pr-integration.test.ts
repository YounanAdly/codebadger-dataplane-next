// tests/security-pr-integration.test.ts
/**
 * Real execution-path integration & regression suite covering:
 *   - Phase 1: PR Diff context-aware scanning (all 8 required context/attribution cases)
 *   - Phase 2: All 10 dependency manifest checks wired into real PR Review (`executeReview` & `scanDiff`)
 *   - Phase 3: Security metadata preservation through `normalizeLocalFindings` AND real `/api/local-review` POST handler
 *   - Phase 4: Legacy rule ID alias resolution (`resolveSecurityRuleId`)
 *   - Phase 8: Full-Repository Assessment (`assessRepository`) with code + manifests + SARIF correlation
 */

import { describe, test, before, after } from "node:test";
import assert from "node:assert/strict";
import { createHash, createHmac } from "node:crypto";
import { existsSync, mkdtempSync, mkdirSync, rmSync, writeFileSync } from "node:fs";
import { registerHooks } from "node:module";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { pathToFileURL } from "node:url";

// Resolve Next.js `@/` tsconfig alias in native Node ESM test runs so the real
// unmodified Next.js route handler (`src/app/api/local-review/route.ts`) executes directly.
registerHooks({
  resolve(specifier, context, nextResolve) {
    if (specifier.startsWith("@/")) {
      const base = resolve(process.cwd(), "src", specifier.slice(2));
      for (const candidate of [`${base}.ts`, `${base}.tsx`, join(base, "index.ts"), base]) {
        if (existsSync(candidate)) {
          return nextResolve(pathToFileURL(candidate).href, context);
        }
      }
    }
    return nextResolve(specifier, context);
  },
});

import {
  extractDiffLinesWithContext,
  parseUnifiedDiffFiles,
  scanDiff,
  SECURITY_RULES,
} from "../src/lib/reviewer-core/rules-scanner.ts";
import { resolveSecurityRuleId } from "../src/lib/reviewer-core/security-rules.ts";
import { executeReview } from "../src/lib/reviewer-core/ai-review.ts";
import {
  assessRepository,
  MANIFEST_SECURITY_RULES_CATALOG,
  renderRepositoryAssessmentMarkdown,
} from "../src/lib/reviewer-core/repo-assessment.ts";
import { normalizeLocalFindings } from "../src/lib/local-review-auth.ts";

function stubGeminiModel(review: { summary: string; verdict: string; prTitle?: string; findings: unknown[] }) {
  const original = globalThis.fetch;
  globalThis.fetch = (async () =>
    new Response(
      JSON.stringify({ candidates: [{ content: { parts: [{ text: JSON.stringify(review) }] } }] }),
      { status: 200, headers: { "content-type": "application/json" } }
    )) as typeof fetch;
  return () => {
    globalThis.fetch = original;
  };
}

describe("Phase 1 — PR Diff context-aware scanning (all 8 required regression cases)", () => {
  test("1. Added JSON.parse() under an unchanged signature-verification guard produces 0 findings", () => {
    const diff = [
      "diff --git a/src/routes/stripe-webhook.ts b/src/routes/stripe-webhook.ts",
      "--- a/src/routes/stripe-webhook.ts",
      "+++ b/src/routes/stripe-webhook.ts",
      "@@ -10,6 +10,7 @@ export async function POST(req: Request) {",
      "   const rawBody = await req.text();",
      "   const sig = req.headers.get('stripe-signature');",
      "   if (!verifySignature(rawBody, sig)) return new Response('unauthorized', { status: 401 });",
      "+  const event = JSON.parse(rawBody);",
      "   return handleEvent(event);",
      " }",
    ].join("\n");
    const hits = scanDiff(parseUnifiedDiffFiles(diff)).filter((f: any) => f.scannerRuleId === "sec-api-webhook-missing-sig-verify");
    assert.equal(hits.length, 0);
  });

  test("2. Added balance deduction inside an unchanged DB transaction produces 0 findings", () => {
    const diff = [
      "diff --git a/src/services/wallet.ts b/src/services/wallet.ts",
      "--- a/src/services/wallet.ts",
      "+++ b/src/services/wallet.ts",
      "@@ -20,6 +20,8 @@ export async function debit(userId: string, amount: number) {",
      "   await prisma.$transaction(async (tx) => {",
      "     const wallet = await tx.wallet.findUniqueOrThrow({ where: { userId } });",
      "+    if (wallet.balance >= amount) {",
      "+      wallet.balance -= amount;",
      "+    }",
      "   });",
      " }",
    ].join("\n");
    const hits = scanDiff(parseUnifiedDiffFiles(diff)).filter((f: any) => f.scannerRuleId === "sec-biz-non-atomic-balance-check");
    assert.equal(hits.length, 0);
  });

  test("3. Added UseDeveloperExceptionPage inside unchanged IsDevelopment() guard produces 0 findings", () => {
    const diff = [
      "diff --git a/src/Program.cs b/src/Program.cs",
      "--- a/src/Program.cs",
      "+++ b/src/Program.cs",
      "@@ -14,5 +14,6 @@ var app = builder.Build();",
      " if (app.Environment.IsDevelopment()) {",
      "+  app.UseDeveloperExceptionPage();",
      " }",
    ].join("\n");
    const hits = scanDiff(parseUnifiedDiffFiles(diff)).filter((f: any) => f.scannerRuleId === "sec-info-stack-or-debug-exposure");
    assert.equal(hits.length, 0);
  });

  test("4. Added <true/> beneath unchanged <key>NSAllowsArbitraryLoads</key> triggers and attributes to the added line", () => {
    const diff = [
      "diff --git a/ios/App/Info.plist b/ios/App/Info.plist",
      "--- a/ios/App/Info.plist",
      "+++ b/ios/App/Info.plist",
      "@@ -20,4 +20,4 @@",
      "   <key>NSAppTransportSecurity</key>",
      "   <dict>",
      "     <key>NSAllowsArbitraryLoads</key>",
      "-    <false/>",
      "+    <true/>",
      "   </dict>",
    ].join("\n");
    const hits = scanDiff(parseUnifiedDiffFiles(diff)).filter((f: any) => f.scannerRuleId === "sec-mobile-ios-ats-bypass");
    assert.equal(hits.length, 1);
    assert.equal(hits[0].file, "ios/App/Info.plist");
    assert.equal(hits[0].line, 23);
  });

  test("5. Added path: /etc beneath unchanged hostPath: triggers sec-k8s-hostpath-sensitive-mount on the added line", () => {
    const diff = [
      "diff --git a/k8s/pod.yaml b/k8s/pod.yaml",
      "--- a/k8s/pod.yaml",
      "+++ b/k8s/pod.yaml",
      "@@ -12,4 +12,4 @@ spec:",
      "   volumes:",
      "     - name: host-vol",
      "       hostPath:",
      "-        path: /var/log/app",
      "+        path: /etc",
    ].join("\n");
    const hits = scanDiff(parseUnifiedDiffFiles(diff)).filter((f: any) => f.scannerRuleId === "sec-k8s-hostpath-sensitive-mount");
    assert.equal(hits.length, 1);
    assert.equal(hits[0].line, 15);
  });

  test("6. Vulnerable added line whose relevant context is several lines away uses hunk context accurately", () => {
    // 6a: Added 0.0.0.0/0 4 lines below unchanged from_port = 22 -> MUST trigger
    const tfDiff = [
      "diff --git a/infra/sg.tf b/infra/sg.tf",
      "--- a/infra/sg.tf",
      "+++ b/infra/sg.tf",
      "@@ -5,6 +5,6 @@ resource \"aws_security_group\" \"ssh\" {",
      "   ingress {",
      "     description = \"SSH access\"",
      "     from_port   = 22",
      "     to_port     = 22",
      "     protocol    = \"tcp\"",
      "-    cidr_blocks = [\"10.0.0.0/8\"]",
      "+    cidr_blocks = [\"0.0.0.0/0\"]",
      "   }",
    ].join("\n");
    const tfHits = scanDiff(parseUnifiedDiffFiles(tfDiff)).filter((f: any) => f.scannerRuleId === "sec-iac-cloud-overpermissive");
    assert.equal(tfHits.length, 1);
    assert.equal(tfHits[0].line, 10);

    // 6b: Added DocumentBuilderFactory.newInstance() 8 lines above unchanged disallow-doctype-decl -> 0 findings
    const javaDiff = [
      "diff --git a/src/XmlParser.java b/src/XmlParser.java",
      "--- a/src/XmlParser.java",
      "+++ b/src/XmlParser.java",
      "@@ -10,9 +10,9 @@ public class XmlParser {",
      "-    DocumentBuilderFactory dbf = null;",
      "+    DocumentBuilderFactory dbf = DocumentBuilderFactory.newInstance();",
      "     dbf.setNamespaceAware(true);",
      "     dbf.setValidating(false);",
      "     dbf.setIgnoringComments(true);",
      "     dbf.setIgnoringElementContentWhitespace(true);",
      "     dbf.setCoalescing(true);",
      "     dbf.setExpandEntityReferences(false);",
      "     dbf.setXIncludeAware(false);",
      "     dbf.setFeature(\"http://apache.org/xml/features/disallow-doctype-decl\", true);",
    ].join("\n");
    const javaHits = scanDiff(parseUnifiedDiffFiles(javaDiff)).filter((f: any) => f.scannerRuleId === "sec-xxe-xml-parser");
    assert.equal(javaHits.length, 0);
  });

  test("7. Unchanged pre-existing vulnerable lines sitting inside a diff hunk are NOT reported on the PR", () => {
    const diff = [
      "diff --git a/src/legacy.ts b/src/legacy.ts",
      "--- a/src/legacy.ts",
      "+++ b/src/legacy.ts",
      "@@ -5,5 +5,6 @@ export function oldHandler(input: string) {",
      "   const legacy = eval(input);",
      "+  console.info('audit log only');",
      "   return legacy;",
      " }",
      "diff --git a/ios/App/Info.plist b/ios/App/Info.plist",
      "--- a/ios/App/Info.plist",
      "+++ b/ios/App/Info.plist",
      "@@ -10,5 +10,6 @@",
      "   <key>NSAllowsArbitraryLoads</key>",
      "   <true/>",
      "+  <key>CFBundleDisplayName</key>",
      "+  <string>Codrevia</string>",
    ].join("\n");
    const hits = scanDiff(parseUnifiedDiffFiles(diff));
    assert.equal(hits.length, 0, `Unchanged pre-existing lines must not be reported, got: ${hits.map((h: any) => h.scannerRuleId).join(", ")}`);
  });

  test("8. Vulnerabilities FIXED by a PR (deleted vulnerable lines) are NOT reported", () => {
    const diff = [
      "diff --git a/src/calc.ts b/src/calc.ts",
      "--- a/src/calc.ts",
      "+++ b/src/calc.ts",
      "@@ -1,3 +1,3 @@",
      "-export const parse = (raw: string) => eval(raw);",
      "+export const parse = (raw: string) => JSON.parse(raw);",
      "diff --git a/ios/App/Info.plist b/ios/App/Info.plist",
      "--- a/ios/App/Info.plist",
      "+++ b/ios/App/Info.plist",
      "@@ -10,3 +10,3 @@",
      "   <key>NSAllowsArbitraryLoads</key>",
      "-  <true/>",
      "+  <false/>",
    ].join("\n");
    const lines = extractDiffLinesWithContext(diff);
    assert.ok(!lines.some((l: any) => l.content.includes("eval(raw)") || l.content.includes("<true/>")));
    const hits = scanDiff(parseUnifiedDiffFiles(diff));
    assert.equal(hits.length, 0);
  });
});

describe("Phase 2 — Manifest security checks wired into real PR Review (executeReview & scanDiff)", () => {
  let restoreEnv: (() => void) | undefined;
  before(() => {
    const saved = {
      GEMINI_API_KEY: process.env.GEMINI_API_KEY,
      AI_PROVIDER: process.env.AI_PROVIDER,
      GEMINI_MODEL: process.env.GEMINI_MODEL,
    };
    process.env.GEMINI_API_KEY = "test-key";
    process.env.AI_PROVIDER = "gemini";
    delete process.env.GEMINI_MODEL;
    restoreEnv = () => {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    };
  });
  after(() => restoreEnv?.());

  test("real executeReview() invokes all manifest checks on changed manifests, skips unchanged lines, and prevents duplicates", async () => {
    const prDiff = [
      // Newly introduced package.json without lockfile + wildcard + http:// + unchanged safe dep
      "diff --git a/package.json b/package.json",
      "new file mode 100644",
      "--- /dev/null",
      "+++ b/package.json",
      "@@ -0,0 +1,7 @@",
      "+{",
      '+  "name": "demo-app",',
      '+  "dependencies": {',
      '+    "lodash": "*",',
      '+    "evil-pkg": "http://mirror.example.com/evil.tgz"',
      "+  }",
      "+}",
      // .npmrc with pre-existing unchanged insecure line (MUST NOT flag) + newly added strict-ssl=false (MUST flag)
      "diff --git a/.npmrc b/.npmrc",
      "--- a/.npmrc",
      "+++ b/.npmrc",
      "@@ -1,2 +1,3 @@",
      " registry=http://legacy.internal/",
      "+strict-ssl=false",
      // requirements.txt with http index + unpinned package (must produce 0 duplicates with code rules)
      "diff --git a/requirements.txt b/requirements.txt",
      "--- a/requirements.txt",
      "+++ b/requirements.txt",
      "@@ -1,2 +1,4 @@",
      " requests==2.32.3",
      "+--extra-index-url http://pypi.corp.local/simple",
      "+flask",
      // pyproject.toml with http source & wildcard
      "diff --git a/pyproject.toml b/pyproject.toml",
      "--- a/pyproject.toml",
      "+++ b/pyproject.toml",
      "@@ -1,3 +1,5 @@",
      " [tool.poetry.dependencies]",
      '+url = "http://pypi.corp.local/simple"',
      '+httpx = "*"',
      // composer.json
      "diff --git a/composer.json b/composer.json",
      "--- a/composer.json",
      "+++ b/composer.json",
      "@@ -1,2 +1,4 @@",
      " {",
      '+  "secure-http": false,',
      '+  "acme/lib": "dev-master"',
      " }",
      // Gemfile
      "diff --git a/Gemfile b/Gemfile",
      "--- a/Gemfile",
      "+++ b/Gemfile",
      "@@ -1,2 +1,2 @@",
      "-source 'https://rubygems.org'",
      "+source 'http://rubygems.org'",
      // pom.xml with unchanged <repository> context line!
      "diff --git a/pom.xml b/pom.xml",
      "--- a/pom.xml",
      "+++ b/pom.xml",
      "@@ -10,4 +10,4 @@",
      "   <repository>",
      "     <id>corp</id>",
      "-    <url>https://repo.corp.example/maven2</url>",
      "+    <url>http://repo.corp.example/maven2</url>",
      "   </repository>",
      // Cargo.toml
      "diff --git a/Cargo.toml b/Cargo.toml",
      "--- a/Cargo.toml",
      "+++ b/Cargo.toml",
      "@@ -5,2 +5,3 @@",
      " [dependencies]",
      '+serde = "*"',
    ].join("\n");

    const restoreFetch = stubGeminiModel({
      summary: "Manifest supply-chain risks detected.",
      verdict: "request_changes",
      findings: [
        // Overlapping AI finding on same (file, line, category) as scanner — must dedupe with scanner winning!
        {
          file: ".npmrc",
          line: 2,
          title: "AI duplicate of strict-ssl=false",
          severity: "medium",
          category: "security",
        },
        // Distinct AI contextual finding on different line — must be preserved with source="ai"!
        {
          file: "package.json",
          line: 2,
          title: "AI contextual review note on package metadata",
          severity: "low",
          category: "security",
          cwe: ["CWE-1104"],
        },
      ],
    });

    try {
      const result = await executeReview({
        diff: prDiff,
        fakePr: { title: "chore: update manifests", user: { login: "dev" }, body: "" },
        renderComment: () => "",
      });

      const scannerIds = new Set(result.scannerFindings.map((f: any) => f.scannerRuleId));
      const expectedManifestRuleIds = MANIFEST_SECURITY_RULES_CATALOG.map((r) => r.id);
      for (const expectedId of expectedManifestRuleIds) {
        assert.ok(scannerIds.has(expectedId), `Expected manifest rule ${expectedId} to execute in PR Review (got: ${[...scannerIds].join(", ")})`);
      }

      // Unchanged pre-existing .npmrc line 1 MUST NOT be reported
      const npmrcHits = result.scannerFindings.filter((f: any) => f.file === ".npmrc");
      assert.equal(npmrcHits.length, 1);
      assert.equal(npmrcHits[0].line, 2);

      // requirements.txt line 2 MUST NOT be double-reported by both code & manifest rules
      const reqLine2 = result.scannerFindings.filter((f: any) => f.file === "requirements.txt" && f.line === 2);
      assert.equal(reqLine2.length, 1);

      // Scanner finding on .npmrc:2 wins over overlapping AI finding (severity stays critical, provenance stays scanner)
      const mergedNpmrc = result.allFindings.filter((f: any) => f.file === ".npmrc" && f.line === 2);
      assert.equal(mergedNpmrc.length, 1);
      assert.equal(mergedNpmrc[0].source, "scanner");
      assert.equal(mergedNpmrc[0].severity, "critical");

      // Distinct AI finding preserved with provenance source="ai"
      assert.ok(result.allFindings.some((f: any) => f.source === "ai" && f.file === "package.json" && f.line === 2));

      // Every manifest scanner finding retains CWE, OWASP, severity, confidence, and riskScore
      for (const f of result.scannerFindings) {
        assert.ok(Array.isArray(f.cwe) && f.cwe.length > 0, `Missing CWE on ${f.scannerRuleId}`);
        assert.ok(Array.isArray(f.owasp) && f.owasp.length > 0, `Missing OWASP on ${f.scannerRuleId}`);
        assert.ok(typeof f.confidence === "string" && f.confidence.length > 0, `Missing confidence on ${f.scannerRuleId}`);
        assert.ok(typeof f.riskScore === "number" && f.riskScore >= 0 && f.riskScore <= 100);
      }
      assert.equal(result.verdict, "request_changes");
    } finally {
      restoreFetch();
    }
  });
});

describe("Phase 3 — Local Review preserves full security metadata end-to-end", () => {
  let restoreEnv: (() => void) | undefined;
  before(() => {
    const saved = {
      PROJECT_ID: process.env.PROJECT_ID,
      WEBHOOK_SECRET: process.env.WEBHOOK_SECRET,
      GEMINI_API_KEY: process.env.GEMINI_API_KEY,
      AI_PROVIDER: process.env.AI_PROVIDER,
    };
    process.env.PROJECT_ID = "proj-local-sec";
    process.env.WEBHOOK_SECRET = "local-test-hmac-secret";
    process.env.GEMINI_API_KEY = "test-key";
    process.env.AI_PROVIDER = "gemini";
    restoreEnv = () => {
      for (const [k, v] of Object.entries(saved)) {
        if (v === undefined) delete process.env[k];
        else process.env[k] = v;
      }
    };
  });
  after(() => restoreEnv?.());

  test("normalizeLocalFindings preserves cwe, owasp, capec, confidence, riskScore, remediation, scannerRuleId, and ruleRef", () => {
    const out = normalizeLocalFindings(
      [
        {
          file: "src/repo.ts",
          line: 12,
          severity: "critical",
          confidence: "high",
          riskScore: 100,
          riskReason: "impact=40/40",
          source: "scanner",
          scannerRuleId: "sec-sqli-js-template",
          category: "security",
          domain: "injection",
          cwe: ["CWE-89"],
          owasp: ["A05:2025", "ASVS-5.0-V1.2"],
          capec: ["CAPEC-66"],
          title: "SQL Injection via Template Literal Interpolation (JS/TS)",
          explanation: "Interpolated SQL string.",
          remediation: "Use parameterized placeholders.",
          verificationGuidance: "Test quotes in input.",
          ruleRef: "CWE-89 · OWASP A05:2025",
          suggestion: null,
        },
      ],
      ["src/repo.ts"]
    );
    assert.equal(out.length, 1);
    assert.equal(out[0].scannerRuleId, "sec-sqli-js-template");
    assert.equal(out[0].confidence, "high");
    assert.equal(out[0].riskScore, 100);
    assert.deepEqual(out[0].cwe, ["CWE-89"]);
    assert.deepEqual(out[0].owasp, ["A05:2025", "ASVS-5.0-V1.2"]);
    assert.deepEqual(out[0].capec, ["CAPEC-66"]);
    assert.equal(out[0].domain, "injection");
    assert.equal(out[0].remediation, "Use parameterized placeholders.");
    assert.equal(out[0].verificationGuidance, "Test quotes in input.");
    assert.equal(out[0].ruleRef, "CWE-89 · OWASP A05:2025");
  });

  test("real POST /api/local-review HTTP handler returns complete security metadata in JSON response", async () => {
    const { POST } = await import("../src/app/api/local-review/route.ts");
    const diff = [
      "diff --git a/src/repo.ts b/src/repo.ts",
      "new file mode 100644",
      "--- /dev/null",
      "+++ b/src/repo.ts",
      "@@ -0,0 +1,3 @@",
      "+export async function getUser(db: any, email: string) {",
      "+  return db.query(`SELECT * FROM users WHERE email = '${email}'`);",
      "+}",
    ].join("\n");
    const payload = JSON.stringify({
      diff,
      files: ["src/repo.ts"],
      projectRules: [],
      branch: "feat/sql-check",
      author: "tester",
    });
    const ts = String(Math.floor(Date.now() / 1000));
    const digest = createHash("sha256").update(payload).digest("hex");
    const sig = createHmac("sha256", process.env.WEBHOOK_SECRET!)
      .update(`local-review:${process.env.PROJECT_ID}:${ts}:${digest}`)
      .digest("hex");

    const restoreFetch = stubGeminiModel({ summary: "Checked.", verdict: "comment", findings: [] });
    try {
      const req = new Request("http://localhost/api/local-review", {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "x-project-id": process.env.PROJECT_ID!,
          "x-codebadger-timestamp": ts,
          "x-codebadger-signature": sig,
        },
        body: payload,
      });
      const res = await POST(req);
      assert.equal(res.status, 200);
      const body = (await res.json()) as { verdict: string; findings: any[] };
      assert.equal(body.verdict, "request_changes");
      const sqli = body.findings.find((f) => f.scannerRuleId === "sec-sqli-js-template");
      assert.ok(sqli, "Expected sec-sqli-js-template in /api/local-review response");
      assert.deepEqual(sqli.cwe, ["CWE-89"]);
      assert.ok(sqli.owasp.includes("A05:2025"));
      assert.equal(sqli.confidence, "high");
      assert.ok(sqli.riskScore >= 85);
      assert.ok(sqli.remediation.includes("parameterized"));
      assert.ok(sqli.verificationGuidance.length > 10);
    } finally {
      restoreFetch();
    }
  });
});

describe("Phase 4 & Phase 8 — Alias compatibility & Full Repository Assessment path", () => {
  test("legacy migrated rule IDs resolve cleanly to canonical IDs", () => {
    assert.equal(resolveSecurityRuleId("sec-xss-client-token-storage"), "sec-auth-browser-token-storage");
    assert.equal(resolveSecurityRuleId("sec-crypto-jwt-weak-alg-none-or-hs-pub"), "sec-tls-cleartext-http-auth-endpoint");
    assert.equal(resolveSecurityRuleId("sec-sqli-js-template"), "sec-sqli-js-template");
  });

  test("assessRepository executes code + all 10 manifest rules + SARIF ingestion and reports exact active count", () => {
    const tmpRepo = mkdtempSync(join(tmpdir(), "codrevia-mode-a-"));
    try {
      mkdirSync(join(tmpRepo, "src"), { recursive: true });
      writeFileSync(join(tmpRepo, "src", "db.ts"), "export const q = (db: any, id: string) => db.query(`SELECT * FROM users WHERE id = '${id}'`);\n");
      writeFileSync(join(tmpRepo, "package.json"), JSON.stringify({ name: "x", dependencies: { lodash: "*", evil: "http://evil.example/x.tgz" } }, null, 2));
      writeFileSync(join(tmpRepo, ".npmrc"), "strict-ssl=false\n");
      writeFileSync(join(tmpRepo, "requirements.txt"), "--extra-index-url http://pypi.internal/simple\nflask\n");
      writeFileSync(join(tmpRepo, "composer.json"), JSON.stringify({ config: { "secure-http": false } }, null, 2));
      writeFileSync(join(tmpRepo, "Gemfile"), "source 'http://rubygems.org'\n");
      writeFileSync(join(tmpRepo, "pom.xml"), "<repositories><repository><url>http://repo.corp/m2</url></repository></repositories>\n");
      writeFileSync(join(tmpRepo, "Cargo.toml"), '[dependencies]\nserde = "*"\n');

      const sarifPath = join(tmpRepo, "semgrep.sarif");
      writeFileSync(
        sarifPath,
        JSON.stringify({
          version: "2.1.0",
          runs: [
            {
              tool: { driver: { name: "Semgrep", rules: [{ id: "semgrep-custom-idor", shortDescription: { text: "Cross-tenant IDOR" }, properties: { tags: ["CWE-639"] } }] } },
              results: [{ ruleId: "semgrep-custom-idor", level: "error", message: { text: "Missing tenant scope" }, locations: [{ physicalLocation: { artifactLocation: { uri: "src/db.ts" }, region: { startLine: 1 } } }] }],
            },
          ],
        })
      );

      const report = assessRepository({
        targetDir: tmpRepo,
        codreviaRoot: process.cwd(),
        sarifFiles: [sarifPath],
        probeExternalScanners: true,
      });

      assert.equal(report.ruleBundle.deterministicRulesActive, SECURITY_RULES.length + 2 + MANIFEST_SECURITY_RULES_CATALOG.length);
      const foundRuleIds = new Set(report.findings.map((f) => f.ruleId));
      assert.ok(foundRuleIds.has("sec-sqli-js-template"));
      assert.ok(foundRuleIds.has("semgrep-custom-idor"));
      for (const mRule of MANIFEST_SECURITY_RULES_CATALOG) {
        assert.ok(foundRuleIds.has(mRule.id), `Mode A missing manifest rule ${mRule.id}`);
      }
      const md = renderRepositoryAssessmentMarkdown(report);
      assert.ok(md.includes(`Deterministic security rules active:** ${SECURITY_RULES.length + 2 + MANIFEST_SECURITY_RULES_CATALOG.length}`));
      assert.ok(md.includes("Layer 3: SARIF Ingestion"));
    } finally {
      rmSync(tmpRepo, { recursive: true, force: true });
    }
  });
});
