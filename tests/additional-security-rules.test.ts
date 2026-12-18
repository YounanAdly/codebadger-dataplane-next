// tests/additional-security-rules.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  ADDITIONAL_SECURITY_RULES,
  ADDITIONAL_RULE_IDS,
  SECURITY_RULES_COMPOSITE,
  getCompositeCatalogSummary,
  scanSecurityLinesWithAdditions,
} from "../src/lib/reviewer-core/additional-security-rules/index.ts";
import { SECURITY_RULES } from "../src/lib/reviewer-core/security-rules.ts";
import { scanSecurityLines } from "../src/lib/reviewer-core/rules-scanner.ts";

function scan(filePath: string, source: string) {
  const lines = source.split("\n").map((content, index) => ({ lineNumber: index + 1, content }));
  const all = scanSecurityLinesWithAdditions(filePath, lines);
  return {
    all,
    additional: all.filter((finding) => finding.detectionSource === "additional"),
  };
}

function ids(findings: Array<{ scannerRuleId: string }>): string[] {
  return findings.map((finding) => finding.scannerRuleId);
}

// ── catalog integrity ──────────────────────────────────────────────────────

test("additional rule ids are unique and do not collide with the existing catalog", () => {
  const existing = new Set(SECURITY_RULES.map((rule) => rule.id));
  assert.equal(ADDITIONAL_RULE_IDS.size, ADDITIONAL_SECURITY_RULES.length);
  for (const rule of ADDITIONAL_SECURITY_RULES) {
    assert.ok(!existing.has(rule.id), `additional rule ${rule.id} collides with an existing rule`);
    assert.ok(rule.cwe.length > 0, `${rule.id} needs a CWE mapping`);
    assert.ok(rule.references.length > 0, `${rule.id} needs references`);
  }
});

test("the rejected Prisma duplicate is not registered as an active check", () => {
  assert.equal(ADDITIONAL_RULE_IDS.has("sec-add-prisma-raw-query-unsafe"), false);
  // The frozen catalog already covers this pattern.
  assert.ok(SECURITY_RULES.some((rule) => rule.id === "sec-sqli-prisma-raw-unsafe"));
});

test("no additional rule duplicates an existing detection", () => {
  const existing = new Set(SECURITY_RULES.map((rule) => rule.id));
  for (const rule of ADDITIONAL_SECURITY_RULES) {
    assert.ok(!existing.has(rule.id));
  }
  assert.equal(ADDITIONAL_SECURITY_RULES.length, 4);
});

test("the composite catalog keeps the existing catalog intact", () => {
  const summary = getCompositeCatalogSummary();
  assert.equal(summary.existingRules, SECURITY_RULES.length);
  assert.equal(summary.additionalRules, ADDITIONAL_SECURITY_RULES.length);
  assert.equal(SECURITY_RULES_COMPOSITE.length, SECURITY_RULES.length + ADDITIONAL_SECURITY_RULES.length);
  // Existing rules come first and are the same objects.
  for (let i = 0; i < SECURITY_RULES.length; i++) {
    assert.equal(SECURITY_RULES_COMPOSITE[i], SECURITY_RULES[i]);
  }
});

// ── rule 1: JWT audience/issuer ─────────────────────────────────────────────

test("flags jwt.verify without audience/issuer", () => {
  const { additional } = scan(
    "src/auth.ts",
    `import jwt from "jsonwebtoken";\nexport function check(token: string) {\n  return jwt.verify(token, process.env.JWT_SECRET as string);\n}\n`,
  );
  assert.deepEqual(ids(additional), ["sec-add-jwt-verify-missing-audience-issuer"]);
});

test("does not flag jwt.verify that binds audience and issuer", () => {
  const { additional } = scan(
    "src/auth.ts",
    `import jwt from "jsonwebtoken";\nexport function check(token: string) {\n  return jwt.verify(token, key, { algorithms: ["RS256"], audience: "api", issuer: "https://issuer" });\n}\n`,
  );
  assert.deepEqual(ids(additional), []);
});

// ── rule 2: webhook signature comparison ───────────────────────────────────

test("flags a signature compared with === ", () => {
  const { additional } = scan(
    "src/webhook.js",
    `const expectedSig = hmac("sha256", secret, body);\nif (expectedSig === req.headers["x-signature"]) {\n  return handle(body);\n}\n`,
  );
  assert.deepEqual(ids(additional), ["sec-add-webhook-signature-non-constant-time-compare"]);
});

test("does not flag a constant-time comparison", () => {
  const { additional } = scan(
    "src/webhook.js",
    `const expectedSig = hmac("sha256", secret, body);\nif (!crypto.timingSafeEqual(Buffer.from(expectedSig), Buffer.from(header))) {\n  return reject();\n}\n`,
  );
  assert.deepEqual(ids(additional), []);
});

// ── rule: HTTP timeouts ──────────────────────────────────────────────────

test("flags a server listen without request timeouts", () => {
  const { additional } = scan("src/server.ts", `const app = express();\napp.listen(3000, () => console.log("up"));\n`);
  assert.deepEqual(ids(additional), ["sec-add-node-http-server-missing-request-timeout"]);
});

test("does not flag a server that sets timeouts", () => {
  const { additional } = scan(
    "src/server.ts",
    `const server = app.listen(3000);\nserver.requestTimeout = 30_000;\nserver.headersTimeout = 15_000;\n`,
  );
  assert.deepEqual(ids(additional), []);
});

// ── rule 5: S3 public ACL ──────────────────────────────────────────────────

test("flags a public S3 object ACL in code", () => {
  const { additional } = scan(
    "src/upload.js",
    `await s3.putObject({ Bucket: bucket, Key: key, Body: body, ACL: "public-read" });\n`,
  );
  assert.deepEqual(ids(additional), ["sec-add-s3-putobject-public-acl"]);
});

test("does not flag a private upload", () => {
  const { additional } = scan("src/upload.js", `await s3.putObject({ Bucket: bucket, Key: key, Body: body, ACL: "private" });\n`);
  assert.deepEqual(ids(additional), []);
});

// ── immutability: existing engine output is unchanged ──────────────────────

test("existing scanner output is identical before and after the additions", () => {
  const source = [
    "const key = \"AKIA1234567890ABCDEF\";",
    "db.query(\"SELECT * FROM users WHERE id = \" + req.query.id);",
    "app.set('trust proxy', true);",
    "document.body.innerHTML = location.hash;",
  ].join("\n");
  const lines = source.split("\n").map((content, index) => ({ lineNumber: index + 1, content }));
  const existing = scanSecurityLines("src/app.js", lines).map((finding) => `${finding.scannerRuleId}:${finding.line}`).sort();
  const composite = scanSecurityLinesWithAdditions("src/app.js", lines)
    .filter((finding) => finding.detectionSource === "existing")
    .map((finding) => `${finding.scannerRuleId}:${finding.line}`)
    .sort();
  assert.deepEqual(composite, existing);
});

// ── JWT repair regression: flags real verify calls only ────────────────────

test("flags jsonwebtoken.verify without audience/issuer", () => {
  const { additional } = scan(
    "src/auth.js",
    `const jwt = require("jsonwebtoken");\nfunction verify(token) {\n  return jwt.verify(token, process.env.JWT_SECRET);\n}\n`,
  );
  assert.deepEqual(ids(additional), ["sec-add-jwt-verify-missing-audience-issuer"]);
});

test("flags destructured verify imported from jsonwebtoken", () => {
  const { additional } = scan(
    "src/auth.js",
    `const { verify } = require("jsonwebtoken");\nfunction check(token) {\n  return verify(token, key, { algorithms: ["RS256"] });\n}\n`,
  );
  assert.deepEqual(ids(additional), ["sec-add-jwt-verify-missing-audience-issuer"]);
});

test("flags destructured alias from jose", () => {
  const { additional } = scan(
    "src/auth.ts",
    `import { jwtVerify as verifyJwt } from "jose";\nasync function check(token) {\n  return verifyJwt(token, key);\n}\n`,
  );
  assert.deepEqual(ids(additional), ["sec-add-jwt-verify-missing-audience-issuer"]);
});

test("does not flag jwt.decode as a verifier", () => {
  const { additional } = scan(
    "src/auth.js",
    `const jwt = require("jsonwebtoken");\nfunction read(token) {\n  return jwt.decode(token);\n}\n`,
  );
  assert.deepEqual(ids(additional), []);
});

test("does not flag verify when audience and issuer are in a visible options declaration", () => {
  const { additional } = scan(
    "src/auth.js",
    `const jwt = require("jsonwebtoken");\nconst verifyOptions = { algorithms: ["RS256"], audience: "api", issuer: "https://issuer.example" };\nfunction check(token) {\n  return jwt.verify(token, key, verifyOptions);\n}\n`,
  );
  assert.deepEqual(ids(additional), []);
});

test("flags verify when only one of audience/issuer is bound", () => {
  const { additional } = scan(
    "src/auth.ts",
    `import jwt from "jsonwebtoken";\nexport const check = (token: string) => jwt.verify(token, key, { audience: "api" });\n`,
  );
  assert.deepEqual(ids(additional), ["sec-add-jwt-verify-missing-audience-issuer"]);
});

test("flags PyJWT decode without audience/issuer", () => {
  const { additional } = scan(
    "app/auth.py",
    `import jwt\ndef check(token):\n    return jwt.decode(token, key, algorithms=["HS256"])\n`,
  );
  assert.deepEqual(ids(additional), ["sec-add-jwt-verify-missing-audience-issuer"]);
});

test("does not flag PyJWT decode with audience and issuer", () => {
  const { additional } = scan(
    "app/auth.py",
    `import jwt\ndef check(token):\n    return jwt.decode(token, key, algorithms=["HS256"], audience="api", issuer="https://issuer.example")\n`,
  );
  assert.deepEqual(ids(additional), []);
});

test("JWT rule ignores C# and test/fixture paths", () => {
  const csharp = scan(
    "src/Auth.cs",
    `var handler = new JwtSecurityTokenHandler();\nvar principal = handler.ValidateToken(token, parameters, out var validated);\n`,
  );
  assert.deepEqual(ids(csharp.additional), []);
  const fixture = scan(
    "tests/fixtures/auth.js",
    `const jwt = require("jsonwebtoken");\njwt.verify(token, key);\n`,
  );
  assert.deepEqual(ids(fixture.additional), []);
});
