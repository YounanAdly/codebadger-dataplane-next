// tests/security-sequential.test.ts
/**
 * Sequential per-rule security detection verification suite (Domains 1 → 16).
 *
 * Tests EVERY active deterministic security check in Codrevia individually in
 * strict canonical domain order:
 *   1. Secrets and credentials
 *   2. Injection
 *   3. XSS and browser security
 *   4. Authentication
 *   5. Authorization and tenant isolation
 *   6. API security
 *   7. SSRF and filesystem security
 *   8. Deserialization and XML security
 *   9. Business logic and concurrency
 *  10. Cryptography and TLS
 *  11. Dependencies and software supply chain (code + Layer 2 static manifests)
 *  12. Cloud, infrastructure, containers, and CI/CD
 *  13. Database security
 *  14. Mobile security (including legacy Dart/Android deterministic rules)
 *  15. AI/LLM security
 *  16. Memory safety and system security
 *
 * For each rule: verifies positive case(s), negative case(s), edge/mitigation
 * case(s), file/line location, CWE/OWASP mapping, severity, confidence, risk
 * score bounds, and actionable remediation guidance.
 */

import { describe, test, after } from "node:test";
import assert from "node:assert/strict";
import { writeFileSync } from "node:fs";
import {
  SECURITY_DOMAIN_LABELS,
  SECURITY_DOMAIN_ORDER,
  SECURITY_RULES,
  SECURITY_RULES_BY_DOMAIN,
  scanSecurityLines,
  type SecurityDomain,
} from "../src/lib/reviewer-core/security-rules.ts";
import { scanDiff, scanFileContent } from "../src/lib/reviewer-core/rules-scanner.ts";
import {
  MANIFEST_SECURITY_RULES_CATALOG,
  scanDependencyManifests,
} from "../src/lib/reviewer-core/repo-assessment.ts";
import { DOMAINS_1_TO_3_SPECS } from "./fixtures/sequential-cases/domains-1-to-3.ts";
import { DOMAINS_4_TO_9_SPECS } from "./fixtures/sequential-cases/domains-4-to-9.ts";
import { DOMAINS_10_TO_16_SPECS } from "./fixtures/sequential-cases/domains-10-to-16.ts";
import type { RuleSequentialTestSpec } from "./fixtures/sequential-cases/types.ts";

const VALID_SEVERITIES = new Set(["critical", "high", "medium", "low", "info"]);
const VALID_CONFIDENCES = new Set(["high", "medium", "low", "unverified"]);
const LEGACY_SECURITY_RULE_IDS = ["dart-tls-bypass", "android-cleartext-traffic"] as const;

const ALL_SPECS: RuleSequentialTestSpec[] = [
  ...DOMAINS_1_TO_3_SPECS,
  ...DOMAINS_4_TO_9_SPECS,
  ...DOMAINS_10_TO_16_SPECS,
];

function contentToLines(content: string) {
  return content.split(/\r?\n/).map((line, i) => ({ lineNumber: i + 1, content: line }));
}

function makeUnifiedDiff(filePath: string, content: string): string {
  const lines = content.split(/\r?\n/);
  const body = lines.map((l) => `+${l}`).join("\n");
  return `diff --git a/${filePath} b/${filePath}\n--- /dev/null\n+++ b/${filePath}\n@@ -0,0 +1,${lines.length} @@\n${body}\n`;
}

interface SequentialRuleOutcome {
  domainOrder: number;
  domain: SecurityDomain;
  domainLabel: string;
  ruleId: string;
  kind: RuleSequentialTestSpec["kind"];
  vulnerability: string;
  positive: "PASS" | "FAIL";
  negative: "PASS" | "FAIL";
  edge: "PASS" | "FAIL";
  positiveCount: number;
  negativeCount: number;
  edgeCount: number;
  result: "PASS" | "FAIL";
  severity?: string;
  confidence?: string;
  cwe?: string[];
  owasp?: string[];
  notes: string;
}

const outcomes: SequentialRuleOutcome[] = [];

describe("Phase 3/4 Catalog Freeze & Completeness Invariants", () => {
  test("all rule IDs across code/config, legacy mobile, and manifest catalogs are unique and non-empty", () => {
    const allIds = [
      ...SECURITY_RULES.map((r) => r.id),
      ...LEGACY_SECURITY_RULE_IDS,
      ...MANIFEST_SECURITY_RULES_CATALOG.map((r) => r.id),
    ];
    const unique = new Set(allIds);
    assert.equal(unique.size, allIds.length, "Duplicate rule ID detected across security catalogs");
    for (const r of SECURITY_RULES) {
      assert.ok(r.id.length > 0, "Empty rule ID");
      assert.ok(r.name.length > 0, `${r.id}: empty name`);
      assert.ok(r.cwe.length > 0, `${r.id}: missing CWE mapping`);
      assert.ok(
        r.owasp.length > 0 || (r.domain === "memory-system" && r.references.length > 0),
        `${r.id}: missing OWASP mapping (or authoritative native-memory references)`
      );
      assert.ok(VALID_SEVERITIES.has(r.severity), `${r.id}: invalid severity ${r.severity}`);
      assert.ok(VALID_CONFIDENCES.has(r.confidence), `${r.id}: invalid confidence ${r.confidence}`);
      assert.ok(r.remediation.trim().length >= 15, `${r.id}: remediation too brief`);
      assert.ok(r.verificationGuidance.trim().length >= 15, `${r.id}: verificationGuidance too brief`);
      assert.ok(r.falsePositiveNotes.trim().length > 0, `${r.id}: missing falsePositiveNotes`);
      assert.ok(r.falseNegativeLimitations.trim().length > 0, `${r.id}: missing falseNegativeLimitations`);
    }
  });

  test("sequential test harness covers 100% of active deterministic security rules in exact 1 → 16 order", () => {
    const expectedIds = new Set([
      ...SECURITY_RULES.map((r) => r.id),
      ...LEGACY_SECURITY_RULE_IDS,
      ...MANIFEST_SECURITY_RULES_CATALOG.map((r) => r.id),
    ]);
    const specIds = new Set(ALL_SPECS.map((s) => s.ruleId));
    assert.equal(specIds.size, ALL_SPECS.length, "Duplicate spec entry in sequential test harness");
    for (const id of expectedIds) {
      assert.ok(specIds.has(id), `Active security rule missing from sequential test suite: ${id}`);
    }
    for (const id of specIds) {
      assert.ok(expectedIds.has(id), `Sequential test spec references unknown rule ID: ${id}`);
    }
    // Verify canonical 1 → 16 non-decreasing domain ordering in ALL_SPECS
    let prevOrder = 0;
    for (const spec of ALL_SPECS) {
      const idx = SECURITY_DOMAIN_ORDER.indexOf(spec.domain);
      assert.ok(idx >= prevOrder, `Rule ${spec.ruleId} (${spec.domain}) is out of canonical 1 → 16 order`);
      prevOrder = idx;
    }
  });
});

// Execute sequential per-rule verification in exact domain order 1 → 16
for (let domainIdx = 0; domainIdx < SECURITY_DOMAIN_ORDER.length; domainIdx++) {
  const domain = SECURITY_DOMAIN_ORDER[domainIdx];
  const domainOrder = domainIdx + 1;
  const domainLabel = SECURITY_DOMAIN_LABELS[domain];
  const domainSpecs = ALL_SPECS.filter((s) => s.domain === domain);

  describe(`Sequential Security Rules — ${domainLabel} (${domainSpecs.length} rules)`, () => {
    for (const spec of domainSpecs) {
      test(`[${domainOrder}] ${spec.ruleId} — ${spec.vulnerability}`, () => {
        const outcome: SequentialRuleOutcome = {
          domainOrder,
          domain,
          domainLabel,
          ruleId: spec.ruleId,
          kind: spec.kind,
          vulnerability: spec.vulnerability,
          positive: "FAIL",
          negative: "FAIL",
          edge: "FAIL",
          positiveCount: spec.kind === "manifest" ? (spec.manifestPositives?.length ?? 0) : spec.positives.length,
          negativeCount: spec.kind === "manifest" ? (spec.manifestNegatives?.length ?? 0) : spec.negatives.length,
          edgeCount: spec.kind === "manifest" ? (spec.manifestEdges?.length ?? 0) : spec.edges.length,
          result: "FAIL",
          notes: "",
        };
        const notes: string[] = [];

        try {
          if (spec.kind === "code") {
            const ruleOnly = new Set([spec.ruleId]);

            // 1. Positive case(s) via scanSecurityLines + Mode B (scanDiff) + Mode A (scanFileContent)
            for (const pos of spec.positives) {
              const findings = scanSecurityLines(pos.file, contentToLines(pos.content), { ruleIds: ruleOnly });
              assert.ok(findings.length >= 1, `[POS:${pos.label}] expected ${spec.ruleId} to trigger`);
              const f = findings[0];
              assert.equal(f.scannerRuleId, spec.ruleId);
              assert.equal(f.file, pos.file);
              if (pos.expectedLine !== undefined) {
                assert.equal(f.line, pos.expectedLine, `[POS:${pos.label}] expected line ${pos.expectedLine}, got ${f.line}`);
              }
              assert.ok(f.cwe.length > 0, `${spec.ruleId}: empty CWE on finding`);
              assert.ok(
                f.owasp.length > 0 || f.domain === "memory-system",
                `${spec.ruleId}: empty OWASP on non-memory finding`
              );
              assert.ok(VALID_SEVERITIES.has(f.severity), `${spec.ruleId}: invalid severity`);
              assert.ok(VALID_CONFIDENCES.has(f.confidence), `${spec.ruleId}: invalid confidence`);
              assert.ok(f.riskScore >= 0 && f.riskScore <= 100, `${spec.ruleId}: riskScore out of bounds`);
              assert.ok(f.remediation.trim().length > 0, `${spec.ruleId}: empty remediation`);
              assert.ok(f.verificationGuidance.trim().length > 0, `${spec.ruleId}: empty verificationGuidance`);

              // Verify real Mode B PR diff execution & Mode A full-file execution
              const diffFindings = scanDiff([{ path: pos.file, diff: makeUnifiedDiff(pos.file, pos.content) }]);
              assert.ok(
                diffFindings.some((d: any) => d.scannerRuleId === spec.ruleId),
                `[Mode B scanDiff] ${spec.ruleId} did not fire on PR diff`
              );
              const fullFindings = scanFileContent(pos.file, pos.content);
              assert.ok(
                fullFindings.some((d: any) => d.scannerRuleId === spec.ruleId),
                `[Mode A scanFileContent] ${spec.ruleId} did not fire on full file`
              );

              outcome.severity = f.severity;
              outcome.confidence = f.confidence;
              outcome.cwe = f.cwe;
              outcome.owasp = f.owasp;
            }
            outcome.positive = "PASS";

            // 2. Negative case(s)
            for (const neg of spec.negatives) {
              const findings = scanSecurityLines(neg.file, contentToLines(neg.content), { ruleIds: ruleOnly });
              assert.equal(
                findings.length,
                0,
                `[NEG:${neg.label}] expected 0 findings for ${spec.ruleId}, got ${findings.length}: ${findings.map((x) => x.explanation).join(" | ")}`
              );
            }
            outcome.negative = "PASS";

            // 3. Edge / mitigation case(s)
            for (const edge of spec.edges) {
              const findings = scanSecurityLines(edge.file, contentToLines(edge.content), { ruleIds: ruleOnly });
              if (edge.expectHit) {
                assert.ok(findings.length >= 1, `[EDGE:${edge.label}] expected ${spec.ruleId} to trigger`);
                notes.push(`Edge hit verified: ${edge.label}`);
              } else {
                assert.equal(
                  findings.length,
                  0,
                  `[EDGE:${edge.label}] expected ${spec.ruleId} suppression/mitigation, got ${findings.length}`
                );
                notes.push(`Mitigation/FP guard verified: ${edge.label}`);
              }
            }
            outcome.edge = "PASS";
          } else if (spec.kind === "legacy-mobile") {
            // Legacy deterministic security checks in rules-scanner.ts (dart-tls-bypass, android-cleartext-traffic)
            for (const pos of spec.positives) {
              const diffHits = scanDiff([{ path: pos.file, diff: makeUnifiedDiff(pos.file, pos.content) }]).filter(
                (d: any) => d.scannerRuleId === spec.ruleId
              );
              const fileHits = scanFileContent(pos.file, pos.content).filter(
                (d: any) => d.scannerRuleId === spec.ruleId
              );
              assert.ok(diffHits.length >= 1, `[POS:${pos.label}] Mode B expected ${spec.ruleId}`);
              assert.ok(fileHits.length >= 1, `[POS:${pos.label}] Mode A expected ${spec.ruleId}`);
              const f: any = fileHits[0];
              assert.ok(Array.isArray(f.cwe) && f.cwe.length > 0);
              assert.ok(Array.isArray(f.owasp) && f.owasp.length > 0);
              assert.ok(f.remediation && f.remediation.length > 0);
              outcome.severity = f.severity;
              outcome.confidence = f.confidence;
              outcome.cwe = f.cwe;
              outcome.owasp = f.owasp;
            }
            outcome.positive = "PASS";

            for (const neg of spec.negatives) {
              const hits = scanFileContent(neg.file, neg.content).filter((d: any) => d.scannerRuleId === spec.ruleId);
              assert.equal(hits.length, 0, `[NEG:${neg.label}] expected 0 hits for ${spec.ruleId}`);
            }
            outcome.negative = "PASS";

            for (const edge of spec.edges) {
              const hits = scanFileContent(edge.file, edge.content).filter((d: any) => d.scannerRuleId === spec.ruleId);
              assert.equal(hits.length > 0, edge.expectHit, `[EDGE:${edge.label}] mismatch for ${spec.ruleId}`);
              notes.push(`${edge.expectHit ? "Edge hit" : "Exemption"} verified: ${edge.label}`);
            }
            outcome.edge = "PASS";
          } else if (spec.kind === "manifest") {
            // Layer 2 static dependency manifest rules in repo-assessment.ts
            const toDiscovered = (files: Array<{ path: string; content: string }>) =>
              files.map((f) => ({
                path: f.path,
                absolutePath: `/virtual/${f.path}`,
                sizeBytes: Buffer.byteLength(f.content),
                content: f.content,
              }));

            for (const pos of spec.manifestPositives ?? []) {
              const hits = scanDependencyManifests(toDiscovered(pos.files)).filter((f) => f.ruleId === spec.ruleId);
              assert.ok(hits.length >= 1, `[POS:${pos.label}] expected manifest rule ${spec.ruleId}`);
              const f = hits[0];
              assert.ok(f.cwe.length > 0);
              assert.ok(f.owasp.length > 0);
              assert.ok(f.remediation.length > 0);
              outcome.severity = f.severity;
              outcome.confidence = f.confidence;
              outcome.cwe = f.cwe;
              outcome.owasp = f.owasp;
            }
            outcome.positive = "PASS";

            for (const neg of spec.manifestNegatives ?? []) {
              const hits = scanDependencyManifests(toDiscovered(neg.files)).filter((f) => f.ruleId === spec.ruleId);
              assert.equal(hits.length, 0, `[NEG:${neg.label}] expected 0 hits for ${spec.ruleId}`);
            }
            outcome.negative = "PASS";

            for (const edge of spec.manifestEdges ?? []) {
              const hits = scanDependencyManifests(toDiscovered(edge.files)).filter((f) => f.ruleId === spec.ruleId);
              assert.equal(hits.length > 0, edge.expectHit, `[EDGE:${edge.label}] mismatch for ${spec.ruleId}`);
              notes.push(`${edge.expectHit ? "Edge hit" : "Guard"} verified: ${edge.label}`);
            }
            outcome.edge = "PASS";
          }

          outcome.result = "PASS";
          outcome.notes = notes.join("; ");
        } finally {
          outcomes.push(outcome);
        }
      });
    }
  });
}

after(() => {
  const outPath = process.env.SECURITY_SEQ_REPORT_JSON;
  if (outPath) {
    const byDomain = SECURITY_DOMAIN_ORDER.map((domain, idx) => {
      const items = outcomes.filter((o) => o.domain === domain);
      return {
        order: idx + 1,
        domain,
        label: SECURITY_DOMAIN_LABELS[domain],
        total: items.length,
        passed: items.filter((i) => i.result === "PASS").length,
        failed: items.filter((i) => i.result !== "PASS").length,
      };
    });
    writeFileSync(
      outPath,
      JSON.stringify(
        {
          generatedAt: new Date().toISOString(),
          totalRulesTested: outcomes.length,
          passed: outcomes.filter((o) => o.result === "PASS").length,
          failed: outcomes.filter((o) => o.result !== "PASS").length,
          codeConfigRules: SECURITY_RULES.length,
          legacyMobileRules: LEGACY_SECURITY_RULE_IDS.length,
          manifestRules: MANIFEST_SECURITY_RULES_CATALOG.length,
          domainsSummary: byDomain,
          outcomes,
        },
        null,
        2
      ),
      "utf8"
    );
  }
});
