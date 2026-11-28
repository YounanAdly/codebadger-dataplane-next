// tests/review-checkpoints.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import {
  computeConfigHash,
  computeRevisionFingerprint,
  buildReviewMarker,
  mergeResumeState,
  findIntegrationCheckpoint,
} from "../src/lib/reviewer-core/review-checkpoints.ts";

test("configHash is stable for identical inputs", () => {
  const a = computeConfigHash({ rulesText: "rules-A", model: "gemini-4-hydrogen" });
  const b = computeConfigHash({ rulesText: "rules-A", model: "gemini-4-hydrogen" });
  assert.equal(a, b);
});

test("configHash changes when rules, model, or versions change", () => {
  const base = computeConfigHash({ rulesText: "rules-A", model: "gemini-4-hydrogen" });
  assert.notEqual(base, computeConfigHash({ rulesText: "rules-B", model: "gemini-4-hydrogen" }));
  assert.notEqual(base, computeConfigHash({ rulesText: "rules-A", model: "gemini-3.8-flash" }));
});

test("revisionFingerprint covers provider/repo/pr and diff content", () => {
  const a = computeRevisionFingerprint({ provider: "AZURE_DEVOPS", repositoryId: "r", prNumber: 1, diff: "diff-1" });
  assert.equal(a, computeRevisionFingerprint({ provider: "AZURE_DEVOPS", repositoryId: "r", prNumber: 1, diff: "diff-1" }));
  assert.notEqual(a, computeRevisionFingerprint({ provider: "AZURE_DEVOPS", repositoryId: "r", prNumber: 1, diff: "diff-2" }));
  assert.notEqual(a, computeRevisionFingerprint({ provider: "AZURE_DEVOPS", repositoryId: "r", prNumber: 2, diff: "diff-1" }));
  assert.notEqual(a, computeRevisionFingerprint({ provider: "GITHUB", repositoryId: "r", prNumber: 1, diff: "diff-1" }));
});

test("review marker is identity-bound (content + config), not just head", () => {
  const identity = { provider: "GITHUB", repositoryId: "o/r", prNumber: 7, revisionFingerprint: "fp1" };
  const m1 = buildReviewMarker({ ...identity, configHash: "cfg1" });
  const m2 = buildReviewMarker({ ...identity, configHash: "cfg2" });
  assert.notEqual(m1, m2, "config change must produce a different marker");
  assert.match(m1, /^codrevia-review:/);
});

test("mergeResumeState restores valid checkpoints and reports the rest", () => {
  const saved = [
    { checkpointType: "batch" as const, batchIndex: 1, batchCount: 6, payload: { summary: "s1", verdict: "comment", findings: [] } },
    { checkpointType: "batch" as const, batchIndex: 3, batchCount: 6, payload: { summary: "s3", verdict: "approve", findings: [{ file: "a.ts", line: 1 }] } },
    { checkpointType: "integration" as const, batchIndex: 0, batchCount: 1, payload: { summary: "int", verdict: "approve", findings: [] } },
    // Invalid rows are ignored: out of range, missing verdict, missing findings array.
    { checkpointType: "batch" as const, batchIndex: 9, batchCount: 6, payload: { summary: "x", verdict: "comment", findings: [] } },
    { checkpointType: "batch" as const, batchIndex: 2, batchCount: 6, payload: { summary: "x", verdict: null as unknown as string, findings: [] } },
    { checkpointType: "batch" as const, batchIndex: 4, batchCount: 6, payload: { summary: "x", verdict: "comment", findings: "nope" as unknown as [] } },
  ];
  const { restored, remaining } = mergeResumeState(6, saved);
  assert.equal(restored.size, 2);
  assert.ok(restored.has(1) && restored.has(3));
  assert.deepEqual(remaining, [2, 4, 5, 6]);
});

test("integration checkpoint lookup ignores batch rows", () => {
  const integration = findIntegrationCheckpoint([
    { checkpointType: "batch", batchIndex: 1, batchCount: 2, payload: { summary: "s", verdict: "comment", findings: [] } },
    { checkpointType: "integration", batchIndex: 0, batchCount: 1, payload: { summary: "i", verdict: "approve", findings: [{ file: "b.ts", line: 2 }] } },
  ]);
  assert.ok(integration);
  assert.equal(integration?.payload.findings.length, 1);
  assert.equal(findIntegrationCheckpoint([{ checkpointType: "batch", batchIndex: 1, batchCount: 1, payload: { summary: "s", verdict: "comment", findings: [] } }]), null);
});
