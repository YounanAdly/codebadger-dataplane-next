// tests/fixtures/sequential-cases/types.ts
import type { SecurityDomain } from "../../../src/lib/reviewer-core/security-rules/types.ts";

export interface CodeTestCase {
  label: string;
  file: string;
  content: string;
  /** Optional expected 1-based line number for positive cases. */
  expectedLine?: number;
}

export interface ManifestTestCase {
  label: string;
  files: Array<{ path: string; content: string }>;
}

export interface RuleSequentialTestSpec {
  ruleId: string;
  domain: SecurityDomain;
  kind: "code" | "legacy-mobile" | "manifest";
  vulnerability: string;
  positives: CodeTestCase[];
  negatives: CodeTestCase[];
  edges: Array<(CodeTestCase & { expectHit: boolean })>;
  manifestPositives?: ManifestTestCase[];
  manifestNegatives?: ManifestTestCase[];
  manifestEdges?: Array<ManifestTestCase & { expectHit: boolean }>;
}
