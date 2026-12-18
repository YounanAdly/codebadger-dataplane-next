// src/lib/security-tools/bundle-verifier.ts
/**
 * Reproducible CLI engine bundle manifest verification.
 *
 * A release artifact must never be built from an unknown/dirty source tree or
 * shipped with mismatched hashes. Verification is pure: the caller supplies the
 * manifest and (optionally) the actual bundle bytes. Tests use it to prove
 * dirty or tampered artifacts are rejected.
 */

import { createHash } from "node:crypto";
import { assertBundleAllowed, bundlePolicyManifest, CLI_BUNDLE_CONTENT_IDS } from "./license-policy.ts";

export const ENGINE_BUNDLE_SCHEMA = "codrevia.scanner-engine.v2";

export interface EngineBundleManifest {
  schema: string;
  builtAt: string;
  sourceRepository: string;
  sourceCommit: string | null;
  sourceBranch: string | null;
  sourceState: "clean" | "dirty";
  sourceDirty: boolean;
  sourceDirtyFiles?: string[] | null;
  sourceInputsSha256: string;
  inputHashes: Record<string, string>;
  sha256: string;
  bytes: number;
  semgrepRulesSha256: string;
  semgrepRulesBytes: number;
  licensePolicy?: {
    contentIds: string[];
    entries: Array<Record<string, unknown>>;
    registryRecords: number;
  };
  buildMs?: number;
}

export interface VerifyBundleOptions {
  /** Bundle bytes (`codrevia-engine.mjs`) to hash and compare. */
  engineBytes?: Uint8Array | string;
  /** Rule file bytes (`semgrep/codrevia-local.yml`) to hash and compare. */
  semgrepRulesBytes?: Uint8Array | string;
  /** Release builds must reject dirty source trees (default true). */
  requireClean?: boolean;
  /** Optional exact commit the build must have come from. */
  expectedCommit?: string | null;
  /** Optional expected input hash map to compare against. */
  expectedInputHashes?: Record<string, string> | null;
}

export interface VerifyBundleResult {
  ok: boolean;
  errors: string[];
}

function hash(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

export function verifyEngineBundleManifest(
  raw: unknown,
  options: VerifyBundleOptions = {},
): VerifyBundleResult {
  const errors: string[] = [];
  if (!raw || typeof raw !== "object") {
    return { ok: false, errors: ["manifest is not an object"] };
  }
  const manifest = raw as Partial<EngineBundleManifest>;
  if (manifest.schema !== ENGINE_BUNDLE_SCHEMA) {
    errors.push(`unsupported manifest schema: ${String(manifest.schema ?? "(missing)")}`);
  }
  if (typeof manifest.builtAt !== "string" || !manifest.builtAt) errors.push("missing builtAt");
  if (typeof manifest.sourceRepository !== "string" || !manifest.sourceRepository) errors.push("missing sourceRepository");
  if (manifest.sourceState !== "clean" && manifest.sourceState !== "dirty") {
    errors.push("manifest sourceState must be clean or dirty");
  }
  if (typeof manifest.sourceDirty !== "boolean") errors.push("manifest sourceDirty must be boolean");
  if (manifest.sourceState === "dirty" && manifest.sourceDirty !== true) errors.push("dirty sourceState disagrees with sourceDirty=false");
  if (manifest.sourceState === "clean" && manifest.sourceDirty !== false) errors.push("clean sourceState disagrees with sourceDirty=true");
  if (typeof manifest.sourceCommit !== "string" || !/^[0-9a-f]{7,40}$/.test(manifest.sourceCommit)) {
    errors.push("manifest sourceCommit must be a git SHA");
  }
  if (options.requireClean !== false) {
    if (manifest.sourceState !== "clean" || manifest.sourceDirty !== false) {
      errors.push("release artifact comes from a dirty working tree");
    }
  }
  if (options.expectedCommit && manifest.sourceCommit !== options.expectedCommit) {
    errors.push(`sourceCommit mismatch: expected ${options.expectedCommit}, got ${String(manifest.sourceCommit)}`);
  }
  if (typeof manifest.sourceInputsSha256 !== "string" || !/^[0-9a-f]{64}$/.test(manifest.sourceInputsSha256)) {
    errors.push("manifest sourceInputsSha256 is missing or malformed");
  }
  if (!manifest.inputHashes || typeof manifest.inputHashes !== "object" || Array.isArray(manifest.inputHashes)) {
    errors.push("manifest inputHashes is missing");
  } else {
    const entries = Object.entries(manifest.inputHashes);
    if (entries.length === 0) errors.push("manifest inputHashes is empty");
    let malformed = false;
    for (const [path, value] of entries) {
      if (!path || typeof value !== "string" || !/^[0-9a-f]{64}$/.test(value)) malformed = true;
    }
    if (malformed) errors.push("manifest inputHashes contains malformed entries");
    const sorted = [...entries].sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
    const aggregate = createHash("sha256")
      .update(sorted.map(([path, value]) => `${path}:${value}\n`).join(""))
      .digest("hex");
    if (typeof manifest.sourceInputsSha256 === "string" && /^[0-9a-f]{64}$/.test(manifest.sourceInputsSha256) && aggregate !== manifest.sourceInputsSha256) {
      errors.push("inputHashes aggregate mismatch");
    }
    if (options.expectedInputHashes) {
      const actualKeys = Object.keys(manifest.inputHashes).sort();
      const expectedKeys = Object.keys(options.expectedInputHashes).sort();
      if (actualKeys.join(",") !== expectedKeys.join(",")) errors.push("inputHashes file set does not match expected inputs");
      for (const key of expectedKeys) {
        if (manifest.inputHashes[key] !== options.expectedInputHashes[key]) {
          errors.push(`input hash mismatch for ${key}`);
        }
      }
    }
  }
  if (typeof manifest.sha256 !== "string" || !/^[0-9a-f]{64}$/.test(manifest.sha256)) {
    errors.push("manifest sha256 is missing or malformed");
  }
  if (typeof manifest.bytes !== "number" || !Number.isFinite(manifest.bytes) || manifest.bytes <= 0) {
    errors.push("manifest bytes is invalid");
  }
  if (typeof manifest.semgrepRulesSha256 !== "string" || !/^[0-9a-f]{64}$/.test(manifest.semgrepRulesSha256)) {
    errors.push("manifest semgrepRulesSha256 is missing or malformed");
  }
  if (typeof manifest.semgrepRulesBytes !== "number" || !Number.isFinite(manifest.semgrepRulesBytes) || manifest.semgrepRulesBytes <= 0) {
    errors.push("manifest semgrepRulesBytes is invalid");
  }
  if (options.engineBytes !== undefined) {
    const actual = hash(options.engineBytes);
    if (actual !== manifest.sha256) errors.push(`engine bundle sha256 mismatch: manifest ${manifest.sha256}, actual ${actual}`);
    if (options.engineBytes.length !== manifest.bytes) {
      errors.push(`engine bundle size mismatch: manifest ${manifest.bytes}, actual ${options.engineBytes.length}`);
    }
  }
  if (options.semgrepRulesBytes !== undefined) {
    const actual = hash(options.semgrepRulesBytes);
    if (actual !== manifest.semgrepRulesSha256) {
      errors.push(`semgrep rules sha256 mismatch: manifest ${manifest.semgrepRulesSha256}, actual ${actual}`);
    }
    if (options.semgrepRulesBytes.length !== manifest.semgrepRulesBytes) {
      errors.push(`semgrep rules size mismatch: manifest ${manifest.semgrepRulesBytes}, actual ${options.semgrepRulesBytes.length}`);
    }
  }
  const policy = manifest.licensePolicy;
  if (!policy || typeof policy !== "object") {
    errors.push("manifest licensePolicy is missing");
  } else {
    if (!Array.isArray(policy.contentIds) || policy.contentIds.length === 0) {
      errors.push("manifest licensePolicy.contentIds is missing");
    } else {
      const unique = [...new Set(policy.contentIds)].sort();
      const expected = [...CLI_BUNDLE_CONTENT_IDS].sort();
      if (unique.join(",") !== expected.join(",")) {
        errors.push(`licensePolicy contentIds mismatch: ${unique.join(",")}`);
      }
      try {
        assertBundleAllowed(unique);
      } catch (error) {
        errors.push(error instanceof Error ? error.message : String(error));
      }
    }
    if (Array.isArray(policy.entries)) {
      const expectedEntries = bundlePolicyManifest();
      if (JSON.stringify(policy.entries) !== JSON.stringify(expectedEntries)) {
        errors.push("licensePolicy entries do not match the current policy registry");
      }
    } else {
      errors.push("manifest licensePolicy.entries is missing");
    }
    if (typeof policy.registryRecords !== "number" || policy.registryRecords < CLI_BUNDLE_CONTENT_IDS.length) {
      errors.push("manifest licensePolicy.registryRecords is invalid");
    }
  }
  return { ok: errors.length === 0, errors };
}
