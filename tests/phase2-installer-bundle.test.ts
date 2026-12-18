// tests/phase2-installer-bundle.test.ts
/**
 * Safe tool installer policy + reproducible engine bundle verification.
 * All network access is faked; no binaries are downloaded or executed.
 */
import { test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { existsSync, mkdtempSync, readFileSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import {
  TOOL_IDS,
  descriptorFor,
} from "../src/lib/security-tools/registry.ts";
import {
  CLI_BUNDLE_CONTENT_IDS,
  CONTENT_POLICY_REGISTRY,
  bundlePolicyManifest,
} from "../src/lib/security-tools/license-policy.ts";
import {
  buildInstallPlan,
  installSpecFor,
  installTool,
  removeTool,
  verifyInstalledTool,
  findExpectedChecksum,
  verifySha256,
  sha256Hex,
} from "../src/lib/security-tools/tool-installer.ts";
import {
  ENGINE_BUNDLE_SCHEMA,
  verifyEngineBundleManifest,
} from "../src/lib/security-tools/bundle-verifier.ts";

function tempDir(): string {
  return mkdtempSync(join(tmpdir(), "codrevia-p2-install-"));
}

function fakeFetch(handler: (url: string) => Response): { impl: typeof fetch; calls: string[] } {
  const calls: string[] = [];
  const impl = (async (input: RequestInfo | URL) => {
    const url = String(input);
    calls.push(url);
    return handler(url);
  }) as typeof fetch;
  return { impl, calls };
}

const RULES_BYTES = "rules:\n  - id: codrevia-test\n";
const ENGINE_BYTES = "export const engine = true;\n";

function cleanManifest(overrides: Record<string, unknown> = {}): Record<string, any> {
  const inputHashes = {
    "rules/semgrep/codrevia-local.yml": sha256Hex(RULES_BYTES),
    "src/lib/security-tools/engine.ts": sha256Hex("engine source"),
  };
  const sorted = Object.entries(inputHashes).sort(([a], [b]) => (a < b ? -1 : a > b ? 1 : 0));
  const sourceInputsSha256 = createHash("sha256")
    .update(sorted.map(([path, value]) => `${path}:${value}\n`).join(""))
    .digest("hex");
  return {
    schema: ENGINE_BUNDLE_SCHEMA,
    builtAt: "2099-01-01T00:00:00.000Z",
    sourceRepository: "codebadger-dataplane-next",
    sourceBranch: "main",
    sourceCommit: "0123456789abcdef0123456789abcdef01234567",
    sourceState: "clean",
    sourceDirty: false,
    sourceDirtyFiles: [],
    sourceInputsSha256,
    inputHashes,
    sha256: sha256Hex(ENGINE_BYTES),
    bytes: Buffer.byteLength(ENGINE_BYTES),
    semgrepRulesSha256: sha256Hex(RULES_BYTES),
    semgrepRulesBytes: Buffer.byteLength(RULES_BYTES),
    licensePolicy: {
      contentIds: [...CLI_BUNDLE_CONTENT_IDS],
      entries: bundlePolicyManifest(),
      registryRecords: CONTENT_POLICY_REGISTRY.length,
    },
    buildMs: 12,
    ...overrides,
  };
}

test("tool install plans are pinned, no-cost, explicit and isolated", () => {
  const root = tempDir();
  try {
    for (const id of TOOL_IDS) {
      const descriptor = descriptorFor(id);
      const plan = buildInstallPlan(id, { toolRoot: root, platform: "linux", arch: "amd64" });
      assert.equal(plan.id, id);
      assert.equal(plan.pinnedVersion, descriptor.pinnedVersion);
      assert.equal(plan.licenseClassification, descriptor.licenseClassification);
      assert.equal(plan.commercialEligibility, "eligible");
      assert.equal(plan.noCost, true);
      assert.equal(plan.requiresExplicitConfirmation, true);
      assert.equal(plan.autoInstall, false);
      assert.equal(plan.destinationBin, join(root, "bin", descriptor.requiredExecutable));
      assert.ok(plan.allowedHosts.length > 0);
      assert.ok(plan.notes.some((line) => /Nothing is installed into the repository or bundled with the CLI/.test(line)));
      const spec = installSpecFor(id, "linux", "amd64");
      if (spec.kind === "pypi" || spec.kind === "npm") {
        assert.ok(plan.operatorCommand, `${id} must expose an explicit isolated operator command`);
        assert.ok(plan.operatorCommand!.includes(plan.pinnedVersion));
        assert.ok(plan.operatorCommand!.includes(root));
        assert.equal(plan.assetUrl, null);
      } else {
        assert.match(plan.assetUrl ?? "", /^https:\/\/github\.com\/.+\/releases\/download\/v/);
        assert.ok(plan.assetUrl!.includes(plan.pinnedVersion));
        assert.match(plan.checksumUrl ?? "", /^https:\/\/github\.com\//);
      }
    }
    // KICS was evaluated and is not an engine id.
    assert.equal((TOOL_IDS as readonly string[]).includes("kics"), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("installer requires confirmation and dry-run/refusals perform no IO or network", async () => {
  const root = tempDir();
  try {
    const toolRoot = join(root, "tools");
    const { impl, calls } = fakeFetch(() => {
      throw new Error("network must not be used");
    });
    const dry = await installTool({ id: "bandit", toolRoot, dryRun: true, fetchImpl: impl });
    assert.equal(dry.ok, true);
    assert.equal(dry.dryRun, true);
    assert.equal(dry.downloaded, false);
    assert.equal(existsSync(toolRoot), false);
    assert.equal(calls.length, 0);

    const unconfirmed = await installTool({ id: "bandit", toolRoot, fetchImpl: impl });
    assert.equal(unconfirmed.ok, false);
    assert.match(unconfirmed.error ?? "", /explicit confirmation/);
    assert.equal(existsSync(toolRoot), false);
    assert.equal(calls.length, 0);

    // Package-manager engines never run dependency installs implicitly.
    const pkg = await installTool({ id: "bandit", toolRoot, confirm: true, fetchImpl: impl });
    assert.equal(pkg.ok, false);
    assert.match(pkg.error ?? "", /bandit==/);
    assert.equal(calls.length, 0);
    assert.equal(existsSync(toolRoot), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("verified official binary install writes only inside the isolated tool directory and is removable", async () => {
  const root = tempDir();
  const previousEnv = process.env.CODREVIA_TOOL_DIR;
  process.env.CODREVIA_TOOL_DIR = join(root, "empty-tool-dir");
  try {
    const toolRoot = join(root, "tools");
    const binary = "#!/bin/sh\necho synthetic tool\n";
    const expected = sha256Hex(binary);
    const plan = buildInstallPlan("osv-scanner", { toolRoot, platform: "linux", arch: "amd64" });
    const { impl, calls } = fakeFetch((url) => {
      if (url === plan.checksumUrl) return new Response(`${expected}  osv-scanner_linux_amd64\n`);
      if (url === plan.assetUrl) return new Response(binary);
      throw new Error(`unexpected URL ${url}`);
    });
    const result = await installTool({
      id: "osv-scanner", toolRoot, confirm: true, platform: "linux", arch: "amd64", fetchImpl: impl,
    });
    assert.equal(result.ok, true, result.error ?? "");
    assert.equal(result.downloaded, true);
    assert.equal(result.installedPath, join(toolRoot, "bin", "osv-scanner"));
    assert.equal(readFileSync(result.installedPath!, "utf8"), binary);
    assert.notEqual(statSync(result.installedPath!).mode & 0o111, 0);
    assert.ok(calls.every((url) => new URL(url).protocol === "https:" && new URL(url).hostname === "github.com"));
    assert.equal(verifyInstalledTool("osv-scanner", { toolRoot }).present, true);

    const refused = removeTool("osv-scanner", { toolRoot });
    assert.equal(refused.removed, false);
    assert.ok(existsSync(result.installedPath!));
    const removed = removeTool("osv-scanner", { toolRoot, confirm: true });
    assert.equal(removed.removed, true);
    assert.equal(existsSync(result.installedPath!), false);
    assert.equal(verifyInstalledTool("osv-scanner", { toolRoot }).present, false);
  } finally {
    if (previousEnv === undefined) delete process.env.CODREVIA_TOOL_DIR;
    else process.env.CODREVIA_TOOL_DIR = previousEnv;
    rmSync(root, { recursive: true, force: true });
  }
});

test("installer rejects checksum mismatches and non-allowlisted redirects before writing", async () => {
  const root = tempDir();
  try {
    const toolRoot = join(root, "tools");
    const plan = buildInstallPlan("osv-scanner", { toolRoot, platform: "linux", arch: "amd64" });
    const mismatch = fakeFetch((url) => {
      if (url === plan.checksumUrl) return new Response(`${"0".repeat(64)}  osv-scanner_linux_amd64\n`);
      if (url === plan.assetUrl) return new Response("synthetic binary");
      throw new Error(`unexpected URL ${url}`);
    });
    const failed = await installTool({
      id: "osv-scanner", toolRoot, confirm: true, platform: "linux", arch: "amd64", fetchImpl: mismatch.impl,
    });
    assert.equal(failed.ok, false);
    assert.match(failed.error ?? "", /checksum mismatch/);
    assert.equal(existsSync(join(toolRoot, "bin", "osv-scanner")), false);

    const redirect = fakeFetch((url) => {
      if (url === plan.checksumUrl) return new Response(`SHA256 (osv-scanner_linux_amd64) = ${sha256Hex("binary")}\n`);
      if (url === plan.assetUrl) {
        return new Response(null, { status: 302, headers: { location: "https://evil.example/osv-scanner" } });
      }
      throw new Error(`unexpected URL ${url}`);
    });
    const redirected = await installTool({
      id: "osv-scanner", toolRoot, confirm: true, platform: "linux", arch: "amd64", fetchImpl: redirect.impl,
    });
    assert.equal(redirected.ok, false);
    assert.match(redirected.error ?? "", /not allowlisted/);
    assert.equal(redirect.calls.some((url) => url.includes("evil.example")), false);
  } finally {
    rmSync(root, { recursive: true, force: true });
  }
});

test("checksum parsers and hash verification accept official formats and reject bad input", () => {
  const digest = "a".repeat(64);
  assert.equal(findExpectedChecksum(`${digest}  tool.tar.gz\n`, "tool.tar.gz"), digest);
  assert.equal(findExpectedChecksum(`SHA256 (tool.tar.gz) = ${digest}\n`, "tool.tar.gz"), digest);
  assert.equal(findExpectedChecksum(`tool.tar.gz: ${digest}\n`, "tool.tar.gz"), digest);
  assert.equal(findExpectedChecksum(`${digest}  other.tar.gz\n`, "tool.tar.gz"), null);
  assert.equal(findExpectedChecksum("garbage", "tool.tar.gz"), null);
  assert.doesNotThrow(() => verifySha256(new TextEncoder().encode("abc"), sha256Hex("abc")));
  assert.throws(() => verifySha256(new TextEncoder().encode("abc"), "0".repeat(64)), /checksum mismatch/);
  assert.throws(() => verifySha256(new TextEncoder().encode("abc"), "not-a-hash"), /malformed/);
});

test("bundle manifest verification accepts clean builds and rejects dirty, tampered or mismatched artifacts", () => {
  const clean = cleanManifest();
  const good = verifyEngineBundleManifest(clean, {
    engineBytes: ENGINE_BYTES,
    semgrepRulesBytes: RULES_BYTES,
    expectedInputHashes: clean.inputHashes,
  });
  assert.deepEqual(good, { ok: true, errors: [] });

  const dirty = cleanManifest({
    sourceState: "dirty",
    sourceDirty: true,
    sourceDirtyFiles: ["M src/lib/security-tools/registry.ts"],
  });
  const rejectedDirty = verifyEngineBundleManifest(dirty, {
    engineBytes: ENGINE_BYTES,
    semgrepRulesBytes: RULES_BYTES,
  });
  assert.equal(rejectedDirty.ok, false);
  assert.ok(rejectedDirty.errors.some((line) => /dirty working tree/.test(line)));
  assert.equal(
    verifyEngineBundleManifest(dirty, {
      engineBytes: ENGINE_BYTES,
      semgrepRulesBytes: RULES_BYTES,
      requireClean: false,
    }).ok,
    true,
  );

  const tampered = verifyEngineBundleManifest(clean, {
    engineBytes: `${ENGINE_BYTES}\n// tampered`,
    semgrepRulesBytes: RULES_BYTES,
  });
  assert.equal(tampered.ok, false);
  assert.ok(tampered.errors.some((line) => /engine bundle sha256 mismatch/.test(line)));

  const wrongInputs = verifyEngineBundleManifest(clean, {
    engineBytes: ENGINE_BYTES,
    semgrepRulesBytes: RULES_BYTES,
    expectedInputHashes: { ...clean.inputHashes, "src/lib/security-tools/engine.ts": "f".repeat(64) },
  });
  assert.equal(wrongInputs.ok, false);
  assert.ok(wrongInputs.errors.some((line) => /input hash mismatch/.test(line)));

  const poisonedPolicy = cleanManifest({
    licensePolicy: {
      ...clean.licensePolicy,
      entries: clean.licensePolicy.entries.map((entry: any) => entry.id === "codrevia-native" ? { ...entry, classification: "blocked" } : entry),
    },
  });
  const rejectedPolicy = verifyEngineBundleManifest(poisonedPolicy, {
    engineBytes: ENGINE_BYTES,
    semgrepRulesBytes: RULES_BYTES,
  });
  assert.equal(rejectedPolicy.ok, false);
  assert.ok(rejectedPolicy.errors.some((line) => /licensePolicy entries/.test(line)));

  const missingInputs = cleanManifest({ inputHashes: {} });
  const rejectedEmpty = verifyEngineBundleManifest(missingInputs, {
    engineBytes: ENGINE_BYTES,
    semgrepRulesBytes: RULES_BYTES,
  });
  assert.equal(rejectedEmpty.ok, false);
  assert.ok(rejectedEmpty.errors.some((line) => /inputHashes is empty/.test(line)));
});

test("bundle verifier checks the actual built CLI artifact when present in a sibling checkout", () => {
  const siblingManifest = join(import.meta.dirname, "..", "..", "CodeBadger", "packages", "cli", "engine", "manifest.json");
  if (!existsSync(siblingManifest)) return; // Data Plane standalone checkout: covered by synthetic tests above.
  const enginePath = join(siblingManifest, "..", "codrevia-engine.mjs");
  const rulesPath = join(siblingManifest, "..", "semgrep", "codrevia-local.yml");
  const manifest = JSON.parse(readFileSync(siblingManifest, "utf8"));
  assert.equal(manifest.schema, ENGINE_BUNDLE_SCHEMA);
  const result = verifyEngineBundleManifest(manifest, {
    engineBytes: readFileSync(enginePath),
    semgrepRulesBytes: readFileSync(rulesPath),
    requireClean: false,
  });
  assert.deepEqual(result, { ok: true, errors: [] });
  assert.equal(manifest.sourceState === "clean", manifest.sourceDirty === false);
  if (manifest.sourceState === "dirty") {
    const strict = verifyEngineBundleManifest(manifest, { engineBytes: readFileSync(enginePath) });
    assert.equal(strict.ok, false);
  }
});

test("bundle verifier json types are hash-safe", () => {
  const value = JSON.stringify({ ok: true });
  assert.equal(sha256Hex(value), createHash("sha256").update(value).digest("hex"));
  // ensure fixture file exists and is nonempty for deterministic test inputs
  assert.ok(RULES_BYTES.length > 0 && ENGINE_BYTES.length > 0 && Number.isFinite(statSync(import.meta.filename).size));
});
