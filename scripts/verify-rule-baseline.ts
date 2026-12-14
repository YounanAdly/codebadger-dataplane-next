#!/usr/bin/env node
/**
 * Frozen-catalog verifier.
 *
 * Checks three layers, all of which must stay byte-identical:
 *   1. modular code/config rules (three rule modules + shared engine files);
 *   2. legacy deterministic rules in `rules-scanner.ts` and manifest rules in
 *      `manifest-scanner.ts` (ids + file hashes);
 *   3. AI security instruction packs (`rules/**`, `.github/instructions/**`,
 *      `rules.md`).
 *
 * Usage:
 *   node scripts/verify-rule-baseline.ts           # verify
 *   node scripts/verify-rule-baseline.ts --write   # regenerate the baseline
 *
 * Exit code 1 on any drift.
 */
import { createHash } from "node:crypto";
import { readFileSync, readdirSync, statSync, writeFileSync, existsSync } from "node:fs";
import { join, resolve, sep } from "node:path";
import { execSync } from "node:child_process";

interface Baseline {
  schema: "codrevia.rule-baseline.v2";
  generatedAt: string;
  repository: string;
  commit: string;
  counts: {
    modularRules: number;
    legacyRules: number;
    legacySecurityRules: number;
    manifestRules: number;
    totalDeterministicChecks: number;
    instructionFiles: number;
  };
  modular: { files: Record<string, { sha256: string; bytes: number }>; ruleIds: Array<{ id: string; file: string }> };
  legacy: { file: string; sha256: string; ruleIds: string[]; securityRuleIds: string[] };
  manifest: { file: string; sha256: string; ruleIds: string[] };
  instructionFiles: Record<string, string>;
  engineFiles: Record<string, string>;
}

const MODULAR_DIR = "src/lib/reviewer-core/security-rules";
const MODULAR_FILES = [
  `${MODULAR_DIR}/secrets-injection-xss.ts`,
  `${MODULAR_DIR}/auth-api-server.ts`,
  `${MODULAR_DIR}/crypto-infra-mobile-ai-mem.ts`,
  `${MODULAR_DIR}/types.ts`,
];
const ENGINE_FILES = [
  "src/lib/reviewer-core/security-rules.ts",
  "src/lib/reviewer-core/rules-scanner.ts",
  "src/lib/reviewer-core/manifest-scanner.ts",
  "src/lib/reviewer-core/repo-assessment.ts",
  "src/lib/reviewer-core/security-scoring.ts",
];
const LEGACY_FILE = "src/lib/reviewer-core/rules-scanner.ts";
const MANIFEST_FILE = "src/lib/reviewer-core/manifest-scanner.ts";
/** Legacy ids whose `category` is `security` (the rest are style/architecture). */
const LEGACY_SECURITY_IDS = ["dart-tls-bypass", "android-cleartext-traffic"];

function sha256File(path: string): { sha256: string; bytes: number } {
  const buffer = readFileSync(resolve(path));
  return { sha256: createHash("sha256").update(buffer).digest("hex"), bytes: buffer.length };
}

function collectInstructionFiles(): string[] {
  const found: string[] = [];
  const walk = (dir: string) => {
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }
    for (const name of entries) {
      const absolute = join(dir, name);
      const stats = statSync(absolute);
      if (stats.isDirectory()) walk(absolute);
      else if (name.endsWith(".md")) found.push(absolute.split(sep).join("/"));
    }
  };
  if (existsSync("rules")) walk("rules");
  if (existsSync(".github/instructions")) walk(".github/instructions");
  if (existsSync("rules.md")) found.push("rules.md");
  return found.sort();
}

function parseRuleIds(path: string): string[] {
  const text = readFileSync(resolve(path), "utf8");
  return [...text.matchAll(/^\s*id:\s*"([a-z0-9][a-z0-9-]*)"/gm)].map((match) => match[1]);
}

function parseLegacyIds(path: string): string[] {
  const text = readFileSync(resolve(path), "utf8");
  const ids = [...text.matchAll(/^\s{4}id:\s*"([a-z0-9][a-z0-9-]+)",?$/gm)].map((match) => match[1]);
  return [...new Set(ids)];
}

function parseManifestIds(path: string): string[] {
  const text = readFileSync(resolve(path), "utf8");
  const ids = [...text.matchAll(/id:\s*"(dep-[a-z0-9-]+)"/g)].map((match) => match[1]);
  return [...new Set(ids)];
}

function buildBaseline(): Baseline {
  const modularFiles: Record<string, { sha256: string; bytes: number }> = {};
  const ruleIds: Array<{ id: string; file: string }> = [];
  for (const file of MODULAR_FILES) {
    modularFiles[file] = sha256File(file);
    if (file.endsWith("types.ts")) continue;
    for (const id of parseRuleIds(file)) ruleIds.push({ id, file });
  }

  const legacyIds = parseLegacyIds(LEGACY_FILE);
  const manifestIds = parseManifestIds(MANIFEST_FILE);
  const instructionFiles: Record<string, string> = {};
  for (const file of collectInstructionFiles()) instructionFiles[file] = sha256File(file).sha256;
  const engineFiles: Record<string, string> = {};
  for (const file of ENGINE_FILES) engineFiles[file] = sha256File(file).sha256;

  return {
    schema: "codrevia.rule-baseline.v2",
    generatedAt: new Date().toISOString(),
    repository: "codebadger-dataplane-next",
    commit: (() => {
      try {
        return execSync("git rev-parse HEAD").toString().trim();
      } catch {
        return "unknown";
      }
    })(),
    counts: {
      modularRules: ruleIds.length,
      legacyRules: legacyIds.length,
      legacySecurityRules: legacyIds.filter((id) => LEGACY_SECURITY_IDS.includes(id)).length,
      manifestRules: manifestIds.length,
      totalDeterministicChecks: ruleIds.length + legacyIds.length + manifestIds.length,
      instructionFiles: Object.keys(instructionFiles).length,
    },
    modular: { files: modularFiles, ruleIds },
    legacy: { file: LEGACY_FILE, sha256: sha256File(LEGACY_FILE).sha256, ruleIds: legacyIds, securityRuleIds: legacyIds.filter((id) => LEGACY_SECURITY_IDS.includes(id)) },
    manifest: { file: MANIFEST_FILE, sha256: sha256File(MANIFEST_FILE).sha256, ruleIds: manifestIds },
    instructionFiles,
    engineFiles,
  };
}

const BASELINE_PATH = "SECURITY_RULES_BASELINE.json";
const writeMode = process.argv.includes("--write");

if (writeMode) {
  const baseline = buildBaseline();
  writeFileSync(BASELINE_PATH, JSON.stringify(baseline, null, 2) + "\n", "utf8");
  console.log(
    `Baseline written: ${baseline.counts.modularRules} modular + ${baseline.counts.legacyRules} legacy + ` +
      `${baseline.counts.manifestRules} manifest = ${baseline.counts.totalDeterministicChecks} deterministic checks, ` +
      `${baseline.counts.instructionFiles} instruction file(s).`,
  );
  process.exit(0);
}

const baseline = JSON.parse(readFileSync(BASELINE_PATH, "utf8")) as Baseline;
const problems: string[] = [];

for (const [file, meta] of Object.entries(baseline.modular.files)) {
  if (sha256File(file).sha256 !== meta.sha256) problems.push(`modified modular rule file: ${file}`);
}
for (const [file, hash] of Object.entries(baseline.engineFiles)) {
  if (sha256File(file).sha256 !== hash) problems.push(`modified engine file: ${file}`);
}
for (const [file, hash] of Object.entries(baseline.instructionFiles)) {
  if (sha256File(file).sha256 !== hash) problems.push(`modified instruction pack: ${file}`);
}
if (sha256File(baseline.legacy.file).sha256 !== baseline.legacy.sha256) problems.push(`modified legacy rules file: ${baseline.legacy.file}`);
if (sha256File(baseline.manifest.file).sha256 !== baseline.manifest.sha256) problems.push(`modified manifest rules file: ${baseline.manifest.file}`);

const currentModular: string[] = [];
for (const file of MODULAR_FILES.filter((candidate) => !candidate.endsWith("types.ts"))) currentModular.push(...parseRuleIds(file));
const baselineModular = baseline.modular.ruleIds.map((entry) => entry.id);
if (currentModular.length !== baselineModular.length) {
  problems.push(`modular rule count changed: ${baselineModular.length} -> ${currentModular.length}`);
}
for (let i = 0; i < Math.min(baselineModular.length, currentModular.length); i++) {
  if (baselineModular[i] !== currentModular[i]) problems.push(`modular rule order changed at ${i}: ${baselineModular[i]} -> ${currentModular[i]}`);
}
const currentLegacy = parseLegacyIds(baseline.legacy.file);
if (currentLegacy.join(",") !== baseline.legacy.ruleIds.join(",")) problems.push("legacy rule ids changed");
const currentManifest = parseManifestIds(baseline.manifest.file);
if (currentManifest.join(",") !== baseline.manifest.ruleIds.join(",")) problems.push("manifest rule ids changed");
const currentInstructions = collectInstructionFiles();
if (currentInstructions.length !== Object.keys(baseline.instructionFiles).length) {
  problems.push(`instruction file count changed: ${Object.keys(baseline.instructionFiles).length} -> ${currentInstructions.length}`);
}

if (problems.length > 0) {
  console.error("Rule baseline verification FAILED:");
  for (const problem of problems) console.error(`  - ${problem}`);
  process.exit(1);
}

console.log(
  `Rule baseline OK: ${baseline.counts.modularRules} modular + ${baseline.counts.legacyRules} legacy ` +
    `(${baseline.counts.legacySecurityRules} security) + ${baseline.counts.manifestRules} manifest = ` +
    `${baseline.counts.totalDeterministicChecks} deterministic checks; ` +
    `${Object.keys(baseline.engineFiles).length} engine files and ${baseline.counts.instructionFiles} instruction packs unchanged.`,
);
