// src/lib/reviewer-core/rule-loader.ts
/**
 * Rule loader for the platform-aware reviewer.
 *
 * Loads, in order: common rules, platform-specific rules (per detected
 * platform), and trusted repository configuration from `.codrevia/`
 * (or the legacy `.codebadger/`).
 * Guarantees: no duplicate rule content in the final bundle, missing rule
 * files never crash the review, a maximum prompt size is enforced, and every
 * load/skip decision is logged (without logging file contents).
 */
import { existsSync, readFileSync, realpathSync } from "node:fs";
import { createHash } from "node:crypto";
import { isAbsolute, join, relative, resolve, sep } from "node:path";
import type { Platform, PlatformDetectionResult, DetectedPlatform } from "./platform-detector.ts";
import { sanitizeUntrusted } from "./prompt-builder.ts";
import { isProjectRulePath, MAX_PROJECT_RULE_FILES, MAX_PROJECT_RULE_FILE_BYTES, type ProjectRuleFile } from "./project-rules.ts";

export const RULES_DIR = "rules";
export const REPO_CONFIG_DIR = ".codrevia";
/** Pre-rebrand directory; still read when `.codrevia/` has no config. */
export const LEGACY_REPO_CONFIG_DIR = ".codebadger";
/** Maximum characters of rule text injected into a prompt. */
export const MAX_RULES_CHARS = 120_000;
const MAX_PROJECT_RULES_CHARS = 30_000;

export interface RepoReviewConfig {
  /** Platforms the repo declares (unioned with detected platforms). */
  platforms: Platform[];
  severityThreshold: string;
  maxComments: number;
  /** Repo rule files to include (relative to the config directory). */
  include: string[];
  /** Rule file names to exclude (e.g. "generated-code.md", "react/rules.md"). */
  exclude: string[];
  /** Config directory this was loaded from; defaults to REPO_CONFIG_DIR. */
  configDir?: string;
}

export interface RuleBundle {
  /** Combined, deduplicated rule text ready for prompt injection. */
  text: string;
  commonRuleFiles: string[];
  platformRuleFiles: string[];
  repoRuleFiles: string[];
  skippedRuleFiles: string[];
  fallbackUsed: boolean;
  truncated: boolean;
}

const PLATFORM_RULE_FILES: Record<string, string[]> = {
  angular: ["rules.md", "rules-extra.md"],
};

// ---------------------------------------------------------------------------
// Repository configuration (.codrevia/review-config.yml)
// ---------------------------------------------------------------------------

/**
 * Minimal YAML-subset parser for the documented config shape:
 * lists with "- item", two-level nested keys, scalar values.
 */
export function parseReviewConfigYaml(raw: string): RepoReviewConfig {
  const cfg: RepoReviewConfig = {
    platforms: [],
    severityThreshold: "low",
    maxComments: 20,
    include: [],
    exclude: [],
  };
  let section = "";
  let subsection = "";
  for (const lineRaw of raw.split(/\r?\n/)) {
    const line = lineRaw.replace(/#.*$/, "").trim();
    if (!line) continue;
    const topMatch = line.match(/^(\w[\w-]*):\s*(.*)$/);
    const nestedMatch = line.match(/^(\w[\w-]*):\s*(.*)$/);
    const listItem = line.match(/^-\s*(.+)$/);

    const indent = lineRaw.search(/\S/);
    if (listItem && indent > 0) {
      const value = listItem[1].trim().replace(/^['"]|['"]$/g, "");
      if (section === "platforms") {
        if (ALL_PLATFORM_SET.has(value as Platform) && !cfg.platforms.includes(value as Platform)) {
          cfg.platforms.push(value as Platform);
        }
      } else if (subsection === "include") {
        cfg.include.push(value);
      } else if (subsection === "exclude") {
        cfg.exclude.push(value);
      }
      continue;
    }
    if (topMatch && indent === 0) {
      section = topMatch[1];
      subsection = "";
      if (section === "review") {
        // values parsed on nested keys below
      }
      continue;
    }
    if (nestedMatch && indent > 0) {
      const key = nestedMatch[1];
      const value = nestedMatch[2].trim().replace(/^['"]|['"]$/g, "");
      if (section === "review") {
        if (key === "severity_threshold") cfg.severityThreshold = value;
        if (key === "max_comments") cfg.maxComments = parseInt(value, 10) || 20;
        if (key === "comment_on_existing_issues") cfg.severityThreshold = cfg.severityThreshold; // reserved
      }
      if (section === "rules") {
        subsection = key; // "include" | "exclude" — items follow
      }
      continue;
    }
  }
  return cfg;
}

const ALL_PLATFORM_SET = new Set<string>([
  "angular", "flutter", "kotlin", "react", "nextjs", "react-native",
  "vue", "nodejs", "python", "java", "android", "ios", "dotnet", "go", "php",
  "ruby", "rust", "cpp", "sql", "devops",
]);

/**
 * Load `.codrevia/review-config.yml` (or the legacy `.codebadger/`) from a
 * repository checkout. Returns null when the repo has no configuration.
 */
export function loadRepositoryConfig(repoRoot: string): RepoReviewConfig | null {
  const configDir = [REPO_CONFIG_DIR, LEGACY_REPO_CONFIG_DIR]
    .find((dir) => existsSync(join(repoRoot, dir, "review-config.yml")));
  if (!configDir) return null;
  const p = join(repoRoot, configDir, "review-config.yml");
  try {
    return { ...parseReviewConfigYaml(readFileSync(p, "utf8")), configDir };
  } catch (e: any) {
    console.warn(`[rule-loader] failed to parse ${configDir}/review-config.yml — ignoring: ${e.message}`);
    return null;
  }
}

// ---------------------------------------------------------------------------
// Rule loading
// ---------------------------------------------------------------------------

/** Common rule files loaded for every review, in order. */
export const COMMON_RULE_FILES = ["code-quality.md", "security.md", "api-data-integrity.md", "testing.md", "pull-request.md"];

function readRuleFile(path: string): string | null {
  if (!existsSync(path)) return null;
  try {
    return readFileSync(path, "utf8");
  } catch (e: any) {
    console.warn(`[rule-loader] failed to read ${path} — skipping: ${e.message}`);
    return null;
  }
}

function isInsideDirectory(directory: string, file: string): boolean {
  const rel = relative(directory, file);
  return rel !== "" && rel !== ".." && !rel.startsWith(`..${sep}`) && !isAbsolute(rel);
}

/** Confine configurable rule paths, including symlinks, to their rule folder. */
function confinedRuleFile(repoRoot: string, directory: string, candidate: string): string | null {
  if (!isInsideDirectory(resolve(repoRoot), resolve(directory))) return null;
  if (!isInsideDirectory(resolve(directory), resolve(candidate))) return null;
  try {
    const realRoot = realpathSync(repoRoot);
    const realDirectory = realpathSync(directory);
    const realCandidate = realpathSync(candidate);
    return isInsideDirectory(realRoot, realDirectory) && isInsideDirectory(realDirectory, realCandidate)
      ? realCandidate
      : null;
  } catch {
    return null;
  }
}

// ---------------------------------------------------------------------------
// Instruction indexes — rules/<platform>/rules.md files may contain an
// "## Instruction files" section listing reusable instruction files:
//   - .github/instructions/flutter/dart.instructions.md — Dart language rules
// The loader resolves each referenced file and inlines it when its `applyTo`
// frontmatter globs match the changed files of the pull request.
// ---------------------------------------------------------------------------

const INDEX_ENTRY_RE = /^\s*-\s+(\S+?\.instructions\.md)\s*(?:[—-]+\s*(.*))?$/;

export function parseIndexEntries(markdown: string): Array<{ path: string; description: string }> {
  const inSection = /(^|\n)#{2,3}\s*instruction files\s*\n/i.test(markdown);
  if (!inSection) return [];
  const section = markdown.split(/^#{2,3}\s*instruction files\s*$/im)[1] || "";
  const entries: Array<{ path: string; description: string }> = [];
  for (const line of section.split(/\r?\n/)) {
    if (/^#{1,3}\s/.test(line)) break; // next heading ends the section
    const m = line.match(INDEX_ENTRY_RE);
    if (m) entries.push({ path: m[1], description: (m[2] || "").trim() });
  }
  return entries;
}

/** Extract the `applyTo` frontmatter value as a list of glob patterns. */
export function parseApplyTo(markdown: string): string[] {
  const m = markdown.match(/^---\r?\n([\s\S]*?)\r?\n---/);
  if (!m) return [];
  const applyTo = m[1].match(/^applyTo:\s*"([^"]*)"/m);
  if (!applyTo) return [];
  // Split on commas that are not inside {a,b} brace groups.
  const parts: string[] = [];
  let depth = 0, cur = "";
  for (const ch of applyTo[1]) {
    if (ch === "{") depth++;
    if (ch === "}") depth = Math.max(0, depth - 1);
    if (ch === "," && depth === 0) { parts.push(cur); cur = ""; } else cur += ch;
  }
  parts.push(cur);
  return parts.map((s) => s.trim()).filter(Boolean);
}

/** Expand `{a,b}` brace groups into separate glob patterns. */
export function expandBraces(glob: string): string[] {
  const m = glob.match(/\{([^{}]*)\}/);
  if (!m) return [glob];
  const out: string[] = [];
  for (const alt of m[1].split(",")) {
    out.push(...expandBraces(glob.replace(m[0], alt)));
  }
  return out;
}

/** Convert a simple glob (`**`, `*`, `?`) to a RegExp over forward-slash paths. */
export function globToRegex(glob: string): RegExp {
  let re = "";
  for (let i = 0; i < glob.length; i++) {
    if (glob.startsWith("**/", i)) {
      re += "(?:.*/)?"; // `**/` matches zero or more directories
      i += 2;
      continue;
    }
    const c = glob[i];
    if (c === "*") {
      if (glob[i + 1] === "*") { re += ".*"; i++; } else { re += "[^/]*"; }
    } else if (c === "?") re += "[^/]";
    else re += c.replace(/[.+^${}()|[\]\\]/g, "\\$&");
  }
  return new RegExp(`^${re}$`, "i");
}

export function matchesAnyPath(globs: string[], changedFiles: string[]): boolean {
  const regexes = globs.flatMap(expandBraces).map(globToRegex);
  return changedFiles.some((f) => regexes.some((rx) => rx.test(f)));
}

/**
 * Load the full rule bundle for a review.
 *
 * @param repoRoot  Working directory containing the `rules/` tree and the
 *   `.github/instructions/` library (the Codrevia deployment).
 * @param detection  Result of platform detection.
 * @param repoConfig  Optional `.codrevia` (or legacy `.codebadger`) configuration of the reviewed repo.
 * @param changedFiles  Pull-request changed file paths — used for concern
 *   selection: an indexed instruction file is inlined only when its `applyTo`
 *   scope matches at least one changed file.
 * @param projectRules  Files fetched from the reviewed repository at the PR or push revision.
 */
export function loadRuleBundle(
  repoRoot: string,
  detection: PlatformDetectionResult,
  repoConfig?: RepoReviewConfig | null,
  changedFiles: string[] = [],
  projectRules: ProjectRuleFile[] = []
): RuleBundle {
  const seen = new Set<string>();
  const skipped: string[] = [];
  const commonRuleFiles: string[] = [];
  const platformRuleFiles: string[] = [];
  const repoRuleFiles: string[] = [];

  const addRule = (path: string, display: string, blocks: string[]) => {
    if (repoConfig?.exclude.includes(display)) {
      skipped.push(display);
      return;
    }
    const content = readRuleFile(path);
    if (!content || !content.trim()) {
      skipped.push(display);
      return;
    }
    const hash = createHash("sha256").update(content).digest("hex");
    if (seen.has(hash)) {
      skipped.push(`${display} (duplicate)`);
      return;
    }
    seen.add(hash);
    // Repository rule files are untrusted: strip prompt-injection attempts.
    blocks.push(`### Source: ${display}\n\n${(display.startsWith(`${REPO_CONFIG_DIR}/`) || display.startsWith(`${LEGACY_REPO_CONFIG_DIR}/`) ? sanitizeUntrusted(content) : content).trim()}`);
  };

  // 1. Common rules — always loaded, never excluded.
  const commonBlocks: string[] = [];
  for (const f of COMMON_RULE_FILES) {
    const before = commonBlocks.length;
    addRule(join(repoRoot, RULES_DIR, "common", f), `common/${f}`, commonBlocks);
    if (commonBlocks.length > before) commonRuleFiles.push(`common/${f}`);
  }

  // 2. Platform rules — baseline rules.md per platform, plus any instruction
  //    files referenced by its index whose applyTo scope matches the diff.
  //    Swift sources resolve to the "ios" platform: its signature list covers
  //    .swift files, and the iOS instruction library includes the Swift,
  //    SwiftUI, and UIKit packages.
  const platformBlocks: string[] = [];
  const detectedPlatforms = detection.platforms.filter((p) => p.name !== "generic");
  for (const p of detectedPlatforms) {
    for (const f of PLATFORM_RULE_FILES[p.name] || ["rules.md"]) {
      const display = `${p.name}/${f}`;
      const before = platformBlocks.length;
      const basePath = join(repoRoot, RULES_DIR, p.name, f);
      addRule(basePath, display, platformBlocks);
      if (platformBlocks.length > before) platformRuleFiles.push(display);

      // Resolve the instruction index (if the rules.md declares one).
      const baseContent = readRuleFile(basePath);
      for (const entry of baseContent ? parseIndexEntries(baseContent) : []) {
        const entryPath = confinedRuleFile(
          repoRoot,
          join(repoRoot, ".github", "instructions", p.name),
          resolve(repoRoot, entry.path)
        );
        if (!entryPath) {
          skipped.push(`${entry.path} (missing or outside platform instructions)`);
          continue;
        }
        const entryContent = readRuleFile(entryPath);
        if (!entryContent) {
          skipped.push(`${entry.path} (missing or outside platform instructions)`);
          continue;
        }
        const globs = parseApplyTo(entryContent);
        if (globs.length > 0 && !matchesAnyPath(globs, changedFiles)) {
          skipped.push(`${entry.path} (scope not in diff)`);
          continue;
        }
        const entryBefore = platformBlocks.length;
        addRule(entryPath, entry.path, platformBlocks);
        if (platformBlocks.length > entryBefore) platformRuleFiles.push(entry.path);
      }
    }
  }

  // 3. Repository rules — trusted additional guidance from .codrevia/ (or legacy .codebadger/).
  //    They never override system or security rules; enforced via boundary in
  //    the prompt builder.
  const repoBlocks: string[] = [];
  let projectRuleChars = 0;
  if (repoConfig) {
    const configDir = repoConfig.configDir ?? REPO_CONFIG_DIR;
    for (const f of repoConfig.include) {
      const display = `${configDir}/${f}`;
      const path = confinedRuleFile(
        repoRoot,
        join(/* turbopackIgnore: true */ repoRoot, configDir),
        resolve(/* turbopackIgnore: true */ repoRoot, configDir, f)
      );
      if (!path) {
        skipped.push(`${display} (missing or outside repository rules)`);
        continue;
      }
      const before = repoBlocks.length;
      addRule(path, display, repoBlocks);
      if (repoBlocks.length > before) repoRuleFiles.push(display);
    }
  }

  // Project rules come from the customer repository, never this deployment's
  // filesystem. Built-in security and platform rules stay first in the bundle.
  for (const file of projectRules
    .filter((f) => isProjectRulePath(f.path))
    .sort((a, b) => a.path.localeCompare(b.path))
    .slice(0, MAX_PROJECT_RULE_FILES)) {
    const display = file.path;
    if (!file.content.trim() || Buffer.byteLength(file.content, "utf8") > MAX_PROJECT_RULE_FILE_BYTES) {
      skipped.push(`${display} (empty or too large)`);
      continue;
    }
    const content = sanitizeUntrusted(file.content).trim();
    if (!content) { skipped.push(`${display} (empty after sanitization)`); continue; }
    const hash = createHash("sha256").update(content).digest("hex");
    if (seen.has(hash)) { skipped.push(`${display} (duplicate)`); continue; }
    if (projectRuleChars + content.length > MAX_PROJECT_RULES_CHARS) {
      skipped.push(`${display} (project rules budget exceeded)`);
      continue;
    }
    seen.add(hash);
    repoBlocks.push(`### Source: ${display}\n\n${content}`);
    repoRuleFiles.push(display);
    projectRuleChars += content.length;
  }

  const fallbackUsed = detection.fallbackUsed;
  if (fallbackUsed) {
    addRule(join(repoRoot, RULES_DIR, "unknown", "rules.md"), "unknown/rules.md", commonBlocks);
  }

  const separator = "\n\n---\n\n";
  const commonText = commonBlocks.join(separator);
  let platformText = platformBlocks.join(separator);
  const repoText = repoBlocks.join(separator);
  const fixedLength = commonText.length + repoText.length + (commonText ? separator.length : 0) + (repoText ? separator.length : 0);
  let truncated = false;
  if (fixedLength + platformText.length > MAX_RULES_CHARS) {
    const available = Math.max(0, MAX_RULES_CHARS - fixedLength - 80);
    platformText = `${platformText.slice(0, available)}\n\n[TRUNCATED — platform rules exceeded review budget]`;
    truncated = true;
  }
  const text = [commonText, platformText, repoText].filter(Boolean).join(separator);

  // CLI scans keep terminal output clean; the server keeps its diagnostic log.
  if (process.env.CODREVIA_QUIET_LOGS !== "1") {
    console.log(
      `[rule-loader] loaded: common=[${commonRuleFiles.join(", ")}] platforms=[${platformRuleFiles.join(
        ", "
      )}] repo=[${repoRuleFiles.join(", ")}]` +
        (skipped.length ? ` skipped=[${skipped.join(", ")}]` : "") +
        (fallbackUsed ? " fallback=unknown" : "") +
        (truncated ? ` truncated=true` : "")
    );
  }

  return {
    text,
    commonRuleFiles,
    platformRuleFiles,
    repoRuleFiles,
    skippedRuleFiles: skipped,
    fallbackUsed,
    truncated,
  };
}

/** Convenience: human-readable platform list for prompts and summaries. */
export function formatPlatforms(platforms: DetectedPlatform[]): string {
  return platforms.map((p) => `${p.name} (${p.confidence.toFixed(2)})`).join(", ");
}
