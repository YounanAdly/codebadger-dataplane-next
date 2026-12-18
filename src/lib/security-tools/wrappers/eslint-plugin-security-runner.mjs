#!/usr/bin/env node
/**
 * Codrevia-managed runner for eslint-plugin-security.
 *
 * The npm environment is isolated from the scanned target and from the global
 * Node installation. This wrapper:
 * - pins and validates eslint-plugin-security, ESLint, TypeScript parser and
 *   TypeScript versions;
 * - builds an explicit flat ESLint config in memory (the target's config is
 *   never loaded);
 * - supports JavaScript and TypeScript files;
 * - emits only structured ESLint JSON on stdout (no source snippets);
 * - reports missing/incompatible environments, malformed config, empty runs,
 *   parse failures and cancellation with clear diagnostics and non-zero exit.
 *
 * Usage (from the Codrevia adapter):
 *   eslint-plugin-security --format json --no-color .
 *   eslint-plugin-security --version
 */

import { existsSync, readFileSync, realpathSync } from "node:fs";
import { dirname, isAbsolute, join, resolve, sep } from "node:path";
import { fileURLToPath } from "node:url";
import { createRequire } from "node:module";

const PINNED = {
  "eslint-plugin-security": "4.2.1",
  eslint: "9.39.5",
  "@typescript-eslint/parser": "8.76.0",
  typescript: "5.9.3",
};
const WRAPPER_NAME = "eslint-plugin-security";

function fail(message, code = 2) {
  process.stderr.write(`${WRAPPER_NAME} wrapper: ${message}\n`);
  process.exitCode = code;
}

function nodeVersionOk(version = process.versions.node) {
  const match = String(version).match(/^(\d+)\.(\d+)\.(\d+)/);
  if (!match) return false;
  const [major, minor] = [Number(match[1]), Number(match[2])];
  return major > 20 || (major === 20 && minor >= 11) || (major === 18 && minor >= 18);
}

function findEnvironment() {
  if (process.env.CODREVIA_ESLINT_HOME) {
    return { dir: resolve(process.env.CODREVIA_ESLINT_HOME), source: "CODREVIA_ESLINT_HOME" };
  }
  try {
    const wrapperPath = realpathSync(fileURLToPath(import.meta.url));
    const toolRoot = resolve(dirname(wrapperPath), "..");
    const candidate = join(toolRoot, "npm", "eslint-plugin-security");
    if (existsSync(candidate)) return { dir: candidate, source: "tool-root" };
  } catch {
    // Fall through to the explicit error below.
  }
  return { dir: null, source: "none" };
}

function readPackageJson(req, name) {
  try {
    return req(`${name}/package.json`);
  } catch (error) {
    const detail = error instanceof Error ? error.message : String(error);
    throw new Error(`missing pinned package ${name}@${PINNED[name]} in the isolated environment: ${detail}`);
  }
}

function validateVersions(req) {
  const versions = {};
  for (const [name, pinned] of Object.entries(PINNED)) {
    const pkg = readPackageJson(req, name);
    const actual = typeof pkg?.version === "string" ? pkg.version : "unknown";
    versions[name] = actual;
    if (actual !== pinned) {
      throw new Error(`incompatible ${name} version: expected ${pinned}, found ${actual}; refusing to run with an unpinned dependency`);
    }
  }
  return versions;
}

function parseArgs(argv) {
  const options = { version: false, help: false, format: null, target: null };
  for (let index = 0; index < argv.length; index++) {
    const arg = argv[index];
    if (arg === "--version" || arg === "-v") {
      options.version = true;
    } else if (arg === "--help" || arg === "-h") {
      options.help = true;
    } else if (arg === "--no-color") {
      // Accepted for compatibility; output is always plain JSON.
    } else if (arg === "--format") {
      const value = argv[++index];
      if (value !== "json") throw new Error(`unsupported --format ${value ?? "(missing)"}; only json is supported`);
      options.format = value;
    } else if (arg.startsWith("--format=")) {
      const value = arg.slice("--format=".length);
      if (value !== "json") throw new Error(`unsupported --format ${value}; only json is supported`);
      options.format = value;
    } else if (arg.startsWith("-")) {
      throw new Error(`unsupported option ${arg}; the managed wrapper accepts --format json --no-color [path] and --version`);
    } else {
      if (options.target !== null) throw new Error("only one target path is supported");
      options.target = arg;
    }
  }
  return options;
}

function insideRoot(root, candidate) {
  const rel = candidate === root ? "" : candidate.startsWith(`${root}${sep}`) ? candidate.slice(root.length + 1) : null;
  if (rel === null) throw new Error(`target path is outside the working directory: ${candidate}`);
  return rel;
}

function normalizeMessage(message) {
  const fatal = message?.fatal === true;
  return {
    ruleId: typeof message?.ruleId === "string" ? message.ruleId : null,
    severity: Number(message?.severity) === 2 ? 2 : 1,
    fatal,
    message: String(message?.message ?? "").slice(0, 2000),
    messageId: typeof message?.messageId === "string" ? message.messageId : null,
    line: Number.isFinite(Number(message?.line)) ? Number(message.line) : null,
    column: Number.isFinite(Number(message?.column)) ? Number(message.column) : null,
    endLine: Number.isFinite(Number(message?.endLine)) ? Number(message.endLine) : null,
    endColumn: Number.isFinite(Number(message?.endColumn)) ? Number(message.endColumn) : null,
  };
}

function normalizeResults(results) {
  return results.map((result) => ({
    filePath: String(result.filePath ?? ""),
    messages: Array.isArray(result.messages) ? result.messages.map(normalizeMessage) : [],
    errorCount: Number(result.errorCount ?? 0),
    warningCount: Number(result.warningCount ?? 0),
    fatalErrorCount: Number(result.fatalErrorCount ?? 0),
    suppressedMessages: [],
  }));
}

async function main() {
  if (!nodeVersionOk()) {
    fail(`Node ${process.versions.node} is not supported; Node >=18.18 (recommended >=20.11) is required`, 2);
    return;
  }
  let options;
  try {
    options = parseArgs(process.argv.slice(2));
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error), 2);
    return;
  }
  if (options.help) {
    process.stdout.write(`${WRAPPER_NAME} managed runner\n\nUsage: ${WRAPPER_NAME} --format json --no-color [path]\n       ${WRAPPER_NAME} --version\n`);
    return;
  }
  const env = findEnvironment();
  if (!env.dir) {
    fail(
      `no isolated ESLint environment found. Set CODREVIA_ESLINT_HOME or install pinned dependencies into <toolRoot>/npm/eslint-plugin-security (${env.source})`,
      2,
    );
    return;
  }
  let req;
  try {
    req = createRequire(join(env.dir, "package.json"));
  } catch (error) {
    fail(`cannot initialise module resolution from ${env.dir}: ${error instanceof Error ? error.message : String(error)}`, 2);
    return;
  }
  let versions;
  try {
    versions = validateVersions(req);
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error), 2);
    return;
  }
  if (options.version) {
    process.stdout.write(
      `${WRAPPER_NAME} ${versions["eslint-plugin-security"]} (eslint ${versions.eslint}, @typescript-eslint/parser ${versions["@typescript-eslint/parser"]}, typescript ${versions.typescript})\n`,
    );
    return;
  }

  let eslintModule;
  let securityPlugin;
  let tsParser;
  try {
    eslintModule = req("eslint");
    securityPlugin = req("eslint-plugin-security");
    tsParser = req("@typescript-eslint/parser");
  } catch (error) {
    fail(`failed to load pinned ESLint environment: ${error instanceof Error ? error.message : String(error)}`, 2);
    return;
  }
  if (!eslintModule?.ESLint) {
    fail("the installed eslint package does not export the ESLint 9 API", 2);
    return;
  }
  if (!securityPlugin?.rules || typeof securityPlugin.rules !== "object" || Object.keys(securityPlugin.rules).length === 0) {
    fail("eslint-plugin-security did not export any rules", 2);
    return;
  }
  if (securityPlugin.meta?.version && securityPlugin.meta.version !== PINNED["eslint-plugin-security"]) {
    fail(`incompatible eslint-plugin-security runtime version: expected ${PINNED["eslint-plugin-security"]}, found ${securityPlugin.meta.version}`, 2);
    return;
  }
  const recommendedRules = securityPlugin.configs?.recommended?.rules ?? securityPlugin.configs?.["recommended-legacy"]?.rules;
  if (!recommendedRules || typeof recommendedRules !== "object" || Object.keys(recommendedRules).length === 0) {
    fail("eslint-plugin-security recommended rule set is missing or malformed", 2);
    return;
  }
  if (!tsParser?.parseForESLint || !tsParser?.parse) {
    fail("@typescript-eslint/parser did not export a usable parser", 2);
    return;
  }

  const cwd = process.cwd();
  const requested = options.target ?? ".";
  const target = resolve(cwd, requested);
  try {
    insideRoot(resolve(cwd), target);
  } catch (error) {
    fail(error instanceof Error ? error.message : String(error), 2);
    return;
  }
  if (!existsSync(target)) {
    fail(`target path does not exist: ${requested}`, 2);
    return;
  }

  const rules = { ...recommendedRules };
  const config = [
    {
      ignores: [
        "**/node_modules/**",
        "**/.git/**",
        "**/dist/**",
        "**/build/**",
        "**/coverage/**",
        "**/vendor/**",
        "**/.venv/**",
        "**/venv/**",
      ],
    },
    {
      files: ["**/*.js", "**/*.mjs", "**/*.cjs", "**/*.jsx"],
      languageOptions: {
        ecmaVersion: "latest",
        sourceType: "module",
        parserOptions: { ecmaFeatures: { jsx: true } },
      },
      plugins: { security: securityPlugin },
      rules,
    },
    {
      files: ["**/*.ts", "**/*.tsx", "**/*.mts", "**/*.cts"],
      languageOptions: {
        parser: tsParser,
        ecmaVersion: "latest",
        sourceType: "module",
        parserOptions: { ecmaFeatures: { jsx: true } },
      },
      plugins: { security: securityPlugin },
      rules,
    },
  ];

  try {
    const eslint = new eslintModule.ESLint({
      cwd,
      cache: false,
      fix: false,
      errorOnUnmatchedPattern: false,
      overrideConfigFile: true,
      overrideConfig: config,
    });
    const results = await eslint.lintFiles([target === resolve(cwd) ? "." : target]);
    const normalized = normalizeResults(results);
    process.stdout.write(`${JSON.stringify(normalized)}\n`);
    const fatalParseErrors = normalized.reduce((sum, result) => sum + result.fatalErrorCount, 0);
    if (fatalParseErrors > 0) {
      process.stderr.write(`${WRAPPER_NAME} wrapper: ${fatalParseErrors} file(s) could not be parsed; ESLint coverage is incomplete\n`);
      process.exitCode = 2;
    }
  } catch (error) {
    fail(`ESLint run failed: ${error instanceof Error ? error.message : String(error)}`, 2);
  }
}

const onSignal = (signal) => {
  process.stderr.write(`${WRAPPER_NAME} wrapper: cancelled by ${signal}\n`);
  process.exit(signal === "SIGINT" ? 130 : 143);
};
process.on("SIGINT", () => onSignal("SIGINT"));
process.on("SIGTERM", () => onSignal("SIGTERM"));

main().catch((error) => {
  fail(error instanceof Error ? error.message : String(error), 2);
});
