/* eslint-disable @typescript-eslint/no-explicit-any -- scanner/AI JSON is untrusted and validated at runtime */
// src/lib/security-tools/ai-context.ts
/**
 * Repository context index for hybrid AI analysis.
 *
 * The index is built from the local checkout only. Before any file content can
 * reach a prompt it passes three gates:
 *   1. path exclusion (secrets, keys, env files, build output, VCS metadata);
 *   2. size limit (large or binary files are listed but never sent);
 *   3. secret redaction (`redactSecrets`) applied to every transmitted line.
 *
 * The index also records exactly which files were sent, so a run can report
 * what left the machine.
 */

import { existsSync, lstatSync, readdirSync, readFileSync, statSync } from "node:fs";
import { extname, join, relative, resolve, sep } from "node:path";
import { redactSecrets } from "./normalize.ts";

const MAX_FILE_BYTES = 200_000;
const MAX_FILES = 4_000;

const EXCLUDED_DIRS = new Set([
  ".git", "node_modules", "dist", "build", "out", ".next", "coverage", "vendor",
  ".venv", "venv", "__pycache__", ".gradle", "target", "Pods", ".idea", ".vscode",
  ".codrevia-tools", "artifacts",
]);

const EXCLUDED_FILE = /(?:^|\/)(?:\.env(?:\.[^/]*)?|\.npmrc|\.netrc|id_rsa|id_dsa|id_ecdsa|id_ed25519|.*\.pem|.*\.key|.*\.p12|.*\.pfx|.*\.keystore|.*\.jks|credentials\.json|secrets\.json|.*\.lock)$/i;

const CODE_EXTS = new Set([
  ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".rb", ".go", ".rs", ".java",
  ".kt", ".kts", ".cs", ".php", ".c", ".cc", ".cpp", ".h", ".hpp", ".sql", ".graphql",
  ".yaml", ".yml", ".json", ".toml", ".tf", ".sh", ".vue", ".svelte", ".dart", ".swift",
]);

export interface IndexedFile {
  path: string;
  bytes: number;
  content: string;
  isConfig: boolean;
}

export interface RepositoryContextIndex {
  targetDir: string;
  files: IndexedFile[];
  excluded: Array<{ path: string; reason: "secret-file" | "too-large" | "binary" | "excluded-dir" }>;
  languages: string[];
  frameworks: string[];
  entryPoints: string[];
  configFiles: string[];
  totals: { scanned: number; transmittedBytes: number };
}

function detectLanguages(files: IndexedFile[]): string[] {
  const byExt: Record<string, string> = {
    ".ts": "typescript", ".tsx": "typescript", ".js": "javascript", ".jsx": "javascript",
    ".mjs": "javascript", ".cjs": "javascript", ".py": "python", ".rb": "ruby", ".go": "go",
    ".rs": "rust", ".java": "java", ".kt": "kotlin", ".cs": "csharp", ".php": "php",
    ".c": "c", ".cc": "cpp", ".cpp": "cpp", ".h": "c", ".sql": "sql", ".dart": "dart",
    ".swift": "swift", ".vue": "vue", ".svelte": "svelte",
  };
  const found = new Set<string>();
  for (const file of files) {
    const lang = byExt[extname(file.path).toLowerCase()];
    if (lang) found.add(lang);
  }
  return [...found].sort();
}

function detectFrameworks(files: IndexedFile[]): string[] {
  const found = new Set<string>();
  const manifest = files.find((file) => file.path.endsWith("package.json"));
  if (manifest) {
    try {
      const pkg = JSON.parse(manifest.content);
      const deps = { ...(pkg.dependencies ?? {}), ...(pkg.devDependencies ?? {}) };
      for (const name of Object.keys(deps)) {
        if (["next", "react", "vue", "svelte", "@angular/core", "express", "fastify", "nestjs", "@nestjs/core", "prisma", "@prisma/client", "sequelize", "typeorm", "mongoose", "jsonwebtoken", "passport", "stripe"].includes(name)) {
          found.add(name);
        }
      }
    } catch {
      // a malformed manifest is not a context failure
    }
  }
  if (files.some((file) => /(?:^|\/)requirements\.txt$|(?:^|\/)(?:manage|settings)\.py$/.test(file.path))) found.add("python");
  if (files.some((file) => /(?:^|\/)Gemfile$/.test(file.path))) found.add("rails");
  if (files.some((file) => /(?:^|\/)go\.mod$/.test(file.path))) found.add("go-modules");
  return [...found].sort();
}

function detectEntryPoints(files: IndexedFile[]): string[] {
  const patterns = [
    /(?:^|\/)(?:app|server|index|main|route|routes|router|urls|middleware|handlers)\.(?:[cm]?[jt]sx?|py|rb|go|php)$/i,
    /(?:^|\/)(?:pages|app)\/api\/.*\.(?:[cm]?[jt]sx?)$/i,
    /(?:^|\/)controllers?\/.*\.(?:[cm]?[jt]sx?|py|rb|java|cs|php)$/i,
  ];
  return files.filter((file) => patterns.some((pattern) => pattern.test(file.path))).map((file) => file.path).slice(0, 200);
}

export function buildRepositoryContextIndex(targetDir: string): RepositoryContextIndex {
  const root = resolve(targetDir);
  const files: IndexedFile[] = [];
  const excluded: RepositoryContextIndex["excluded"] = [];
  let scanned = 0;

  const walk = (dir: string) => {
    if (scanned >= MAX_FILES) return;
    let entries: string[];
    try {
      entries = readdirSync(dir);
    } catch {
      return;
    }
    for (const name of entries) {
      if (scanned >= MAX_FILES) return;
      const absolute = join(dir, name);
      const rel = relative(root, absolute).split(sep).join("/");
      let info;
      try {
        info = lstatSync(absolute);
      } catch {
        continue;
      }
      if (info.isSymbolicLink()) continue;
      if (info.isDirectory()) {
        if (EXCLUDED_DIRS.has(name)) {
          excluded.push({ path: rel, reason: "excluded-dir" });
          continue;
        }
        walk(absolute);
        continue;
      }
      scanned += 1;
      if (EXCLUDED_FILE.test(rel)) {
        excluded.push({ path: rel, reason: "secret-file" });
        continue;
      }
      const ext = extname(name).toLowerCase();
      if (!CODE_EXTS.has(ext) && !/^(?:Dockerfile|Makefile|Gemfile)$/.test(name)) continue;
      if (info.size > MAX_FILE_BYTES) {
        excluded.push({ path: rel, reason: "too-large" });
        continue;
      }
      let raw: string;
      try {
        raw = readFileSync(absolute, "utf8");
      } catch {
        continue;
      }
      if (raw.includes("\u0000")) {
        excluded.push({ path: rel, reason: "binary" });
        continue;
      }
      files.push({
        path: rel,
        bytes: Buffer.byteLength(raw),
        content: redactSecrets(raw),
        isConfig: /\.(?:json|ya?ml|toml|ini)$/i.test(name),
      });
    }
  };

  walk(root);

  return {
    targetDir: root,
    files,
    excluded,
    languages: detectLanguages(files),
    frameworks: detectFrameworks(files),
    entryPoints: detectEntryPoints(files),
    configFiles: files.filter((file) => file.isConfig).map((file) => file.path).slice(0, 100),
    totals: { scanned: files.length, transmittedBytes: files.reduce((sum, file) => sum + file.bytes, 0) },
  };
}

export interface ContextBatch {
  id: string;
  files: string[];
  content: string;
  bytes: number;
}

/**
 * Group files into prompt-sized batches, keeping directory neighbours together
 * so cross-file context survives. Config first, then code.
 */
export function planContextBatches(
  index: RepositoryContextIndex,
  options: { maxFilesPerBatch?: number; maxCharsPerBatch?: number; maxBatches?: number } = {},
): ContextBatch[] {
  const maxFiles = options.maxFilesPerBatch ?? 8;
  const maxChars = options.maxCharsPerBatch ?? 60_000;
  const maxBatches = options.maxBatches ?? 12;

  const ordered = [...index.files].sort((a, b) => {
    if (a.isConfig !== b.isConfig) return a.isConfig ? -1 : 1;
    return a.path < b.path ? -1 : a.path > b.path ? 1 : 0;
  });

  const batches: ContextBatch[] = [];
  let current: IndexedFile[] = [];
  let currentChars = 0;

  const flush = () => {
    if (current.length === 0) return;
    batches.push({
      id: `ai-module-${batches.length + 1}`,
      files: current.map((file) => file.path),
      content: current.map((file) => `// file: ${file.path}\n${file.content}`).join("\n\n"),
      bytes: currentChars,
    });
    current = [];
    currentChars = 0;
  };

  for (const file of ordered) {
    const cost = file.content.length + file.path.length + 12;
    if (current.length > 0 && (current.length >= maxFiles || currentChars + cost > maxChars)) flush();
    if (cost > maxChars) continue; // one huge file never becomes its own oversized prompt
    current.push(file);
    currentChars += cost;
    if (batches.length >= maxBatches) break;
  }
  flush();

  return batches.slice(0, maxBatches);
}
