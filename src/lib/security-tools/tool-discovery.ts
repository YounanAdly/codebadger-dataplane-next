// src/lib/security-tools/tool-discovery.ts
/**
 * Locates scanner binaries and reads their versions.
 *
 * Search order:
 *   1. CODREVIA_TOOL_DIR (explicit override)
 *   2. <root>/.codrevia-tools/bin        (project tool cache, not committed)
 *   3. <cwd>/.codrevia-tools/bin
 *   4. every PATH entry
 *
 * Nothing is installed here and no global state is changed.
 */

import { existsSync, readdirSync, statSync } from "node:fs";
import { delimiter, isAbsolute, join, resolve } from "node:path";
import type { ToolAvailability, ToolDescriptor, ToolId } from "./types.ts";
import { runProcess } from "./process-runner.ts";

export const TOOL_CACHE_DIRNAME = ".codrevia-tools";

export interface DiscoveryOptions {
  /** Project root whose `.codrevia-tools/bin` is searched first. */
  rootDir?: string;
  /** Extra directories searched after the cache. */
  extraDirs?: string[];
}

function isExecutableFile(path: string): boolean {
  try {
    const st = statSync(path);
    if (!st.isFile()) return false;
    // Owner/group/other execute bit.
    return (st.mode & 0o111) !== 0;
  } catch {
    return false;
  }
}

export function candidateDirs(options: DiscoveryOptions = {}): string[] {
  const dirs: string[] = [];
  if (process.env.CODREVIA_TOOL_DIR) dirs.push(process.env.CODREVIA_TOOL_DIR);
  const root = options.rootDir ?? process.cwd();
  dirs.push(join(root, TOOL_CACHE_DIRNAME, "bin"));
  dirs.push(join(process.cwd(), TOOL_CACHE_DIRNAME, "bin"));
  for (const dir of options.extraDirs ?? []) dirs.push(dir);
  for (const entry of (process.env.PATH ?? "").split(delimiter)) {
    if (entry) dirs.push(entry);
  }
  return [...new Set(dirs.filter(Boolean))];
}

export function resolveToolBinary(
  id: ToolId,
  options: DiscoveryOptions = {},
): { path: string; source: "cache" | "path" | "env" } | null {
  const cacheDirs = new Set(
    (options.extraDirs ?? []).concat(
      process.env.CODREVIA_TOOL_DIR ? [process.env.CODREVIA_TOOL_DIR] : [],
      [join(options.rootDir ?? process.cwd(), TOOL_CACHE_DIRNAME, "bin"), join(process.cwd(), TOOL_CACHE_DIRNAME, "bin")],
    ),
  );
  const envDir = process.env.CODREVIA_TOOL_DIR ? resolve(process.env.CODREVIA_TOOL_DIR) : null;

  for (const dir of candidateDirs(options)) {
    const candidate = join(dir, id);
    if (!isAbsolute(candidate)) continue;
    if (!isExecutableFile(candidate)) continue;
    if (envDir && dir.startsWith(envDir)) return { path: candidate, source: "env" };
    if (cacheDirs.has(dir)) return { path: candidate, source: "cache" };
    return { path: candidate, source: "path" };
  }
  return null;
}

/** Read `--version` (or the tool-specific probe) and extract the first semver. */
export async function probeVersion(
  binary: string,
  args: string[],
): Promise<string | null> {
  const result = await runProcess({
    command: binary,
    args,
    cwd: process.cwd(),
    timeoutMs: 20_000,
    maxOutputBytes: 256 * 1024,
  });
  const text = `${result.stdout}\n${result.stderr}`;
  const match = text.match(/\b(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.-]+)?)\b/);
  return match ? match[1] : null;
}

export interface DiscoveredTool {
  descriptor: ToolDescriptor;
  path: string | null;
  source: "cache" | "path" | "env" | "none";
  version: string | null;
  versionArgs: string[];
}

export async function discoverTool(
  descriptor: ToolDescriptor,
  versionArgs: string[],
  options: DiscoveryOptions = {},
): Promise<DiscoveredTool> {
  const resolved = resolveToolBinary(descriptor.id, options);
  if (!resolved) return { descriptor, path: null, source: "none", version: null, versionArgs };
  const version = await probeVersion(resolved.path, versionArgs);
  return { descriptor, path: resolved.path, source: resolved.source, version, versionArgs };
}

/** Locate a trivy database shipped in the tool cache (offline runs). */
export function trivyDatabasePresent(rootDir?: string): boolean {
  const candidates = [
    process.env.CODREVIA_TRIVY_CACHE,
    join(rootDir ?? process.cwd(), TOOL_CACHE_DIRNAME, "cache", "trivy"),
    process.env.XDG_CACHE_HOME ? join(process.env.XDG_CACHE_HOME, "trivy") : null,
    process.env.HOME ? join(process.env.HOME, "Library", "Caches", "trivy") : null,
    process.env.HOME ? join(process.env.HOME, ".cache", "trivy") : null,
  ].filter((value): value is string => typeof value === "string" && value.length > 0);
  return candidates.some((dir) => existsSync(join(dir, "db", "trivy.db")) || existsSync(join(dir, "trivy.db")));
}

/** Locate the OSV-Scanner offline database cache used by `--offline-vulnerabilities`. */
export function osvDatabasePresent(): boolean {
  const home = process.env.HOME;
  const roots = [
    process.env.OSV_SCANNER_CACHE_DIR,
    process.env.XDG_CACHE_HOME ? join(process.env.XDG_CACHE_HOME, "osv-scalibr") : null,
    home ? join(home, "Library", "Caches", "osv-scalibr") : null,
    home ? join(home, ".cache", "osv-scalibr") : null,
  ].filter((value): value is string => typeof value === "string" && value.length > 0);
  for (const root of roots) {
    if (!existsSync(root)) continue;
    try {
      for (const ecosystem of readdirSync(root)) {
        if (existsSync(join(root, ecosystem, "all.zip"))) return true;
      }
    } catch {
      // An unreadable cache is treated as missing, never as ready.
    }
  }
  return false;
}

export function toAvailability(
  tool: DiscoveredTool,
  databaseStatus: ToolAvailability["databaseStatus"],
  detail: string | null = null,
): ToolAvailability {
  return {
    descriptor: tool.descriptor,
    path: tool.path,
    source: tool.source,
    version: tool.version,
    available: tool.path !== null,
    databaseStatus,
    detail: tool.path === null ? "binary not found in the Codrevia tool cache or PATH" : detail,
  };
}
