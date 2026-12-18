// src/lib/security-tools/tool-installer.ts
/**
 * Explicit, pinned, verified tool installation policy.
 *
 * Guarantees:
 * - nothing is ever installed implicitly by a scan or planner;
 * - every engine is pinned by the registry (`pinnedVersion`) and resolved to an
 *   official release URL on an allowlisted host;
 * - downloaded artifacts are checked against the official SHA-256 checksum
 *   before anything is extracted or made executable;
 * - installs live only inside the isolated tool directory (`<toolRoot>/bin`
 *   and `<toolRoot>/venvs`), never in a repository;
 * - no paid/unknown licence content is eligible, and confirmation is required;
 * - package-manager engines (Python/Node) return pinned isolated commands for
 *   the operator instead of silently executing dependency installs.
 */

import { createHash } from "node:crypto";
import { chmodSync, copyFileSync, existsSync, mkdirSync, mkdtempSync, readdirSync, renameSync, rmSync, statSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { basename, join, resolve } from "node:path";
import { runProcess } from "./process-runner.ts";
import { descriptorFor } from "./registry.ts";
import type { ToolId, ToolDescriptor } from "./types.ts";

export type InstallKind = "github-archive" | "github-binary" | "pypi" | "npm";

export interface InstallSpec {
  kind: InstallKind;
  /** Allowlisted official hosts for this engine (initial + redirects). */
  allowedHosts: string[];
  /** Official immutable artifact URL for the current platform/arch. */
  assetUrl?: string;
  /** Official checksum file URL (required for github artifacts). */
  checksumUrl?: string;
  /** Expected checksum for raw binary URLs when no checksum file is published. */
  expectedSha256?: string;
  /** Package manager specs for operator-run installs. */
  packageSpec?: {
    manager: "pip" | "npm";
    name: string;
    version: string;
    installDir?: string;
    additionalPackages?: Array<{ name: string; version: string }>;
  };
  /** Executable name expected inside the archive. */
  archiveBinary?: string;
  requiresExplicitOperatorCommand?: boolean;
}

function osArch(platform: string, arch: string): { os: string; arch: string } {
  const os = platform === "darwin" ? "darwin" : platform === "win32" ? "windows" : "linux";
  const architecture = arch === "arm64" ? "arm64" : "amd64";
  return { os, arch: architecture };
}

/** Pinned official release coordinates per engine. Never bundles binaries. */
export function installSpecFor(id: ToolId, platform: NodeJS.Platform = process.platform, arch: string = process.arch): InstallSpec {
  const descriptor = descriptorFor(id);
  const version = descriptor.pinnedVersion;
  if (!version) throw new Error(`no pinned version for ${id}`);
  const { os, arch: a } = osArch(platform, arch);
  const githubHosts = ["github.com", "objects.githubusercontent.com", "release-assets.githubusercontent.com", "github-releases.githubusercontent.com"];
  switch (id) {
    case "trivy": {
      const osName = os === "darwin" ? "macOS" : os === "windows" ? "Windows" : "Linux";
      const archName = a === "arm64" ? "ARM64" : "64bit";
      const extension = os === "windows" ? "zip" : "tar.gz";
      const asset = `trivy_${version}_${osName}-${archName}.${extension}`;
      return {
        kind: "github-archive",
        allowedHosts: githubHosts,
        assetUrl: `https://github.com/aquasecurity/trivy/releases/download/v${version}/${asset}`,
        checksumUrl: `https://github.com/aquasecurity/trivy/releases/download/v${version}/trivy_${version}_checksums.txt`,
        archiveBinary: "trivy",
      };
    }
    case "gitleaks": {
      const suffix = os === "darwin" ? "darwin" : os === "windows" ? "windows" : "linux";
      const extension = os === "windows" ? "zip" : "tar.gz";
      const asset = `gitleaks_${version}_${suffix}_${a === "arm64" ? "arm64" : "x64"}.${extension}`;
      return {
        kind: "github-archive",
        allowedHosts: githubHosts,
        assetUrl: `https://github.com/gitleaks/gitleaks/releases/download/v${version}/${asset}`,
        checksumUrl: `https://github.com/gitleaks/gitleaks/releases/download/v${version}/gitleaks_${version}_checksums.txt`,
        archiveBinary: "gitleaks",
      };
    }
    case "gosec": {
      const asset = `gosec_${version}_${os}_${a}.tar.gz`;
      return {
        kind: "github-archive",
        allowedHosts: githubHosts,
        assetUrl: `https://github.com/securego/gosec/releases/download/v${version}/${asset}`,
        checksumUrl: `https://github.com/securego/gosec/releases/download/v${version}/gosec_${version}_checksums.txt`,
        archiveBinary: "gosec",
      };
    }
    case "osv-scanner": {
      const platformName = os === "windows" ? "windows" : os;
      const asset = `osv-scanner_${platformName}_${a}${os === "windows" ? ".exe" : ""}`;
      return {
        kind: "github-binary",
        allowedHosts: githubHosts,
        assetUrl: `https://github.com/google/osv-scanner/releases/download/v${version}/${asset}`,
        checksumUrl: `https://github.com/google/osv-scanner/releases/download/v${version}/osv-scanner_SHA256SUMS`,
        archiveBinary: "osv-scanner",
      };
    }
    case "semgrep":
      return {
        kind: "pypi",
        allowedHosts: ["pypi.org", "files.pythonhosted.org"],
        packageSpec: { manager: "pip", name: "semgrep", version, installDir: `venvs/semgrep` },
        requiresExplicitOperatorCommand: true,
      };
    case "bandit":
      return {
        kind: "pypi",
        allowedHosts: ["pypi.org", "files.pythonhosted.org"],
        packageSpec: { manager: "pip", name: "bandit", version, installDir: "venvs/bandit" },
        requiresExplicitOperatorCommand: true,
      };
    case "checkov":
      return {
        kind: "pypi",
        allowedHosts: ["pypi.org", "files.pythonhosted.org"],
        packageSpec: { manager: "pip", name: "checkov", version, installDir: "venvs/checkov" },
        requiresExplicitOperatorCommand: true,
      };
    case "eslint-plugin-security":
      return {
        kind: "npm",
        allowedHosts: ["registry.npmjs.org"],
        packageSpec: {
          manager: "npm",
          name: "eslint-plugin-security",
          version,
          installDir: "npm/eslint-plugin-security",
          additionalPackages: [
            { name: "eslint", version: "9.39.5" },
            { name: "@typescript-eslint/parser", version: "8.76.0" },
            { name: "typescript", version: "5.9.3" },
          ],
        },
        requiresExplicitOperatorCommand: true,
      };
  }
}

export interface ToolInstallPlan {
  id: ToolId;
  displayName: string;
  pinnedVersion: string;
  license: string;
  licenseClassification: string;
  commercialEligibility: ToolDescriptor["commercialEligibility"];
  noCost: boolean;
  kind: InstallKind;
  assetUrl: string | null;
  checksumUrl: string | null;
  allowedHosts: string[];
  destinationBin: string;
  requiresExplicitConfirmation: true;
  autoInstall: false;
  operatorCommand: string | null;
  notes: string[];
}

export function buildInstallPlan(
  id: ToolId,
  options: { toolRoot: string; platform?: NodeJS.Platform; arch?: string },
): ToolInstallPlan {
  const descriptor = descriptorFor(id);
  if (descriptor.commercialEligibility !== "eligible") {
    throw new Error(`${id} is not eligible for installation (${descriptor.commercialEligibility})`);
  }
  const spec = installSpecFor(id, options.platform ?? process.platform, options.arch ?? process.arch);
  const toolRoot = resolve(options.toolRoot);
  const destinationBin = join(toolRoot, "bin", descriptor.requiredExecutable);
  const pkg = spec.packageSpec;
  let operatorCommand: string | null = null;
  if (pkg?.manager === "pip") {
    const venv = join(toolRoot, pkg.installDir ?? `venvs/${id}`);
    operatorCommand = `python3 -m venv "${venv}" && "${venv}/bin/python" -m pip install --no-cache-dir "${pkg.name}==${pkg.version}" && ln -sf "${venv}/bin/${id}" "${destinationBin}"`;
  } else if (pkg?.manager === "npm") {
    const dir = join(toolRoot, pkg.installDir ?? `npm/${id}`);
    const packages = [{ name: pkg.name, version: pkg.version }, ...(pkg.additionalPackages ?? [])]
      .map((entry) => `"${entry.name}@${entry.version}"`)
      .join(" ");
    operatorCommand = `npm install --prefix "${dir}" --ignore-scripts --no-audit --no-fund ${packages}`;
  }
  return {
    id,
    displayName: descriptor.displayName,
    pinnedVersion: descriptor.pinnedVersion ?? "",
    license: descriptor.license,
    licenseClassification: descriptor.licenseClassification,
    commercialEligibility: descriptor.commercialEligibility,
    noCost: true,
    kind: spec.kind,
    assetUrl: spec.assetUrl ?? null,
    checksumUrl: spec.checksumUrl ?? null,
    allowedHosts: spec.allowedHosts,
    destinationBin,
    requiresExplicitConfirmation: true,
    autoInstall: false,
    operatorCommand,
    notes: [
      "Download and installation happen only when you explicitly confirm.",
      "Artifacts are verified against the official SHA-256 checksum before use.",
      "Nothing is installed into the repository or bundled with the CLI.",
      ...(spec.requiresExplicitOperatorCommand
        ? ["This engine is distributed through a package manager; Codrevia prints a pinned isolated command instead of running dependency installs."]
        : []),
      ...(id === "eslint-plugin-security"
        ? [
            "Pinned isolated npm dependencies: eslint@9.39.5 (MIT), @typescript-eslint/parser@8.76.0 (MIT), typescript@5.9.3 (Apache-2.0); transitive safe-regex@2.1.1 is MIT. The managed runner wrapper (Codrevia-owned) must be installed at the destination bin path.",
            "The wrapper validates exact versions, uses its own explicit flat config, supports JS/TS, and never modifies the scanned project.",
          ]
        : []),
    ],
  };
}

export function sha256Hex(data: Uint8Array | string): string {
  return createHash("sha256").update(data).digest("hex");
}

/**
 * Parse official checksum file formats:
 *   <sha256>  <asset>
 *   SHA256 (<asset>) = <sha256>
 *   <asset>: <sha256>
 */
export function findExpectedChecksum(checksumText: string, assetName: string): string | null {
  const target = basename(assetName);
  const lines = checksumText.split(/\r?\n/);
  for (const line of lines) {
    const trimmed = line.trim();
    if (!trimmed) continue;
    const bsd = trimmed.match(/^SHA256\s*\((.+)\)\s*=\s*([0-9a-fA-F]{64})$/);
    if (bsd && basename(bsd[1].trim()) === target) return bsd[2].toLowerCase();
    const colon = trimmed.match(/^([0-9a-fA-F]{64})\s+\*?(.+)$/);
    if (colon && basename(colon[2].trim().replace(/^\.\//, "")) === target) return colon[1].toLowerCase();
    const named = trimmed.match(/^(.+?):\s*([0-9a-fA-F]{64})$/);
    if (named && basename(named[1].trim().replace(/^\.\//, "")) === target) return named[2].toLowerCase();
  }
  return null;
}

export function verifySha256(data: Uint8Array, expectedHex: string): void {
  const expected = expectedHex.trim().toLowerCase();
  if (!/^[0-9a-f]{64}$/.test(expected)) throw new Error("expected SHA-256 is malformed");
  const actual = sha256Hex(data);
  if (actual !== expected) {
    throw new Error(`checksum mismatch: expected ${expected}, got ${actual}`);
  }
}

const MAX_DOWNLOAD_BYTES = 250 * 1024 * 1024;

async function fetchWithAllowlist(
  url: string,
  allowedHosts: string[],
  fetchImpl: typeof fetch,
  maxRedirects = 4,
): Promise<Uint8Array> {
  let current = url;
  for (let hop = 0; hop <= maxRedirects; hop++) {
    let parsed: URL;
    try {
      parsed = new URL(current);
    } catch {
      throw new Error("invalid download URL");
    }
    if (parsed.protocol !== "https:" || !allowedHosts.includes(parsed.hostname)) {
      throw new Error(`download host not allowlisted: ${parsed.hostname}`);
    }
    const response = await fetchImpl(current, { redirect: "manual", headers: { accept: "application/octet-stream" } });
    if (response.status >= 300 && response.status < 400) {
      const location = response.headers.get("location");
      if (!location) throw new Error("redirect without location");
      current = new URL(location, current).href;
      continue;
    }
    if (!response.ok) throw new Error(`download failed: HTTP ${response.status}`);
    const buffer = new Uint8Array(await response.arrayBuffer());
    if (buffer.byteLength > MAX_DOWNLOAD_BYTES) throw new Error("download exceeds the safe size limit");
    return buffer;
  }
  throw new Error("too many redirects while downloading");
}

function assertSafeArchiveEntries(listing: string): void {
  for (const line of listing.split(/\r?\n/)) {
    const entry = line.trim();
    if (!entry) continue;
    if (entry.startsWith("/") || entry.startsWith("\\") || entry.split(/[\\/]/).includes("..")) {
      throw new Error(`unsafe archive entry rejected: ${entry.slice(0, 120)}`);
    }
  }
}

function findFileRecursive(dir: string, name: string, depth = 0): string | null {
  if (depth > 6) return null;
  let entries;
  try {
    entries = readdirSync(dir, { withFileTypes: true });
  } catch {
    return null;
  }
  for (const entry of entries) {
    const absolute = join(dir, entry.name);
    if (entry.isFile() && entry.name === name) return absolute;
    if (entry.isDirectory()) {
      const nested = findFileRecursive(absolute, name, depth + 1);
      if (nested) return nested;
    }
  }
  return null;
}

export interface ToolInstallOptions {
  id: ToolId;
  toolRoot: string;
  dryRun?: boolean;
  confirm?: boolean;
  platform?: NodeJS.Platform;
  arch?: string;
  fetchImpl?: typeof fetch;
  timeoutMs?: number;
}

export interface ToolInstallResult {
  ok: boolean;
  dryRun: boolean;
  id: ToolId;
  installedPath: string | null;
  downloaded: boolean;
  plan: ToolInstallPlan;
  error: string | null;
}

export async function installTool(options: ToolInstallOptions): Promise<ToolInstallResult> {
  const plan = buildInstallPlan(options.id, { toolRoot: options.toolRoot, platform: options.platform, arch: options.arch });
  if (options.dryRun) {
    return { ok: true, dryRun: true, id: options.id, installedPath: null, downloaded: false, plan, error: null };
  }
  if (!options.confirm) {
    return {
      ok: false,
      dryRun: false,
      id: options.id,
      installedPath: null,
      downloaded: false,
      plan,
      error: "explicit confirmation required (--yes); nothing was downloaded or installed",
    };
  }
  if (plan.operatorCommand) {
    return {
      ok: false,
      dryRun: false,
      id: options.id,
      installedPath: null,
      downloaded: false,
      plan,
      error: `automatic package-manager installation is intentionally not run; use the printed pinned command in the isolated tool directory: ${plan.operatorCommand}`,
    };
  }
  if (!plan.assetUrl || !plan.checksumUrl) {
    return { ok: false, dryRun: false, id: options.id, installedPath: null, downloaded: false, plan, error: "no official artifact URL is pinned for this platform" };
  }
  if (plan.assetUrl.endsWith(".zip")) {
    return { ok: false, dryRun: false, id: options.id, installedPath: null, downloaded: false, plan, error: "zip release archives are not auto-extracted; use the printed official URL and pinned checksum manually" };
  }
  const fetchImpl = options.fetchImpl ?? fetch;
  const temp = mkdtempSync(join(tmpdir(), "codrevia-install-"));
  try {
    const checksumBytes = await fetchWithAllowlist(plan.checksumUrl, plan.allowedHosts, fetchImpl);
    const checksumText = new TextDecoder().decode(checksumBytes);
    const assetName = basename(new URL(plan.assetUrl).pathname);
    const expected = findExpectedChecksum(checksumText, assetName);
    if (!expected) throw new Error(`official checksum file has no entry for ${assetName}`);
    const artifact = await fetchWithAllowlist(plan.assetUrl, plan.allowedHosts, fetchImpl);
    verifySha256(artifact, expected);

    const binDir = join(resolve(options.toolRoot), "bin");
    mkdirSync(binDir, { recursive: true });
    const destination = plan.destinationBin;
    const staged = join(temp, assetName);
    writeFileSync(staged, artifact);
    let binarySource = staged;
    if (assetName.endsWith(".tar.gz") || assetName.endsWith(".tgz")) {
      const listing = await runProcess({ command: "/usr/bin/tar", args: ["-tzf", staged], cwd: temp, timeoutMs: 60_000 });
      if (listing.status !== "ok") throw new Error("downloaded archive could not be listed");
      assertSafeArchiveEntries(listing.stdout);
      const extractDir = join(temp, "extract");
      mkdirSync(extractDir, { recursive: true });
      const extracted = await runProcess({ command: "/usr/bin/tar", args: ["-xzf", staged, "-C", extractDir], cwd: temp, timeoutMs: 120_000 });
      if (extracted.status !== "ok") throw new Error("downloaded archive could not be extracted");
      const expectedName = plan.id === "osv-scanner" ? "osv-scanner" : plan.id;
      const found = findFileRecursive(extractDir, expectedName);
      if (!found) throw new Error(`archive did not contain ${expectedName}`);
      binarySource = found;
    }
    const tempDest = `${destination}.${process.pid}.tmp`;
    copyFileSync(binarySource, tempDest);
    chmodSync(tempDest, 0o755);
    renameSync(tempDest, destination);
    return { ok: true, dryRun: false, id: options.id, installedPath: destination, downloaded: true, plan, error: null };
  } catch (error) {
    return {
      ok: false,
      dryRun: false,
      id: options.id,
      installedPath: null,
      downloaded: false,
      plan,
      error: error instanceof Error ? error.message : String(error),
    };
  } finally {
    try {
      rmSync(temp, { recursive: true, force: true });
    } catch {
      // best-effort cleanup
    }
  }
}

export function removeTool(id: ToolId, options: { toolRoot: string; confirm?: boolean }): { removed: boolean; paths: string[]; error: string | null } {
  const descriptor = descriptorFor(id);
  if (!options.confirm) {
    return { removed: false, paths: [], error: "explicit confirmation required (--yes); nothing was removed" };
  }
  const root = resolve(options.toolRoot);
  const paths = [join(root, "bin", descriptor.requiredExecutable), join(root, "venvs", id), join(root, "npm", id)];
  let removed = false;
  for (const path of paths) {
    if (!existsSync(path)) continue;
    try {
      rmSync(path, { recursive: true, force: true });
      removed = true;
    } catch {
      // report below via residual existence
    }
  }
  return { removed, paths: paths.filter((path) => existsSync(path)), error: null };
}

export function verifyInstalledTool(id: ToolId, options: { toolRoot: string }): { present: boolean; path: string | null; source: "cache" | "path" | "env" | "none" } {
  const descriptor = descriptorFor(id);
  const direct = join(resolve(options.toolRoot), "bin", descriptor.requiredExecutable);
  try {
    if (existsSync(direct) && (statSync(direct).mode & 0o111) !== 0) {
      return { present: true, path: direct, source: "cache" };
    }
  } catch {
    // An unreadable install is reported as absent, never assumed present.
  }
  return { present: false, path: null, source: "none" };
}
