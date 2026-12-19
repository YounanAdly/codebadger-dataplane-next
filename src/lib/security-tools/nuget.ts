/**
 * .NET / NuGet dependency and supply-chain graph.
 *
 * Parses project files, central package management, packages.config and
 * packages.lock.json into one provenance-bearing graph. It never treats a
 * vulnerable package as exploitable without evidence, and it records every
 * unresolved version or parse problem instead of guessing.
 */

import { createHash } from "node:crypto";
import type { NormalizedFinding } from "./types.ts";

export interface DependencyProvenance {
  file: string;
  line: number;
  kind: "PackageReference" | "PackageVersion" | "packages.config" | "packages.lock.json" | "Directory.Build.props" | "CentralPackageTransitivePinning";
  evidence: string;
}

export interface NuGetPackageNode {
  id: string;
  name: string;
  version: string | null;
  versionSource: "explicit" | "central" | "props" | "lockfile" | "packages.config" | "unknown";
  relationship: "direct" | "transitive" | "central-only";
  projects: string[];
  provenance: DependencyProvenance[];
  dependsOn: string[];
  lockResolved: string | null;
  reachability: {
    status: "source-reference-found" | "declared-only" | "unknown";
    evidence: Array<{ file: string; line: number; evidence: string }>;
  };
  unresolvedReason: string | null;
}

export interface NuGetProjectNode {
  path: string;
  name: string;
  targetFrameworks: string[];
  projectReferences: Array<{ include: string; resolvedPath: string | null; line: number }>;
  packageReferences: Array<{ name: string; version: string | null; versionSource: string; line: number }>;
  packagesConfig: Array<{ name: string; version: string; line: number }>;
  lockFile: string | null;
  buildProps: Array<{ key: string; value: string; line: number; path: string }>;
  unresolved: string[];
}

export interface NuGetDependencyGraph {
  schema: "codrevia.nuget-graph.v1";
  fingerprint: string;
  projects: NuGetProjectNode[];
  packages: NuGetPackageNode[];
  centralVersions: Array<{ name: string; version: string; path: string; line: number }>;
  stats: {
    projects: number;
    packageReferences: number;
    distinctPackages: number;
    directPackages: number;
    transitivePackages: number;
    packagesWithSourceReference: number;
    unresolved: number;
    targetFrameworks: string[];
  };
  unresolved: Array<{ file: string; target: string; reason: string; line?: number }>;
  limitations: string[];
}

interface SourceFile {
  path: string;
  content: string;
}

function sha256(text: string): string {
  return createHash("sha256").update(text).digest("hex");
}

function lineOf(content: string, index: number): number {
  return content.slice(0, index).split(/\r?\n/).length;
}

function lineAt(content: string, line: number): string {
  return (content.split(/\r?\n/)[line - 1] ?? "").trim().slice(0, 200);
}

function attr(tag: string, name: string): string | null {
  const match = tag.match(new RegExp(`\\b${name}\\s*=\\s*"([^"]*)"`, "i"));
  return match ? match[1].trim() : null;
}

function dirName(path: string): string {
  const parts = path.split("/");
  parts.pop();
  return parts.join("/");
}

function normalizeJoin(dir: string, rel: string): string {
  const parts = `${dir ? `${dir}/` : ""}${rel.replace(/\\/g, "/")}`.split("/");
  const out: string[] = [];
  for (const part of parts) {
    if (!part || part === ".") continue;
    if (part === "..") out.pop();
    else out.push(part);
  }
  return out.join("/");
}

function projectDirFor(path: string, projects: NuGetProjectNode[]): NuGetProjectNode | null {
  let best: NuGetProjectNode | null = null;
  for (const project of projects) {
    const dir = dirName(project.path);
    if (path === project.path || (dir === "" ? true : path.startsWith(`${dir}/`))) {
      if (!best || dir.length > dirName(best.path).length) best = project;
    }
  }
  return best;
}

function findSourceReference(pkgName: string, files: SourceFile[]): Array<{ file: string; line: number; evidence: string }> {
  const evidence: Array<{ file: string; line: number; evidence: string }> = [];
  // Package ids use dots (Serilog.Sinks.File); namespaces commonly share the root.
  const root = pkgName.split(".")[0];
  const exact = pkgName.replace(/\./g, ".");
  const patterns = [
    new RegExp(`^\\s*using\\s+${exact.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\b`),
    new RegExp(`\\b${exact.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\.`),
  ];
  for (const file of files) {
    if (!/\.cs$/i.test(file.path)) continue;
    if (root.length < 3) continue;
    const lines = file.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      if (patterns.some((pattern) => pattern.test(lines[i]))) {
        evidence.push({ file: file.path, line: i + 1, evidence: lines[i].trim().slice(0, 200) });
        break;
      }
    }
    if (evidence.length >= 5) break;
  }
  return evidence;
}

export function buildNuGetDependencyGraph(files: SourceFile[]): NuGetDependencyGraph {
  const known = new Set(files.map((file) => file.path));
  const centralVersions: NuGetDependencyGraph["centralVersions"] = [];
  const props = new Map<string, { value: string; file: string; line: number }>();
  const buildPropsByDir = new Map<string, Array<{ key: string; value: string; line: number; path: string }>>();

  for (const file of files) {
    if (!/(?:^|\/)(?:Directory\.(?:Packages|Build)\.props|[^/]+\.props)$/i.test(file.path)) continue;
    for (const match of file.content.matchAll(/<([A-Za-z][A-Za-z0-9_.]*)\s*>\s*([^<]+?)\s*<\/\1>/g)) {
      const key = match[1];
      const value = match[2].trim();
      const line = lineOf(file.content, match.index ?? 0);
      const dir = dirName(file.path);
      const list = buildPropsByDir.get(dir) ?? [];
      list.push({ key, value, line, path: file.path });
      buildPropsByDir.set(dir, list);
      if (!props.has(key) || /Version/i.test(key)) props.set(key, { value, file: file.path, line });
    }
    if (/Directory\.Packages\.props$/i.test(file.path)) {
      for (const match of file.content.matchAll(/<PackageVersion\b([^>]*?)(?:\/>|>([\s\S]*?)<\/PackageVersion>)/gi)) {
        const name = attr(match[1], "Include") ?? attr(match[1], "Update");
        const version = attr(match[1], "Version") ?? (match[2] ?? "").trim();
        if (!name || !version) continue;
        centralVersions.push({ name, version, path: file.path, line: lineOf(file.content, match.index ?? 0) });
      }
    }
  }
  const resolveProp = (value: string): string | null => value.match(/^\$\(([^)]+)\)$/)?.[1] ? props.get(value.match(/^\$\(([^)]+)\)$/)![1])?.value ?? null : value;

  const projects: NuGetProjectNode[] = [];
  const unresolved: NuGetDependencyGraph["unresolved"] = [];
  const packageMap = new Map<string, NuGetPackageNode>();

  const addPackage = (input: {
    name: string;
    version: string | null;
    versionSource: NuGetPackageNode["versionSource"];
    relationship: NuGetPackageNode["relationship"];
    project: string | null;
    provenance: DependencyProvenance;
    dependsOn?: string[];
    lockResolved?: string | null;
  }) => {
    const id = `${input.name}@${input.version ?? "unknown"}`;
    let node = packageMap.get(id);
    if (!node) {
      node = {
        id,
        name: input.name,
        version: input.version,
        versionSource: input.versionSource,
        relationship: input.relationship,
        projects: [],
        provenance: [],
        dependsOn: [],
        lockResolved: input.lockResolved ?? null,
        reachability: { status: "unknown", evidence: [] },
        unresolvedReason: input.version ? null : "package version could not be resolved from project, central props or lock file",
      };
      packageMap.set(id, node);
    }
    if (input.project && !node.projects.includes(input.project)) node.projects.push(input.project);
    if (!node.provenance.some((p) => p.file === input.provenance.file && p.line === input.provenance.line && p.kind === input.provenance.kind)) node.provenance.push(input.provenance);
    for (const dep of input.dependsOn ?? []) if (!node.dependsOn.includes(dep)) node.dependsOn.push(dep);
    if (input.relationship === "direct") node.relationship = "direct";
    return node;
  };

  for (const file of files) {
    if (!/\.(?:csproj|fsproj|vbproj)$/i.test(file.path)) continue;
    const tfms: string[] = [];
    for (const match of file.content.matchAll(/<TargetFrameworks?>\s*([^<]+?)\s*<\/TargetFrameworks?>/gi)) {
      for (const raw of match[1].split(";")) {
        const value = resolveProp(raw.trim()) ?? raw.trim();
        if (value && !tfms.includes(value)) tfms.push(value);
      }
    }
    const project: NuGetProjectNode = {
      path: file.path,
      name: (file.path.split("/").pop() ?? file.path).replace(/\.(?:csproj|fsproj|vbproj)$/i, ""),
      targetFrameworks: tfms,
      projectReferences: [],
      packageReferences: [],
      packagesConfig: [],
      lockFile: null,
      buildProps: buildPropsByDir.get(dirName(file.path)) ?? [],
      unresolved: [],
    };
    for (const match of file.content.matchAll(/<ProjectReference\b([^>]*?)\/?>/gi)) {
      const include = attr(match[1], "Include");
      if (!include) continue;
      const joined = normalizeJoin(dirName(file.path), include);
      const target = joined.toLowerCase().endsWith(".csproj") ? joined : `${joined}.csproj`;
      const resolved = known.has(target) ? target : null;
      project.projectReferences.push({ include, resolvedPath: resolved, line: lineOf(file.content, match.index ?? 0) });
      if (!resolved) unresolved.push({ file: file.path, target: include, line: lineOf(file.content, match.index ?? 0), reason: "referenced project file was not found in indexed files" });
    }
    for (const match of file.content.matchAll(/<PackageReference\b([^>]*?)(?:\/>|>([\s\S]*?)<\/PackageReference>)/gi)) {
      const name = attr(match[1], "Include") ?? attr(match[1], "Update");
      if (!name) continue;
      const line = lineOf(file.content, match.index ?? 0);
      const rawVersion = attr(match[1], "Version") ?? attr(match[1], "VersionOverride") ?? (match[2] ?? "").match(/<Version>\s*([^<]+?)\s*<\/Version>/i)?.[1]?.trim() ?? null;
      const override = attr(match[1], "VersionOverride");
      let version: string | null = rawVersion ? resolveProp(rawVersion) ?? rawVersion : null;
      let versionSource: NuGetPackageNode["versionSource"] = version ? "explicit" : "unknown";
      if (override) { version = resolveProp(override) ?? override; versionSource = "explicit"; }
      if (!version) {
        const central = centralVersions.filter((item) => item.name === name).pop();
        if (central) { version = central.version; versionSource = "central"; }
      }
      if (!version) {
        const key = `${name.replace(/[.-]/g, "_")}_Version`;
        const prop = props.get(key) ?? props.get(`${name}Version`);
        if (prop) { version = prop.value; versionSource = "props"; }
      }
      project.packageReferences.push({ name, version, versionSource, line });
      const prov: DependencyProvenance = { file: file.path, line, kind: "PackageReference", evidence: lineAt(file.content, line) };
      if (!version) {
        project.unresolved.push(`PackageReference ${name} has no version and no central/props setting`);
        unresolved.push({ file: file.path, target: name, line, reason: "package version missing" });
      }
      addPackage({ name, version, versionSource, relationship: "direct", project: file.path, provenance: prov });
      if (versionSource === "central") {
        const central = centralVersions.filter((item) => item.name === name).pop()!;
        addPackage({ name, version, versionSource, relationship: "central-only", project: null, provenance: { file: central.path, line: central.line, kind: "PackageVersion", evidence: lineAt(files.find((f) => f.path === central.path)?.content ?? "", central.line) } });
      }
    }
    const cfgPath = normalizeJoin(dirName(file.path), "packages.config");
    const cfg = files.find((entry) => entry.path === cfgPath);
    if (cfg) {
      for (const match of cfg.content.matchAll(/<package\b([^>]*)\/?>/gi)) {
        const name = attr(match[1], "id");
        const version = attr(match[1], "version");
        if (!name || !version) continue;
        const line = lineOf(cfg.content, match.index ?? 0);
        project.packagesConfig.push({ name, version, line });
        addPackage({
          name, version, versionSource: "packages.config", relationship: "direct", project: file.path,
          provenance: { file: cfg.path, line, kind: "packages.config", evidence: lineAt(cfg.content, line) },
        });
      }
    }
    const lockPath = normalizeJoin(dirName(file.path), "packages.lock.json");
    const lock = files.find((entry) => entry.path === lockPath);
    if (lock) {
      project.lockFile = lock.path;
      try {
        const parsed = JSON.parse(lock.content) as { dependencies?: Record<string, Record<string, { type?: string; requested?: string; resolved?: string; dependencies?: Record<string, string> }>> };
        for (const [framework, entries] of Object.entries(parsed.dependencies ?? {})) {
          for (const [name, info] of Object.entries(entries ?? {})) {
            const version = info?.resolved ?? null;
            const line = lineOf(lock.content, lock.content.indexOf(`"${name}"`));
            const direct = String(info?.type ?? "").toLowerCase() === "direct";
            const node = addPackage({
              name, version, versionSource: "lockfile", relationship: direct ? "direct" : "transitive", project: file.path,
              provenance: { file: lock.path, line: Math.max(1, line), kind: "packages.lock.json", evidence: `${framework}: ${name}@${version ?? "unknown"} (${info?.type ?? "unknown"})` },
              dependsOn: Object.keys(info?.dependencies ?? {}),
              lockResolved: info?.resolved ?? null,
            });
            if (!projects.some((existing) => existing.path === file.path)) {
              // lock-only dependency still tracked through package node
            }
            void node;
          }
        }
      } catch {
        project.unresolved.push(`lock file ${lock.path} is not valid JSON`);
        unresolved.push({ file: lock.path, target: "packages.lock.json", reason: "lock file is not valid JSON" });
      }
    }
    projects.push(project);
  }

  // Central versions that no project references are kept visible.
  for (const central of centralVersions) {
    const exists = [...packageMap.values()].some((pkg) => pkg.name === central.name);
    if (!exists) {
      addPackage({
        name: central.name, version: central.version, versionSource: "central", relationship: "central-only", project: null,
        provenance: { file: central.path, line: central.line, kind: "PackageVersion", evidence: lineAt(files.find((f) => f.path === central.path)?.content ?? "", central.line) },
      });
    }
  }

  // Mark transitive packages if lockfile dependency graph links to them.
  const names = new Set([...packageMap.values()].map((pkg) => pkg.name));
  for (const pkg of packageMap.values()) {
    const referencedAsDependency = [...packageMap.values()].some((other) => other.dependsOn.includes(pkg.name) && other.id !== pkg.id);
    if (referencedAsDependency && pkg.relationship !== "direct") pkg.relationship = "transitive";
    // Reachability is inferred only from concrete source references.
    const refs = findSourceReference(pkg.name, files);
    if (refs.length > 0) {
      pkg.reachability = { status: "source-reference-found", evidence: refs };
    } else if (names.has(pkg.name)) {
      pkg.reachability = { status: "declared-only", evidence: [] };
    }
  }

  const packages = [...packageMap.values()].sort((a, b) => a.name.localeCompare(b.name) || String(a.version).localeCompare(String(b.version)));
  const stats = {
    projects: projects.length,
    packageReferences: projects.reduce((sum, p) => sum + p.packageReferences.length + p.packagesConfig.length, 0),
    distinctPackages: packages.length,
    directPackages: packages.filter((p) => p.relationship === "direct").length,
    transitivePackages: packages.filter((p) => p.relationship === "transitive").length,
    packagesWithSourceReference: packages.filter((p) => p.reachability.status === "source-reference-found").length,
    unresolved: unresolved.length,
    targetFrameworks: [...new Set(projects.flatMap((p) => p.targetFrameworks))].sort(),
  };
  const fingerprint = sha256(JSON.stringify({
    projects: projects.map((p) => ({ path: p.path, tfm: p.targetFrameworks, refs: p.projectReferences.map((r) => r.include), packages: p.packageReferences, config: p.packagesConfig, lock: p.lockFile })),
    central: centralVersions,
    packages: packages.map((p) => `${p.id}:${p.relationship}:${p.dependsOn.join(",")}:${p.reachability.status}`),
    unresolved,
  }));
  return {
    schema: "codrevia.nuget-graph.v1",
    fingerprint,
    projects,
    packages,
    centralVersions,
    stats,
    unresolved,
    limitations: [
      "Dependency graph is parsed from project XML, central props, packages.config and lock files; no NuGet restore or MSBuild evaluation is executed.",
      "Transitive dependencies are complete only when a packages.lock.json or packages.config records them; implicit framework and SDK packages are not listed.",
      "Source-reference reachability is a lexical namespace/type match, not call-graph reachability. It never proves a vulnerable code path is used.",
      "A vulnerable package declaration does not prove exploitability; combine with source reachability and runtime configuration.",
    ],
  };
}

/** Annotate dependency findings with reachability facts; never upgrades presence to exploitability. */
export function applyNuGetReachability(findings: NormalizedFinding[], graph: NuGetDependencyGraph): NormalizedFinding[] {
  return findings.map((finding) => {
    if (!finding.package && !finding.packageIdentity) return finding;
    const name = finding.package?.name ?? finding.packageIdentity?.name;
    const version = finding.package?.version ?? finding.packageIdentity?.version ?? null;
    if (!name) return finding;
    const candidates = graph.packages.filter((pkg) => pkg.name === name && (!version || pkg.version === version));
    const node = candidates[0];
    return {
      ...finding,
      dependencyContext: {
        declared: Boolean(node),
        packageName: name,
        installedVersion: version,
        relationship: node?.relationship ?? "unknown",
        sourceReferenceFound: node?.reachability.status === "source-reference-found",
        reachability: node?.reachability.status ?? "unknown",
        exploitability: "not-demonstrated",
        evidence: node?.reachability.evidence ?? [],
        unresolvedReason: node?.unresolvedReason ?? (node ? null : "package not found in parsed project/lock dependency graph"),
      },
    };
  });
}
