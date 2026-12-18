// src/lib/security-tools/project-intelligence.ts
/**
 * Explicit-evidence project intelligence.
 *
 * The planner uses this module to decide which optional engines are relevant
 * without guessing from a repository name or executing project code. Every
 * detected language/platform/framework carries at least one concrete evidence
 * entry (a source extension or manifest marker). Build output, vendored trees
 * and generated files are excluded unless there is no way to classify the
 * project otherwise; exclusions are reported, not silently dropped.
 *
 * Only paths and synthetic categories are returned — source text is never
 * copied into the result.
 */

import { existsSync, lstatSync, readdirSync, readFileSync } from "node:fs";
import { basename, extname, join, relative, resolve, sep } from "node:path";
import type { EngineId } from "./types.ts";

export interface ProjectEvidence {
  path: string;
  kind: "source-extension" | "manifest" | "lockfile" | "content-marker" | "directory-layout";
  detail: string;
}

export interface DetectedItem {
  id: string;
  confidence: "high" | "medium";
  evidence: ProjectEvidence[];
}

export interface ExcludedProjectFile {
  path: string;
  reason: "generated" | "build-output" | "vendor" | "dependency-cache" | "symlink" | "oversized" | "unreadable";
}

export interface ProjectIntelligence {
  schema: "codrevia.project-intelligence.v1";
  root: string;
  scannedFiles: number;
  languages: DetectedItem[];
  platforms: DetectedItem[];
  frameworks: DetectedItem[];
  projectTypes: DetectedItem[];
  packageManagers: string[];
  lockfiles: string[];
  iac: {
    terraform: ProjectEvidence[];
    kubernetes: ProjectEvidence[];
    docker: ProjectEvidence[];
    ansible: ProjectEvidence[];
    cloudformation: ProjectEvidence[];
  };
  /** New Phase 3 engines that have explicit evidence in this project. */
  recommendedEngines: EngineId[];
  engineReasons: Partial<Record<EngineId, string[]>>;
  excluded: ExcludedProjectFile[];
  excludedCounts: Record<string, number>;
  truncated: boolean;
}

const EXCLUDED_DIRS: Record<string, ExcludedProjectFile["reason"]> = {
  ".git": "generated",
  node_modules: "dependency-cache",
  ".venv": "dependency-cache",
  venv: "dependency-cache",
  env: "dependency-cache",
  __pycache__: "dependency-cache",
  vendor: "vendor",
  third_party: "vendor",
  Pods: "vendor",
  dist: "build-output",
  build: "build-output",
  out: "build-output",
  target: "build-output",
  bin: "build-output",
  obj: "build-output",
  coverage: "build-output",
  ".next": "build-output",
  ".nuxt": "build-output",
  ".angular": "build-output",
  ".dart_tool": "build-output",
  ".gradle": "build-output",
  ".turbo": "build-output",
  ".cache": "dependency-cache",
  ".parcel-cache": "dependency-cache",
  ".terraform": "dependency-cache",
  generated: "generated",
  gen: "generated",
};

const GENERATED_FILE_PATTERNS: RegExp[] = [
  /\.min\.(?:js|css)$/i,
  /\.bundle\.js$/i,
  /\.g\.dart$/i,
  /\.freezed\.dart$/i,
  /\.designer\.cs$/i,
  /\.generated\.[a-z0-9]+$/i,
  /\.gen\.[a-z0-9]+$/i,
  /\.pb\.go$/i,
  /_pb2\.py$/i,
  /\.d\.ts$/i,
];

const MANIFEST_NAMES = new Set([
  "package.json",
  "pyproject.toml",
  "requirements.txt",
  "requirements-dev.txt",
  "Pipfile",
  "poetry.lock",
  "go.mod",
  "go.sum",
  "pom.xml",
  "build.gradle",
  "build.gradle.kts",
  "settings.gradle",
  "settings.gradle.kts",
  "AndroidManifest.xml",
  "Package.swift",
  "pubspec.yaml",
  "pubspec.lock",
  "Cargo.toml",
  "Cargo.lock",
  "Gemfile",
  "Gemfile.lock",
  "composer.json",
  "composer.lock",
  "packages.config",
  "Directory.Packages.props",
  "Directory.Build.props",
  "Web.config",
]);

const LOCKFILE_NAMES = new Set([
  "package-lock.json",
  "yarn.lock",
  "pnpm-lock.yaml",
  "bun.lockb",
  "poetry.lock",
  "Pipfile.lock",
  "go.sum",
  "Cargo.lock",
  "Gemfile.lock",
  "composer.lock",
  "pubspec.lock",
  "packages.lock.json",
  ".terraform.lock.hcl",
]);

const MAX_FILES = 20_000;
const MAX_DEPTH = 20;
const MAX_READ_BYTES = 64 * 1024;
const MAX_EXCLUDED_RECORDS = 200;

function addEvidence(map: Map<string, DetectedItem>, id: string, evidence: ProjectEvidence, confidence: "high" | "medium" = "high"): void {
  const existing = map.get(id) ?? { id, confidence, evidence: [] };
  if (existing.evidence.length < 20 && !existing.evidence.some((item) => item.path === evidence.path && item.kind === evidence.kind)) {
    existing.evidence.push(evidence);
  }
  if (confidence === "high") existing.confidence = "high";
  map.set(id, existing);
}

function addPlatform(platforms: Map<string, DetectedItem>, platform: string, evidence: ProjectEvidence): void {
  addEvidence(platforms, platform, evidence, "high");
}

function readHead(path: string): string | null {
  try {
    const stat = lstatSync(path);
    if (!stat.isFile() || stat.size > MAX_READ_BYTES * 8) return null;
    const buffer = readFileSync(path);
    return buffer.subarray(0, MAX_READ_BYTES).toString("utf8");
  } catch {
    return null;
  }
}

function looksLikeKubernetes(content: string): boolean {
  return /^\s*apiVersion\s*:\s*[^\s#]+/m.test(content) && /^\s*kind\s*:\s*(?:Deployment|StatefulSet|DaemonSet|Pod|Service|Ingress|ConfigMap|Secret|Job|CronJob|Namespace|ServiceAccount|Role|ClusterRole|RoleBinding|ClusterRoleBinding|NetworkPolicy|HorizontalPodAutoscaler|PersistentVolumeClaim)\b/m.test(content);
}

function looksLikeCloudFormation(content: string): boolean {
  return /^\s*AWSTemplateFormatVersion\s*:/m.test(content) || (/^\s*Resources\s*:/m.test(content) && /AWS::[A-Za-z0-9]+::[A-Za-z0-9]+/.test(content));
}

function manifestDependencies(content: string, patterns: Array<[string, RegExp]>): string[] {
  const found: string[] = [];
  for (const [name, pattern] of patterns) if (pattern.test(content)) found.push(name);
  return found;
}

function extLabel(ext: string): string {
  return ext.startsWith(".") ? ext : `.${ext}`;
}

function safePath(root: string, absolute: string): string {
  const rel = relative(root, absolute);
  return rel.split(sep).join("/");
}

interface WalkFile {
  absolute: string;
  rel: string;
  name: string;
  ext: string;
}

function walkRepository(root: string): {
  files: WalkFile[];
  excluded: ExcludedProjectFile[];
  excludedCounts: Record<string, number>;
  truncated: boolean;
} {
  const files: WalkFile[] = [];
  const excluded: ExcludedProjectFile[] = [];
  const excludedCounts: Record<string, number> = {};
  let truncated = false;

  const exclude = (absolute: string, reason: ExcludedProjectFile["reason"]) => {
    excludedCounts[reason] = (excludedCounts[reason] ?? 0) + 1;
    if (excluded.length < MAX_EXCLUDED_RECORDS) excluded.push({ path: safePath(root, absolute), reason });
  };

  const visit = (dir: string, depth: number): void => {
    if (depth > MAX_DEPTH) {
      truncated = true;
      return;
    }
    let entries;
    try {
      entries = readdirSync(dir, { withFileTypes: true }).sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
    } catch {
      if (dir !== root) exclude(dir, "unreadable");
      return;
    }
    for (const entry of entries) {
      if (files.length >= MAX_FILES) {
        truncated = true;
        return;
      }
      const absolute = join(dir, entry.name);
      let stat;
      try {
        stat = lstatSync(absolute);
      } catch {
        exclude(absolute, "unreadable");
        continue;
      }
      if (stat.isSymbolicLink()) {
        exclude(absolute, "symlink");
        continue;
      }
      if (stat.isDirectory()) {
        const reason = EXCLUDED_DIRS[entry.name];
        if (reason) {
          exclude(absolute, reason);
          continue;
        }
        visit(absolute, depth + 1);
        continue;
      }
      if (!stat.isFile()) continue;
      if (stat.size > 2_000_000) {
        // Large binary or data files are not project source evidence.
        if (!MANIFEST_NAMES.has(entry.name)) {
          exclude(absolute, "oversized");
          continue;
        }
      }
      if (GENERATED_FILE_PATTERNS.some((pattern) => pattern.test(entry.name))) {
        exclude(absolute, "generated");
        continue;
      }
      files.push({
        absolute,
        rel: safePath(root, absolute),
        name: entry.name,
        ext: extname(entry.name).toLowerCase(),
      });
    }
  };
  visit(root, 0);
  return { files, excluded, excludedCounts, truncated };
}

/**
 * Deterministically inspect a repository. Reads only metadata and up to 64 KiB
 * of manifests/IaC/config files; never writes and never executes project code.
 */
export function analyzeProject(targetDir: string): ProjectIntelligence {
  const root = resolve(targetDir);
  const walk = walkRepository(root);
  const languages = new Map<string, DetectedItem>();
  const platforms = new Map<string, DetectedItem>();
  const frameworks = new Map<string, DetectedItem>();
  const projectTypes = new Map<string, DetectedItem>();
  const packageManagers = new Set<string>();
  const lockfiles = new Set<string>();
  const iac = {
    terraform: [] as ProjectEvidence[],
    kubernetes: [] as ProjectEvidence[],
    docker: [] as ProjectEvidence[],
    ansible: [] as ProjectEvidence[],
    cloudformation: [] as ProjectEvidence[],
  };

  const addIac = (bucket: ProjectEvidence[], evidence: ProjectEvidence, max = 30) => {
    if (bucket.length < max && !bucket.some((item) => item.path === evidence.path)) bucket.push(evidence);
  };

  for (const file of walk.files) {
    const evidence = (kind: ProjectEvidence["kind"], detail: string): ProjectEvidence => ({ path: file.rel, kind, detail });
    if (LOCKFILE_NAMES.has(file.name)) lockfiles.add(file.rel);

    // ── Language source extensions ───────────────────────────────────────
    if ([".js", ".jsx", ".mjs", ".cjs", ".ts", ".tsx"].includes(file.ext)) {
      addEvidence(languages, file.ext === ".ts" || file.ext === ".tsx" ? "typescript" : "javascript", evidence("source-extension", extLabel(file.ext)));
      addEvidence(projectTypes, "javascript-typescript", evidence("source-extension", extLabel(file.ext)));
    } else if (file.ext === ".py") {
      addEvidence(languages, "python", evidence("source-extension", ".py"));
      addEvidence(projectTypes, "python", evidence("source-extension", ".py"));
    } else if (file.ext === ".go") {
      addEvidence(languages, "go", evidence("source-extension", ".go"));
      addEvidence(projectTypes, "go", evidence("source-extension", ".go"));
    } else if (file.ext === ".cs" || file.ext === ".razor" || file.ext === ".cshtml") {
      addEvidence(languages, "csharp", evidence("source-extension", extLabel(file.ext)));
      addEvidence(projectTypes, "dotnet-csharp", evidence("source-extension", extLabel(file.ext)));
    } else if (file.ext === ".java") {
      addEvidence(languages, "java", evidence("source-extension", ".java"));
      addEvidence(projectTypes, "java", evidence("source-extension", ".java"));
    } else if (file.ext === ".kt" || file.ext === ".kts") {
      addEvidence(languages, "kotlin", evidence("source-extension", extLabel(file.ext)));
      addEvidence(projectTypes, "kotlin-android", evidence("source-extension", extLabel(file.ext)));
    } else if (file.ext === ".swift") {
      addEvidence(languages, "swift", evidence("source-extension", ".swift"));
      addEvidence(projectTypes, "swift-ios", evidence("source-extension", ".swift"));
    } else if (file.ext === ".dart") {
      addEvidence(languages, "dart", evidence("source-extension", ".dart"));
      addEvidence(projectTypes, "flutter-dart", evidence("source-extension", ".dart"));
    } else if (file.ext === ".tf" || file.ext === ".tfvars") {
      addEvidence(languages, "hcl", evidence("source-extension", extLabel(file.ext)));
      addEvidence(projectTypes, "terraform", evidence("source-extension", extLabel(file.ext)));
      addIac(iac.terraform, evidence("source-extension", extLabel(file.ext)));
    }

    // Package manager evidence for dedicated lockfiles (some are also manifests).
    if (["package-lock.json", "yarn.lock", "pnpm-lock.yaml", "bun.lockb"].includes(file.name)) {
      const manager = file.name.startsWith("yarn") ? "yarn" : file.name.startsWith("pnpm") ? "pnpm" : file.name.startsWith("bun") ? "bun" : "npm";
      packageManagers.add(manager);
      addEvidence(projectTypes, "javascript-typescript", evidence("lockfile", file.name), "medium");
    } else if (LOCKFILE_NAMES.has(file.name)) {
      if (file.name === "poetry.lock" || file.name === "Pipfile.lock") packageManagers.add("pip");
      else if (file.name === "go.sum") packageManagers.add("go-modules");
      else if (file.name === "Cargo.lock") packageManagers.add("cargo");
      else if (file.name === "Gemfile.lock") packageManagers.add("bundler");
      else if (file.name === "composer.lock") packageManagers.add("composer");
      else if (file.name === "pubspec.lock") packageManagers.add("pub");
      else if (file.name === "packages.lock.json") {
        packageManagers.add("nuget");
        addEvidence(languages, "csharp", evidence("lockfile", file.name), "medium");
        addEvidence(projectTypes, "dotnet-csharp", evidence("lockfile", file.name), "medium");
      }
    }

    if (file.name === "Dockerfile" || /\.dockerfile$/i.test(file.name) || /^docker-compose.*\.ya?ml$/i.test(file.name)) {
      addEvidence(projectTypes, "docker", evidence("manifest", file.name));
      addIac(iac.docker, evidence("manifest", file.name));
    }
    if (file.name === "ansible.cfg" || /^playbook.*\.ya?ml$/i.test(file.name)) {
      addIac(iac.ansible, evidence("manifest", file.name));
      addEvidence(projectTypes, "ansible", evidence("manifest", file.name));
    }

    // ── Manifests and lockfiles ─────────────────────────────────────────
    if (MANIFEST_NAMES.has(file.name)) {
      const content = readHead(file.absolute) ?? "";
      const manifestEvidence = evidence("manifest", file.name);
      if (file.name === "package.json") {
        packageManagers.add("npm");
        addEvidence(languages, "javascript", manifestEvidence, "medium");
        addEvidence(projectTypes, "javascript-typescript", manifestEvidence);
        for (const framework of manifestDependencies(content, [
          ["react", /"react"\s*:/],
          ["nextjs", /"next"\s*:/],
          ["vue", /"vue"\s*:/],
          ["angular", /"@angular\/core"\s*:/],
          ["express", /"express"\s*:/],
          ["fastify", /"fastify"\s*:/],
        ])) {
          addEvidence(frameworks, framework, manifestEvidence);
          if (["nextjs", "angular"].includes(framework)) addPlatform(platforms, framework, manifestEvidence);
        }
      } else if (["requirements.txt", "requirements-dev.txt", "pyproject.toml", "Pipfile", "poetry.lock"].includes(file.name)) {
        if (file.name === "pyproject.toml" || file.name === "Pipfile") packageManagers.add("pip");
        addEvidence(languages, "python", manifestEvidence);
        addEvidence(projectTypes, "python", manifestEvidence);
        for (const framework of manifestDependencies(content, [
          ["django", /\bdjango\b/i],
          ["flask", /\bflask\b/i],
          ["fastapi", /\bfastapi\b/i],
        ])) addEvidence(frameworks, framework, manifestEvidence);
      } else if (file.name === "go.mod" || file.name === "go.sum") {
        packageManagers.add("go-modules");
        if (file.ext === ".mod") {
          addEvidence(languages, "go", manifestEvidence);
          addEvidence(projectTypes, "go", manifestEvidence);
          addEvidence(frameworks, content.includes("gin-gonic/gin") ? "gin" : content.includes("labstack/echo") ? "echo" : "go-modules", manifestEvidence, "medium");
        }
      } else if (["pom.xml", "build.gradle", "build.gradle.kts", "settings.gradle", "settings.gradle.kts"].includes(file.name)) {
        packageManagers.add(file.name === "pom.xml" ? "maven" : "gradle");
        addEvidence(languages, "java", manifestEvidence, "medium");
        addEvidence(projectTypes, "java", manifestEvidence, "medium");
        if (/android/i.test(content)) {
          addEvidence(languages, "kotlin", manifestEvidence, "medium");
          addEvidence(projectTypes, "kotlin-android", manifestEvidence, "medium");
          addPlatform(platforms, "android", manifestEvidence);
        }
      } else if (file.name === "AndroidManifest.xml") {
        addEvidence(languages, "kotlin", manifestEvidence, "medium");
        addEvidence(projectTypes, "kotlin-android", manifestEvidence);
        addPlatform(platforms, "android", manifestEvidence);
      } else if (file.name === "Package.swift") {
        addEvidence(languages, "swift", manifestEvidence);
        addEvidence(projectTypes, "swift-ios", manifestEvidence);
        addPlatform(platforms, "ios", manifestEvidence);
      } else if (file.name === "pubspec.yaml" || file.name === "pubspec.lock") {
        packageManagers.add("pub");
        addEvidence(languages, "dart", manifestEvidence);
        addEvidence(projectTypes, "flutter-dart", manifestEvidence);
        addEvidence(platforms, "flutter", manifestEvidence);
        if (/sdk\s*:\s*flutter|flutter\s*:/i.test(content)) addEvidence(frameworks, "flutter", manifestEvidence);
      } else if (file.name === "Cargo.toml") {
        packageManagers.add("cargo");
        addEvidence(languages, "rust", manifestEvidence, "medium");
      } else if (file.name === "Gemfile") {
        packageManagers.add("bundler");
        addEvidence(languages, "ruby", manifestEvidence, "medium");
      } else if (file.name === "composer.json") {
        packageManagers.add("composer");
        addEvidence(languages, "php", manifestEvidence, "medium");
      } else if (file.name === ".terraform.lock.hcl") {
        lockfiles.add(file.rel);
      } else if (["packages.config", "Directory.Packages.props", "Directory.Build.props", "Web.config"].includes(file.name)) {
        if (file.name !== "Directory.Build.props") packageManagers.add("nuget");
        addEvidence(languages, "csharp", manifestEvidence, file.name === "Web.config" ? "medium" : "high");
        addEvidence(projectTypes, "dotnet-csharp", manifestEvidence, file.name === "Web.config" ? "medium" : "high");
        if (file.name === "Web.config") {
          if (/<system\.web\b|<compilation\b|<httpModules\b/i.test(content)) addEvidence(frameworks, "aspnet-classic", manifestEvidence);
          if (/<system\.webServer\b|<aspNetCore\b/i.test(content)) addEvidence(frameworks, "aspnet-core", manifestEvidence);
        }
        if (file.name === "Directory.Packages.props" && /<PackageVersion\b/i.test(content)) {
          addEvidence(frameworks, "central-package-management", manifestEvidence);
        }
      }
      continue;
    }

    // Project files with non-standard names (csproj/sln/xcodeproj).
    if (file.name.endsWith(".csproj") || file.name.endsWith(".sln") || file.name.endsWith(".fsproj") || file.name.endsWith(".vbproj")) {
      packageManagers.add("nuget");
      const content = file.name.endsWith(".csproj") ? (readHead(file.absolute) ?? "") : "";
      const manifestEvidence = evidence("manifest", file.name);
      addEvidence(languages, "csharp", manifestEvidence);
      addEvidence(projectTypes, "dotnet-csharp", manifestEvidence);
      if (/Microsoft\.NET\.Sdk\.Web/.test(content)) addEvidence(frameworks, "aspnet-core", manifestEvidence);
      if (/<Reference\s+Include="System\.Web\b|<PackageReference\s+Include="Microsoft\.AspNet\.Mvc\b/i.test(content)) {
        addEvidence(frameworks, "aspnet-classic", manifestEvidence);
      }
      if (/<PackageReference\s+Include="Microsoft\.EntityFrameworkCore\b/i.test(content)) addEvidence(frameworks, "ef-core", manifestEvidence);
      for (const match of content.matchAll(/<TargetFrameworks?>\s*([^<]+?)\s*<\/TargetFrameworks?>/gi)) {
        for (const tfm of match[1].split(";").map((value) => value.trim().toLowerCase()).filter(Boolean)) {
          addEvidence(frameworks, `tfm:${tfm}`, manifestEvidence, "medium");
        }
      }
      const legacyFramework = content.match(/<TargetFrameworkVersion>\s*v?([0-9.]+)\s*<\/TargetFrameworkVersion>/i);
      if (legacyFramework) {
        const compact = legacyFramework[1].replace(/\./g, "");
        addEvidence(frameworks, `tfm:net${compact}`, manifestEvidence, "medium");
      }
      continue;
    }
    // ── Content-marker IaC detection (bounded read) ─────────────────────
    if (file.ext === ".yaml" || file.ext === ".yml") {
      const content = readHead(file.absolute);
      if (content && looksLikeKubernetes(content)) {
        addIac(iac.kubernetes, evidence("content-marker", "Kubernetes apiVersion/kind"));
        addEvidence(projectTypes, "kubernetes", evidence("content-marker", "Kubernetes apiVersion/kind"));
        addEvidence(languages, "yaml", evidence("content-marker", "Kubernetes manifest"), "medium");
      }
      if (content && looksLikeCloudFormation(content)) {
        addIac(iac.cloudformation, evidence("content-marker", "CloudFormation template"));
        addEvidence(projectTypes, "cloudformation", evidence("content-marker", "CloudFormation template"));
      }
    }
  }

  // Directory-layout evidence for iOS/Android when manifests are absent.
  if (existsSync(join(root, "android")) && walk.files.some((file) => file.rel.startsWith("android/") && (file.ext === ".kt" || file.ext === ".java"))) {
    addPlatform(platforms, "android", { path: "android/", kind: "directory-layout", detail: "Android source tree" });
  }
  if (existsSync(join(root, "ios")) && walk.files.some((file) => file.rel.startsWith("ios/") && file.ext === ".swift")) {
    addPlatform(platforms, "ios", { path: "ios/", kind: "directory-layout", detail: "iOS source tree" });
  }

  // Frameworks imply platform only with explicit evidence.
  if (frameworks.has("nextjs")) addPlatform(platforms, "nextjs", frameworks.get("nextjs")!.evidence[0]);
  if (frameworks.has("angular")) addPlatform(platforms, "angular", frameworks.get("angular")!.evidence[0]);

  // Build engine relevance lists strictly from explicit evidence.
  const recommendedEngines: EngineId[] = [];
  const engineReasons: Partial<Record<EngineId, string[]>> = {};
  const addEngine = (id: EngineId, reason: string) => {
    if (!recommendedEngines.includes(id)) recommendedEngines.push(id);
    const list = engineReasons[id] ?? [];
    if (!list.includes(reason)) list.push(reason);
    engineReasons[id] = list;
  };
  if (projectTypes.has("python") || languages.has("python")) {
    addEngine("bandit", "explicit Python source/manifest evidence");
  }
  if (projectTypes.has("go") || languages.has("go")) {
    addEngine("gosec", "explicit Go source/manifest evidence");
  }
  if (projectTypes.has("javascript-typescript") || languages.has("javascript") || languages.has("typescript")) {
    addEngine("eslint-plugin-security", "explicit JavaScript/TypeScript source/manifest evidence");
  }
  if (iac.terraform.length > 0) addEngine("checkov", "explicit Terraform files");
  if (iac.kubernetes.length > 0) addEngine("checkov", "explicit Kubernetes YAML manifests");
  if (iac.docker.length > 0) addEngine("checkov", "explicit Dockerfile/compose files");
  if (iac.cloudformation.length > 0) addEngine("checkov", "explicit CloudFormation IaC templates");

  return {
    schema: "codrevia.project-intelligence.v1",
    root,
    scannedFiles: walk.files.length,
    languages: [...languages.values()].sort((a, b) => a.id.localeCompare(b.id)),
    platforms: [...platforms.values()].sort((a, b) => a.id.localeCompare(b.id)),
    frameworks: [...frameworks.values()].sort((a, b) => a.id.localeCompare(b.id)),
    projectTypes: [...projectTypes.values()].sort((a, b) => a.id.localeCompare(b.id)),
    packageManagers: [...packageManagers].sort(),
    lockfiles: [...lockfiles].sort(),
    iac,
    recommendedEngines,
    engineReasons,
    excluded: walk.excluded,
    excludedCounts: walk.excludedCounts,
    truncated: walk.truncated,
  };
}
