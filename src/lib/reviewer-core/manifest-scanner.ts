// src/lib/reviewer-core/manifest-scanner.ts
/**
 * Layer 2 — Static dependency & supply-chain manifest inspection shared across
 * BOTH Mode A (Full-Repository Assessment) and Mode B (PR Diff Review).
 *
 * Covers:
 *   - package.json (missing lockfile, wildcard * / latest, plaintext http:// deps)
 *   - .npmrc (strict-ssl=false, plaintext http:// registry)
 *   - requirements*.txt (http:// index / --trusted-host, unpinned packages)
 *   - pyproject.toml (http:// index / source URLs, wildcard * dependencies)
 *   - composer.json (secure-http: false, wildcard * / dev-master / dev-main)
 *   - Gemfile (plaintext http:// source)
 *   - pom.xml (plaintext http:// artifact repositories)
 *   - Cargo.toml (wildcard * version, plaintext http:// git sources)
 */

import {
  computeSecurityRiskScore,
  type SecurityConfidence,
  type SecuritySeverity,
} from "./security-scoring.ts";
import type { ScanLine } from "./security-rules/types.ts";

export interface ManifestFileInput {
  path: string;
  content: string;
}

export interface ManifestDiffFileInput {
  path: string;
  diff: string;
  lines: ScanLine[];
}

export interface ManifestSecurityRuleMeta {
  id: string;
  name: string;
  domain: "supply-chain";
  cwe: string[];
  owasp: string[];
  severity: SecuritySeverity;
  confidence: SecurityConfidence;
  languages: string[];
  detectionMethod: "deterministic-manifest";
  ruleRef: string;
  remediation: string;
  verificationGuidance: string;
}

export interface ManifestFinding {
  id: string;
  file: string;
  line: number;
  severity: SecuritySeverity;
  confidence: SecurityConfidence;
  riskScore: number;
  riskReason: string;
  source: "dependency";
  engine: "codrevia-supply-chain-static";
  ruleId: string;
  scannerRuleId: string;
  category: "security";
  domain: "supply-chain";
  subcategory: "supply-chain";
  detectionMethod: "deterministic-manifest";
  platform: string;
  cwe: string[];
  owasp: string[];
  title: string;
  explanation: string;
  remediation: string;
  verificationGuidance: string;
  evidence?: string;
  ruleRef: string;
}

/** Complete catalog of deterministic Layer-2 dependency & supply-chain manifest rules. */
export const MANIFEST_SECURITY_RULES_CATALOG: ManifestSecurityRuleMeta[] = [
  {
    id: "dep-npm-missing-lockfile",
    name: "Missing npm/yarn/pnpm Lockfile for Reproducible Dependency Resolution",
    domain: "supply-chain",
    cwe: ["CWE-829", "CWE-1357"],
    owasp: ["A03:2025", "CICD-SEC-3"],
    severity: "medium",
    confidence: "high",
    languages: ["nodejs", "javascript", "typescript"],
    detectionMethod: "deterministic-manifest",
    ruleRef: "OWASP A03:2025 · CWE-829",
    remediation: "Generate and commit a lockfile (`package-lock.json`, `yarn.lock`, or `pnpm-lock.yaml`) and enforce frozen installs in CI (`npm ci` / `pnpm install --frozen-lockfile`).",
    verificationGuidance: "Verify `npm ci` or `pnpm install --frozen-lockfile` succeeds in CI.",
  },
  {
    id: "dep-unpinned-wildcard",
    name: "Unpinned Wildcard Dependency in `package.json` (`*` or `latest`)",
    domain: "supply-chain",
    cwe: ["CWE-1104"],
    owasp: ["A03:2025"],
    severity: "medium",
    confidence: "high",
    languages: ["nodejs", "javascript", "typescript"],
    detectionMethod: "deterministic-manifest",
    ruleRef: "OWASP A03:2025 · CWE-1104",
    remediation: "Pin dependencies to explicit verified semver versions backed by lockfile SHA-512 integrity hashes.",
    verificationGuidance: "Confirm no dependency uses `*` or `latest` and run `npm audit` / OSV-Scanner.",
  },
  {
    id: "dep-insecure-http-url",
    name: "npm Dependency Fetched Over Plaintext HTTP URL",
    domain: "supply-chain",
    cwe: ["CWE-494", "CWE-319"],
    owasp: ["A03:2025", "A04:2025"],
    severity: "high",
    confidence: "high",
    languages: ["nodejs", "javascript", "typescript"],
    detectionMethod: "deterministic-manifest",
    ruleRef: "OWASP A03:2025 · CWE-494",
    remediation: "Serve and pin packages exclusively over HTTPS with cryptographic integrity verification.",
    verificationGuidance: "Verify all dependency URLs in `package.json` and lockfiles use `https://`.",
  },
  {
    id: "dep-pip-insecure-index",
    name: "Insecure Python Package Index (`http://` or `--trusted-host`)",
    domain: "supply-chain",
    cwe: ["CWE-494", "CWE-319"],
    owasp: ["A03:2025", "A04:2025"],
    severity: "high",
    confidence: "high",
    languages: ["python"],
    detectionMethod: "deterministic-manifest",
    ruleRef: "OWASP A03:2025 · CWE-494",
    remediation: "Use HTTPS package indexes with valid TLS certificates in `requirements*.txt` / `pyproject.toml` and pin package hashes (`pip install --require-hashes`).",
    verificationGuidance: "Confirm `requirements*.txt` and `pyproject.toml` contain no `http://` index or `--trusted-host` flags.",
  },
  {
    id: "dep-pip-unpinned-package",
    name: "Unpinned Python Requirement Without Version Constraint",
    domain: "supply-chain",
    cwe: ["CWE-1104", "CWE-829"],
    owasp: ["A03:2025"],
    severity: "medium",
    confidence: "high",
    languages: ["python"],
    detectionMethod: "deterministic-manifest",
    ruleRef: "OWASP A03:2025 · CWE-1104 · .github/instructions/python/security.instructions.md",
    remediation: "Pin exact versions (`pkg==1.2.3`) and SHA-256 hashes (via `pip-compile --generate-hashes`, Poetry, or `uv.lock`).",
    verificationGuidance: "Confirm every production dependency in `requirements.txt` / `pyproject.toml` specifies a bounded version constraint.",
  },
  {
    id: "dep-npmrc-insecure-tls",
    name: "Insecure `.npmrc` Setting (`strict-ssl=false` or Plaintext HTTP Registry)",
    domain: "supply-chain",
    cwe: ["CWE-295", "CWE-494"],
    owasp: ["A03:2025", "A04:2025"],
    severity: "critical",
    confidence: "high",
    languages: ["nodejs"],
    detectionMethod: "deterministic-manifest",
    ruleRef: "OWASP A03:2025 · CWE-295",
    remediation: "Set `strict-ssl=true` and configure `https://` registries exclusively.",
    verificationGuidance: "Verify `.npmrc` enforces TLS and uses HTTPS registries.",
  },
  {
    id: "dep-composer-insecure",
    name: "Insecure PHP Composer Config (`secure-http: false` or Wildcard/Branch Dependency)",
    domain: "supply-chain",
    cwe: ["CWE-494", "CWE-1104"],
    owasp: ["A03:2025"],
    severity: "high",
    confidence: "high",
    languages: ["php"],
    detectionMethod: "deterministic-manifest",
    ruleRef: "OWASP A03:2025 · CWE-494 · .github/instructions/php/security.instructions.md",
    remediation: "Keep `config.secure-http: true` in `composer.json`, pin dependencies to tagged semver versions, and commit `composer.lock`.",
    verificationGuidance: "Run `composer validate --strict` and `composer audit` in CI.",
  },
  {
    id: "dep-gemfile-insecure-source",
    name: "Ruby `Gemfile` Uses Plaintext `http://` Gem Source",
    domain: "supply-chain",
    cwe: ["CWE-494", "CWE-319"],
    owasp: ["A03:2025", "A04:2025"],
    severity: "high",
    confidence: "high",
    languages: ["ruby"],
    detectionMethod: "deterministic-manifest",
    ruleRef: "OWASP A03:2025 · CWE-494 · .github/instructions/ruby/security.instructions.md",
    remediation: "Use `source 'https://rubygems.org'` (HTTPS) and commit `Gemfile.lock`.",
    verificationGuidance: "Verify `Gemfile` uses HTTPS sources and run `bundle audit`.",
  },
  {
    id: "dep-maven-http-repo",
    name: "Java Maven `pom.xml` Declares Plaintext `http://` Artifact Repository",
    domain: "supply-chain",
    cwe: ["CWE-494", "CWE-319"],
    owasp: ["A03:2025", "A04:2025"],
    severity: "high",
    confidence: "high",
    languages: ["java", "kotlin"],
    detectionMethod: "deterministic-manifest",
    ruleRef: "OWASP A03:2025 · CWE-494 · .github/instructions/java/security.instructions.md",
    remediation: "Replace `http://` repository URLs in `pom.xml` with `https://` and enable dependency verification/checksumming.",
    verificationGuidance: "Confirm all `<repository>` and `<pluginRepository>` URLs in `pom.xml` use HTTPS.",
  },
  {
    id: "dep-cargo-unpinned-wildcard",
    name: "Rust `Cargo.toml` Uses Wildcard `*` or Plaintext `http://` Git Dependency",
    domain: "supply-chain",
    cwe: ["CWE-1104", "CWE-494"],
    owasp: ["A03:2025"],
    severity: "high",
    confidence: "high",
    languages: ["rust"],
    detectionMethod: "deterministic-manifest",
    ruleRef: "OWASP A03:2025 · CWE-1104 · .github/instructions/rust/security.instructions.md",
    remediation: "Specify explicit semver versions and HTTPS git sources with pinned `rev` commits, and run `cargo audit`/`cargo deny`.",
    verificationGuidance: "Run `cargo deny check` and verify `Cargo.lock` is committed for binaries.",
  },
];

const RULE_META_MAP = new Map(MANIFEST_SECURITY_RULES_CATALOG.map((r) => [r.id, r]));

const NON_DEP_JSON_KEYS = new Set([
  "name", "version", "description", "homepage", "bugs", "url", "license", "author",
  "main", "module", "types", "typings", "packageManager", "type", "private", "sideEffects",
  "preinstall", "install", "postinstall", "prepare", "build", "dev", "start", "test", "lint",
]);

function makeFinding(
  findings: ManifestFinding[],
  input: {
    file: string;
    line: number;
    severity: SecuritySeverity;
    confidence: SecurityConfidence;
    ruleId: string;
    platform: string;
    cwe: string[];
    owasp: string[];
    title: string;
    explanation: string;
    remediation: string;
    evidence?: string;
    ruleRef: string;
  }
) {
  const meta = RULE_META_MAP.get(input.ruleId);
  const risk = computeSecurityRiskScore({
    severity: input.severity,
    confidence: input.confidence,
    exploitability: input.severity === "critical" ? "trivial" : "moderate",
    exposure: "internal",
  });
  findings.push({
    ...input,
    id: `DEP-${input.ruleId}-${findings.length + 1}`,
    scannerRuleId: input.ruleId,
    category: "security",
    domain: "supply-chain",
    subcategory: "supply-chain",
    detectionMethod: "deterministic-manifest",
    source: "dependency",
    engine: "codrevia-supply-chain-static",
    verificationGuidance: meta?.verificationGuidance ?? "Verify dependency lockfiles and run SCA (OSV-Scanner / Trivy) in CI.",
    riskScore: risk.score,
    riskReason: risk.reason,
  });
}

function scanManifestLines(
  filePath: string,
  lines: ScanLine[],
  findings: ManifestFinding[],
  options: { prDiffMode: boolean }
) {
  const base = filePath.split("/").pop() || "";
  const isActionable = (line: ScanLine) => !options.prDiffMode || line.isAdded === true;

  // 1. package.json line-level dependency checks (used in Mode B PR diff mode;
  //    Mode A full-file JSON parsing also runs below for full accuracy)
  if (base === "package.json" && options.prDiffMode) {
    let inScripts = false;
    for (const lineObj of lines) {
      const trimmed = lineObj.content.trim();
      if (/"scripts"\s*:\s*\{/.test(trimmed)) inScripts = true;
      else if (inScripts && /^\}/.test(trimmed)) inScripts = false;
      if (inScripts || !isActionable(lineObj)) continue;

      const m = trimmed.match(/^"(@?[A-Za-z0-9_./-]+)"\s*:\s*"([^"]+)"/);
      if (!m) continue;
      const [, depName, specRaw] = m;
      if (NON_DEP_JSON_KEYS.has(depName)) continue;
      const spec = specRaw.trim();
      if (spec === "*" || spec === "latest" || /^http:\/\//i.test(spec)) {
        const isHttp = /^http:\/\//i.test(spec);
        makeFinding(findings, {
          file: filePath,
          line: lineObj.lineNumber,
          severity: isHttp ? "high" : "medium",
          confidence: "high",
          ruleId: isHttp ? "dep-insecure-http-url" : "dep-unpinned-wildcard",
          platform: "nodejs",
          cwe: isHttp ? ["CWE-494", "CWE-319"] : ["CWE-1104"],
          owasp: isHttp ? ["A03:2025", "A04:2025"] : ["A03:2025"],
          title: isHttp
            ? `Dependency \`${depName}\` fetched over plaintext HTTP`
            : `Unpinned wildcard dependency \`${depName}: "${spec}"\``,
          explanation: `Dependency \`${depName}\` uses \`${spec}\` in \`package.json\`, risking supply-chain tampering or unreviewed breaking/malicious updates.`,
          remediation: "Pin dependencies to explicit verified HTTPS registry versions backed by lockfile integrity hashes.",
          evidence: `"${depName}": "${spec}"`,
          ruleRef: "OWASP A03:2025 · CWE-494 · CWE-1104",
        });
      }
    }
  }

  // 2. Python requirements*.txt checks
  if (/^requirements.*\.txt$/i.test(base)) {
    for (const lineObj of lines) {
      if (!isActionable(lineObj)) continue;
      const line = lineObj.content.trim();
      if (!line || line.startsWith("#")) continue;
      if (/^--(?:extra-)?index-url\s+http:\/\//i.test(line) || /--trusted-host\b/i.test(line)) {
        makeFinding(findings, {
          file: filePath,
          line: lineObj.lineNumber,
          severity: "high",
          confidence: "high",
          ruleId: "dep-pip-insecure-index",
          platform: "python",
          cwe: ["CWE-494", "CWE-319"],
          owasp: ["A03:2025", "A04:2025"],
          title: "Insecure Python package index configuration (`http://` or `--trusted-host`)",
          explanation: "Downloading packages over HTTP or disabling TLS trust with `--trusted-host` enables Man-in-the-Middle package substitution.",
          remediation: "Use HTTPS package indexes with verified TLS certificates and pin package hashes (`pip install --require-hashes`).",
          evidence: line.slice(0, 120),
          ruleRef: "OWASP A03:2025 · CWE-494",
        });
        continue;
      }
      if (!line.startsWith("-") && /^[A-Za-z0-9_.-]+(?:\[[A-Za-z0-9_,.-]+\])?\s*(?:#.*)?$/.test(line)) {
        makeFinding(findings, {
          file: filePath,
          line: lineObj.lineNumber,
          severity: "medium",
          confidence: "high",
          ruleId: "dep-pip-unpinned-package",
          platform: "python",
          cwe: ["CWE-1104", "CWE-829"],
          owasp: ["A03:2025"],
          title: `Unpinned Python dependency \`${line.split("#")[0].trim()}\``,
          explanation: "Installing Python packages without version pins pulls arbitrary upstream versions without reproducibility or review.",
          remediation: "Pin exact versions (`package==1.2.3`) and verify SHA-256 hashes via `pip-compile --generate-hashes` or `uv.lock`.",
          evidence: line.slice(0, 120),
          ruleRef: "OWASP A03:2025 · CWE-1104",
        });
      }
    }
  }

  // 3. Python pyproject.toml checks (http:// source index or wildcard "*" dependency)
  if (base === "pyproject.toml") {
    for (const lineObj of lines) {
      if (!isActionable(lineObj)) continue;
      const line = lineObj.content.trim();
      if (!line || line.startsWith("#")) continue;
      if (/^(?:url|index-url|extra-index-url)\s*=\s*["']http:\/\/(?!localhost|127\.0\.0\.1)/i.test(line)) {
        makeFinding(findings, {
          file: filePath,
          line: lineObj.lineNumber,
          severity: "high",
          confidence: "high",
          ruleId: "dep-pip-insecure-index",
          platform: "python",
          cwe: ["CWE-494", "CWE-319"],
          owasp: ["A03:2025", "A04:2025"],
          title: "Insecure plaintext `http://` package source in `pyproject.toml`",
          explanation: "Configuring a plaintext `http://` Python package source in `pyproject.toml` exposes builds to MITM package substitution.",
          remediation: "Use `https://` package repository URLs with verified TLS certificates and commit a lockfile (`poetry.lock` / `uv.lock`).",
          evidence: line.slice(0, 120),
          ruleRef: "OWASP A03:2025 · CWE-494",
        });
        continue;
      }
      if (/^[A-Za-z0-9_.-]+\s*=\s*["']\*["']\s*(?:#.*)?$/.test(line)) {
        makeFinding(findings, {
          file: filePath,
          line: lineObj.lineNumber,
          severity: "medium",
          confidence: "high",
          ruleId: "dep-pip-unpinned-package",
          platform: "python",
          cwe: ["CWE-1104", "CWE-829"],
          owasp: ["A03:2025"],
          title: `Unpinned wildcard Python dependency in \`pyproject.toml\``,
          explanation: "Using wildcard `\"*\"` constraints in `pyproject.toml` allows arbitrary unreviewed major/malicious versions during resolution.",
          remediation: "Pin bounded semver ranges (`^1.2.3` or `==1.2.3`) and commit a hash-verified lockfile (`poetry.lock` / `uv.lock`).",
          evidence: line.slice(0, 120),
          ruleRef: "OWASP A03:2025 · CWE-1104",
        });
      }
    }
  }

  // 4. .npmrc insecure registry or TLS disable
  if (base === ".npmrc") {
    for (const lineObj of lines) {
      if (!isActionable(lineObj)) continue;
      const line = lineObj.content.trim();
      if (!line || line.startsWith("#") || line.startsWith(";")) continue;
      if (/strict-ssl\s*=\s*false/i.test(line) || /registry\s*=\s*http:\/\//i.test(line)) {
        makeFinding(findings, {
          file: filePath,
          line: lineObj.lineNumber,
          severity: "critical",
          confidence: "high",
          ruleId: "dep-npmrc-insecure-tls",
          platform: "nodejs",
          cwe: ["CWE-295", "CWE-494"],
          owasp: ["A03:2025", "A04:2025"],
          title: "Insecure `.npmrc` registry setting (`strict-ssl=false` or `http://` registry)",
          explanation: "Disabling TLS verification or using an HTTP npm registry allows network attackers to inject malicious packages during install.",
          remediation: "Set `strict-ssl=true` and use `https://` registries only.",
          evidence: line.slice(0, 120),
          ruleRef: "OWASP A03:2025 · CWE-295",
        });
      }
    }
  }

  // 5. PHP composer.json line-level checks in PR diff mode
  if (base === "composer.json" && options.prDiffMode) {
    for (const lineObj of lines) {
      if (!isActionable(lineObj)) continue;
      const trimmed = lineObj.content.trim();
      if (/"secure-http"\s*:\s*false\b/i.test(trimmed)) {
        makeFinding(findings, {
          file: filePath,
          line: lineObj.lineNumber,
          severity: "high",
          confidence: "high",
          ruleId: "dep-composer-insecure",
          platform: "php",
          cwe: ["CWE-494", "CWE-319"],
          owasp: ["A03:2025"],
          title: "Composer disables HTTPS enforcement (`secure-http: false`)",
          explanation: "Disabling `secure-http` in `composer.json` allows Composer to fetch PHP packages over unencrypted HTTP.",
          remediation: 'Remove `"secure-http": false` (or set it to `true`) and use HTTPS repositories exclusively.',
          evidence: '"secure-http": false',
          ruleRef: "OWASP A03:2025 · CWE-494",
        });
        continue;
      }
      const pkgMatch = trimmed.match(/^"([A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+)"\s*:\s*"(\*|dev-(?:master|main))"/i);
      if (pkgMatch) {
        makeFinding(findings, {
          file: filePath,
          line: lineObj.lineNumber,
          severity: "medium",
          confidence: "high",
          ruleId: "dep-composer-insecure",
          platform: "php",
          cwe: ["CWE-1104"],
          owasp: ["A03:2025"],
          title: `Unpinned Composer dependency \`${pkgMatch[1]}: "${pkgMatch[2]}"\``,
          explanation: `Pinning \`${pkgMatch[1]}\` to \`${pkgMatch[2]}\` pulls unreviewed mutable revisions without version bounds.`,
          remediation: "Pin dependencies to explicit tagged semantic versions and commit `composer.lock`.",
          evidence: `"${pkgMatch[1]}": "${pkgMatch[2]}"`,
          ruleRef: "OWASP A03:2025 · CWE-1104",
        });
      }
    }
  }

  // 6. Ruby Gemfile plaintext HTTP source
  if (base === "Gemfile") {
    for (const lineObj of lines) {
      if (!isActionable(lineObj)) continue;
      const line = lineObj.content.trim();
      if (!line || line.startsWith("#")) continue;
      if (/^source\s+["']http:\/\//i.test(line)) {
        makeFinding(findings, {
          file: filePath,
          line: lineObj.lineNumber,
          severity: "high",
          confidence: "high",
          ruleId: "dep-gemfile-insecure-source",
          platform: "ruby",
          cwe: ["CWE-494", "CWE-319"],
          owasp: ["A03:2025", "A04:2025"],
          title: "Ruby `Gemfile` fetches gems over plaintext HTTP",
          explanation: "Using `source 'http://...'` enables Man-in-the-Middle gem substitution during `bundle install`.",
          remediation: "Use `source 'https://rubygems.org'` over HTTPS and commit `Gemfile.lock`.",
          evidence: line.slice(0, 120),
          ruleRef: "OWASP A03:2025 · CWE-494",
        });
      }
    }
  }

  // 7. Maven pom.xml plaintext HTTP repository (uses hunk context lines for <repository> check!)
  if (base === "pom.xml") {
    for (let idx = 0; idx < lines.length; idx++) {
      const lineObj = lines[idx];
      if (!isActionable(lineObj)) continue;
      const rawLine = lineObj.content;
      if (/<url>\s*http:\/\/(?!localhost|127\.0\.0\.1|maven\.apache\.org\/POM|www\.w3\.org)/i.test(rawLine)) {
        const currentHunk = lineObj.hunkIndex;
        const context = lines
          .slice(Math.max(0, idx - 4), Math.min(lines.length, idx + 3))
          .filter((l) => currentHunk === undefined || l.hunkIndex === currentHunk)
          .map((l) => l.content)
          .join("\n");
        if (/<(?:repository|pluginRepository)\b/i.test(context)) {
          makeFinding(findings, {
            file: filePath,
            line: lineObj.lineNumber,
            severity: "high",
            confidence: "high",
            ruleId: "dep-maven-http-repo",
            platform: "java",
            cwe: ["CWE-494", "CWE-319"],
            owasp: ["A03:2025", "A04:2025"],
            title: "Maven `pom.xml` declares plaintext `http://` artifact repository",
            explanation: "Resolving JAR artifacts over unencrypted HTTP allows MITM substitution of compiled Java bytecode.",
            remediation: "Change the repository `<url>` to `https://` and verify artifact checksums.",
            evidence: rawLine.trim().slice(0, 120),
            ruleRef: "OWASP A03:2025 · CWE-494",
          });
        }
      }
    }
  }

  // 8. Rust Cargo.toml wildcard or plaintext http git dependency
  if (base === "Cargo.toml") {
    for (const lineObj of lines) {
      if (!isActionable(lineObj)) continue;
      const line = lineObj.content.trim();
      if (!line || line.startsWith("#")) continue;
      if (/^[A-Za-z0-9_-]+\s*=\s*(?:["']\*["']|\{[^}]*(?:version\s*=\s*["']\*["']|git\s*=\s*["']http:\/\/))/i.test(line)) {
        const isHttp = /http:\/\//i.test(line);
        makeFinding(findings, {
          file: filePath,
          line: lineObj.lineNumber,
          severity: isHttp ? "high" : "medium",
          confidence: "high",
          ruleId: "dep-cargo-unpinned-wildcard",
          platform: "rust",
          cwe: isHttp ? ["CWE-494", "CWE-319"] : ["CWE-1104"],
          owasp: ["A03:2025"],
          title: "Rust `Cargo.toml` uses wildcard `*` version or plaintext `http://` git dependency",
          explanation: "Wildcard crate versions or plaintext HTTP git sources undermine reproducible, authenticated Rust builds.",
          remediation: "Pin explicit semver crate versions and use HTTPS git sources pinned to a specific commit `rev`.",
          evidence: line.slice(0, 120),
          ruleRef: "OWASP A03:2025 · CWE-1104",
        });
      }
    }
  }
}

/**
 * Mode A (Full-Repository Assessment) — Scan all discovered manifest files in full.
 */
export function scanDependencyManifests(files: ManifestFileInput[]): ManifestFinding[] {
  const findings: ManifestFinding[] = [];
  const fileSet = new Set(files.map((f) => f.path));

  for (const file of files) {
    const base = file.path.split("/").pop() || "";
    const scanLines: ScanLine[] = file.content
      .split(/\r?\n/)
      .map((content, idx) => ({ lineNumber: idx + 1, content }));

    // 1. package.json full-JSON checks + lockfile presence
    if (base === "package.json") {
      const dir = file.path.includes("/") ? file.path.slice(0, file.path.lastIndexOf("/") + 1) : "";
      const hasLock =
        fileSet.has(`${dir}package-lock.json`) ||
        fileSet.has(`${dir}yarn.lock`) ||
        fileSet.has(`${dir}pnpm-lock.yaml`) ||
        fileSet.has(`${dir}bun.lock`) ||
        fileSet.has("package-lock.json") ||
        fileSet.has("yarn.lock") ||
        fileSet.has("pnpm-lock.yaml");

      if (!hasLock) {
        makeFinding(findings, {
          file: file.path,
          line: 1,
          severity: "medium",
          confidence: "high",
          ruleId: "dep-npm-missing-lockfile",
          platform: "nodejs",
          cwe: ["CWE-829", "CWE-1357"],
          owasp: ["A03:2025", "CICD-SEC-3"],
          title: "Missing npm/yarn/pnpm lockfile for reproducible dependency resolution",
          explanation: `\`${file.path}\` has no accompanying lockfile (\`package-lock.json\`, \`yarn.lock\`, or \`pnpm-lock.yaml\`). Without a committed lockfile, builds pull mutable transitive versions without integrity hashes.`,
          remediation: "Generate and commit a lockfile and enforce frozen installs in CI (`npm ci`, `pnpm install --frozen-lockfile`).",
          ruleRef: "OWASP A03:2025 · CWE-829",
        });
      }

      try {
        const pkg = JSON.parse(file.content);
        const depSections = ["dependencies", "devDependencies", "optionalDependencies"];
        const rawLines = file.content.split(/\r?\n/);
        for (const section of depSections) {
          const deps = pkg?.[section];
          if (!deps || typeof deps !== "object") continue;
          for (const [depName, specRaw] of Object.entries(deps)) {
            const spec = String(specRaw ?? "").trim();
            if (spec === "*" || spec === "latest" || /^http:\/\//i.test(spec)) {
              const isHttp = /^http:\/\//i.test(spec);
              const lineIdx = rawLines.findIndex((l) => l.includes(`"${depName}"`));
              makeFinding(findings, {
                file: file.path,
                line: lineIdx >= 0 ? lineIdx + 1 : 1,
                severity: isHttp ? "high" : "medium",
                confidence: "high",
                ruleId: isHttp ? "dep-insecure-http-url" : "dep-unpinned-wildcard",
                platform: "nodejs",
                cwe: isHttp ? ["CWE-494", "CWE-319"] : ["CWE-1104"],
                owasp: isHttp ? ["A03:2025", "A04:2025"] : ["A03:2025"],
                title: isHttp
                  ? `Dependency \`${depName}\` fetched over plaintext HTTP`
                  : `Unpinned wildcard dependency \`${depName}: "${spec}"\``,
                explanation: `Dependency \`${depName}\` uses \`${spec}\` in \`${section}\`, risking supply-chain tampering or unreviewed breaking/malicious updates.`,
                remediation: "Pin dependencies to explicit verified registry versions (HTTPS) backed by lockfile integrity hashes.",
                evidence: `"${depName}": "${spec}"`,
                ruleRef: "OWASP A03:2025 · CWE-494 · CWE-1104",
              });
            }
          }
        }
      } catch {
        // Ignore malformed package.json
      }
      continue;
    }

    // 2. composer.json full-JSON check
    if (base === "composer.json") {
      try {
        const composer = JSON.parse(file.content);
        const rawLines = file.content.split(/\r?\n/);
        if (composer?.config?.["secure-http"] === false) {
          const lineIdx = rawLines.findIndex((l) => l.includes("secure-http"));
          makeFinding(findings, {
            file: file.path,
            line: lineIdx >= 0 ? lineIdx + 1 : 1,
            severity: "high",
            confidence: "high",
            ruleId: "dep-composer-insecure",
            platform: "php",
            cwe: ["CWE-494", "CWE-319"],
            owasp: ["A03:2025"],
            title: "Composer disables HTTPS enforcement (`secure-http: false`)",
            explanation: "Disabling `secure-http` in `composer.json` allows Composer to fetch PHP packages over unencrypted HTTP.",
            remediation: 'Remove `"secure-http": false` (or set it to `true`) and use HTTPS repositories exclusively.',
            evidence: '"secure-http": false',
            ruleRef: "OWASP A03:2025 · CWE-494",
          });
        }
        const reqs = { ...(composer?.require ?? {}), ...(composer?.["require-dev"] ?? {}) };
        for (const [pkg, verRaw] of Object.entries(reqs)) {
          const ver = String(verRaw ?? "").trim();
          if (ver === "*" || /^dev-(?:master|main)$/i.test(ver)) {
            const lineIdx = rawLines.findIndex((l) => l.includes(`"${pkg}"`));
            makeFinding(findings, {
              file: file.path,
              line: lineIdx >= 0 ? lineIdx + 1 : 1,
              severity: "medium",
              confidence: "high",
              ruleId: "dep-composer-insecure",
              platform: "php",
              cwe: ["CWE-1104"],
              owasp: ["A03:2025"],
              title: `Unpinned Composer dependency \`${pkg}: "${ver}"\``,
              explanation: `Pinning \`${pkg}\` to \`${ver}\` pulls unreviewed mutable revisions without version bounds.`,
              remediation: "Pin dependencies to explicit tagged semantic versions and commit `composer.lock`.",
              evidence: `"${pkg}": "${ver}"`,
              ruleRef: "OWASP A03:2025 · CWE-1104",
            });
          }
        }
      } catch {
        // Ignore malformed composer.json
      }
      continue;
    }

    // 3. All line-oriented manifests (requirements*.txt, pyproject.toml, .npmrc, Gemfile, pom.xml, Cargo.toml)
    scanManifestLines(file.path, scanLines, findings, { prDiffMode: false });
  }

  return findings;
}

/**
 * Mode B (PR Diff Review) — Scan changed manifest diffs, reporting ONLY issues
 * introduced on added lines (plus missing-lockfile when a brand-new `package.json`
 * is added without an accompanying lockfile in the PR).
 */
export function scanDiffManifests(diffFiles: ManifestDiffFileInput[]): ManifestFinding[] {
  const findings: ManifestFinding[] = [];
  const changedPaths = new Set(diffFiles.map((f) => f.path));

  for (const df of diffFiles) {
    const base = df.path.split("/").pop() || "";

    // Check missing lockfile ONLY when PR newly introduces package.json (--- /dev/null)
    if (base === "package.json" && /^---\s+\/dev\/null\b/m.test(df.diff)) {
      const dir = df.path.includes("/") ? df.path.slice(0, df.path.lastIndexOf("/") + 1) : "";
      const hasLockInPr =
        changedPaths.has(`${dir}package-lock.json`) ||
        changedPaths.has(`${dir}yarn.lock`) ||
        changedPaths.has(`${dir}pnpm-lock.yaml`) ||
        changedPaths.has(`${dir}bun.lock`) ||
        changedPaths.has("package-lock.json") ||
        changedPaths.has("yarn.lock") ||
        changedPaths.has("pnpm-lock.yaml");

      if (!hasLockInPr) {
        makeFinding(findings, {
          file: df.path,
          line: 1,
          severity: "medium",
          confidence: "high",
          ruleId: "dep-npm-missing-lockfile",
          platform: "nodejs",
          cwe: ["CWE-829", "CWE-1357"],
          owasp: ["A03:2025", "CICD-SEC-3"],
          title: "Missing npm/yarn/pnpm lockfile for newly introduced `package.json`",
          explanation: `This PR adds \`${df.path}\` without committing a corresponding lockfile (\`package-lock.json\`, \`yarn.lock\`, or \`pnpm-lock.yaml\`).`,
          remediation: "Generate and commit a lockfile in the same PR and enforce frozen installs in CI (`npm ci` / `pnpm install --frozen-lockfile`).",
          ruleRef: "OWASP A03:2025 · CWE-829",
        });
      }
    }

    scanManifestLines(df.path, df.lines, findings, { prDiffMode: true });
  }

  return findings;
}
