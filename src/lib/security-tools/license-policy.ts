// src/lib/security-tools/license-policy.ts
/**
 * Central licence and content policy gate.
 *
 * Every scanner engine, rule pack, taxonomy reference, intelligence feed,
 * template set and bundled dataset that Codrevia knows about is classified
 * here before it can enter a build, a registry or a commercial bundle.
 *
 * Classifications:
 *   internal-approved       Codrevia-owned content.
 *   commercial-approved     Permitted for commercial use; attribution and
 *                           other obligations are recorded on the record.
 *   license-review          Not allowed in a bundle until a reviewer records
 *                           the licence decision.
 *   authorization-required  Requires the operator to accept terms or obtain a
 *                           licence/permission before use.
 *   blocked                 Must not be bundled, downloaded or executed.
 *
 * The registry covers every source in the CodeBadger Phase 1 inventory
 * (`CODREVIA_SECURITY_SOURCES_INVENTORY.json`, 57 sources) plus the
 * Codrevia-owned rule/bundle entries added in Phase 2/3. No third-party rule
 * repository or dataset is copied into the CLI bundle.
 */

export type LicenseClassification =
  | "internal-approved"
  | "commercial-approved"
  | "license-review"
  | "authorization-required"
  | "blocked";

export type ContentKind =
  | "internal-code"
  | "internal-rules"
  | "scanner-or-tool"
  | "executable-rules"
  | "runtime-ruleset"
  | "rule-pack"
  | "data-feed"
  | "taxonomy-mapping"
  | "standards-guidance"
  | "templates"
  | "internal-baseline";

export interface ContentPolicyRecord {
  id: string;
  name: string;
  /** Human-readable licence expression from the Phase 1 inventory or upstream metadata. */
  license: string;
  classification: LicenseClassification;
  kind: ContentKind;
  sourceUrl: string;
  attribution: string | null;
  obligations: string[];
  /** True only for content that may be redistributed inside the CLI bundle. */
  bundleAllowed: boolean;
  /** True when the tool/content may be used at runtime under this policy. */
  usable: boolean;
  requiredUserAction: string | null;
  reason: string;
}

const ENTRY_DATA: Array<{
  id: string;
  name: string;
  license: string;
  classification: LicenseClassification;
  kind: ContentKind;
  sourceUrl: string;
}> = [
  { id: "owasp-asvs", name: "OWASP Application Security Verification Standard (ASVS)", license: "CC-BY-SA-4.0", classification: "commercial-approved", kind: "standards-guidance", sourceUrl: "https://owasp.org/www-project-application-security-verification-standard/" },
  { id: "owasp-top10", name: "OWASP Top 10", license: "CC-BY-SA-4.0 (OWASP content; GitHub metadata reports Other/NOASSERTION, repository LICENSE requires confirmation)", classification: "commercial-approved", kind: "standards-guidance", sourceUrl: "https://owasp.org/Top10/" },
  { id: "owasp-api-top10", name: "OWASP API Security Top 10", license: "CC-BY-SA-4.0 (OWASP content; GitHub metadata reports Other/NOASSERTION; repository LICENSE requires confirmation)", classification: "commercial-approved", kind: "standards-guidance", sourceUrl: "https://owasp.org/API-Security/" },
  { id: "owasp-cheatsheets", name: "OWASP Cheat Sheet Series", license: "CC-BY-SA-4.0", classification: "commercial-approved", kind: "standards-guidance", sourceUrl: "https://cheatsheetseries.owasp.org/" },
  { id: "owasp-wstg", name: "OWASP Web Security Testing Guide (WSTG)", license: "CC-BY-SA-4.0", classification: "commercial-approved", kind: "standards-guidance", sourceUrl: "https://owasp.org/www-project-web-security-testing-guide/" },
  { id: "owasp-masvs", name: "OWASP Mobile Application Security Verification Standard (MASVS)", license: "CC-BY-SA-4.0", classification: "commercial-approved", kind: "standards-guidance", sourceUrl: "https://mas.owasp.org/MASVS/" },
  { id: "owasp-mastg", name: "OWASP Mobile Application Security Testing Guide (MASTG)", license: "CC-BY-SA-4.0", classification: "commercial-approved", kind: "standards-guidance", sourceUrl: "https://mas.owasp.org/MASTG/" },
  { id: "owasp-proactive-controls", name: "OWASP Proactive Controls", license: "CC-BY-SA-4.0", classification: "commercial-approved", kind: "standards-guidance", sourceUrl: "https://owasp.org/www-project-proactive-controls/" },
  { id: "owasp-samm", name: "OWASP Software Assurance Maturity Model (SAMM)", license: "CC-BY-SA-4.0", classification: "commercial-approved", kind: "standards-guidance", sourceUrl: "https://owaspsamm.org/" },
  { id: "owasp-llm-top10", name: "OWASP Top 10 for LLM Applications", license: "CC-BY-SA-4.0 (OWASP content; GitHub metadata reports Other/NOASSERTION; repository LICENSE requires confirmation)", classification: "commercial-approved", kind: "standards-guidance", sourceUrl: "https://genai.owasp.org/llm-top-10/" },
  { id: "owasp-crs", name: "OWASP Core Rule Set (CRS)", license: "Apache-2.0", classification: "commercial-approved", kind: "runtime-ruleset", sourceUrl: "https://coreruleset.org/" },
  { id: "mitre-cwe", name: "MITRE Common Weakness Enumeration (CWE)", license: "MITRE non-exclusive royalty-free license (commercial use with copyright notice and license reproduction)", classification: "commercial-approved", kind: "taxonomy-mapping", sourceUrl: "https://cwe.mitre.org/" },
  { id: "mitre-cwe-top25", name: "CWE Top 25 Most Dangerous Software Weaknesses", license: "MITRE non-exclusive royalty-free license (same CWE terms; copyright notice required)", classification: "commercial-approved", kind: "taxonomy-mapping", sourceUrl: "https://cwe.mitre.org/top25/" },
  { id: "mitre-capec", name: "MITRE Common Attack Pattern Enumeration and Classification (CAPEC)", license: "MITRE non-exclusive royalty-free license (commercial use; reproduce MITRE copyright designation and license in copies)", classification: "commercial-approved", kind: "taxonomy-mapping", sourceUrl: "https://capec.mitre.org/" },
  { id: "mitre-attack", name: "MITRE ATT&CK", license: "MITRE ATT&CK Terms of Use (non-exclusive royalty-free license for research/development/commercial with required copyright notice)", classification: "commercial-approved", kind: "taxonomy-mapping", sourceUrl: "https://attack.mitre.org/" },
  { id: "semgrep-ce", name: "Semgrep Community Edition (Ce)", license: "LGPL-2.1", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://semgrep.dev/" },
  { id: "semgrep-rules", name: "Semgrep Community Rules", license: "Semgrep Rules License v1.0", classification: "blocked", kind: "executable-rules", sourceUrl: "https://semgrep.dev/r" },
  { id: "codeql", name: "GitHub CodeQL (queries + CLI)", license: "Repository github/codeql: MIT. CodeQL CLI binaries: GitHub CodeQL Terms and Conditions (separate license)", classification: "authorization-required", kind: "scanner-or-tool", sourceUrl: "https://codeql.github.com/" },
  { id: "sonarqube-ce", name: "SonarQube Community Build (formerly SonarQube CE)", license: "LGPL-3.0 (Community Build repo metadata); commercial editions/Pro/Enterprise are proprietary", classification: "license-review", kind: "scanner-or-tool", sourceUrl: "https://www.sonarsource.com/products/sonarqube/" },
  { id: "roslyn-analyzers", name: "Roslyn Analyzers (dotnet/roslyn-analyzers)", license: "Not detected by GitHub API (license null); repository archived=true on 2026-12-17", classification: "license-review", kind: "executable-rules", sourceUrl: "https://github.com/dotnet/roslyn-analyzers" },
  { id: "bandit", name: "Bandit", license: "Apache-2.0", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://bandit.readthedocs.io/" },
  { id: "gosec", name: "gosec (Go Security Checker)", license: "Apache-2.0", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://securego.io/" },
  { id: "findsecbugs", name: "FindSecBugs (SpotBugs plugin)", license: "LGPL-3.0", classification: "commercial-approved", kind: "executable-rules", sourceUrl: "https://find-sec-bugs.github.io/" },
  { id: "eslint-plugin-security", name: "eslint-plugin-security", license: "Apache-2.0", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://github.com/eslint-community/eslint-plugin-security" },
  { id: "eslint", name: "ESLint", license: "MIT", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://eslint.org/" },
  { id: "typescript-eslint-parser", name: "@typescript-eslint/parser", license: "MIT", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://typescript-eslint.io/packages/parser/" },
  { id: "typescript", name: "TypeScript", license: "Apache-2.0", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://www.typescriptlang.org/" },
  { id: "safe-regex", name: "safe-regex (eslint-plugin-security dependency)", license: "MIT", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://www.npmjs.com/package/safe-regex" },
  { id: "brakeman", name: "Brakeman", license: "Brakeman Public Use License (GitHub metadata reports Other/NOASSERTION)", classification: "blocked", kind: "executable-rules", sourceUrl: "https://brakemanscanner.org/" },
  { id: "osv-dev", name: "OSV.dev (Open Source Vulnerabilities)", license: "Service/repo code Apache-2.0; aggregated vulnerability data carries per-source licenses (CC-BY 4.0, CC-BY-SA 4.0, CC0 1.0, MIT, Apache-2.0, BSD, and Chainguard CC-BY-NC-ND 4.0 / Chainguard License for Commercial Scanners)", classification: "commercial-approved", kind: "data-feed", sourceUrl: "https://osv.dev/" },
  { id: "osv-scanner", name: "OSV-Scanner", license: "Apache-2.0", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://google.github.io/osv-scanner/" },
  { id: "nvd", name: "NIST National Vulnerability Database (NVD) API 2.0 / data feeds", license: "U.S. Government work/public domain in the U.S. (17 U.S.C. 105; foreign protections/exceptions may apply)", classification: "commercial-approved", kind: "data-feed", sourceUrl: "https://nvd.nist.gov/" },
  { id: "cve", name: "CVE Program / CVE List", license: "CVEProject/cve-schema repository: CC0-1.0. CVE record/list usage governed by CVE Program Terms of Use on cve.org (not machine-verified in Phase 1).", classification: "license-review", kind: "data-feed", sourceUrl: "https://www.cve.org/" },
  { id: "cisa-kev", name: "CISA Known Exploited Vulnerabilities (KEV) Catalog", license: "U.S. Government publication (CISA); public domain in U.S. generally; CISA site terms should be confirmed for attribution", classification: "commercial-approved", kind: "data-feed", sourceUrl: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog" },
  { id: "trivy", name: "Trivy", license: "Apache-2.0", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://trivy.dev/" },
  { id: "grype", name: "Grype (Anchore)", license: "Apache-2.0", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://github.com/anchore/grype" },
  { id: "pip-audit", name: "pip-audit", license: "Apache-2.0", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://pypi.org/project/pip-audit/" },
  { id: "govulncheck", name: "Go Vulnerability Database tooling (golang/vuln / govulncheck)", license: "BSD-3-Clause", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://pkg.go.dev/golang.org/x/vuln/cmd/govulncheck" },
  { id: "dependency-check", name: "OWASP Dependency-Check", license: "Apache-2.0", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://owasp.org/www-project-dependency-check/" },
  { id: "rustsec", name: "RustSec advisory database & tooling (rustsec / cargo-audit)", license: "rustsec repo GitHub license NOASSERTION/Other; advisory-db CC0-1.0 per OSV data-source docs", classification: "license-review", kind: "data-feed", sourceUrl: "https://rustsec.org/" },
  { id: "bundler-audit", name: "bundler-audit (RubySec)", license: "GPL-3.0", classification: "license-review", kind: "scanner-or-tool", sourceUrl: "https://github.com/rubysec/bundler-audit" },
  { id: "gitleaks", name: "Gitleaks", license: "MIT", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://gitleaks.io/" },
  { id: "trufflehog", name: "TruffleHog", license: "AGPL-3.0", classification: "blocked", kind: "scanner-or-tool", sourceUrl: "https://trufflesecurity.com/trufflehog" },
  { id: "detect-secrets", name: "detect-secrets (Yelp)", license: "Apache-2.0", classification: "commercial-approved", kind: "executable-rules", sourceUrl: "https://github.com/Yelp/detect-secrets" },
  { id: "checkov", name: "Checkov (Prisma Cloud / Bridgecrew)", license: "Apache-2.0", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://www.checkov.io/" },
  { id: "kics", name: "KICS (Keeping Infrastructure as Code Secure)", license: "Apache-2.0", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://www.kics.io/" },
  { id: "kubescape", name: "Kubescape", license: "Apache-2.0", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://kubescape.io/" },
  { id: "kube-bench", name: "kube-bench", license: "Apache-2.0", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://github.com/aquasecurity/kube-bench" },
  { id: "prowler", name: "Prowler", license: "Apache-2.0", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://prowler.com/" },
  { id: "openscap", name: "OpenSCAP", license: "LGPL-2.1", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://www.open-scap.org/" },
  { id: "zap", name: "OWASP ZAP (Zed Attack Proxy)", license: "Apache-2.0", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://www.zaproxy.org/" },
  { id: "nuclei-templates", name: "Nuclei Templates (ProjectDiscovery)", license: "MIT (templates repo); Nuclei engine is separate MIT project", classification: "commercial-approved", kind: "templates", sourceUrl: "https://docs.projectdiscovery.io/templates" },
  { id: "testssl", name: "testssl.sh", license: "GPL-2.0", classification: "license-review", kind: "scanner-or-tool", sourceUrl: "https://testssl.sh/" },
  { id: "mobsf", name: "Mobile Security Framework (MobSF)", license: "GPL-3.0", classification: "license-review", kind: "scanner-or-tool", sourceUrl: "https://mobsf.github.io/docs/" },
  { id: "android-ios-checks", name: "Native mobile platform analyzers (Android Lint / Xcode Analyze and platform checks)", license: "Android tools/AGP: Apache-2.0 (verify component); Apple Xcode/CLT: proprietary Apple license", classification: "authorization-required", kind: "executable-rules", sourceUrl: "https://developer.android.com/studio/write/lint" },
  { id: "cis-benchmarks", name: "CIS Benchmarks (Center for Internet Security)", license: "CIS Benchmarks license: free PDF download for non-commercial use only; commercial use/redistribution requires CIS permission/license", classification: "authorization-required", kind: "standards-guidance", sourceUrl: "https://www.cisecurity.org/cis-benchmarks" },
  { id: "nist-ssdf", name: "NIST Secure Software Development Framework (SSDF) SP 800-218", license: "U.S. Government work not subject to copyright in the United States (17 U.S.C. 105)", classification: "commercial-approved", kind: "standards-guidance", sourceUrl: "https://csrc.nist.gov/pubs/sp/800/218/final" },
  { id: "openssf-scorecard", name: "OpenSSF Scorecard", license: "Apache-2.0", classification: "commercial-approved", kind: "scanner-or-tool", sourceUrl: "https://scorecard.dev/" },
  { id: "slsa", name: "SLSA (Supply-chain Levels for Software Artifacts)", license: "Community Specification License 1.0 (GitHub metadata reports Other/NOASSERTION)", classification: "license-review", kind: "standards-guidance", sourceUrl: "https://slsa.dev/" },
  { id: "codrevia-native", name: "Codrevia native deterministic rule catalogs (internal baseline)", license: "Codrevia proprietary/internal", classification: "internal-approved", kind: "internal-baseline", sourceUrl: "internal Data Plane repository (not public)" },
  { id: "codrevia-instructions", name: "Codrevia AI review instruction packs (Markdown instruction files)", license: "Codrevia proprietary/internal", classification: "internal-approved", kind: "standards-guidance", sourceUrl: "internal Data Plane repository (rules/** and .github/instructions/**)" },
  // Phase 2/3 Codrevia-owned content and engine rule packs (not separate inventory sources).
  { id: "codrevia-owned-semgrep-rules", name: "Codrevia-owned bundled Semgrep rules", license: "Codrevia proprietary/internal", classification: "internal-approved", kind: "internal-rules", sourceUrl: "internal Data Plane repository (rules/semgrep/codrevia-local.yml)" },
  { id: "codrevia-engine-bundle", name: "Codrevia CLI scanner engine bundle", license: "Codrevia proprietary/internal", classification: "internal-approved", kind: "internal-code", sourceUrl: "internal Data Plane repository (src/lib/security-tools)" },
  { id: "codrevia-mapping-catalog", name: "Codrevia curated CWE/OWASP/CAPEC/ATT&CK mapping references", license: "Codrevia proprietary/internal; references MITRE and OWASP taxonomy labels with attribution", classification: "internal-approved", kind: "taxonomy-mapping", sourceUrl: "internal Data Plane repository (src/lib/security-tools/intelligence-mappings.ts)" },
  { id: "codrevia-kev-cache", name: "Codrevia local CISA KEV cache metadata", license: "U.S. Government publication (CISA); cache stored locally, not bundled", classification: "commercial-approved", kind: "data-feed", sourceUrl: "https://www.cisa.gov/known-exploited-vulnerabilities-catalog" },
  { id: "codrevia-eslint-wrapper", name: "Codrevia-managed eslint-plugin-security runner wrapper", license: "Codrevia proprietary/internal", classification: "internal-approved", kind: "internal-code", sourceUrl: "internal Data Plane repository (src/lib/security-tools/wrappers/eslint-plugin-security-runner.mjs)" },
  { id: "bandit-rules", name: "Bandit built-in Python security rules", license: "Apache-2.0 (part of Bandit)", classification: "commercial-approved", kind: "executable-rules", sourceUrl: "https://bandit.readthedocs.io/" },
  { id: "gosec-rules", name: "gosec built-in Go security rules", license: "Apache-2.0 (part of gosec)", classification: "commercial-approved", kind: "executable-rules", sourceUrl: "https://securego.io/" },
  { id: "eslint-plugin-security-rules", name: "eslint-plugin-security built-in rules", license: "Apache-2.0 (part of eslint-plugin-security)", classification: "commercial-approved", kind: "executable-rules", sourceUrl: "https://github.com/eslint-community/eslint-plugin-security" },
  { id: "kics-queries", name: "KICS built-in IaC queries", license: "Apache-2.0 (part of KICS)", classification: "commercial-approved", kind: "executable-rules", sourceUrl: "https://www.kics.io/" },
  { id: "checkov-policies", name: "Checkov built-in IaC policies", license: "Apache-2.0 (part of Checkov)", classification: "commercial-approved", kind: "executable-rules", sourceUrl: "https://www.checkov.io/" },
];

function obligationsFor(entry: { license: string; classification: LicenseClassification; kind: ContentKind }): { attribution: string | null; obligations: string[]; reason: string; requiredUserAction: string | null } {
  const license = entry.license;
  const obligations: string[] = [];
  let attribution: string | null = null;

  if (entry.classification === "internal-approved") {
    return { attribution: null, obligations: ["Codrevia internal content; do not publish or sublicense."], reason: "Codrevia-owned content approved for the commercial CLI bundle.", requiredUserAction: null };
  }
  if (entry.classification === "blocked") {
    return {
      attribution: null,
      obligations: ["Do not bundle, download or execute."],
      reason: "Blocked by Phase 1 source policy (licence/terms incompatible with the commercial bundle).",
      requiredUserAction: "No action available; choose an approved alternative.",
    };
  }
  if (entry.classification === "authorization-required") {
    return {
      attribution: null,
      obligations: ["Obtain explicit permission/licence acceptance before use."],
      reason: "Requires operator or licensor authorization before use or redistribution.",
      requiredUserAction: "Review the official terms and obtain permission/accept the licence before enabling this content.",
    };
  }
  if (entry.classification === "license-review") {
    return {
      attribution: null,
      obligations: ["Do not bundle or enable until licence review is recorded."],
      reason: "Licence metadata is unclear, copyleft, or unverified.",
      requiredUserAction: "Record a licence review decision before enabling this content.",
    };
  }

  // commercial-approved
  if (/CC-BY-SA/i.test(license)) {
    attribution = "OWASP (CC-BY-SA-4.0)";
    obligations.push("Attribute OWASP and link the licence; share-alike applies to redistributed adaptations.");
    obligations.push("Reference category labels only; do not copy full OWASP texts into the bundle.");
  } else if (/MITRE/i.test(license)) {
    attribution = "© MITRE Corporation. Used with permission under the MITRE licence/terms of use.";
    obligations.push("Reproduce the MITRE copyright designation and licence notice where MITRE content is redistributed.");
    obligations.push("Reference CWE/CAPEC/ATT&CK identifiers only; do not bundle MITRE datasets.");
  } else if (/Apache-2\.0/i.test(license)) {
    attribution = "Upstream project contributors (Apache-2.0).";
    obligations.push("Preserve licence and NOTICE attribution when redistributing the tool/rule pack; engines are installed separately, not bundled.");
  } else if (/\bMIT\b/i.test(license)) {
    attribution = "Upstream project contributors (MIT).";
    obligations.push("Preserve copyright and licence notice when redistributing; engines are installed separately, not bundled.");
  } else if (/LGPL/i.test(license)) {
    attribution = "Upstream project contributors (LGPL).";
    obligations.push("Invoke the engine as a separate process; preserve licence notice and offer source for any modifications.");
  } else if (/BSD/i.test(license)) {
    attribution = "Upstream project contributors (BSD).";
    obligations.push("Preserve copyright and licence notice when redistributing.");
  } else if (/CISA|U\.S\. Government/i.test(license)) {
    attribution = "CISA / U.S. Government publication.";
    obligations.push("Attribute CISA; confirm CISA site terms before redistributing catalog data. Cache locally, do not bundle.");
  } else if (/CC0/i.test(license)) {
    attribution = null;
    obligations.push("No copyright restrictions; retain provenance metadata.");
  } else {
    attribution = "Upstream project";
    obligations.push("Preserve upstream licence and attribution metadata.");
  }
  return {
    attribution,
    obligations,
    reason: "Permitted for commercial use subject to the recorded attribution/obligation notes.",
    requiredUserAction: null,
  };
}

export const CONTENT_POLICY_REGISTRY: readonly ContentPolicyRecord[] = ENTRY_DATA.map((entry) => {
  const meta = obligationsFor(entry);
  const bundleAllowed = entry.classification === "internal-approved" || entry.classification === "commercial-approved";
  return {
    ...entry,
    ...meta,
    bundleAllowed,
    usable: entry.classification === "internal-approved" || entry.classification === "commercial-approved",
  };
});

const BY_ID = new Map(CONTENT_POLICY_REGISTRY.map((record) => [record.id, record]));

export const BUNDLE_ALLOWED_CLASSIFICATIONS: readonly LicenseClassification[] = ["internal-approved", "commercial-approved"];

export function getContentPolicy(id: string): ContentPolicyRecord | null {
  return BY_ID.get(id) ?? null;
}

export function requireContentPolicy(id: string): ContentPolicyRecord {
  const record = BY_ID.get(id);
  if (!record) throw new Error(`content policy gate: unknown content id "${id}"`);
  return record;
}

/** Content IDs that are part of the CLI engine bundle (Codrevia-owned only). */
export const CLI_BUNDLE_CONTENT_IDS = [
  "codrevia-engine-bundle",
  "codrevia-native",
  "codrevia-owned-semgrep-rules",
  "codrevia-mapping-catalog",
  "codrevia-eslint-wrapper",
] as const;

export interface BundlePolicyViolation {
  id: string;
  classification: string;
  reason: string;
}

export interface BundlePolicyResult {
  allowed: boolean;
  violations: BundlePolicyViolation[];
  records: ContentPolicyRecord[];
}

/**
 * Check that every proposed bundle entry is approved for commercial
 * redistribution. Unknown entries are rejected: an unnoticed new rule pack or
 * dataset cannot slip into the bundle without a classification.
 */
export function evaluateBundlePolicy(entries: Array<string | { id?: string; classification?: string; sourceUrl?: string | null }>): BundlePolicyResult {
  const violations: BundlePolicyViolation[] = [];
  const records: ContentPolicyRecord[] = [];
  for (const entry of entries) {
    if (typeof entry === "string") {
      const record = BY_ID.get(entry);
      if (!record) {
        violations.push({ id: entry, classification: "unclassified", reason: "content is not classified in the licence policy registry" });
        continue;
      }
      records.push(record);
      if (!BUNDLE_ALLOWED_CLASSIFICATIONS.includes(record.classification) || !record.bundleAllowed) {
        violations.push({ id: record.id, classification: record.classification, reason: record.reason });
      }
      continue;
    }
    const id = entry.id ?? "<anonymous>";
    if (!entry.classification) {
      violations.push({ id, classification: "missing-classification", reason: "bundle entry has no licence classification" });
      continue;
    }
    if (!BUNDLE_ALLOWED_CLASSIFICATIONS.includes(entry.classification as LicenseClassification)) {
      violations.push({ id, classification: entry.classification, reason: `classification ${entry.classification} is not allowed in a commercial bundle` });
      continue;
    }
    if (entry.sourceUrl && /(?:semgrep\.dev\/r|cis-benchmarks|brakeman|trufflehog|codeql)/i.test(entry.sourceUrl)) {
      violations.push({ id, classification: entry.classification, reason: `source URL is on a restricted list: ${entry.sourceUrl}` });
      continue;
    }
    const record = BY_ID.get(id);
    if (record && !BUNDLE_ALLOWED_CLASSIFICATIONS.includes(record.classification)) {
      violations.push({ id, classification: record.classification, reason: `registry classification ${record.classification} overrides the proposed classification` });
      continue;
    }
    if (record) records.push(record);
  }
  return { allowed: violations.length === 0, violations, records };
}

export function assertBundleAllowed(entries: Array<string | { id?: string; classification?: string; sourceUrl?: string | null }>): ContentPolicyRecord[] {
  const result = evaluateBundlePolicy(entries);
  if (!result.allowed) {
    const summary = result.violations.map((violation) => `${violation.id} (${violation.classification}): ${violation.reason}`).join("; ");
    throw new Error(`licence/content policy gate rejected bundle content: ${summary}`);
  }
  return result.records;
}

/** Manifest block written into the CLI engine manifest for auditability. */
export function bundlePolicyManifest(ids: readonly string[] = CLI_BUNDLE_CONTENT_IDS): Array<Record<string, unknown>> {
  return assertBundleAllowed([...ids]).map((record) => ({
    id: record.id,
    name: record.name,
    license: record.license,
    classification: record.classification,
    sourceUrl: record.sourceUrl,
    attribution: record.attribution,
    obligations: record.obligations,
  }));
}

/** Engine ↔ content classification for the Phase 3 engines. */
export const ENGINE_CONTENT_POLICY: Record<string, { engine: string; rules: string; licenseClassification: LicenseClassification; rulesLicenseClassification: LicenseClassification; commercialEligibility: "eligible" | "requires-review" | "not-eligible" }> = {
  semgrep: { engine: "semgrep-ce", rules: "codrevia-owned-semgrep-rules", licenseClassification: "commercial-approved", rulesLicenseClassification: "internal-approved", commercialEligibility: "eligible" },
  trivy: { engine: "trivy", rules: "trivy", licenseClassification: "commercial-approved", rulesLicenseClassification: "commercial-approved", commercialEligibility: "eligible" },
  gitleaks: { engine: "gitleaks", rules: "gitleaks", licenseClassification: "commercial-approved", rulesLicenseClassification: "commercial-approved", commercialEligibility: "eligible" },
  "osv-scanner": { engine: "osv-scanner", rules: "osv-scanner", licenseClassification: "commercial-approved", rulesLicenseClassification: "commercial-approved", commercialEligibility: "eligible" },
  bandit: { engine: "bandit", rules: "bandit-rules", licenseClassification: "commercial-approved", rulesLicenseClassification: "commercial-approved", commercialEligibility: "eligible" },
  gosec: { engine: "gosec", rules: "gosec-rules", licenseClassification: "commercial-approved", rulesLicenseClassification: "commercial-approved", commercialEligibility: "eligible" },
  "eslint-plugin-security": { engine: "eslint-plugin-security", rules: "eslint-plugin-security-rules", licenseClassification: "commercial-approved", rulesLicenseClassification: "commercial-approved", commercialEligibility: "eligible" },
  checkov: { engine: "checkov", rules: "checkov-policies", licenseClassification: "commercial-approved", rulesLicenseClassification: "commercial-approved", commercialEligibility: "eligible" },
};
