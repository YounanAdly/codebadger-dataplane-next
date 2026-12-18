// benchmarks/real/expectations.ts
/**
 * Ground-truth expectations for the Phase 3.1 real-engine benchmark.
 *
 * Every expectation is explicit: rule id, repo-relative fixture path, line and
 * normalized severity. `expected` contains the ground-truth findings that map
 * to vulnerabilities or clearly bad configuration intentionally present in the
 * vulnerable fixture.
 *
 * Real engines also emit generic hardening / heuristic findings that are not
 * proof of the fixture's intentional vulnerability (for example Bandit B404
 * "subprocess imported" or Checkov's S3 logging checks). Those are listed
 * explicitly in `advisories` with a reason. They are NEVER silently dropped:
 *  - core metrics count only `expected` as TP and unmatched findings as FP;
 *  - `advisoryFindings` and `secureAdvisoryFindings` are reported separately;
 *  - raw metrics count matched advisories as neither TP nor FP, and the report
 *    also exposes `rawFindings` vs `expected` so nothing is hidden.
 *
 * A finding that matches neither `expected` nor `advisories` is a false
 * positive (including any finding on a secure fixture). A missing `expected`
 * finding is a false negative. Advisories are matched on rule/file/line/severity
 * too, so version drift surfaces as an unexpected finding rather than being
 * silently accepted.
 */

import type { NormalizedFinding, ScanProfile } from "../../src/lib/security-tools/types.ts";

export interface ExpectedFinding {
  ruleId: string;
  file: string;
  line: number;
  severity: NormalizedFinding["severity"];
}

export interface AdvisoryFinding extends ExpectedFinding {
  reason: string;
}

export interface BenchmarkSubfixture {
  id: string;
  /** Path relative to the Data Plane repository root. */
  target: string;
  expected: ExpectedFinding[];
  advisories?: AdvisoryFinding[];
  /** Secure fixture files relative to the scanned target. */
  secureFiles: string[];
}

export interface RealEngineBenchmarkCase {
  id: string;
  label: string;
  engine: "native" | "bandit" | "gosec" | "eslint-plugin-security" | "checkov" | "semgrep";
  kind: "native" | "real-engine";
  expectedVersion: string | null;
  selection: {
    engines: string;
    profile: ScanProfile;
    skipNative: boolean;
    offline: boolean;
  };
  /** Optional rules path relative to the Data Plane repository root. */
  semgrepRules?: string;
  /** Copy the fixture files to a temp directory before scanning (no `tests/` path). */
  stageFixturesFrom?: string;
  subfixtures: BenchmarkSubfixture[];
}

const synthetic = "benchmarks/synthetic";

function exp(ruleId: string, file: string, line: number, severity: NormalizedFinding["severity"]): ExpectedFinding {
  return { ruleId, file, line, severity };
}

function adv(reason: string, ruleId: string, file: string, line: number, severity: NormalizedFinding["severity"]): AdvisoryFinding {
  return { ruleId, file, line, severity, reason };
}

const NATIVE_SUBFIXTURES: BenchmarkSubfixture[] = [
  {
    id: "native-python",
    target: `${synthetic}/python`,
    expected: [exp("sec-cmdi-python-shell", "vulnerable/app.py", 5, "critical")],
    secureFiles: ["secure/app.py"],
  },
  {
    id: "native-go",
    target: `${synthetic}/go`,
    expected: [exp("sec-cmdi-go-java-ruby", "vulnerable/main.go", 10, "critical")],
    secureFiles: ["secure/main.go"],
  },
  {
    id: "native-js-ts",
    target: `${synthetic}/js-ts`,
    expected: [
      exp("sec-xss-dom-sink", "vulnerable/app.ts", 4, "high"),
      exp("sec-codei-js-eval", "vulnerable/app.ts", 12, "critical"),
    ],
    secureFiles: ["secure/app.ts"],
  },
  {
    id: "native-dotnet",
    target: `${synthetic}/dotnet`,
    expected: [exp("sec-sqli-dotnet-raw", "vulnerable/Program.cs", 7, "critical")],
    secureFiles: ["secure/Program.cs"],
  },
  {
    id: "native-terraform",
    target: `${synthetic}/terraform`,
    expected: [
      exp("sec-iac-cloud-overpermissive", "vulnerable/main.tf", 3, "high"),
      exp("sec-iac-cloud-overpermissive", "vulnerable/main.tf", 12, "high"),
    ],
    secureFiles: ["secure/main.tf"],
  },
  {
    id: "native-docker",
    target: `${synthetic}/docker`,
    expected: [
      exp("sec-docker-insecure-config", "vulnerable/Dockerfile", 2, "high"),
      exp("sec-supply-chain-curl-pipe-shell", "vulnerable/Dockerfile", 3, "high"),
    ],
    secureFiles: ["secure/Dockerfile"],
  },
  {
    id: "native-k8s",
    target: `${synthetic}/k8s`,
    expected: [
      exp("sec-k8s-privileged-pod", "vulnerable/deployment.yaml", 15, "critical"),
      exp("sec-k8s-privileged-pod", "vulnerable/deployment.yaml", 20, "critical"),
      exp("sec-k8s-privileged-pod", "vulnerable/deployment.yaml", 21, "critical"),
    ],
    secureFiles: ["secure/deployment.yaml"],
  },
];

const BUCKET_ADVISORY_RULES = [
  "CKV2_AWS_62",
  "CKV2_AWS_6",
  "CKV2_AWS_61",
  "CKV_AWS_18",
  "CKV_AWS_145",
  "CKV_AWS_144",
  "CKV_AWS_21",
];

/** Checkov Terraform checks that are generic hardening / documentation policies. */
const TERRAFORM_ADVISORIES: AdvisoryFinding[] = [
  ...BUCKET_ADVISORY_RULES.map((ruleId) =>
    adv("generic S3 hardening policy; not the fixture's public-read vulnerability", ruleId, "vulnerable/main.tf", 1, "medium"),
  ),
  adv("security-group description policy; not the fixture's open-ingress vulnerability", "CKV_AWS_23", "vulnerable/main.tf", 6, "medium"),
  adv("generic VPC/S3 policy; not introduced by the fixture's two bad settings", "CKV2_AWS_5", "vulnerable/main.tf", 6, "medium"),
];

const TERRAFORM_SECURE_ADVISORIES: AdvisoryFinding[] = [
  ...BUCKET_ADVISORY_RULES.map((ruleId) =>
    adv("generic hardening policy emitted on the restricted fixture; not an introduced vulnerability", ruleId, "secure/main.tf", 1, "medium"),
  ),
  adv("security-group description policy on the restricted fixture", "CKV_AWS_23", "secure/main.tf", 6, "medium"),
  adv("generic VPC/S3 policy on the restricted fixture", "CKV2_AWS_5", "secure/main.tf", 6, "medium"),
];

const CHECKOV_DOCKER_EXPECTED: ExpectedFinding[] = [
  exp("CKV_DOCKER_2", "vulnerable/Dockerfile", 1, "medium"),
  exp("CKV_DOCKER_8", "vulnerable/Dockerfile", 2, "medium"),
  exp("CKV_DOCKER_1", "vulnerable/Dockerfile", 4, "medium"),
];

const K8S_CORE_RULES = [
  "CKV_K8S_14", // image tag latest
  "CKV_K8S_16", // privileged container
  "CKV_K8S_19", // host network namespace
  "CKV_K8S_23", // root container
];

const K8S_VULNERABLE_ADVISORY_RULES = [
  "CKV2_K8S_6",
  "CKV_K8S_37",
  "CKV_K8S_31",
  "CKV_K8S_8",
  "CKV_K8S_12",
  "CKV_K8S_20",
  "CKV_K8S_13",
  "CKV_K8S_40",
  "CKV_K8S_10",
  "CKV_K8S_16",
  "CKV_K8S_22",
  "CKV_K8S_9",
  "CKV_K8S_28",
  "CKV_K8S_29",
  "CKV_K8S_38",
  "CKV_K8S_21",
  "CKV_K8S_43",
  "CKV_K8S_11",
];

const K8S_SECURE_ADVISORY_RULES = [
  "CKV2_K8S_6",
  "CKV_K8S_8",
  "CKV_K8S_15",
  "CKV_K8S_40",
  "CKV_K8S_9",
  "CKV_K8S_21",
  "CKV_K8S_43",
];

const K8S_ADVISORIES: AdvisoryFinding[] = [
  ...K8S_VULNERABLE_ADVISORY_RULES.filter((rule) => !K8S_CORE_RULES.includes(rule)).map((ruleId) =>
    adv("generic Kubernetes hardening policy; not one of the fixture's four intentional vulnerabilities", ruleId, "vulnerable/deployment.yaml", 1, "medium"),
  ),
  ...K8S_SECURE_ADVISORY_RULES.map((ruleId) =>
    adv("generic hardening policy emitted on the hardened fixture; not an introduced vulnerability", ruleId, "secure/deployment.yaml", 1, "medium"),
  ),
];

const SEMGREP_EXPECTED: ExpectedFinding[] = [
  exp("codrevia-child-process-shell-string", "codrevia-child-process-shell-string.positive.js", 1, "high"),
  exp("codrevia-client-controlled-role", "codrevia-client-controlled-role.positive.js", 1, "medium"),
  exp("codrevia-command-injection-request-input", "codrevia-command-injection-request-input.positive.js", 1, "high"),
  // The command-injection fixture also matches the broader child_process rule.
  // Expectations count raw rule hits (14); correlation merges these two CWE-78
  // hits on the same file/line into one finding and keeps both rule IDs and raw
  // provenance entries (verified by tests/phase2-phase3.test.ts).
  exp("codrevia-child-process-shell-string", "codrevia-command-injection-request-input.positive.js", 1, "high"),
  exp("codrevia-eval-dynamic-input", "codrevia-eval-dynamic-input.positive.js", 1, "high"),
  exp("codrevia-innerhtml-from-variable", "codrevia-innerhtml-from-variable.positive.js", 1, "medium"),
  exp("codrevia-insecure-file-permissions", "codrevia-insecure-file-permissions.positive.js", 1, "medium"),
  exp("codrevia-jwt-verify-missing-claim-binding", "codrevia-jwt-verify-missing-claim-binding.positive.js", 2, "medium"),
  exp("codrevia-path-traversal-request-file", "codrevia-path-traversal-request-file.positive.js", 1, "high"),
  exp("codrevia-secret-logging", "codrevia-secret-logging.positive.js", 1, "medium"),
  exp("codrevia-ssrf-request-url-fetch", "codrevia-ssrf-request-url-fetch.positive.js", 1, "high"),
  exp("codrevia-tenant-query-missing-tenant-scope", "codrevia-tenant-query-missing-tenant-scope.positive.js", 1, "high"),
  exp("codrevia-unsafe-tls-config", "codrevia-unsafe-tls-config.positive.js", 1, "high"),
  exp("codrevia-untrusted-deserialization", "codrevia-untrusted-deserialization.positive.js", 1, "high"),
];

const SEMGREP_SECURE_FILES = [
  "codrevia-child-process-shell-string.negative.js",
  "codrevia-client-controlled-role.negative.js",
  "codrevia-command-injection-request-input.negative.js",
  "codrevia-eval-dynamic-input.negative.js",
  "codrevia-innerhtml-from-variable.negative.js",
  "codrevia-insecure-file-permissions.negative.js",
  "codrevia-jwt-verify-missing-claim-binding.negative.js",
  "codrevia-path-traversal-request-file.negative.js",
  "codrevia-secret-logging.negative.js",
  "codrevia-ssrf-request-url-fetch.negative.js",
  "codrevia-tenant-query-missing-tenant-scope.negative.js",
  "codrevia-unsafe-tls-config.negative.js",
  "codrevia-untrusted-deserialization.negative.js",
];

export const REAL_ENGINE_BENCHMARK_CASES: RealEngineBenchmarkCase[] = [
  {
    id: "native-rules",
    label: "Codrevia native rules (7 synthetic categories)",
    engine: "native",
    kind: "native",
    expectedVersion: null,
    selection: { engines: "none", profile: "light", skipNative: false, offline: true },
    subfixtures: NATIVE_SUBFIXTURES,
  },
  {
    id: "bandit-python",
    label: "Bandit 1.9.4 (Python)",
    engine: "bandit",
    kind: "real-engine",
    expectedVersion: "1.9.4",
    selection: { engines: "bandit", profile: "light", skipNative: true, offline: true },
    subfixtures: [
      {
        id: "python",
        target: `${synthetic}/python`,
        expected: [
          exp("B602", "vulnerable/app.py", 5, "high"),
          exp("B608", "vulnerable/app.py", 10, "medium"),
        ],
        advisories: [
          adv("blacklist import subprocess warning; not a vulnerability by itself", "B404", "vulnerable/app.py", 1, "low"),
          adv("blacklist import subprocess warning; not a vulnerability by itself", "B404", "secure/app.py", 1, "low"),
          adv("subprocess call warning on the safe shell=False fixture; not an introduced vulnerability", "B603", "secure/app.py", 5, "low"),
        ],
        secureFiles: ["secure/app.py"],
      },
    ],
  },
  {
    id: "gosec-go",
    label: "gosec 2.30.0 (Go)",
    engine: "gosec",
    kind: "real-engine",
    expectedVersion: "2.30.0",
    selection: { engines: "gosec", profile: "light", skipNative: true, offline: true },
    subfixtures: [
      {
        id: "go",
        target: `${synthetic}/go`,
        expected: [exp("G204", "vulnerable/main.go", 10, "medium")],
        advisories: [
          adv(
            "gosec G702 taint analysis flags exec.Command(\"echo\", input) on the safe fixture (constant binary, no shell); documented heuristic finding, raw severity preserved",
            "G702",
            "secure/main.go",
            10,
            "high",
          ),
          adv(
            "gosec G204 flags the same safe exec.Command call; correlation merges it into the G702 finding provenance on the same line",
            "G204",
            "secure/main.go",
            10,
            "medium",
          ),
        ],
        secureFiles: ["secure/main.go"],
      },
    ],
  },
  {
    id: "eslint-plugin-security-js-ts",
    label: "eslint-plugin-security 4.2.1 via managed wrapper (JS/TS)",
    engine: "eslint-plugin-security",
    kind: "real-engine",
    expectedVersion: "4.2.1",
    selection: { engines: "eslint-plugin-security", profile: "light", skipNative: true, offline: true },
    subfixtures: [
      {
        id: "js-ts",
        target: `${synthetic}/js-ts`,
        expected: [
          exp("security/detect-child-process", "vulnerable/app.ts", 8, "low"),
          exp("security/detect-eval-with-expression", "vulnerable/app.ts", 12, "low"),
        ],
        secureFiles: ["secure/app.ts"],
      },
    ],
  },
  {
    id: "checkov-terraform",
    label: "Checkov 3.4.15 (Terraform)",
    engine: "checkov",
    kind: "real-engine",
    expectedVersion: "3.4.15",
    selection: { engines: "checkov", profile: "light", skipNative: true, offline: true },
    subfixtures: [
      {
        id: "terraform",
        target: `${synthetic}/terraform`,
        expected: [
          exp("CKV_AWS_20", "vulnerable/main.tf", 1, "medium"),
          exp("CKV_AWS_24", "vulnerable/main.tf", 6, "medium"),
        ],
        advisories: [...TERRAFORM_ADVISORIES, ...TERRAFORM_SECURE_ADVISORIES],
        secureFiles: ["secure/main.tf"],
      },
    ],
  },
  {
    id: "checkov-docker",
    label: "Checkov 3.4.15 (Dockerfile)",
    engine: "checkov",
    kind: "real-engine",
    expectedVersion: "3.4.15",
    selection: { engines: "checkov", profile: "light", skipNative: true, offline: true },
    subfixtures: [
      {
        id: "docker",
        target: `${synthetic}/docker`,
        expected: CHECKOV_DOCKER_EXPECTED,
        secureFiles: ["secure/Dockerfile"],
      },
    ],
  },
  {
    id: "checkov-k8s",
    label: "Checkov 3.4.15 (Kubernetes)",
    engine: "checkov",
    kind: "real-engine",
    expectedVersion: "3.4.15",
    selection: { engines: "checkov", profile: "light", skipNative: true, offline: true },
    subfixtures: [
      {
        id: "k8s",
        target: `${synthetic}/k8s`,
        expected: K8S_CORE_RULES.map((ruleId) => exp(ruleId, "vulnerable/deployment.yaml", 1, "medium")),
        advisories: K8S_ADVISORIES,
        secureFiles: ["secure/deployment.yaml"],
      },
    ],
  },
  {
    id: "semgrep-owned-rules",
    label: "Semgrep 1.189.0 (13 Codrevia-owned rules x 26 fixtures)",
    engine: "semgrep",
    kind: "real-engine",
    expectedVersion: "1.189.0",
    selection: { engines: "semgrep", profile: "light", skipNative: true, offline: true },
    semgrepRules: "rules/semgrep/codrevia-local.yml",
    stageFixturesFrom: "rules/semgrep/tests",
    subfixtures: [
      {
        id: "codrevia-owned-fixtures",
        target: "rules/semgrep/tests",
        expected: SEMGREP_EXPECTED,
        secureFiles: SEMGREP_SECURE_FILES,
      },
    ],
  },
];

export function benchmarkCaseFor(id: string): RealEngineBenchmarkCase {
  const found = REAL_ENGINE_BENCHMARK_CASES.find((entry) => entry.id === id);
  if (!found) throw new Error(`unknown real-engine benchmark case: ${id}`);
  return found;
}
