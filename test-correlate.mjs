// Test script to verify correlateFindings behavior - replicating the adversarial test
import { correlateFindings } from './src/lib/security-tools/finding-correlator.ts';

// Replicate sampleFinding from tests/phase2-phase3.test.ts
// (with the fixed version that generates unique fingerprints)
function sampleFinding(overrides) {
  const defaultId = overrides.id ?? 'id-' + Date.now().toString(36).slice(-5);
  const fingerprintBase = [
    defaultId,
    overrides.cwe?.join(',') ?? 'none',
    overrides.title ?? 'unnamed',
    overrides.file ?? 'unknown',
    overrides.line?.toString() ?? '0',
    overrides.source ?? 'external-scanner',
  ].join('|');
  const fingerprint = 'fp-' + fingerprintBase.substring(0, 32);

  return {
    id: defaultId,
    fingerprint,
    source: overrides.source ?? 'external-scanner',
    nativeRuleId: overrides.nativeRuleId ?? null,
    provenance: overrides.provenance ?? [{ tool: 'trivy', toolVersion: '0.77.0', toolRuleId: 'CVE-X' }],
    file: overrides.file ?? 'src/a.js',
    line: overrides.line ?? 10,
    severity: overrides.severity ?? 'high',
    confidence: overrides.confidence ?? 'high',
    cwe: overrides.cwe ?? ['CWE-79'],
    cve: overrides.cve ?? ['CVE-2099-0001'],
    cvss: overrides.cvss ?? 7.5,
    title: overrides.title ?? 'Test finding',
    description: overrides.description ?? 'Synthetic finding.',
    evidence: overrides.evidence ?? null,
    remediation: overrides.remediation ?? 'Fix it.',
    references: overrides.references ?? [],
    validation: overrides.validation ?? 'confirmed',
    ...overrides,
  };
}

// FAMILY_PATTERNS and other functions from the correlator (simplified)
const FAMILY_PATTERNS = [
  { family: 'sql-injection', patterns: [/sql[-_ ]?injection/i, /sqli/i, /raw[-_ ]?sql/i, /fromsqlraw/i, /fromsqlinterpolated/i, /sec-dataflow-dotnet-sql/i] },
  { family: 'command-injection', patterns: [/command[-_ ]?injection/i, /process[-_ ]?shell/i, /os[-_ ]?command/i, /shell[-_ ]?(?:exec|command|string|injection)/i, /sec-injection-dotnet-process-shell/i, /child[-_ ]?process[-_ ]?shell/i] },
];

function ruleIdsOf(finding) {
  return [
    finding.nativeRuleId,
    finding.originalRuleId,
    ...(finding.provenance || []).map(p => p.toolRuleId)
  ].filter(v => typeof v === 'string' && v);
}

function findingFamily(finding) {
  const ruleIds = ruleIdsOf(finding);
  if (ruleIds.length === 0) return null;
  const ruleText = ruleIds.join(' ');
  for (const entry of FAMILY_PATTERNS) {
    if (entry.patterns.some((pattern) => pattern.test(ruleText))) {
      return { family: entry.family, evidenceBacked: true };
    }
  }
  return null;
}

function cweCompatible(a, b) {
  const left = a.cwe;
  const right = b.cwe;
  if (left.length === 0 || right.length === 0) return true;
  return left.some((cwe) => right.includes(cwe));
}

function semanticRootKey(finding) {
  const family = findingFamily(finding);
  if (!family) return null;
  return 'loc|' + family.family + '|' + finding.file + '|' + finding.line;
}

function sharesEvidenceToken(a, b) {
  return false;
}

function semanticMatchScore(left, right) {
  if (!cweCompatible(left, right)) return 0;
  const leftFamily = findingFamily(left);
  const rightFamily = findingFamily(right);
  const leftRules = ruleIdsOf(left);
  const rightRules = ruleIdsOf(right);
  const sameRule = leftRules.some((rule) => rightRules.includes(rule));
  const sameFile = left.file === right.file;
  const lineDelta = Math.abs(left.line - right.line);
  const sharedToken = sharesEvidenceToken(left, right);

  const familyMatch = Boolean(leftFamily && rightFamily && leftFamily.family === rightFamily.family);
  if (!familyMatch && !sameRule) return 0;
  if (!familyMatch && sameRule && !sharedToken && !(sameFile && left.line === right.line)) return 0;

  // Both have no analysis - skip to end
  return 0;
}

function sortedUnique(...lists) {
  const out = new Set();
  for (const list of lists) {
    for (const value of list ?? []) if (typeof value === "string" && value) out.add(value);
  }
  return [...out].sort();
}

// Create the test findings (like the adversarial tests - adjacent SQLi different sources/sinks)
const first = sampleFinding({ id: 'a', cwe: ['CWE-78'], severity: 'high', title: 'SQLi v1' });
const second = sampleFinding({ id: 'b', cwe: ['CWE-78'], severity: 'high', title: 'SQLi v2' });

console.log('=== Finding details ===');
console.log('first.fingerprint:', first.fingerprint);
console.log('second.fingerprint:', second.fingerprint);
console.log('fingerprints equal?', first.fingerprint === second.fingerprint);
console.log('first.file:', first.file, 'first.line:', first.line);
console.log('second.file:', second.file, 'second.line:', second.line);
console.log('');

console.log('=== findingFamily ===');
console.log('first family:', findingFamily(first));
console.log('second family:', findingFamily(second));
console.log('');

console.log('=== semanticRootKey ===');
console.log('first rootKey:', semanticRootKey(first));
console.log('second rootKey:', semanticRootKey(second));
console.log('rootKeys equal?', semanticRootKey(first) === semanticRootKey(second));
console.log('');

console.log('=== semanticMatchScore ===');
const score = semanticMatchScore(first, second);
console.log('semanticMatchScore:', score, '(0 means no merge)');
console.log('');

console.log('=== Actual correlateFindings result ===');
const correlated = correlateFindings([first, second]);
console.log('correlated findings length:', correlated.findings.length);
console.log('duplicateCount:', correlated.duplicateCount);
for (const f of correlated.findings) {
  console.log('  finding: file=' + f.file + ' line=' + f.line + ' cwe=' + f.cwe + ' provenance=' + JSON.stringify(f.provenance.map(p => p.toolRuleId)));
}
