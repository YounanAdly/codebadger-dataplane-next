// Debug script - trace correlateFindings with fixed dependencyCorrelationKey
import { correlateFindings } from './src/lib/security-tools/finding-correlator.ts';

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

// Fixed dependencyCorrelationKey
function dependencyCorrelationKey(finding) {
  const hasPackageEvidence = !!(finding.package || finding.packageIdentity);
  if (!hasPackageEvidence) return null;
  // ... simplified
  return null;
}

// Fixed findingFamily - rule IDs only
const FAMILY_PATTERNS = [
  { family: 'sql-injection', patterns: [/sql[-_ ]?injection/i, /sqli/i] },
];
function ruleIdsOf(finding) {
  return [finding.nativeRuleId, finding.originalRuleId, ...(finding.provenance||[]).map(p => p.toolRuleId)].filter(v => typeof v === 'string' && v);
}
function findingFamily(finding) {
  const ruleIds = ruleIdsOf(finding);
  if (ruleIds.length === 0) return null;
  const ruleText = ruleIds.join(' ');
  for (const entry of FAMILY_PATTERNS) {
    if (entry.patterns.some((pattern) => pattern.test(ruleText))) return { family: entry.family, evidenceBacked: true };
  }
  return null;
}
function cweCompatible(a, b) {
  const left = a.cwe, right = b.cwe;
  if (left.length === 0 || right.length === 0) return true;
  return left.some(c => right.includes(c));
}
function semanticRootKey(finding) {
  const family = findingFamily(finding);
  if (!family) return null;
  return 'loc|' + family.family + '|' + finding.file + '|' + finding.line;
}
function sortedUnique(...lists) {
  const out = new Set(); for (const list of lists) { for (const value of list ?? []) if (typeof value === "string" && value) out.add(value); } return [...out].sort();
}

// Create findings
const first = sampleFinding({ id: 'a', cwe: ['CWE-78'], severity: 'high', title: 'SQLi v1' });
const second = sampleFinding({ id: 'b', cwe: ['CWE-78'], severity: 'high', title: 'SQLi v2' });

console.log('first.fingerprint:', first.fingerprint);
console.log('second.fingerprint:', second.fingerprint);
console.log('first.cve:', first.cve);
console.log('second.cve:', second.cve);
console.log('');

console.log('=== dependencyCorrelationKey ===');
console.log('first depKey:', dependencyCorrelationKey(first));
console.log('second depKey:', dependencyCorrelationKey(second));
console.log('');

console.log('=== findingFamily ===');
console.log('first family:', findingFamily(first));
console.log('second family:', findingFamily(second));
console.log('');

console.log('=== semanticRootKey ===');
console.log('first rootKey:', semanticRootKey(first));
console.log('second rootKey:', semanticRootKey(second));
console.log('');

console.log('=== Actual correlateFindings result ===');
const correlated = correlateFindings([first, second]);
console.log('correlated findings length:', correlated.findings.length);
console.log('duplicateCount:', correlated.duplicateCount);
for (const f of correlated.findings) {
  console.log('  finding: file=' + f.file + ' line=' + f.line + ' cwe=' + f.cwe + ' provenance=' + JSON.stringify(f.provenance.map(p => p.toolRuleId)));
}
