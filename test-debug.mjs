// Debug script - trace correlateFindings steps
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

// Minimal ruleIdsOf
function ruleIdsOf(finding) {
  return [
    finding.nativeRuleId,
    finding.originalRuleId,
    ...(finding.provenance || []).map(p => p.toolRuleId)
  ].filter(v => typeof v === 'string' && v);
}

// Minimal findingFamily - the FIXED version
const FAMILY_PATTERNS = [
  { family: 'sql-injection', patterns: [/sql[-_ ]?injection/i, /sqli/i] },
];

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

function sortedUnique(...lists) {
  const out = new Set();
  for (const list of lists) {
    for (const value of list ?? []) if (typeof value === "string" && value) out.add(value);
  }
  return [...out].sort();
}

function dependencyCorrelationKey(finding) {
  const advisories = sortedUnique(finding.cve ?? [], finding.ghsa ?? []);
  if (advisories.length > 0) return advisories;
  const rule = finding.originalRuleId
    ? [finding.originalRuleId]
    : (finding.provenance && finding.provenance.length > 0)
      ? [finding.provenance[0].toolRuleId]
      : null;
  return rule ? [rule] : null;
}

// Create findings
const first = sampleFinding({ id: 'a', cwe: ['CWE-78'], severity: 'high', title: 'SQLi v1' });
const second = sampleFinding({ id: 'b', cwe: ['CWE-78'], severity: 'high', title: 'SQLi v2' });

console.log('=== Tracing correlateFindings ===');
console.log('first.fingerprint:', first.fingerprint);
console.log('second.fingerprint:', second.fingerprint);
console.log('');

// Step 1: Fingerprint merge
const byFingerprint = new Map();
let duplicateCount = 0;

for (const finding of [first, second]) {
  const existing = byFingerprint.get(finding.fingerprint);
  console.log('Fingerprint step - finding.fingerprint:', finding.fingerprint);
  console.log('  byFingerprint has this fingerprint?', byFingerprint.has(finding.fingerprint));
  if (existing) {
    console.log('  -> MERGE via fingerprint (existing:', existing.id, ')');
    duplicateCount += 1;
  } else {
    console.log('  -> No fingerprint merge, adding to byFingerprint');
    byFingerprint.set(finding.fingerprint, { ...finding, provenance: [...(finding.provenance ?? [])] });
  }
}

console.log('byFingerprint size:', byFingerprint.size);
console.log('duplicateCount after fingerprint:', duplicateCount);
console.log('');

// Step 2: Process unique findings through root key correlation
const byRoot = new Map();
const correlated = [];
const byDependency = new Map();

const findings = [...byFingerprint.values()];
console.log('Unique findings count:', findings.length);

for (let i = 0; i < findings.length; i++) {
  const finding = findings[i];
  console.log('Processing finding', i + 1, ':', finding.id, 'fingerprint:', finding.fingerprint.substring(0, 20));
  
  const depKey = dependencyCorrelationKey(finding);
  console.log('  depKey:', depKey);
  
  if (depKey) {
    console.log('  -> Dependency merge');
    continue;
  }

  const rootKey = semanticRootKey(finding);
  console.log('  rootKey:', rootKey);
  
  let existing = rootKey ? byRoot.get(rootKey) : undefined;
  console.log('  existing from byRoot:', existing ? existing.id : 'undefined');
  
  let mergeKey = existing?.correlationKey ?? rootKey ?? undefined;
  let bestScore = existing ? 100 : 0;
  
  if (!existing) {
    for (const candidate of correlated) {
      if (dependencyCorrelationKey(candidate)) continue;
      const score = semanticMatchScore(candidate, finding);
      console.log('  semanticMatchScore vs candidate', candidate.id, ':', score);
      if (score > bestScore) {
        bestScore = score;
        existing = candidate;
        mergeKey = candidate.correlationKey ?? weaknessKey(candidate);
        console.log('    -> New best score, existing now:', existing.id);
      }
    }
  }
  
  console.log('  existing after loop:', existing ? existing.id : 'undefined');
  console.log('  bestScore:', bestScore);
  
  if (existing) {
    console.log('  -> MERGE via rootKey!');
    duplicateCount += 1;
  } else {
    console.log('  -> No merge, adding to correlated');
    finding.correlationKey = rootKey
      ? (finding.analysis ? rootKey : 'weakness-key-' + finding.file + '-' + finding.line)
      : 'weakness-key-' + finding.file + '-' + finding.line;
    if (rootKey) byRoot.set(rootKey, finding);
    correlated.push(finding);
  }
  
  console.log('  correlated length:', correlated.length);
  console.log('  duplicateCount:', duplicateCount);
  console.log('');
}

console.log('=== Final result ===');
console.log('correlated findings length:', correlated.length);
console.log('duplicateCount:', duplicateCount);
