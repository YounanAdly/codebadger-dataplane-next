/** Helpers for planning and packing complete changed-file diffs into AI batches. */

export interface ReviewDiffFile {
  path: string;
  diff: string;
}

export interface ReviewFileMetadata {
  id: number;
  path: string;
  diffChars: number;
  scope: string;
  imports: string[];
  changedSymbols: string[];
  changedContracts: Array<{ line: number; text: string }>;
}

export interface ReviewFileGroup {
  fileIds: number[];
  relationship: string;
}

export interface ReviewBatch {
  diff: string;
  fileCount: number;
  fileIds: number[];
}

function getReviewScope(path: string): string {
  const parts = path.replace(/\\/g, "/").split("/").filter(Boolean);
  for (const marker of ["features", "modules", "packages", "apps"] as const) {
    const index = parts.indexOf(marker);
    if (index >= 0 && parts[index + 1]) return `${marker}/${parts[index + 1]}`;
  }

  // Keep generic grouping narrow: sibling directories are useful evidence,
  // but a whole src/lib tree is too broad to count as a dependency.
  return parts.length > 1 ? parts.slice(0, -1).join("/") : path;
}

function extractImports(diff: string): string[] {
  const imports = new Set<string>();
  for (const line of diff.split(/\r?\n/)) {
    if (!/^(?:\+| )/.test(line) || /^(?:\+\+\+|---)/.test(line)) continue;
    const source = line.slice(1).trim();
    const patterns = [
      /\b(?:import|export)\s+(?:[\s\S]{0,180}?\s+from\s+)?["']([^"']+)["']/,
      /^import\s+["']([^"']+)["']/,
      /^from\s+([\w.]+)\s+import\b/,
      /^import\s+([\w.]+)(?:\s+as\s+\w+)?\s*;?$/,
      /^using\s+([\w.]+)\s*;/,
    ];
    for (const pattern of patterns) {
      const match = source.match(pattern);
      if (match?.[1]) {
        imports.add(match[1].slice(0, 180));
        break;
      }
    }
  }
  return [...imports].slice(0, 20);
}

function extractChangedSymbols(diff: string): string[] {
  const symbols = new Set<string>();
  const declarationPatterns = [
    /\b(?:class|interface|enum|mixin|extension|typedef|struct|trait|record|object|def|fn|function|type)\s+([A-Za-z_$][\w$]*)/,
    /\b(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=/,
    /^\s*(?:export\s+)?(?:abstract\s+)?(?:final\s+)?(?:class|interface|enum|type)\s+([A-Za-z_$][\w$]*)/,
  ];

  for (const line of diff.split(/\r?\n/)) {
    if (!line.startsWith("+") || line.startsWith("+++")) continue;
    const source = line.slice(1).trim();
    for (const pattern of declarationPatterns) {
      const match = source.match(pattern);
      if (match?.[1]) {
        symbols.add(match[1]);
        break;
      }
    }
    if (symbols.size >= 24) break;
  }
  return [...symbols];
}

function extractChangedContracts(diff: string): Array<{ line: number; text: string }> {
  const contracts: Array<{ line: number; text: string }> = [];
  const seen = new Set<string>();
  let newLineNumber = 0;
  for (const line of diff.split(/\r?\n/)) {
    if (line.startsWith("@@")) {
      const match = line.match(/@@ -\d+(?:,\d+)? \+(\d+)(?:,\d+)? @@/);
      if (match) newLineNumber = Number(match[1]) - 1;
      continue;
    }
    if (line.startsWith("+++") || line.startsWith("---")) continue;
    if (line.startsWith("-")) continue;
    if (line.startsWith("+")) {
      newLineNumber++;
      const text = line.slice(1).trim();
      const isImportOrExport = /^(?:import|export|using)\b/.test(text);
      const isNamedDeclaration = /\b(?:class|interface|enum|mixin|extension|typedef|struct|trait|record|object|def|fn|function|type)\s+[A-Za-z_$][\w$]*/.test(text);
      const isTypedMember = !/^(?:if|for|while|switch|catch|return|throw|assert)\s*\(/.test(text) &&
        /^(?:(?:export|default|public|protected|private|static|final|abstract|override|async|suspend)\s+)*(?:[A-Za-z_$][\w$.<>?,\[\]&| ]*\s+)+[A-Za-z_$][\w$]*\s*\([^;]*\)\s*(?:async\s*)?(?:\{|=>|;|$)/.test(text);
      const isTypedField = /^(?:(?:final|const|var|static|late|public|private|protected)\s+)+(?:[A-Za-z_$][\w$.<>?,\[\]&|]*\s+)?[A-Za-z_$][\w$]*\s*(?:=|;)/.test(text);
      const isBehaviorEvidence = !/^(?:if|for|while|switch|catch|return|throw|assert)\s*\(/.test(text) &&
        /\b(?:await|return|throw|new)\b|=>|[A-Za-z_$][\w$.]*\s*\(/.test(text);
      const isSecurityContract =
        /\b(?:authorize|authenticate|requireAuth|requireUser|isAuthenticated|verifyToken|jwt\.(?:verify|sign|decode)|@Authorize|@PreAuthorize|@router\.|router\.(?:get|post|put|patch|delete|use)|app\.(?:get|post|put|patch|delete|use)|cors\(|csrf|dangerouslySetInnerHTML|innerHTML|\$queryRaw|executeQuery|FromSqlRaw|execSync|subprocess|pickle\.|fetch\(|axios\.|sendFile|readFile|setHeader|redirect\()\b/i.test(text);
      if (text && (isImportOrExport || isNamedDeclaration || isTypedMember || isTypedField || isBehaviorEvidence || isSecurityContract)) {
        const key = `${newLineNumber}:${text}`;
        if (!seen.has(key)) {
          seen.add(key);
          contracts.push({ line: newLineNumber, text: text.slice(0, 220) });
          if (contracts.length >= 6) break;
        }
      }
    } else {
      newLineNumber++;
    }
  }
  return contracts;
}

export function buildReviewFileMetadata(files: ReviewDiffFile[]): ReviewFileMetadata[] {
  return files.map((file, id) => ({
    id,
    path: file.path,
    diffChars: file.diff.length,
    scope: getReviewScope(file.path),
    imports: extractImports(file.diff),
    changedSymbols: extractChangedSymbols(file.diff),
    changedContracts: extractChangedContracts(file.diff),
  }));
}

export function createFallbackReviewGroups(metadata: ReviewFileMetadata[]): ReviewFileGroup[] {
  const byScope = new Map<string, number[]>();
  for (const file of metadata) {
    const ids = byScope.get(file.scope) || [];
    ids.push(file.id);
    byScope.set(file.scope, ids);
  }
  return [...byScope.entries()].map(([scope, fileIds]) => ({
    fileIds,
    relationship: `same repository scope: ${scope}`,
  }));
}

export function validateReviewFileGroups(
  groups: unknown,
  fileCount: number
): ReviewFileGroup[] | null {
  if (!Array.isArray(groups) || fileCount === 0) return null;

  const seen = new Set<number>();
  const validated: ReviewFileGroup[] = [];
  for (const group of groups) {
    if (!group || typeof group !== "object" || !Array.isArray((group as any).fileIds)) return null;
    const fileIds: number[] = (group as any).fileIds;
    if (fileIds.length === 0 || fileIds.some((id) => !Number.isInteger(id) || id < 0 || id >= fileCount)) return null;
    for (const id of fileIds) {
      if (seen.has(id)) return null;
      seen.add(id);
    }
    // Do not pass model-generated prose back into a later review prompt.
    validated.push({ fileIds: [...fileIds], relationship: "AI-planned related group" });
  }

  if (seen.size !== fileCount) return null;
  return validated;
}

function normalizeRepoPath(path: string): string {
  const parts: string[] = [];
  for (const part of path.replace(/\\/g, "/").split("/")) {
    if (!part || part === ".") continue;
    if (part === "..") parts.pop();
    else parts.push(part);
  }
  return parts.join("/");
}

function resolveImportCandidates(filePath: string, specifier: string): string[] {
  const clean = specifier.split(/[?#]/, 1)[0].replace(/\\/g, "/");
  let bases: string[];
  if (clean.startsWith("package:")) {
    const packagePath = clean.slice("package:".length).split("/").slice(1).join("/");
    bases = packagePath ? [packagePath, `lib/${packagePath}`] : [];
  } else if (clean.startsWith("./") || clean.startsWith("../")) {
    const parent = filePath.replace(/\\/g, "/").split("/").slice(0, -1).join("/");
    bases = [normalizeRepoPath(`${parent}/${clean}`)];
  } else if (clean.startsWith("@/") || clean.startsWith("~/")) {
    const local = clean.slice(2);
    bases = [local, `src/${local}`, `app/${local}`];
  } else {
    bases = [clean.replace(/^\//, ""), clean.replace(/\./g, "/")];
  }

  const candidates = new Set<string>();
  const extensions = [".dart", ".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".java", ".kt", ".go", ".rs"];
  for (const base of bases) {
    const normalized = normalizeRepoPath(base);
    if (!normalized) continue;
    candidates.add(normalized);
    if (!/\.[A-Za-z0-9]+$/.test(normalized)) {
      for (const extension of extensions) candidates.add(`${normalized}${extension}`);
      for (const extension of extensions) candidates.add(`${normalized}/index${extension}`);
    }
  }
  return [...candidates];
}

/** Preserve explicit dependencies from changed import statements even if the AI planner separates them. */
export function mergeReviewGroupsByChangedImports(
  groups: ReviewFileGroup[],
  metadata: ReviewFileMetadata[]
): ReviewFileGroup[] {
  if (metadata.length < 2) return groups;

  const parent = metadata.map((file) => file.id);
  const find = (id: number): number => {
    if (parent[id] !== id) parent[id] = find(parent[id]);
    return parent[id];
  };
  const union = (left: number, right: number) => {
    const leftRoot = find(left);
    const rightRoot = find(right);
    if (leftRoot !== rightRoot) parent[rightRoot] = leftRoot;
  };

  for (const group of groups) {
    for (let index = 1; index < group.fileIds.length; index++) union(group.fileIds[0], group.fileIds[index]);
  }

  const idByPath = new Map<string, number>(metadata.map((file) => [normalizeRepoPath(file.path), file.id] as const));
  for (const file of metadata) {
    for (const specifier of file.imports) {
      const targets = resolveImportCandidates(file.path, specifier)
        .map((candidate) => idByPath.get(candidate))
        .filter((id): id is number => typeof id === "number" && id !== file.id);
      const uniqueTargets = [...new Set(targets)];
      if (uniqueTargets.length === 1) union(file.id, uniqueTargets[0]);
    }
  }

  const groupsByRoot = new Map<number, number[]>();
  for (const file of metadata) {
    const root = find(file.id);
    const ids = groupsByRoot.get(root) || [];
    ids.push(file.id);
    groupsByRoot.set(root, ids);
  }

  return [...groupsByRoot.values()]
    .map((fileIds) => ({
      fileIds,
      relationship: "AI-planned group with explicit changed-file imports",
    }))
    .sort((left, right) => Math.min(...left.fileIds) - Math.min(...right.fileIds));
}

function splitGroupAtFileBoundaries(
  fileIds: number[],
  files: ReviewDiffFile[],
  maxDiffChars: number
): number[][] {
  const chunks: number[][] = [];
  let current: number[] = [];
  let currentChars = 0;
  const flush = () => {
    if (current.length === 0) return;
    chunks.push(current);
    current = [];
    currentChars = 0;
  };

  for (const id of fileIds) {
    const fileChars = files[id].diff.length;
    const withSeparator = current.length > 0 ? 1 : 0;
    if (current.length > 0 && currentChars + withSeparator + fileChars > maxDiffChars) flush();
    if (fileChars > maxDiffChars) {
      flush();
      chunks.push([id]);
      continue;
    }
    current.push(id);
    currentChars += (current.length > 1 ? 1 : 0) + fileChars;
  }
  flush();
  return chunks;
}

export function packReviewBatches(
  files: ReviewDiffFile[],
  groups: ReviewFileGroup[],
  maxDiffChars: number
): ReviewBatch[] {
  const orderedGroups = groups
    .map((group) => ({ ...group, fileIds: [...group.fileIds].sort((a, b) => a - b) }))
    .sort((a, b) => Math.min(...a.fileIds) - Math.min(...b.fileIds));
  const units = orderedGroups.flatMap((group) => splitGroupAtFileBoundaries(group.fileIds, files, maxDiffChars));

  const batches: ReviewBatch[] = [];
  let current: number[] = [];
  let currentChars = 0;
  const flush = () => {
    if (current.length === 0) return;
    batches.push({
      fileIds: current,
      fileCount: current.length,
      diff: current.map((id) => files[id].diff).join("\n"),
    });
    current = [];
    currentChars = 0;
  };

  for (const unit of units) {
    const unitChars = unit.reduce((sum, id) => sum + files[id].diff.length, 0) + Math.max(0, unit.length - 1);
    const separatorChars = current.length > 0 ? 1 : 0;
    if (current.length > 0 && currentChars + separatorChars + unitChars > maxDiffChars) flush();
    current.push(...unit);
    currentChars += (current.length > unit.length ? 1 : 0) + unitChars;
  }
  flush();

  assertReviewBatchCoverage(files, batches);
  return batches;
}

export function assertReviewBatchCoverage(files: ReviewDiffFile[], batches: ReviewBatch[]): void {
  const expected = new Set(files.map((_, id) => id));
  const seen = new Set<number>();
  for (const batch of batches) {
    for (const id of batch.fileIds) {
      if (!expected.has(id) || seen.has(id)) {
        throw new Error(`Review batching produced a duplicate or unknown file index: ${id}`);
      }
      seen.add(id);
    }
  }
  if (seen.size !== expected.size) {
    const missing = [...expected].filter((id) => !seen.has(id));
    throw new Error(`Review batching omitted changed file index(es): ${missing.join(", ")}`);
  }
}

export function buildRelatedFileContext(
  batch: ReviewBatch,
  groups: ReviewFileGroup[],
  metadata: ReviewFileMetadata[],
  maxChars = 5_000
): string {
  const inBatch = new Set(batch.fileIds);
  const seen = new Set<number>();
  const related: ReviewFileMetadata[] = [];

  for (const group of groups) {
    if (!group.fileIds.some((id) => inBatch.has(id))) continue;
    for (const id of group.fileIds) {
      if (!inBatch.has(id) && !seen.has(id)) {
        seen.add(id);
        related.push(metadata[id]);
      }
    }
  }
  if (related.length === 0) return "";

  const header = "Potentially related changed files in other batches (JSON metadata only):";
  const lines: string[] = [];
  let usedChars = header.length + 1;
  for (const file of related) {
    const line = `- ${JSON.stringify({
      path: file.path,
      scope: file.scope,
      changedSymbols: file.changedSymbols,
      changedContracts: file.changedContracts,
      imports: file.imports,
    })}`;
    if (usedChars + line.length + 1 > maxChars) break;
    lines.push(line);
    usedChars += line.length + 1;
  }
  const omitted = related.length - lines.length;
  if (omitted > 0) lines.push(`- ${omitted} more related file(s) omitted from context to keep the prompt bounded.`);
  return [header, ...lines].join("\n");
}

export function buildCrossBatchIntegrationDiff(
  groups: ReviewFileGroup[],
  batches: ReviewBatch[],
  metadata: ReviewFileMetadata[]
): { diff: string; fileIds: number[]; allowedLines: Map<string, Set<number>>; contractCount: number } {
  const batchByFileId = new Map<number, number>();
  batches.forEach((batch, batchIndex) => batch.fileIds.forEach((id) => batchByFileId.set(id, batchIndex)));
  const crossBatchFileIds = new Set<number>();
  for (const group of groups) {
    const batchIndexes = new Set(group.fileIds.map((id) => batchByFileId.get(id)));
    if (batchIndexes.size > 1) group.fileIds.forEach((id) => crossBatchFileIds.add(id));
  }

  const fileIds = [...crossBatchFileIds].sort((a, b) => a - b);
  const allowedLines = new Map<string, Set<number>>();
  const fileDiffs: string[] = [];
  let contractCount = 0;
  for (const id of fileIds) {
    const file = metadata[id];
    if (file.changedContracts.length === 0) continue;
    const lines = allowedLines.get(file.path) || new Set<number>();
    const hunks = file.changedContracts.map(({ line, text }) => {
      lines.add(line);
      contractCount++;
      return `@@ -${Math.max(0, line - 1)},0 +${line},1 @@\n+${text}`;
    });
    allowedLines.set(file.path, lines);
    fileDiffs.push([
      `diff --git a/${file.path} b/${file.path}`,
      `--- a/${file.path}`,
      `+++ b/${file.path}`,
      ...hunks,
    ].join("\n"));
  }

  return { diff: fileDiffs.join("\n"), fileIds, allowedLines, contractCount };
}
