type DiffOperation = { kind: "context" | "delete" | "add"; line: string };

const MAX_LCS_CELLS = 750_000;
const CONTEXT_LINES = 3;

function splitLines(text: string | null): string[] {
  if (text === null || text === "") return [];
  const normalized = text.replace(/\r\n/g, "\n");
  const lines = normalized.split("\n");
  if (normalized.endsWith("\n")) lines.pop();
  return lines;
}

function lineOperations(oldLines: string[], newLines: string[]): DiffOperation[] {
  const n = oldLines.length;
  const m = newLines.length;

  // Keep ordinary source-file diffs precise while bounding memory for unusually
  // large files. The coarse path still preserves matching prefixes/suffixes.
  if (n * m > MAX_LCS_CELLS) {
    let prefix = 0;
    while (prefix < n && prefix < m && oldLines[prefix] === newLines[prefix]) prefix++;
    let suffix = 0;
    while (
      suffix < n - prefix &&
      suffix < m - prefix &&
      oldLines[n - 1 - suffix] === newLines[m - 1 - suffix]
    ) suffix++;

    return [
      ...oldLines.slice(0, prefix).map((line) => ({ kind: "context" as const, line })),
      ...oldLines.slice(prefix, n - suffix).map((line) => ({ kind: "delete" as const, line })),
      ...newLines.slice(prefix, m - suffix).map((line) => ({ kind: "add" as const, line })),
      ...(suffix
        ? oldLines.slice(n - suffix).map((line) => ({ kind: "context" as const, line }))
        : []),
    ];
  }

  const width = m + 1;
  const lengths = new Uint32Array((n + 1) * width);
  for (let i = n - 1; i >= 0; i--) {
    for (let j = m - 1; j >= 0; j--) {
      const index = i * width + j;
      lengths[index] = oldLines[i] === newLines[j]
        ? lengths[(i + 1) * width + j + 1] + 1
        : Math.max(lengths[(i + 1) * width + j], lengths[i * width + j + 1]);
    }
  }

  const operations: DiffOperation[] = [];
  let i = 0;
  let j = 0;
  while (i < n || j < m) {
    if (i < n && j < m && oldLines[i] === newLines[j]) {
      operations.push({ kind: "context", line: oldLines[i] });
      i++;
      j++;
    } else if (
      j < m &&
      (i === n || lengths[i * width + j + 1] > lengths[(i + 1) * width + j])
    ) {
      operations.push({ kind: "add", line: newLines[j++] });
    } else {
      operations.push({ kind: "delete", line: oldLines[i++] });
    }
  }
  return operations;
}

/** Build a line-level unified diff from two Azure DevOps item versions. */
export function createUnifiedFileDiff({
  oldPath,
  newPath,
  oldContent,
  newContent,
}: {
  oldPath: string | null;
  newPath: string | null;
  oldContent: string | null;
  newContent: string | null;
}): string {
  const displayPath = newPath || oldPath;
  if (!displayPath || (oldContent === null && newContent === null)) return "";
  if (oldContent?.includes("\u0000") || newContent?.includes("\u0000")) return "";

  const oldLines = splitLines(oldContent);
  const newLines = splitLines(newContent);
  const operations = lineOperations(oldLines, newLines);
  const changed = operations
    .map((operation, index) => (operation.kind === "context" ? -1 : index))
    .filter((index) => index >= 0);
  const renamed = oldPath !== null && newPath !== null && oldPath !== newPath;
  if (changed.length === 0 && !renamed) return "";

  const oldLabel = oldContent === null ? "/dev/null" : `a${oldPath || displayPath}`;
  const newLabel = newContent === null ? "/dev/null" : `b${newPath || displayPath}`;
  const gitOld = `a${oldPath || displayPath}`;
  const gitNew = `b${newPath || displayPath}`;
  const output = [`diff --git ${gitOld} ${gitNew}`];
  if (renamed) output.push(`rename from ${oldPath}`, `rename to ${newPath}`);
  output.push(`--- ${oldLabel}`, `+++ ${newLabel}`);

  if (changed.length === 0) return output.join("\n");

  let oldLine = 1;
  let newLine = 1;
  const located = operations.map((operation) => {
    const entry = { operation, oldLine, newLine };
    if (operation.kind !== "add") oldLine++;
    if (operation.kind !== "delete") newLine++;
    return entry;
  });

  const ranges: Array<{ start: number; end: number }> = [];
  for (const index of changed) {
    const start = Math.max(0, index - CONTEXT_LINES);
    const end = Math.min(located.length, index + CONTEXT_LINES + 1);
    const previous = ranges[ranges.length - 1];
    if (previous && start <= previous.end) previous.end = Math.max(previous.end, end);
    else ranges.push({ start, end });
  }

  for (const range of ranges) {
    const slice = located.slice(range.start, range.end);
    const oldCount = slice.filter(({ operation }) => operation.kind !== "add").length;
    const newCount = slice.filter(({ operation }) => operation.kind !== "delete").length;
    const first = slice[0];
    const oldStart = oldCount === 0 ? first.oldLine - 1 : first.oldLine;
    const newStart = newCount === 0 ? first.newLine - 1 : first.newLine;
    output.push(`@@ -${oldStart},${oldCount} +${newStart},${newCount} @@`);
    for (const { operation } of slice) {
      const marker = operation.kind === "context" ? " " : operation.kind === "delete" ? "-" : "+";
      output.push(`${marker}${operation.line}`);
    }
  }

  return output.join("\n");
}
