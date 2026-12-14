#!/usr/bin/env node
/**
 * Local CLI entrypoint for Mode A — Codrevia Full-Repository Security Assessment.
 *
 * Usage:
 *   node scripts/full-repo-security-scan.ts /path/to/authorized-repo \
 *     [--sarif path/to/semgrep.sarif] [--out report.md] [--json report.json] [--probe-tools]
 */
import { writeFileSync } from "node:fs";
import { resolve } from "node:path";
import {
  assessRepository,
  renderRepositoryAssessmentMarkdown,
} from "../src/lib/reviewer-core/repo-assessment.ts";

const args = process.argv.slice(2);
const target = args.find((a) => !a.startsWith("--"));
if (!target) {
  console.error("Usage: node scripts/full-repo-security-scan.ts <repo-dir> [--sarif file.sarif] [--out report.md] [--json report.json] [--probe-tools]");
  process.exit(1);
}

const sarifFiles: string[] = [];
let outMd: string | null = null;
let outJson: string | null = null;
let probeExternalScanners = false;

for (let i = 0; i < args.length; i++) {
  if (args[i] === "--sarif" && args[i + 1]) sarifFiles.push(resolve(args[++i]));
  else if (args[i] === "--out" && args[i + 1]) outMd = resolve(args[++i]);
  else if (args[i] === "--json" && args[i + 1]) outJson = resolve(args[++i]);
  else if (args[i] === "--probe-tools") probeExternalScanners = true;
}

const report = assessRepository({
  targetDir: resolve(target),
  codreviaRoot: process.cwd(),
  sarifFiles,
  probeExternalScanners,
});

const markdown = renderRepositoryAssessmentMarkdown(report);
if (outMd) writeFileSync(outMd, markdown, "utf8");
if (outJson) writeFileSync(outJson, JSON.stringify(report, null, 2), "utf8");
if (!outMd) console.log(markdown);
else console.log(`Assessment complete: ${report.summary.totalFindings} finding(s) across ${report.inventory.scannedFiles} file(s). Wrote ${outMd}`);
