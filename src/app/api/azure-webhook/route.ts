import { NextRequest, NextResponse } from "next/server";
import crypto from "node:crypto";
import { scanDiff, parseUnifiedDiffFiles } from "@/lib/reviewer-core/rules-scanner";
import { runAIReview } from "@/lib/reviewer-core/ai-review";
import { isGeneratedFile } from "@/lib/reviewer-core/platform-detector";
import { createUnifiedFileDiff } from "@/lib/reviewer-core/unified-diff";
import { MAX_REVIEW_TOTAL_DIFF_CHARS } from "@/lib/reviewer-core/review-limits";
import {
  isProjectRulePath,
  MAX_PROJECT_RULE_FILE_BYTES,
  MAX_PROJECT_RULE_FILES,
  PROJECT_RULES_DIR,
  type ProjectRuleFile,
} from "@/lib/reviewer-core/project-rules";
import { withGeminiModel } from "@/lib/reviewer-core/gemini-model";
import { reportRun, reportStructuredReview, reportPrState, checkProjectActive, getAzureDevOpsToken } from "@/lib/control-plane";
import { diffStats, telemetryFindings } from "@/lib/review-telemetry";
import {
  COMPANY_NAME,
  BOT_NAME,
  BOT_ROLE,
  LOGO_URL,
  SUMMARY_MARKER,
  FINGERPRINT_REGEX,
  hasBotFooter,
  isSummaryComment,
  isValidSuggestion,
} from "@/lib/branding";
import { fingerprintOf } from "@/lib/reviewer-core/review-runner";

const GEMINI_API_KEY = process.env.GEMINI_API_KEY || "";
const AZURE_DEVOPS_PAT = process.env.AZURE_DEVOPS_PAT || "";
const AZURE_ORG = process.env.AZURE_DEVOPS_ORG || "";
const AZURE_WEBHOOK_USER = process.env.AZURE_WEBHOOK_USER || "";
const AZURE_WEBHOOK_PASS = process.env.AZURE_WEBHOOK_PASS || "";

// Resolved per delivery in POST(): fresh Bearer (Entra) from the Control
// Plane, or the legacy PAT env. Module-scoped is safe here because a Data
// Plane serves exactly one project.
let adoAuth = { header: "", organization: AZURE_ORG };

const API_VERSION = "7.1-preview.1";
const ENABLED_BRANCHES = (process.env.ENABLED_BRANCHES || "main,development")
  .split(",")
  .map((b) => b.trim())
  .filter(Boolean);

type DiffCoverage = {
  changeEntries: number;
  candidateFiles: number;
  includedFiles: number;
  skippedByBudget: number;
  skippedByFileCap: number;
  failedFiles: number;
  binaryFiles: number;
  candidateDiffChars: number;
  includedDiffChars: number;
};

function renderComment(f: any) {
  const icons: Record<string, string> = { critical: "🛑", high: "⚠️", medium: "🟡", low: "🔵", info: "ℹ️" };
  const icon = icons[f.severity] || "•";
  const severity = (f.severity || "info").toUpperCase();
  const category = f.category || "rule";

  const parts = [
    `### ${icon} ${severity} — ${f.title}`,
    ``,
    `**Category:** \`${category}\``,
  ];
  if (f.ruleRef) parts.push(`**Rule:** \`${f.ruleRef}\``);
  parts.push(``, f.explanation);
  if (f.suggestion && isValidSuggestion(f.suggestion, f.file)) {
    parts.push(``, `**Suggested fix:**`, "```suggestion", f.suggestion, "```");
  }
  parts.push(``, `---`, `<sub>🛡️ ${BOT_ROLE} — ${COMPANY_NAME}</sub>`);
  parts.push(`<!-- codrevia-ai-review-fp:${fingerprintOf(f)} -->`);
  return parts.join("\n");
}

/** Recognizes inline finding threads previously posted by the bot. */
function isBotInlineContent(content?: string) {
  if (!content) return false;
  return FINGERPRINT_REGEX.test(content) || hasBotFooter(content);
}

/** Recognizes the bot's summary thread (new marker or legacy pre-marker body). */
function isSummaryContent(content?: string) {
  if (!content) return false;
  return (
    isSummaryComment(content) ||
    content.includes(`Reviewed by **${COMPANY_NAME}**`) ||
    content.includes("Reviewed by **CodeBadger**") // posted before the rebrand
  );
}

async function listPrThreads(project: string, repoId: string, prId: string) {
  const res = await ado(
    `${repoUrl(project, repoId)}/pullRequests/${prId}/threads?api-version=${API_VERSION}`
  );
  return res.value || [];
}

/**
 * Replace mode: delete every inline finding thread the bot posted on earlier
 * iterations, so each push leaves exactly one fresh set of findings.
 * If the thread's first comment cannot be deleted, the thread is closed instead.
 */
async function cleanupOldBotThreads(project: string, repoId: string, prId: string) {
  const threads = await listPrThreads(project, repoId, prId);
  let removed = 0;
  for (const t of threads) {
    if (t.isDeleted) continue;
    const first = (t.comments || [])[0];
    if (!first || first.isDeleted) continue;
    if (!isBotInlineContent(first.content)) continue;
    try {
      await ado(
        `${repoUrl(project, repoId)}/pullRequests/${prId}/threads/${t.id}/comments/${first.id}?api-version=${API_VERSION}`,
        { method: "DELETE" }
      );
      removed++;
    } catch {
      try {
        await ado(
          `${repoUrl(project, repoId)}/pullRequests/${prId}/threads/${t.id}?api-version=${API_VERSION}`,
          { method: "PATCH", body: JSON.stringify({ status: 4 }) } // closed
        );
        removed++;
      } catch (e2: any) {
        console.warn(`[azure-webhook] could not remove old thread ${t.id}: ${e2.message}`);
      }
    }
  }
  if (removed) console.log(`[azure-webhook] removed ${removed} old inline thread(s) before re-posting`);
}

/**
 * Sticky summary: update the existing summary thread if one exists,
 * otherwise post a new one — so re-runs never stack duplicate summaries.
 */
async function postStickySummary(project: string, repoId: string, prId: string, markdown: string) {
  const body = `${SUMMARY_MARKER}\n${markdown}`;
  try {
    const threads = await listPrThreads(project, repoId, prId);
    for (const t of threads) {
      if (t.isDeleted) continue;
      const first = (t.comments || [])[0];
      if (first && !first.isDeleted && isSummaryContent(first.content)) {
        await ado(
          `${repoUrl(project, repoId)}/pullRequests/${prId}/threads/${t.id}/comments/${first.id}?api-version=${API_VERSION}`,
          { method: "PATCH", body: JSON.stringify({ content: body, parentCommentId: 0 }) }
        );
        return;
      }
    }
  } catch (e: any) {
    console.warn(`[azure-webhook] sticky summary lookup failed, posting fresh thread: ${e.message}`);
  }
  await postPrThread(project, repoId, prId, { content: body });
}

function adoAuthHeader() {
  return adoAuth.header;
}

async function ado(url: string, init: any = {}) {
  const res = await fetch(url, {
    ...init,
    headers: {
      accept: "application/json",
      authorization: adoAuthHeader(),
      ...(init.body ? { "content-type": "application/json" } : {}),
      ...(init.headers || {}),
    },
  });
  if (!res.ok) {
    const err = await res.text();
    throw new Error(`ADO ${init.method || "GET"} ${url} → ${res.status}: ${err.slice(0, 500)}`);
  }
  if (res.status === 204) return null;
  const ct = res.headers.get("content-type") || "";
  return ct.includes("application/json") ? res.json() : res.text();
}

function repoUrl(project: string, repoId: string) {
  // Prefer the token's organization (fresh from the Control Plane) over the
  // boot-time env value.
  return `https://dev.azure.com/${adoAuth.organization || AZURE_ORG}/${encodeURIComponent(project)}/_apis/git/repositories/${repoId}`;
}

async function getPullRequest(project: string, repoId: string, prId: string) {
  return ado(`${repoUrl(project, repoId)}/pullRequests/${prId}?api-version=${API_VERSION}`);
}

async function getPullRequestDiff(project: string, repoId: string, prId: string) {
  const iterations = await ado(
    `${repoUrl(project, repoId)}/pullRequests/${prId}/iterations?api-version=${API_VERSION}`
  );
  const iters = iterations.value || [];
  const latest = iters[iters.length - 1];
  if (!latest) {
    return {
      diff: "",
      projectRules: [] as ProjectRuleFile[],
      coverage: {
        changeEntries: 0, candidateFiles: 0, includedFiles: 0,
        skippedByBudget: 0, skippedByFileCap: 0, failedFiles: 0, binaryFiles: 0,
        candidateDiffChars: 0, includedDiffChars: 0,
      },
    };
  }

  const iterationId = latest.id;
  const headCommit = latest.sourceRefCommit?.commitId;
  const baseCommit = latest.commonRefCommit?.commitId || latest.targetRefCommit?.commitId;
  if (!headCommit || !baseCommit) {
    throw new Error(`PR #${prId} iteration ${iterationId} is missing source or base commit metadata`);
  }

  // The changes endpoint is paginated (100 entries by default). Keep walking
  // it so large PRs do not silently lose their remaining files.
  const entries: any[] = [];
  let skip = 0;
  let top = 100;
  for (let pageNumber = 0; pageNumber < 50; pageNumber++) {
    const query = new URLSearchParams({ "$top": String(top), "$skip": String(skip), "api-version": API_VERSION });
    const page = await ado(
      `${repoUrl(project, repoId)}/pullRequests/${prId}/iterations/${iterationId}/changes?${query}`
    );
    const pageEntries = Array.isArray(page.changeEntries) ? page.changeEntries : [];
    entries.push(...pageEntries);
    const nextSkip = Number(page.nextSkip || 0);
    if (pageEntries.length === 0 || nextSkip <= skip) break;
    skip = nextSkip;
    top = Number(page.nextTop || top) || top;
  }

  const maxChangedFiles = 250;
  const fileEntries = entries
    .filter((change) => change?.item?.path && !change.item.isFolder)
    .filter((change) => !isGeneratedFile(change.item.path));
  const preFilteredCount = entries.length - fileEntries.length;
  const selectedEntries = fileEntries.slice(0, maxChangedFiles);
  const skippedByFileCap = fileEntries.length - selectedEntries.length;
  if (fileEntries.length > selectedEntries.length) {
    console.warn(`[azure-webhook] change list capped at ${maxChangedFiles} of ${fileEntries.length} files`);
  }

  const maxFileBytes = 100_000;
  const maxDiffChars = MAX_REVIEW_TOTAL_DIFF_CHARS;
  const binaryPath = /\.(?:png|jpe?g|gif|webp|ico|pdf|zip|7z|ttf|otf|woff2?|mp4|mov|bin)$/i;

  async function fetchItemText(
    path: string,
    commit: string,
    byteLimit = maxFileBytes,
  ): Promise<string | null> {
    const query = new URLSearchParams({
      path,
      "versionDescriptor.version": commit,
      "versionDescriptor.versionType": "commit",
      includeContent: "true",
      "api-version": API_VERSION,
    });
    const response = await fetch(`${repoUrl(project, repoId)}/items?${query}`, {
      headers: { accept: "text/plain", authorization: adoAuthHeader() },
    });
    if (response.status === 404) return null;
    if (!response.ok) {
      throw new Error(`ADO item ${path} at ${commit.slice(0, 8)} → ${response.status}`);
    }
    const text = await response.text();
    if (Buffer.byteLength(text, "utf8") > byteLimit) {
      throw new Error(`file exceeds ${byteLimit} byte review limit`);
    }
    return text;
  }

  const fileDiffs = new Array<string>(selectedEntries.length);
  let cursor = 0;
  let failedFiles = 0;
  let binaryFiles = 0;
  await Promise.all(Array.from({ length: Math.min(8, selectedEntries.length) }, async () => {
    while (true) {
      const index = cursor++;
      if (index >= selectedEntries.length) return;
      const change = selectedEntries[index];
      const path = String(change.item.path);
      const changeType = String(change.changeType || "").toLowerCase();
      if (binaryPath.test(path)) {
        binaryFiles++;
        continue;
      }

      const isAdd = changeType.includes("add") || changeType.includes("undelete");
      const isDelete = changeType.includes("delete");
      const oldPath = String(change.originalPath || path);
      try {
        const embeddedNewContent = change.newContent?.contentType === "rawText" &&
          typeof change.newContent.content === "string"
          ? change.newContent.content as string
          : null;
        const [oldContent, fetchedNewContent] = await Promise.all([
          isAdd ? Promise.resolve(null) : fetchItemText(oldPath, baseCommit),
          isDelete || embeddedNewContent !== null
            ? Promise.resolve(null)
            : fetchItemText(path, headCommit),
        ]);
        const newContent = isDelete ? null : (embeddedNewContent ?? fetchedNewContent);
        if (!isAdd && !isDelete && oldContent === null) {
          throw new Error("base version content was not found");
        }
        if (!isDelete && newContent === null) {
          throw new Error("source version content was not found");
        }
        fileDiffs[index] = createUnifiedFileDiff({
          oldPath: isAdd ? null : oldPath,
          newPath: isDelete ? null : path,
          oldContent,
          newContent,
        });
      } catch (error) {
        failedFiles++;
        console.warn(`[azure-webhook] skip diff for ${path}: ${error instanceof Error ? error.message : "unknown error"}`);
      }
    }
  }));

  const out: string[] = [];
  let diffChars = 0;
  let budgetSkipped = 0;
  let candidateDiffChars = 0;
  let candidateFiles = 0;
  for (const diff of fileDiffs) {
    if (!diff) continue;
    candidateFiles++;
    candidateDiffChars += diff.length;
    if (diffChars + diff.length > maxDiffChars) {
      budgetSkipped++;
      continue;
    }
    out.push(diff);
    diffChars += diff.length;
  }

  const coverage: DiffCoverage = {
    changeEntries: fileEntries.length,
    candidateFiles,
    includedFiles: out.length,
    skippedByBudget: budgetSkipped,
    skippedByFileCap,
    failedFiles,
    binaryFiles,
    candidateDiffChars,
    includedDiffChars: diffChars,
  };
  console.info(
    "[azure-webhook] diff built: included=" + out.length + "/" + candidateFiles +
    " candidateFiles=" + candidateFiles + " entries=" + fileEntries.length +
    " chars=" + diffChars + "/" + candidateDiffChars + " preFiltered=" + preFilteredCount +
    " failed=" + failedFiles + " binary=" + binaryFiles + " budgetSkipped=" + budgetSkipped +
    " fileCapSkipped=" + skippedByFileCap + " limit=" + maxDiffChars
  );
  if (budgetSkipped || skippedByFileCap || failedFiles) {
    console.warn(
      "[azure-webhook] partial review input: omittedByBudget=" + budgetSkipped +
      " omittedByFileCap=" + skippedByFileCap + " unavailable=" + failedFiles
    );
  }

  // Load repository-owned review guidance from the exact source commit under
  // review. These files are independent of the PR diff, so fetch the folder
  // explicitly instead of relying on changed-file entries.
  const rulesQuery = new URLSearchParams({
    scopePath: `/${PROJECT_RULES_DIR}`,
    recursionLevel: "Full",
    includeContentMetadata: "true",
    "versionDescriptor.version": headCommit,
    "versionDescriptor.versionType": "commit",
    "api-version": API_VERSION,
  });
  const rulesUrl = `${repoUrl(project, repoId)}/items?${rulesQuery}`;
  const rulesResponse = await fetch(rulesUrl, {
    headers: { accept: "application/json", authorization: adoAuthHeader() },
  });
  let projectRules: ProjectRuleFile[] = [];
  if (rulesResponse.status !== 404) {
    if (!rulesResponse.ok) {
      const responseText = await rulesResponse.text();
      throw new Error(`ADO project rules list at ${headCommit.slice(0, 8)} → ${rulesResponse.status}: ${responseText.slice(0, 300)}`);
    }

    const rulesPayload = await rulesResponse.json();
    const ruleItems = (Array.isArray(rulesPayload.value) ? rulesPayload.value : [])
      .filter((item: any) => typeof item?.path === "string" && !item.isFolder)
      .map((item: any) => ({
        item,
        path: String(item.path).replace(/^\/+/, ""),
      }))
      .filter(({ item, path }: { item: any; path: string }) =>
        isProjectRulePath(path) &&
        !item.contentMetadata?.isBinary &&
        !(Number.isFinite(item.contentMetadata?.fileSize) && item.contentMetadata.fileSize > MAX_PROJECT_RULE_FILE_BYTES)
      )
      .slice(0, MAX_PROJECT_RULE_FILES);

    let ruleCursor = 0;
    const fetchedRules = new Array<ProjectRuleFile | null>(ruleItems.length);
    await Promise.all(Array.from({ length: Math.min(4, ruleItems.length) }, async () => {
      while (true) {
        const index = ruleCursor++;
        if (index >= ruleItems.length) return;
        const { path } = ruleItems[index];
        try {
          const content = await fetchItemText(`/${path}`, headCommit, MAX_PROJECT_RULE_FILE_BYTES);
          if (content !== null && content.trim()) fetchedRules[index] = { path, content };
        } catch (error) {
          console.warn(`[azure-webhook] skip project rule ${path}: ${error instanceof Error ? error.message : "unknown error"}`);
        }
      }
    }));
    projectRules = fetchedRules.filter((rule): rule is ProjectRuleFile => Boolean(rule));
  }

  console.info(
    `[azure-webhook] project rules loaded: ${projectRules.length}/${MAX_PROJECT_RULE_FILES} from ${PROJECT_RULES_DIR} at ${headCommit.slice(0, 8)}`
  );
  return { diff: out.join("\n"), projectRules, coverage };
}

async function postPrThread(project: string, repoId: string, prId: string, { content, filePath, line, endLine }: { content: string; filePath?: string; line?: number; endLine?: number }) {
  const thread: any = {
    comments: [{ parentCommentId: 0, content, commentType: 1 }],
    status: 1,
  };
  if (filePath) {
    thread.threadContext = {
      filePath: filePath.startsWith("/") ? filePath : `/${filePath}`,
      rightFileStart: { line: line || 1, offset: 1 },
      rightFileEnd: { line: (endLine && line && endLine > line) ? endLine : (line || 1), offset: 1 },
    };
  }
  return ado(`${repoUrl(project, repoId)}/pullRequests/${prId}/threads?api-version=${API_VERSION}`, {
    method: "POST",
    body: JSON.stringify(thread),
  });
}

async function getPrChangedFiles(project: string, repoId: string, prId: string) {
  const iterations = await ado(
    `${repoUrl(project, repoId)}/pullRequests/${prId}/iterations?api-version=${API_VERSION}`
  );
  const iters = iterations.value || [];
  const latest = iters[iters.length - 1];
  if (!latest) return [];

  const iterChanges = await ado(
    `${repoUrl(project, repoId)}/pullRequests/${prId}/iterations/${latest.id}/changes?api-version=${API_VERSION}`
  );
  return (iterChanges.changeEntries || [])
    .map((c: any) => c.item?.path)
    .filter(Boolean);
}

async function generatePrTitle(files: string[]) {
  const list = files.slice(0, 60).join(", ");
  const prompt = `Based on these changed files: ${list}

Generate a concise PR title following conventional commits format.

Rules:
- Use one of these prefixes: feat | fix | style | i18n | test | chore | docs | ci | refactor | perf | build
- Maximum 10 words.
- Be specific about what changed.
- Output ONLY the title. No quotes. No markdown.

Examples:
feat: add contact-us page with form
style: update contact-us color tokens
fix: resolve dashboard loading spinner
i18n: add Arabic translations for login`;

  const data = await withGeminiModel(async (model) => {
    const res = await fetch(
      `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${GEMINI_API_KEY}`,
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          contents: [{ role: "user", parts: [{ text: prompt }] }],
          // Pro models need room for reasoning before producing the short title.
          generationConfig: { temperature: 0.2, maxOutputTokens: 2048 },
        }),
      }
    );
    if (!res.ok) throw Object.assign(new Error(`Gemini title ${res.status}: ${(await res.text()).slice(0, 500)}`), { status: res.status });
    return res.json();
  });
  const raw = (data.candidates?.[0]?.content?.parts?.[0]?.text || "")
    .replace(/["`\n]/g, "")
    .trim();
  if (!/^(feat|fix|style|i18n|test|chore|docs|ci|refactor|perf|build):\s.+/.test(raw)) {
    return "chore: update code";
  }
  return raw;
}

async function updatePrTitle(project: string, repoId: string, prId: string, title: string) {
  return ado(`${repoUrl(project, repoId)}/pullRequests/${prId}?api-version=${API_VERSION}`, {
    method: "PATCH",
    body: JSON.stringify({ title }),
  });
}

function isValidBranchName(branch: string) {
  if (!branch) return false;
  if (/^(main|development|master|HEAD)$/.test(branch)) return true;
  if (/^(release|hotfix|test)\/.+$/.test(branch)) return true;
  return /^[a-z0-9-]+(\/[a-z0-9-]+)?$/.test(branch);
}

function branchNameHelp(branch: string) {
  return [
    `🛑 **Invalid source branch name**: \`${branch}\``,
    ``,
    `**Required format**:`,
    `- \`<page>\`  →  \`login\``,
    `- \`<module>/<sub-module>\`  →  \`services/noc\``,
    ``,
    `**Examples**: \`login\`, \`dashboard\`, \`services/noc\`, \`services/tanker\`, \`services/fire\``,
    ``,
    `Use conventional commits for the type: \`fix(noc): resolve api error\`.`,
    ``,
    `Please rename your branch and re-open the PR.`,
    ``,
    `🛡️ _${BOT_NAME} — branch policy_`,
  ].join("\n");
}

const SHARED_PATH_PATTERNS = [
  /^\/?src\/assets\/i18n\//i,
  /^\/?src\/app\/shared\//i,
  /^\/?src\/app\/layouts\//i,
  /^\/?src\/styles\//i,
  /^\/?src\/environments\//i,
  /^\/?(package(-lock)?\.json|angular\.json|tsconfig.*\.json|proxy\.conf\.json)$/i,
  /^\/?\.husky\//i,
  /^\/?commitlint\.config\.js$/i,
  /^\/?rules\.md$/i,
  /^\/?README\.md$/i,
  /^\/?\.github\//i,
];

function isSharedPath(path: string) {
  return SHARED_PATH_PATTERNS.some((rx) => rx.test(path));
}

function getBranchScopes(branch: string) {
  return branch.split("/").filter(Boolean).map((s) => s.toLowerCase());
}

function findOffScopeFiles(files: string[], branch: string) {
  const scopes = getBranchScopes(branch);
  if (!scopes.length) return [];
  return files.filter((path) => {
    if (isSharedPath(path)) return false;
    const lower = path.toLowerCase();
    return !scopes.some((s) => lower.includes(`/${s}`) || lower.includes(`${s}/`) || lower.includes(`${s}.`));
  });
}

function offScopeWarning(branch: string, offScope: string[]) {
  const list = offScope.slice(0, 20).map((f) => `- \`${f}\``).join("\n");
  const more = offScope.length > 20 ? `\n\n_(+${offScope.length - 20} more)_` : "";
  return [
    `⚠️ **Branch-scope warning** — the branch \`${branch}\` touches files outside its scope`,
    ``,
    `The following ${offScope.length} file(s) don't seem related to \`${branch}\`:`,
    ``,
    list + more,
    ``,
    `**Expected**: only files whose path contains one of \`${getBranchScopes(branch).join("`, `")}\`, or shared paths (\`src/assets/i18n/\`, \`src/app/shared/\`, \`src/styles/\`, root config).`,
    ``,
    `If these changes are intentional, ignore this warning. Otherwise, move them to their own branch.`,
    ``,
    `🛡️ _${BOT_NAME} — scope policy_`,
  ].join("\n");
}

async function setPrStatus(project: string, repoId: string, prId: string, { state, description, iterationId }: { state: string; description: string; iterationId?: string }) {
  const body: any = {
    state,
    description,
    context: { name: "codebadger-ai-review", genre: "continuous-integration" },
  };
  if (iterationId) body.iterationId = iterationId;
  return ado(`${repoUrl(project, repoId)}/pullRequests/${prId}/statuses?api-version=${API_VERSION}`, {
    method: "POST",
    body: JSON.stringify(body),
  });
}

export async function POST(req: NextRequest) {
  /**
   * فشل مغلق (fail-closed): في الإنتاج يجب ضبط AZURE_WEBHOOK_USER/PASS.
   */
  if (process.env.NODE_ENV === "production" && (!AZURE_WEBHOOK_USER || !AZURE_WEBHOOK_PASS)) {
    console.error("[azure-webhook] rejected: basic auth credentials not configured (production is fail-closed)");
    return NextResponse.json({ error: "Webhook authentication not configured" }, { status: 401 });
  }

  if (AZURE_WEBHOOK_USER && AZURE_WEBHOOK_PASS) {
    const auth = req.headers.get("authorization") || "";
    const expected = "Basic " + Buffer.from(`${AZURE_WEBHOOK_USER}:${AZURE_WEBHOOK_PASS}`).toString("base64");
    const a = Buffer.from(auth);
    const b = Buffer.from(expected);
    if (a.length !== b.length || !crypto.timingSafeEqual(a, b)) {
      return NextResponse.json({ error: "unauthorized" }, { status: 401 });
    }
  }

  let payload: any;
  try {
    payload = await req.json();
  } catch {
    return NextResponse.json({ error: "Invalid JSON" }, { status: 400 });
  }

  // Resolve Azure credentials for this delivery: fresh Entra Bearer from the
  // Control Plane, falling back to the legacy PAT env. Fail-closed when
  // neither is available — without credentials no review can run.
  const resolved = await getAzureDevOpsToken();
  if (!resolved) {
    console.error("[azure-webhook] rejected: no Azure credentials available");
    return NextResponse.json({ error: "Azure credentials not configured" }, { status: 401 });
  }
  adoAuth = { header: resolved.authHeader, organization: resolved.organization };

  const eventType = payload.eventType || "";

  if (!/^git\.pullrequest\.(created|updated)$/.test(eventType)) {
    return NextResponse.json({ ok: true, ignored: eventType || "unknown" });
  }

  const resource = payload.resource || {};
  const project = resource.repository?.project?.name;
  const repoId = resource.repository?.id;
  const prId = resource.pullRequestId;
  const targetBranch = (resource.targetRefName || "").replace("refs/heads/", "");
  const sourceBranch = (resource.sourceRefName || "").replace("refs/heads/", "");
  const title = resource.title || "(no title)";
  const description = resource.description || "";
  const author = resource.createdBy?.displayName || resource.createdBy?.uniqueName || "unknown";
  const startedAt = Date.now();

  if (!project || !repoId || !prId) {
    return NextResponse.json({ error: "malformed webhook — missing project/repoId/prId" }, { status: 400 });
  }
  if (resource.status === "completed" || resource.status === "abandoned") {
    await reportPrState({ provider: "AZURE_DEVOPS", repositoryId: String(repoId), prNumber: Number(prId),
      state: resource.status, mergedAt: resource.status === "completed" ? resource.closedDate || null : null });
    return NextResponse.json({ ok: true, state: resource.status });
  }
  if (!ENABLED_BRANCHES.includes(targetBranch)) {
    return NextResponse.json({ ok: true, skipped: `target ${targetBranch} not enabled` });
  }

  if (!isValidBranchName(sourceBranch)) {
    try {
      await postPrThread(project, repoId, prId, { content: branchNameHelp(sourceBranch) });
      await setPrStatus(project, repoId, prId, {
        state: "failed",
        description: `🛑 Invalid branch name: ${sourceBranch}`,
      });
    } catch (e: any) {
      console.warn(`[azure-webhook] branch-policy comment failed: ${e.message}`);
    }
    return NextResponse.json({ ok: false, rejected: "invalid-branch-name", branch: sourceBranch });
  }

  try {
    await setPrStatus(project, repoId, prId, {
      state: "pending",
      description: `🛡️ ${BOT_NAME} — running…`,
    });

    if (eventType === "git.pullrequest.created") {
      let files: string[] = [];
      try {
        files = await getPrChangedFiles(project, repoId, prId);
      } catch (e: any) {
        console.warn(`[azure-webhook] fetch changed files failed: ${e.message}`);
      }

      if (files.length) {
        try {
          const newTitle = await generatePrTitle(files);
          if (newTitle && newTitle !== title) {
            await updatePrTitle(project, repoId, prId, newTitle);
            console.log(`[azure-webhook] renamed PR #${prId} → "${newTitle}"`);
          }
        } catch (e: any) {
          console.warn(`[azure-webhook] title generation failed: ${e.message}`);
        }

        try {
          const offScope = findOffScopeFiles(files, sourceBranch);
          if (offScope.length) {
            await postPrThread(project, repoId, prId, {
              content: offScopeWarning(sourceBranch, offScope),
            });
            console.log(`[azure-webhook] off-scope files on ${sourceBranch}: ${offScope.length}`);
          }
        } catch (e: any) {
          console.warn(`[azure-webhook] scope check failed: ${e.message}`);
        }
      }
    }

    const { diff, projectRules, coverage } = await getPullRequestDiff(project, repoId, prId);

    const scannerFindings = scanDiff(parseUnifiedDiffFiles(diff));
    const aiResult = await runAIReview(diff, {
      title,
      body: description,
      user: { login: author },
    }, projectRules);

    const allFindings = [...scannerFindings, ...(aiResult.findings || [])];
    const failSeverities = ["critical", "high"];
    const verdict = allFindings.some((f) => failSeverities.includes(f.severity))
      ? "request_changes"
      : "comment";

    try {
      await cleanupOldBotThreads(project, repoId, prId);
    } catch (e: any) {
      console.warn(`[azure-webhook] old-thread cleanup failed, posting anyway: ${e.message}`);
    }

    for (const f of allFindings.filter((x) => x.file && !x.file.startsWith("("))) {
      try {
        await postPrThread(project, repoId, prId, {
          content: renderComment(f),
          filePath: f.file,
          line: f.line,
          endLine: f.endLine,
        });
      } catch (e: any) {
        console.warn(`[azure-webhook] skip inline ${f.file}:${f.line} → ${e.message}`);
      }
    }

    const counts = allFindings.reduce((acc: Record<string, number>, f: any) => {
      acc[f.severity] = (acc[f.severity] || 0) + 1;
      return acc;
    }, {});

    const sevIcons: Record<string, string> = { critical: "🛑", high: "⚠️", medium: "🟡", low: "🔵", info: "ℹ️" };
    const sevOrder = ["critical", "high", "medium", "low", "info"];
    const severityRows = sevOrder
      .map((sev) => `| ${sevIcons[sev]} ${sev.charAt(0).toUpperCase() + sev.slice(1)} | ${counts[sev] || 0} |`)
      .join("\n");

    const fileCounts = allFindings.reduce((acc: Record<string, number>, f: any) => {
      if (!f.file) return acc;
      acc[f.file] = (acc[f.file] || 0) + 1;
      return acc;
    }, {});
    const filesSection = Object.entries(fileCounts)
      .sort((a, b) => b[1] - a[1])
      .slice(0, 10)
      .map(([file, n]) => `- \`${file}\` — **${n}** finding${n > 1 ? "s" : ""}`)
      .join("\n");

    const categoryCounts = allFindings.reduce((acc: Record<string, number>, f: any) => {
      const c = f.category || "other";
      acc[c] = (acc[c] || 0) + 1;
      return acc;
    }, {});
    const categoriesSection = Object.entries(categoryCounts)
      .sort((a, b) => b[1] - a[1])
      .map(([cat, n]) => `\`${cat}\` (${n})`)
      .join(" · ");

    const verdictBanner = ({
      approve: "## ✅ Approved\n\nNo blocking issues found. Nice work!",
      comment: "## 💬 Review Notes\n\nA few improvements suggested — not blocking.",
      request_changes: "## 🛑 Changes Required\n\nCritical rule violations found. Please address them before merging.",
    } as Record<string, string>)[verdict];

    const summaryLines = [
      `# <img src="${LOGO_URL}" width="32" height="32" alt="${COMPANY_NAME}" align="absmiddle" /> ${BOT_NAME}`,
      ``,
      verdictBanner,
      ``,
      `### 📊 Findings Breakdown`,
      ``,
      `| Severity | Count |`,
      `|:--|:--:|`,
      severityRows,
    ];

    if (coverage.skippedByBudget || coverage.skippedByFileCap || coverage.failedFiles) {
      summaryLines.push(
        "",
        "> ⚠️ **Partial review input:** AI received diffs for " + coverage.includedFiles +
        " of " + coverage.candidateFiles + " readable changed files (" +
        coverage.includedDiffChars.toLocaleString() + " of " +
        coverage.candidateDiffChars.toLocaleString() + " diff characters). Omitted by size limit: " +
        coverage.skippedByBudget + "; omitted by file limit: " +
        coverage.skippedByFileCap + "; unavailable: " + coverage.failedFiles + "."
      );
    }

    if (allFindings.length && categoriesSection) {
      summaryLines.push(``, `**By category:** ${categoriesSection}`);
    }

    if (filesSection) {
      summaryLines.push(``, `### 📁 Files with Issues`, ``, filesSection);
    }

    summaryLines.push(
      ``,
      `### 📝 Overview`,
      ``,
      aiResult.summary || "_(no additional summary)_",
      ``,
      `---`,
      `<sub>Reviewed by **${COMPANY_NAME}** against private rulebook · AI: Gemini · Scanner findings: ${scannerFindings.length} · AI findings: ${aiResult.findings?.length || 0}</sub>`
    );

    const summaryMd = summaryLines.join("\n");

    // Sticky update so re-runs replace the existing summary instead of
    // stacking duplicate threads on every re-review.
    await postStickySummary(project, repoId, prId, summaryMd);

    await setPrStatus(project, repoId, prId, {
      state: verdict === "request_changes" ? "failed" : "succeeded",
      description:
        verdict === "request_changes"
          ? `🛑 ${allFindings.length} issue(s) found`
          : "✅ AI Review passed",
    });

    const structured = await reportStructuredReview({
      provider: "AZURE_DEVOPS", repositoryId: String(repoId), prNumber: Number(prId),
      revision: String(resource.lastMergeSourceCommit?.commitId || resource.sourceRefCommit?.commitId || crypto.createHash("sha256").update(diff).digest("hex")),
      eventType, verdict, durationMs: Date.now() - startedAt,
      author: {
        id: String(resource.createdBy?.id || resource.createdBy?.uniqueName || author),
        displayName: author,
        isBot: /\[bot\]$|bot$|service account/i.test(author),
      },
      ...diffStats(diff), prState: resource.status || "active",
      mergedAt: resource.status === "completed" ? resource.closedDate || null : null,
      findings: telemetryFindings(allFindings),
    });
    if (!structured) await reportRun({
      eventType, prNumber: parseInt(prId, 10) || undefined, verdict,
      findings: allFindings.length, durationMs: Date.now() - startedAt, status: "success",
    });

    return NextResponse.json({ ok: true, prId, findings: allFindings.length, verdict });
  } catch (err: any) {
    console.error("[azure-webhook] fatal:", err);
    await reportRun({
      eventType: eventType || "unknown",
      prNumber: payload.resource?.pullRequestId ? parseInt(payload.resource.pullRequestId, 10) : undefined,
      durationMs: Date.now() - (startedAt ?? Date.now()),
      status: "failed",
      errorMsg: String(err.message || err).slice(0, 2000),
    });
    try {
      await setPrStatus(project, repoId, prId, {
        state: "failed",
        description: `⚠️ AI Review error: ${err.message.slice(0, 120)}`,
      });
    } catch {}
    return NextResponse.json({ ok: false, error: err.message });
  }
}
