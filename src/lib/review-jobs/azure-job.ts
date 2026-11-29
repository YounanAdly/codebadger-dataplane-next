// src/lib/review-jobs/azure-job.ts
/**
 * Azure DevOps adapter — iteration-aware freshness (iteration id +
 * sourceRefCommit + commonRefCommit), the full diff builder moved from the
 * azure-webhook route, replace-mode thread publishing with the canonical
 * marker, and paginated thread reconciliation.
 */
import { MAX_REVIEW_TOTAL_DIFF_CHARS, } from "../reviewer-core/review-limits.ts";
import { isGeneratedFile } from "../reviewer-core/platform-detector.ts";
import { createUnifiedFileDiff } from "../reviewer-core/unified-diff.ts";
import { isProjectRulePath, MAX_PROJECT_RULE_FILE_BYTES, MAX_PROJECT_RULE_FILES, PROJECT_RULES_DIR, type ProjectRuleFile } from "../reviewer-core/project-rules.ts";
import { getAzureDevOpsToken } from "../control-plane.ts";
import {
  COMPANY_NAME, BOT_NAME, BOT_ROLE, LOGO_URL, SUMMARY_MARKER, FINGERPRINT_REGEX,
  hasBotFooter, isSummaryComment, isValidSuggestion,
} from "../branding.ts";
import { fingerprintOf } from "../reviewer-core/review-runner.ts";
import type { ProviderReviewAdapter, ReviewJobSpec } from "./runner.ts";

const API_VERSION = "7.1-preview.1";

let adoAuth: { header: string; organization: string } = { header: "", organization: process.env.AZURE_DEVOPS_ORG || "" };

export function renderComment(f: any) {
  const icons: Record<string, string> = { critical: "🛑", high: "⚠️", medium: "🟡", low: "🔵", info: "ℹ️" };
  const icon = icons[f.severity] || "•";
  const severity = (f.severity || "info").toUpperCase();
  const category = f.category || "rule";
  const parts = [`### ${icon} ${severity} — ${f.title}`, ``, `**Category:** \`${category}\``];
  if (f.ruleRef) parts.push(`**Rule:** \`${f.ruleRef}\``);
  parts.push(``, f.explanation);
  if (f.suggestion && isValidSuggestion(f.suggestion, f.file)) {
    parts.push(``, `**Suggested fix:**`, "```suggestion", f.suggestion, "```");
  }
  parts.push(``, `---`, `<sub>🛡️ ${BOT_ROLE} — ${COMPANY_NAME}</sub>`);
  parts.push(`<!-- codrevia-ai-review-fp:${fingerprintOf(f)} -->`);
  return parts.join("\n");
}

function isBotInlineContent(content?: string) {
  if (!content) return false;
  return FINGERPRINT_REGEX.test(content) || hasBotFooter(content);
}

function isSummaryContent(content?: string) {
  if (!content) return false;
  return isSummaryComment(content) || content.includes(`Reviewed by **${COMPANY_NAME}**`);
}

async function ado(url: string, init: any = {}) {
  const res = await fetch(url, {
    ...init,
    headers: {
      accept: "application/json",
      authorization: adoAuth.header,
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

async function ensureCredentials(): Promise<void> {
  const resolved = await getAzureDevOpsToken();
  if (!resolved) throw new Error("Azure credentials unavailable");
  adoAuth = { header: resolved.authHeader, organization: resolved.organization };
}

export function createAzureAdapter(spec: ReviewJobSpec): ProviderReviewAdapter {
  const repoId = spec.repositoryId;
  const prId = spec.prNumber;
  const projectName = String(spec.jobPayload?.projectName ?? "");
  const metadata = {
    title: String(spec.jobPayload?.title ?? `PR #${prId}`),
    user: String(spec.jobPayload?.authorDisplayName ?? "unknown"),
    body: (spec.jobPayload?.description as string | undefined) ?? null,
  };

  function repoUrl(): string {
    return `https://dev.azure.com/${adoAuth.organization}/${encodeURIComponent(projectName)}/_apis/git/repositories/${repoId}`;
  }

  async function listPrThreads(): Promise<any[]> {
    const res = await ado(`${repoUrl()}/pullRequests/${prId}/threads?api-version=${API_VERSION}`);
    return (res as any)?.value || [];
  }

  async function postPrThread(content: string, filePath?: string, line?: number, endLine?: number) {
    const thread: any = { comments: [{ parentCommentId: 0, content, commentType: 1 }], status: 1 };
    if (filePath) {
      thread.threadContext = {
        filePath: filePath.startsWith("/") ? filePath : `/${filePath}`,
        rightFileStart: { line: line || 1, offset: 1 },
        rightFileEnd: { line: endLine && line && endLine > line ? endLine : (line || 1), offset: 1 },
      };
    }
    return ado(`${repoUrl()}/pullRequests/${prId}/threads?api-version=${API_VERSION}`, {
      method: "POST",
      body: JSON.stringify(thread),
    });
  }

  async function postStickySummary(markdown: string) {
    const body = `${SUMMARY_MARKER}\n${markdown}`;
    const threads = await listPrThreads();
    for (const t of threads) {
      if (t.isDeleted) continue;
      const first = (t.comments || [])[0];
      if (first && !first.isDeleted && isSummaryContent(first.content)) {
        await ado(`${repoUrl()}/pullRequests/${prId}/threads/${t.id}/comments/${first.id}?api-version=${API_VERSION}`, {
          method: "PATCH",
          body: JSON.stringify({ content: body, parentCommentId: 0 }),
        });
        return t.id;
      }
    }
    const created = await postPrThread(body);
    return (created as any)?.id;
  }

  /** Auto-title on created events — thinking budget fixed (V5.1 §أ/1). */
  async function autoTitle(): Promise<void> {
    const iterations = await ado(`${repoUrl()}/pullRequests/${prId}/iterations?api-version=${API_VERSION}`);
    const latest = (iterations as any)?.value?.at(-1);
    if (!latest) return;
    const changes = await ado(`${repoUrl()}/pullRequests/${prId}/iterations/${latest.id}/changes?api-version=${API_VERSION}`);
    const files = ((changes as any)?.changeEntries || [])
      .map((c: any) => c.item?.path)
      .filter(Boolean)
      .slice(0, 60);
    if (!files.length) return;
    const prompt = `Based on these changed files: ${files.join(", ")}\n\nGenerate a concise PR title following conventional commits format.\n\nRules:\n- Use one of these prefixes: feat | fix | style | i18n | test | chore | docs | ci | refactor | perf | build\n- Maximum 10 words.\n- Be specific about what changed.\n- Output ONLY the title. No quotes. No markdown.`;
    const { withGeminiModel } = await import("../reviewer-core/gemini-model");
    const data = await withGeminiModel(async (model) => {
      const res = await fetch(
        `https://generativelanguage.googleapis.com/v1beta/models/${encodeURIComponent(model)}:generateContent?key=${process.env.GEMINI_API_KEY}`,
        {
          method: "POST",
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify({
            contents: [{ role: "user", parts: [{ text: prompt }] }],
            // Thinking tokens count toward maxOutputTokens — 4096 with
            // MINIMAL thinking keeps the short title from being truncated.
            generationConfig: { temperature: 0.2, maxOutputTokens: 4096, ...(model.toLowerCase().startsWith("gemini-4") ? { thinkingConfig: { thinkingLevel: "MINIMAL" } } : {}) },
          }),
        }
      );
      if (!res.ok) throw Object.assign(new Error(`Gemini title ${res.status}`), { status: res.status });
      return res.json();
    });
    const raw = String((data as any)?.candidates?.[0]?.content?.parts?.[0]?.text || "").replace(/["`\n]/g, "").trim();
    if (!/^(feat|fix|style|i18n|test|chore|docs|ci|refactor|perf|build):\s.+/.test(raw)) return;
    const pr = await ado(`${repoUrl()}/pullRequests/${prId}?api-version=${API_VERSION}`);
    if ((pr as any)?.title && (pr as any).title !== raw) {
      await ado(`${repoUrl()}/pullRequests/${prId}?api-version=${API_VERSION}`, {
        method: "PATCH",
        body: JSON.stringify({ title: raw }),
      });
      console.info(`[azure-job] PR title updated to: "${raw}"`);
    }
  }

  async function cleanupOldBotThreads(): Promise<void> {
    const threads = await listPrThreads();
    for (const t of threads) {
      if (t.isDeleted) continue;
      const first = (t.comments || [])[0];
      if (!first || first.isDeleted) continue;
      if (!isBotInlineContent(first.content)) continue;
      try {
        await ado(`${repoUrl()}/pullRequests/${prId}/threads/${t.id}/comments/${first.id}?api-version=${API_VERSION}`, { method: "DELETE" });
      } catch {
        try {
          await ado(`${repoUrl()}/pullRequests/${prId}/threads/${t.id}?api-version=${API_VERSION}`, {
            method: "PATCH",
            body: JSON.stringify({ status: 4 }),
          });
        } catch (e2: any) {
          console.warn(`[azure-job] could not remove old thread ${t.id}: ${e2.message}`);
        }
      }
    }
  }

  return {
    /** Iteration id + source/target commits — the strongest content pointer. */
    async fetchCurrentRefs() {
      try {
        await ensureCredentials();
        const iterations = await ado(`${repoUrl()}/pullRequests/${prId}/iterations?api-version=${API_VERSION}`);
        const latest = (iterations as any)?.value?.at(-1);
        if (!latest) return null;
        return {
          headSha: latest.sourceRefCommit?.commitId,
          baseSha: latest.commonRefCommit?.commitId || latest.targetRefCommit?.commitId,
          iterationId: latest.id,
        };
      } catch (error) {
        console.warn(`[azure-job] iterations fetch failed:`, error instanceof Error ? error.message : error);
        return null;
      }
    },

    /** The full diff builder from the azure-webhook route (moved verbatim),
     *  prefixed by the auto-title step for created events. */
    async buildDiff({ headSha: headOverride, baseSha: baseOverride }) {
      await ensureCredentials();
      if (spec.eventType.endsWith("created") && process.env.AI_REVIEW_AUTO_UPDATE_TITLE !== "0") {
        try { await autoTitle(); } catch (e: any) {
          console.warn(`[azure-job] title generation failed: ${e.message}`);
        }
      }
      const iterations = await ado(`${repoUrl()}/pullRequests/${prId}/iterations?api-version=${API_VERSION}`);
      const iters = (iterations as any)?.value || [];
      const latest = iters[iters.length - 1];
      if (!latest) return { diff: "", projectRules: [] as ProjectRuleFile[] };
      const headCommit = headOverride || latest.sourceRefCommit?.commitId;
      const baseCommit = baseOverride || latest.commonRefCommit?.commitId || latest.targetRefCommit?.commitId;
      if (!headCommit || !baseCommit) throw new Error(`PR #${prId} iteration ${latest.id} is missing commit metadata`);

      const entries: any[] = [];
      let skip = 0;
      let top = 100;
      for (let pageNumber = 0; pageNumber < 50; pageNumber++) {
        const query = new URLSearchParams({ "$top": String(top), "$skip": String(skip), "api-version": API_VERSION });
        const page = await ado(`${repoUrl()}/pullRequests/${prId}/iterations/${latest.id}/changes?${query}`);
        const pageEntries = Array.isArray((page as any)?.changeEntries) ? (page as any).changeEntries : [];
        entries.push(...pageEntries);
        const nextSkip = Number((page as any)?.nextSkip || 0);
        if (pageEntries.length === 0 || nextSkip <= skip) break;
        skip = nextSkip;
        top = Number((page as any)?.nextTop || top) || top;
      }

      const maxChangedFiles = 250;
      const fileEntries = entries
        .filter((change) => change?.item?.path && !change.item.isFolder)
        .filter((change) => !isGeneratedFile(change.item.path));
      const selectedEntries = fileEntries.slice(0, maxChangedFiles);

      const maxFileBytes = 100_000;
      const binaryPath = /\.(?:png|jpe?g|gif|webp|ico|pdf|zip|7z|ttf|otf|woff2?|mp4|mov|bin)$/i;

      async function fetchItemText(path: string, commit: string, byteLimit = maxFileBytes): Promise<string | null> {
        const query = new URLSearchParams({
          path,
          "versionDescriptor.version": commit,
          "versionDescriptor.versionType": "commit",
          includeContent: "true",
          "api-version": API_VERSION,
        });
        const response = await fetch(`${repoUrl()}/items?${query}`, {
          headers: { accept: "text/plain", authorization: adoAuth.header },
        });
        if (response.status === 404) return null;
        if (!response.ok) throw new Error(`ADO item ${path} at ${commit.slice(0, 8)} → ${response.status}`);
        const text = await response.text();
        if (Buffer.byteLength(text, "utf8") > byteLimit) throw new Error(`file exceeds ${byteLimit} byte review limit`);
        return text;
      }

      const fileDiffs = new Array<string>(selectedEntries.length);
      let cursor = 0;
      await Promise.all(Array.from({ length: Math.min(8, selectedEntries.length) }, async () => {
        while (true) {
          const index = cursor++;
          if (index >= selectedEntries.length) return;
          const change = selectedEntries[index];
          const path = String(change.item.path);
          const changeType = String(change.changeType || "").toLowerCase();
          if (binaryPath.test(path)) continue;
          const isAdd = changeType.includes("add") || changeType.includes("undelete");
          const isDelete = changeType.includes("delete");
          const oldPath = String(change.originalPath || path);
          try {
            const embeddedNewContent = change.newContent?.contentType === "rawText" && typeof change.newContent.content === "string"
              ? change.newContent.content as string
              : null;
            const [oldContent, fetchedNewContent] = await Promise.all([
              isAdd ? Promise.resolve(null) : fetchItemText(oldPath, baseCommit),
              isDelete || embeddedNewContent !== null ? Promise.resolve(null) : fetchItemText(path, headCommit),
            ]);
            const newContent = isDelete ? null : (embeddedNewContent ?? fetchedNewContent);
            if (!isAdd && !isDelete && oldContent === null) throw new Error("base version content was not found");
            if (!isDelete && newContent === null) throw new Error("source version content was not found");
            fileDiffs[index] = createUnifiedFileDiff({
              oldPath: isAdd ? null : oldPath,
              newPath: isDelete ? null : path,
              oldContent,
              newContent,
            });
          } catch (error) {
            console.warn(`[azure-job] skip diff for ${path}: ${error instanceof Error ? error.message : "unknown error"}`);
          }
        }
      }));

      const out: string[] = [];
      let diffChars = 0;
      for (const diff of fileDiffs) {
        if (!diff) continue;
        if (diffChars + diff.length > MAX_REVIEW_TOTAL_DIFF_CHARS) break;
        out.push(diff);
        diffChars += diff.length;
      }

      // Project rules from the reviewed commit (best-effort).
      const projectRules: ProjectRuleFile[] = [];
      try {
        const rulesQuery = new URLSearchParams({
          scopePath: `/${PROJECT_RULES_DIR}`,
          recursionLevel: "Full",
          includeContentMetadata: "true",
          "versionDescriptor.version": headCommit,
          "versionDescriptor.versionType": "commit",
          "api-version": API_VERSION,
        });
        const rulesResponse = await fetch(`${repoUrl()}/items?${rulesQuery}`, {
          headers: { accept: "application/json", authorization: adoAuth.header },
        });
        if (rulesResponse.ok) {
          const rulesPayload = await rulesResponse.json();
          const ruleItems = (Array.isArray(rulesPayload.value) ? rulesPayload.value : [])
            .filter((item: any) => typeof item?.path === "string" && !item.isFolder)
            .map((item: any) => ({ item, path: String(item.path).replace(/^\/+/, "") }))
            .filter(({ item, path }: { item: any; path: string }) =>
              isProjectRulePath(path) && !item.contentMetadata?.isBinary &&
              !(Number.isFinite(item.contentMetadata?.fileSize) && item.contentMetadata.fileSize > MAX_PROJECT_RULE_FILE_BYTES))
            .slice(0, MAX_PROJECT_RULE_FILES);
          let ruleCursor = 0;
          const fetched = new Array<ProjectRuleFile | null>(ruleItems.length);
          await Promise.all(Array.from({ length: Math.min(4, ruleItems.length) }, async () => {
            while (true) {
              const index = ruleCursor++;
              if (index >= ruleItems.length) return;
              const { path } = ruleItems[index];
              try {
                const content = await fetchItemText(`/${path}`, headCommit, MAX_PROJECT_RULE_FILE_BYTES);
                if (content !== null && content.trim()) fetched[index] = { path, content };
              } catch { /* skip rule */ }
            }
          }));
          projectRules.push(...fetched.filter((rule): rule is ProjectRuleFile => Boolean(rule)));
        }
      } catch { /* rules are optional */ }

      return { diff: out.join("\n"), projectRules };
    },

    async fetchPrMetadata() {
      return { title: metadata.title, user: metadata.user, body: metadata.body };
    },

    /** Replace-mode: cleanup old bot threads → inline findings → sticky
     *  summary carrying the marker → PR status pill. */
    async publishToProvider({ result, marker }) {
      await ensureCredentials();
      let summaryThreadId: unknown;
      try { await cleanupOldBotThreads(); } catch (e: any) {
        console.warn(`[azure-job] old-thread cleanup failed, posting anyway: ${e.message}`);
      }
      for (const f of result.allFindings.filter((x: any) => x.file && !x.file.startsWith("("))) {
        try {
          await postPrThread(renderComment(f), f.file, f.line, f.endLine);
        } catch (e: any) {
          console.warn(`[azure-job] skip inline ${f.file}:${f.line} → ${e.message}`);
        }
      }
      summaryThreadId = await postStickySummary(`${result.summaryMd}\n<!-- ${marker} -->`);
      // Final status pill (cosmetic, best-effort).
      try {
        await setPrStatusHelper(projectName, repoId, prId, {
          state: result.verdict === "request_changes" ? "failed" : "succeeded",
          description: result.verdict === "request_changes"
            ? `🛑 ${result.allFindings.length} issue(s) found`
            : "✅ AI Review passed",
        });
      } catch (e: any) {
        console.warn(`[azure-job] status pill update failed: ${e.message}`);
      }
      return { source: "ado_threads", summaryThreadId, marker };
    },

    /** Paginated thread search for the marker. */
    async findPublishedMarker(marker) {
      await ensureCredentials();
      const needle = `<!-- ${marker} -->`;
      const threads = await listPrThreads();
      for (const t of threads) {
        for (const comment of t.comments || []) {
          if (comment?.content?.includes(needle)) {
            return { found: true, ref: { source: "ado_thread", threadId: t.id, marker } };
          }
        }
      }
      return { found: false };
    },

    renderComment,
  };
}

export { setPrStatusHelper as setPrStatus };
async function setPrStatusHelper(projectName: string, repoId: string, prId: number, body: { state: string; description: string }): Promise<void> {
  await ensureCredentials();
  const repoUrl = `https://dev.azure.com/${adoAuth.organization}/${encodeURIComponent(projectName)}/_apis/git/repositories/${repoId}`;
  await ado(`${repoUrl}/pullRequests/${prId}/statuses?api-version=${API_VERSION}`, {
    method: "POST",
    body: JSON.stringify({ state: body.state, description: body.description, context: { name: "codebadger-ai-review", genre: "continuous-integration" } }),
  });
}
