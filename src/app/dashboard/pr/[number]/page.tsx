// src/app/dashboard/pr/[number]/page.tsx
/**
 * PR Detail page — shows bot review summary, findings with severity, suggested changes.
 */
import Link from "next/link";
import { ReviewReport } from "@/components/review-report";
import { cookies } from "next/headers";
import { makeOctokit } from "@/lib/providers/github";
import { isSummaryComment } from "@/lib/branding";
import { dashboardReview, type InlineNote } from "@/lib/dashboard/review";
import { getAzureDashboardContext } from "@/lib/dashboard/azure";
import AzurePrDetail from "./azure-detail";
import { dashboardLinkQuery } from "@/lib/dashboard-auth";
import { DASHBOARD_COOKIE, verifyDashboardAccess } from "@/lib/dashboard-auth";
import { AppShell, IconArrowLeft, IconExternal } from "@/components/ui";
import { AccessDeniedView } from "@/components/access-denied";

const GITHUB_REPOSITORY = process.env.GITHUB_REPOSITORY || "";

function parseRepo(): { owner: string; repo: string } {
  if (!GITHUB_REPOSITORY) return { owner: "", repo: "" };
  const [owner, repo] = GITHUB_REPOSITORY.split("/");
  return { owner, repo };
}

export default async function PRDetailPage({
  params,
  searchParams,
}: {
  params: Promise<{ number: string }>;
  searchParams: Promise<{ pid?: string; exp?: string; sig?: string }>;
}) {
  const { number: prNumStr } = await params;
  const prNum = parseInt(prNumStr, 10);

  // Defense in depth: re-verify access at render time, not just in the proxy.
  const cookieStore = await cookies();
  const sp = await searchParams;
  const hasAccess = await verifyDashboardAccess(
    { pid: sp.pid, exp: sp.exp, sig: sp.sig },
    cookieStore.get(DASHBOARD_COOKIE)?.value
  );
  if (!hasAccess) return <AccessDeniedView />;
  const linkQs = dashboardLinkQuery({ pid: sp.pid, exp: sp.exp, sig: sp.sig });

  // ── Azure DevOps branch ──────────────────────────────────────
  const azure = await getAzureDashboardContext();
  if (azure) {
    return <AzurePrDetail prNum={prNum} linkQs={linkQs} />;
  }

  // ── GitHub branch (existing behavior) ────────────────────────
  const { owner, repo } = parseRepo();

  if (!owner || !repo || isNaN(prNum)) {
    return (
      <div className="flex min-h-screen items-center justify-center bg-canvas px-6 text-fg">
        <div className="cb-fade-up max-w-md rounded-xl border border-line bg-surface p-8 text-center">
          <h1 className="mb-2 text-lg font-semibold text-accent">Invalid request</h1>
          <p className="text-sm text-fg-3">Could not load this pull request.</p>
          <Link href={`/dashboard${linkQs ? `?${linkQs}` : ""}`} className="mt-4 inline-block text-sm text-fg-2 underline-offset-4 hover:text-fg hover:underline">
            ← Back to dashboard
          </Link>
        </div>
      </div>
    );
  }

  const octokit = await makeOctokit();

  let pull;
  try {
    const { data } = await octokit.rest.pulls.get({ owner, repo, pull_number: prNum });
    pull = data;
  } catch {
    return (
      <div className="flex min-h-screen items-center justify-center bg-canvas px-6 text-fg">
        <div className="cb-fade-up max-w-md rounded-xl border border-line bg-surface p-8 text-center">
          <h1 className="mb-2 text-lg font-semibold text-accent">PR not found</h1>
          <p className="text-sm text-fg-3">Pull request #{prNum} could not be loaded from {owner}/{repo}.</p>
          <Link href={`/dashboard${linkQs ? `?${linkQs}` : ""}`} className="mt-4 inline-block text-sm text-fg-2 underline-offset-4 hover:text-fg hover:underline">
            ← Back to dashboard
          </Link>
        </div>
      </div>
    );
  }

  const warnings: string[] = [];
  let summary: string | null = null;
  try {
    const { data, headers } = await octokit.rest.issues.listComments({ owner, repo, issue_number: prNum, per_page: 100 });
    summary = data.find((c) => isSummaryComment(c.body))?.body ?? null;
    if (headers.link?.includes('rel="next"')) warnings.push("Only the first page of GitHub discussion was checked for the summary.");
  } catch {
    warnings.push("The GitHub review summary could not be loaded.");
  }

  const notes: InlineNote[] = [];
  try {
    const { data, headers } = await octokit.rest.pulls.listReviewComments({ owner, repo, pull_number: prNum, per_page: 100 });
    if (headers.link?.includes('rel="next"')) warnings.push("More inline comments are available on GitHub. Only the first page is shown.");
    for (const c of data) {
      const original = c.line == null && c.original_line != null;
      const endLine = original ? c.original_line : c.line;
      notes.push({
        key: `GH-${c.id}`, body: c.body, path: c.path, href: c.html_url, left: c.side === "LEFT", original,
        line: (original ? c.original_start_line : c.start_line) ?? endLine, endLine,
      });
    }
  } catch {
    warnings.push("GitHub inline comments could not be fully loaded.");
  }

  const prUrl = `https://github.com/${owner}/${repo}/pull/${prNum}`;

  return (
    <AppShell active="prs" owner={owner} repo={repo} linkQs={linkQs}>
      <Link
        href={`/dashboard${linkQs ? `?${linkQs}` : ""}`}
        className="mb-5 inline-flex items-center gap-1.5 text-sm text-fg-3 transition-colors duration-150 hover:text-fg"
      >
        <IconArrowLeft className="h-3.5 w-3.5" />
        Back to dashboard
      </Link>

      {/* PR header */}
      <header className="cb-fade-up mb-5">
        <div className="flex flex-wrap items-start justify-between gap-3">
          <h1 className="max-w-3xl text-lg font-semibold leading-snug tracking-tight text-fg">{pull.title}</h1>
          <a
            href={prUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-accent px-3.5 py-2 text-xs font-semibold text-white transition-colors duration-150 hover:bg-accent-hover"
          >
            <IconExternal className="h-3.5 w-3.5" />
            View on GitHub
          </a>
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-sm text-fg-3">
          <span className="flex items-center gap-1.5 text-fg-2">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src={pull.user?.avatar_url || ""} alt="" className="h-5 w-5 rounded-full ring-1 ring-line" />
            {pull.user?.login || "unknown"}
          </span>
          <span className="font-mono text-xs">#{prNum}</span>
          <span className="font-mono text-xs">
            <span className="text-fg-2">{pull.head?.ref}</span>
            <span className="mx-1 text-fg-3">→</span>
            <span className="text-fg-2">{pull.base?.ref}</span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className={`h-1.5 w-1.5 rounded-full ${pull.merged ? "bg-[#a371f7]" : pull.state === "closed" ? "bg-fg-3" : "bg-success"}`} />
            {pull.merged ? "Merged" : pull.state === "closed" ? "Closed" : "Open"}
          </span>
        </div>
      </header>

      <ReviewReport review={dashboardReview(summary, notes, warnings)}
        repository={`${owner}/${repo}`} prNumber={prNum} prUrl={prUrl} />
    </AppShell>
  );
}
