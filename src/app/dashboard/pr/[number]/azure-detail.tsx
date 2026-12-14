// src/app/dashboard/pr/[number]/azure-detail.tsx
// Azure DevOps variant of the PR detail page — shares the same visual
// language as the GitHub variant (AppShell, verdict/severity badges) but
// reads PRs, threads, and inline findings from Azure DevOps REST using the
// deployment's fresh Entra token (legacy PAT fallback).

import Link from "next/link";
import { ReviewReport } from "@/components/review-report";
import {
  getAzureDashboardContext,
  getAzurePullRequestDetail,
} from "@/lib/dashboard/azure";
import { AppShell, IconArrowLeft, IconExternal } from "@/components/ui";

function Frame({ title, body }: { title: string; body: string }) {
  return (
    <div className="flex min-h-screen items-center justify-center bg-canvas px-6 text-fg">
      <div className="cb-fade-up max-w-md rounded-xl border border-line bg-surface p-8 text-center">
        <h1 className="mb-2 text-lg font-semibold text-accent">{title}</h1>
        <p className="text-sm text-fg-3">{body}</p>
        <Link href="/dashboard" className="mt-4 inline-block text-sm text-fg-2 underline-offset-4 hover:text-fg hover:underline">
          ← Back to dashboard
        </Link>
      </div>
    </div>
  );
}

export default async function AzurePrDetail({
  prNum,
  linkQs = "",
}: {
  prNum: number;
  linkQs?: string;
}) {
  const ctx = await getAzureDashboardContext();
  if (!ctx) {
    return <Frame title="Dataplane not configured" body="Azure DevOps credentials for this deployment could not be resolved." />;
  }

  if (isNaN(prNum)) {
    return <Frame title="Invalid request" body="Could not load this pull request." />;
  }

  const detail = await getAzurePullRequestDetail(ctx, prNum);
  if (!detail) {
    return (
      <Frame
        title="PR not found"
        body={`Pull request #${prNum} could not be loaded from ${ctx.org}/${ctx.repoName}.`}
      />
    );
  }

  const stateLabel =
    detail.state === "active" ? "Open"
    : detail.state === "completed" ? "Completed"
    : detail.state === "abandoned" ? "Abandoned"
    : detail.state;

  return (
    <AppShell active="prs" owner={ctx.org} repo={ctx.repoName} linkQs={linkQs}>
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
          <h1 className="max-w-3xl text-lg font-semibold leading-snug tracking-tight text-fg">{detail.title}</h1>
          <a
            href={detail.webUrl}
            target="_blank"
            rel="noopener noreferrer"
            className="inline-flex shrink-0 items-center gap-1.5 rounded-lg bg-accent px-3.5 py-2 text-xs font-semibold text-white transition-colors duration-150 hover:bg-accent-hover"
          >
            <IconExternal className="h-3.5 w-3.5" />
            View in Azure DevOps
          </a>
        </div>
        <div className="mt-2 flex flex-wrap items-center gap-x-4 gap-y-1.5 text-sm text-fg-3">
          <span className="flex items-center gap-1.5 text-fg-2">
            <span className="flex h-5 w-5 items-center justify-center rounded-full bg-raised text-[10px] font-semibold text-fg-2">
              {detail.author.slice(0, 1).toUpperCase()}
            </span>
            {detail.author}
          </span>
          <span className="font-mono text-xs">#{prNum}</span>
          <span className="font-mono text-xs">
            <span className="text-fg-2">{detail.sourceBranch}</span>
            <span className="mx-1 text-fg-3">→</span>
            <span className="text-fg-2">{detail.targetBranch}</span>
          </span>
          <span className="inline-flex items-center gap-1.5">
            <span className={`h-1.5 w-1.5 rounded-full ${detail.state === "active" ? "bg-success" : "bg-fg-3"}`} />
            {stateLabel}
          </span>
        </div>
      </header>

      <ReviewReport review={detail.review} repository={`${ctx.org}/${ctx.project}/${ctx.repoName}`}
        prNumber={prNum} prUrl={detail.webUrl} />
    </AppShell>
  );
}
