This is the Codrevia review data plane.

For tracing webhook-triggered model requests without logging prompts or diffs,
see [AI request diagnostics](docs/ai-request-debugging.md).

## Security reports

New review summaries list results already categorized as `security` separately from general findings. The report shows the supplied revision when known, source, severity, location and rule reference. A missing or truncated list is not a clean review.

For GitHub and Azure DevOps, open **Dashboard > Pull Request Reviews > Review > Security report**. Expand an item, enter an evidence reference and record the decision. Confirmed items can be prioritized using five documented impact and control ratings. Resolution requires a corrective action and verification record. Use **Download Markdown** before leaving: this is a browser-only draft, not a change to the pull request or control-plane validation status. Do not put secrets or customer data in the notes.

See [report semantics, scoring, limitations and verification](SECURITY_REMEDIATION_IMPROVEMENTS_REPORT.md).

## Local CLI reviews

`POST /api/local-review` runs the existing scanner and AI review pipeline on changes supplied by the Codrevia CLI through the control plane. It does not require a pushed branch or a pull request and does not post comments to GitHub or Azure DevOps.

The endpoint accepts only a fresh, project-specific HMAC signature covering the entire request body, using the existing `PROJECT_ID` and `WEBHOOK_SECRET`. Browser dashboard links cannot authorize it. Diffs and `.ai-review` rules are bounded; results are normalized and restricted to the submitted files. The control plane records the developer, run state, summary and issue counts separately from PR analytics. Deploy this update to each project before enabling CLI use. No additional provider keys are needed on developers' machines.

## Getting Started

First, run the development server:

```bash
npm run dev
# or
yarn dev
# or
pnpm dev
# or
bun dev
```

Open [http://localhost:3000](http://localhost:3000) with your browser to see the result.

You can start editing the page by modifying `app/page.tsx`. The page auto-updates as you edit the file.

This project uses [`next/font`](https://nextjs.org/docs/app/building-your-application/optimizing/fonts) to automatically optimize and load [Geist](https://vercel.com/font), a new font family for Vercel.

## Learn More

To learn more about Next.js, take a look at the following resources:

- [Next.js Documentation](https://nextjs.org/docs) - learn about Next.js features and API.
- [Learn Next.js](https://nextjs.org/learn) - an interactive Next.js tutorial.

You can check out [the Next.js GitHub repository](https://github.com/vercel/next.js) - your feedback and contributions are welcome!

## Deploy on Vercel

The easiest way to deploy your Next.js app is to use the [Vercel Platform](https://vercel.com/new?utm_medium=default-template&filter=next.js&utm_source=create-next-app&utm_campaign=create-next-app-readme) from the creators of Next.js.

Check out our [Next.js deployment documentation](https://nextjs.org/docs/app/building-your-application/deploying) for more details.
