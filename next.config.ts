import type { NextConfig } from "next";

const nextConfig: NextConfig = {
  // Rule files are resolved dynamically from the index in rules/*.md, so the
  // output tracer cannot infer the hidden .github/instructions tree itself.
  outputFileTracingIncludes: {
    "/api/*": [
      "./.github/instructions/**/*",
      "./rules/**/*",
      "./.codrevia/**/*",
      "./.codebadger/**/*",
    ],
  },
};

export default nextConfig;
