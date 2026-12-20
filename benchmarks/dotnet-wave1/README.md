# .NET / ASP.NET Wave 1 benchmark

Synthetic, sanitized fixtures live in `benchmarks/synthetic/dotnet-wave1`:

- `vulnerable/` — nine intentional issues across JWT validation, tenant binding, raw SQL, anonymous destructive actions, SSRF, file traversal, process execution and TLS.
- `secure/` — safe counterparts using validated tokens, claims-derived tenant IDs, parameterized SQL, authorization, allow-lists, path containment, argument arrays and default TLS validation.
- `legacy/` — classic ASP.NET/NuGet project-intelligence evidence (`Web.config`, `packages.config`, `Directory.Packages.props`, `packages.lock.json`, `.csproj`, `.cshtml`).

Run from the Data Plane repository root:

```sh
node benchmarks/dotnet-wave1/run.ts
```

The runner invokes the production native scanner and the pinned local Semgrep 1.189.0 binary offline, then writes `results/dotnet-wave1-validation.json` with raw hits, correlated findings, secure-file findings and per-expectation coverage. It does not modify the historical Phase 3.1 benchmark results.
