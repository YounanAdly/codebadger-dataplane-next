# Synthetic security benchmark fixtures

These files are hand-written, fictional examples used only to test the offline
Codrevia pipeline. They contain no customer source, credentials or production
configuration.

Each category has a `vulnerable/` example and a `secure/` counterpart:
Python, Go, JS/TS, .NET/C#, Terraform, Dockerfile and Kubernetes.

Run the benchmark with:

```sh
node scripts/synthetic-benchmark.ts
npm test -- tests/synthetic-benchmark.test.ts
```

Metrics are measured against the fixture layout (a category counts as detected
when the vulnerable file yields at least one finding; a finding in a secure file
counts as a category false alarm). Benchmark runs are offline and never install
or download tools.
