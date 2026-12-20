import { test } from "node:test";
import assert from "node:assert/strict";
import { analyzeDotnetDataflow, type DataflowResult } from "../src/lib/security-tools/taint-analysis.ts";

function analyze(source: string, path = "Fixture.cs"): DataflowResult {
  return analyzeDotnetDataflow([{ path, content: source }]);
}

function byCwe(result: DataflowResult, cwe: string) {
  return result.findings.filter((finding) => finding.cwe.includes(cwe));
}

test("Patch 3.1 command injection: ProcessStartInfo executable, arguments, ArgumentList and shell execution stay independent", () => {
  const requestExecutable = analyze(`
    using System.Diagnostics;
    public sealed class Runner {
      public ProcessStartInfo Run(string executable) {
        var info = new ProcessStartInfo(executable) { UseShellExecute = false };
        info.ArgumentList.Add("--version");
        return info;
      }
    }`);
  assert.equal(byCwe(requestExecutable, "CWE-78").length, 1);
  assert.equal(requestExecutable.assessments.some((item) => item.status === "not-exploitable"), false);

  const requestExecutableFixedArgs = analyze(`
    using System.Diagnostics;
    public sealed class Runner {
      public ProcessStartInfo Run(string executable) {
        var info = new ProcessStartInfo(executable, "--version");
        return info;
      }
    }`);
  assert.equal(byCwe(requestExecutableFixedArgs, "CWE-78").length, 1);
  assert.equal(requestExecutableFixedArgs.assessments.some((item) => item.status === "not-exploitable"), false);

  const fixedExecutableUntrustedArg = analyze(`
    using System.Diagnostics;
    public sealed class Runner {
      public ProcessStartInfo Run(string value) {
        var info = new ProcessStartInfo("task-tool") { UseShellExecute = false };
        info.ArgumentList.Add(value);
        return info;
      }
    }`);
  assert.equal(byCwe(fixedExecutableUntrustedArg, "CWE-78").length, 0);
  const untrustedArgAssessment = fixedExecutableUntrustedArg.assessments.find((item) => item.category === "command-injection");
  assert.equal(untrustedArgAssessment?.status, "not-exploitable");
  assert.equal(untrustedArgAssessment?.reason.includes("separate ArgumentList"), true);
  assert.equal(untrustedArgAssessment?.reason.includes("validated argument"), false);

  const fixedValidatedArg = analyze(`
    using System.Diagnostics;
    using System.Text.RegularExpressions;
    public sealed class Runner {
      public ProcessStartInfo Run(string revision) {
        if (!Regex.IsMatch(revision, "^[a-fA-F0-9]{7,40}$")) throw new ArgumentException();
        var info = new ProcessStartInfo("git", "show " + revision) { UseShellExecute = false };
        return info;
      }
    }`);
  assert.equal(byCwe(fixedValidatedArg, "CWE-78").length, 0);
  assert.equal(fixedValidatedArg.assessments.some((item) => item.category === "command-injection" && item.status === "not-exploitable"), true);

  const fixedShellUntrustedText = analyze(`
    using System.Diagnostics;
    public sealed class Runner {
      public ProcessStartInfo Run(string text) {
        var info = new ProcessStartInfo("/bin/sh", "-c " + text);
        return info;
      }
    }`);
  assert.equal(byCwe(fixedShellUntrustedText, "CWE-78").length, 1);

  const useShellExecuteTrue = analyze(`
    using System.Diagnostics;
    public sealed class Runner {
      public ProcessStartInfo Run(string text) {
        var info = new ProcessStartInfo("tool") { UseShellExecute = true, Arguments = text };
        return info;
      }
    }`);
  assert.equal(byCwe(useShellExecuteTrue, "CWE-78").length, 1);
});

test("Patch 3.1 command injection: one finding per actual process execution flow and independent objects remain distinct", () => {
  const constructorThenStart = analyze(`
    using System.Diagnostics;
    public sealed class Runner {
      public void Run(string value) {
        var info = new ProcessStartInfo("cmd.exe", "/c " + value);
        Process.Start(info);
      }
    }`);
  const constructorFindings = byCwe(constructorThenStart, "CWE-78");
  assert.equal(constructorFindings.length, 1);
  assert.equal(constructorFindings[0].evidence.includes("Process.Start(info)"), true);

  const initializerThenStart = analyze(`
    using System.Diagnostics;
    public sealed class Runner {
      public void Run(string value) {
        var info = new ProcessStartInfo { FileName = "/bin/sh", Arguments = "-c " + value };
        Process.Start(info);
      }
    }`);
  assert.equal(byCwe(initializerThenStart, "CWE-78").length, 1);

  const localVariable = analyze(`
    using System.Diagnostics;
    public sealed class Runner {
      public void Run(string value) {
        var info = new ProcessStartInfo("/bin/sh", "-c " + value);
        info.UseShellExecute = false;
        Process.Start(info);
      }
    }`);
  assert.equal(byCwe(localVariable, "CWE-78").length, 1);

  const independentObjects = analyze(`
    using System.Diagnostics;
    public sealed class Runner {
      public void Run(string first, string second) {
        var a = new ProcessStartInfo("cmd.exe", "/c " + first);
        var b = new ProcessStartInfo("/bin/sh", "-c " + second);
        Process.Start(a);
        Process.Start(b);
      }
    }`);
  assert.equal(byCwe(independentObjects, "CWE-78").length, 2);

  const distinctStarts = analyze(`
    using System.Diagnostics;
    public sealed class Runner {
      public void Run(string first, string second) {
        Process.Start("cmd.exe", "/c " + first);
        Process.Start("/bin/sh", "-c " + second);
      }
    }`);
  assert.equal(byCwe(distinctStarts, "CWE-78").length, 2);

  const separateSources = analyze(`
    using System.Diagnostics;
    public sealed class Runner {
      public void Run(string first, string second) {
        var a = new ProcessStartInfo("bash", "-c \"one " + first + "\"");
        var b = new ProcessStartInfo("bash", "-c \"two " + second + "\"");
        Process.Start(a);
        Process.Start(b);
      }
    }`);
  assert.equal(byCwe(separateSources, "CWE-78").length, 2);
});

test("Patch 3.1 path traversal: containment guards apply only before the sink on the same path value", () => {
  const noGuard = analyze(`
    public sealed class Files {
      public string Read(string name) {
        var path = Path.Combine("/srv/root", name);
        return File.ReadAllText(path);
      }
    }`);
  assert.equal(byCwe(noGuard, "CWE-22").length, 1);

  const guardAfterSink = analyze(`
    public sealed class Files {
      public string Read(string name) {
        var path = Path.GetFullPath(Path.Combine("/srv/root", name));
        var text = File.ReadAllText(path);
        if (!path.StartsWith("/srv/root" + Path.DirectorySeparatorChar)) throw new Exception();
        return text;
      }
    }`);
  assert.equal(byCwe(guardAfterSink, "CWE-22").length, 1);
  assert.equal(guardAfterSink.assessments.some((item) => item.category === "path-traversal" && item.status === "not-exploitable"), false);

  const correctPrefix = analyze(`
    public sealed class Files {
      public string Read(string name) {
        var root = Path.GetFullPath("/srv/root");
        var path = Path.GetFullPath(Path.Combine(root, name));
        if (!path.StartsWith(root + Path.DirectorySeparatorChar)) throw new Exception();
        return File.ReadAllText(path);
      }
    }`);
  assert.equal(byCwe(correctPrefix, "CWE-22").length, 0);
  assert.equal(correctPrefix.assessments.some((item) => item.category === "path-traversal" && item.status === "not-exploitable"), true);

  const differentVariable = analyze(`
    public sealed class Files {
      public string Read(string name) {
        var root = Path.GetFullPath("/srv/root");
        var path = Path.GetFullPath(Path.Combine(root, name));
        var other = Path.GetFullPath(Path.Combine(root, "safe.txt"));
        if (!other.StartsWith(root + Path.DirectorySeparatorChar)) throw new Exception();
        return File.ReadAllText(path);
      }
    }`);
  assert.equal(byCwe(differentVariable, "CWE-22").length, 1);

  const differentPath = analyze(`
    public sealed class Files {
      public string Read(string name) {
        var root = Path.GetFullPath("/srv/root");
        var path = Path.GetFullPath(Path.Combine(root, name));
        var checkedPath = Path.GetFullPath(Path.Combine(root, "other.txt"));
        if (!checkedPath.StartsWith(root + Path.DirectorySeparatorChar)) throw new Exception();
        return File.ReadAllText(path);
      }
    }`);
  assert.equal(byCwe(differentPath, "CWE-22").length, 1);

  const aliasPropagation = analyze(`
    public sealed class Files {
      public string Read(string name) {
        var root = Path.GetFullPath("/srv/root");
        var path = Path.GetFullPath(Path.Combine(root, name));
        var alias = path;
        if (!alias.StartsWith(root + Path.DirectorySeparatorChar)) throw new Exception();
        return File.ReadAllText(path);
      }
    }`);
  assert.equal(byCwe(aliasPropagation, "CWE-22").length, 0);
  assert.equal(aliasPropagation.assessments.some((item) => item.category === "path-traversal" && item.status === "not-exploitable"), true);

  const conditionalBranch = analyze(`
    public sealed class Files {
      public string Read(string name) {
        var root = Path.GetFullPath("/srv/root");
        var path = Path.GetFullPath(Path.Combine(root, name));
        if (name.Length > 0) {
          if (!path.StartsWith(root + Path.DirectorySeparatorChar)) throw new Exception();
        }
        return File.ReadAllText(path);
      }
    }`);
  assert.equal(byCwe(conditionalBranch, "CWE-22").length, 1);

  const prefixConfusion = analyze(`
    public sealed class Files {
      public string Read(string name) {
        var root = Path.GetFullPath("/srv/root");
        var path = Path.GetFullPath(Path.Combine(root, name));
        if (!path.StartsWith(root, StringComparison.Ordinal)) throw new Exception();
        return File.ReadAllText(path);
      }
    }`);
  assert.equal(byCwe(prefixConfusion, "CWE-22").length, 1);
});

test("Patch 3.1 XSS: sanitizer trust belongs to the current value and is invalidated by reassignment", () => {
  const encodedNoReassign = analyze(`
    using System.Text.Encodings.Web;
    public sealed class Renderer {
      public object Render(string input) {
        var safe = HtmlEncoder.Default.Encode(input);
        return Content(safe, "text/html");
      }
    }`);
  assert.equal(byCwe(encodedNoReassign, "CWE-79").length, 0);

  const reassignedFromRequest = analyze(`
    using System.Text.Encodings.Web;
    public sealed class Renderer {
      public object Render(string input) {
        var safe = HtmlEncoder.Default.Encode(input);
        safe = input;
        return Content(safe, "text/html");
      }
    }`);
  assert.equal(byCwe(reassignedFromRequest, "CWE-79").length, 1);

  const reassignedFromUntrustedVariable = analyze(`
    using System.Text.Encodings.Web;
    public sealed class Renderer {
      public object Render(string input) {
        var untrusted = input;
        var safe = HtmlEncoder.Default.Encode(input);
        safe = untrusted;
        return Content(safe, "text/html");
      }
    }`);
  assert.equal(byCwe(reassignedFromUntrustedVariable, "CWE-79").length, 1);

  const reencodedAfterReassign = analyze(`
    using System.Text.Encodings.Web;
    public sealed class Renderer {
      public object Render(string input) {
        var safe = HtmlEncoder.Default.Encode(input);
        safe = input;
        safe = HtmlEncoder.Default.Encode(safe);
        return Content(safe, "text/html");
      }
    }`);
  assert.equal(byCwe(reencodedAfterReassign, "CWE-79").length, 0);

  const constantSafeReassign = analyze(`
    using System.Text.Encodings.Web;
    public sealed class Renderer {
      public object Render(string input) {
        var safe = HtmlEncoder.Default.Encode(input);
        safe = "constant";
        return Content(safe, "text/html");
      }
    }`);
  assert.equal(byCwe(constantSafeReassign, "CWE-79").length, 0);

  const unrelatedTrustedReassign = analyze(`
    using System.Text.Encodings.Web;
    public sealed class Renderer {
      public object Render(string input) {
        var trusted = HtmlEncoder.Default.Encode(input);
        var safe = HtmlEncoder.Default.Encode(input);
        safe = trusted;
        return Content(safe, "text/html");
      }
    }`);
  assert.equal(byCwe(unrelatedTrustedReassign, "CWE-79").length, 0);

  const alternating = analyze(`
    using System.Text.Encodings.Web;
    public sealed class Renderer {
      public object Render(string input) {
        var safe = HtmlEncoder.Default.Encode(input);
        safe = input;
        safe = HtmlEncoder.Default.Encode(safe);
        safe = input;
        return Content(safe, "text/html");
      }
    }`);
  assert.equal(byCwe(alternating, "CWE-79").length, 1);

  const alternatingEndsSafe = analyze(`
    using System.Text.Encodings.Web;
    public sealed class Renderer {
      public object Render(string input) {
        var safe = HtmlEncoder.Default.Encode(input);
        safe = input;
        safe = HtmlEncoder.Default.Encode(safe);
        return Content(safe, "text/html");
      }
    }`);
  assert.equal(byCwe(alternatingEndsSafe, "CWE-79").length, 0);
});

test("Patch 3.1 SSRF: allowlists apply only before the request to the same destination or RequestUri", () => {
  const direct = analyze(`
    using System.Net.Http;
    public sealed class Fetcher {
      private HttpClient _client;
      public Task<string> Fetch(string target) => _client.GetStringAsync(target);
    }`);
  assert.equal(byCwe(direct, "CWE-918").length, 1);

  const guardAfterRequest = analyze(`
    using System.Net.Http;
    public sealed class Fetcher {
      private HttpClient _client;
      public string Fetch(string host) {
        var result = _client.GetStringAsync(host).Result;
        if (!AllowedHosts.Contains(host)) throw new Exception();
        return result;
      }
    }`);
  assert.equal(byCwe(guardAfterRequest, "CWE-918").length, 1);
  assert.equal(guardAfterRequest.assessments.some((item) => item.category === "ssrf" && item.status === "not-exploitable"), false);

  const allowlistBefore = analyze(`
    using System.Net.Http;
    public sealed class Fetcher {
      private static readonly HashSet<string> AllowedHosts = new() { "api.example.test" };
      private HttpClient _client;
      public Task<string> Fetch(string target) {
        if (!Uri.TryCreate(target, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps || !AllowedHosts.Contains(uri.Host))
          throw new Exception();
        return _client.GetStringAsync(uri);
      }
    }`);
  assert.equal(byCwe(allowlistBefore, "CWE-918").length, 0);
  assert.equal(allowlistBefore.assessments.some((item) => item.category === "ssrf" && item.status === "not-exploitable"), true);

  const allowlistOtherVariable = analyze(`
    using System.Net.Http;
    public sealed class Fetcher {
      private static readonly HashSet<string> AllowedHosts = new() { "api.example.test" };
      private HttpClient _client;
      public Task<string> Fetch(string target) {
        var uri = new Uri(target);
        var other = new Uri(target);
        if (!AllowedHosts.Contains(other.Host)) throw new Exception();
        return _client.GetStringAsync(uri);
      }
    }`);
  assert.equal(byCwe(allowlistOtherVariable, "CWE-918").length, 1);

  const normalizationBeforeValidation = analyze(`
    using System.Net.Http;
    public sealed class Fetcher {
      private static readonly HashSet<string> AllowedHosts = new() { "api.example.test" };
      private HttpClient _client;
      public Task<string> Fetch(string target) {
        if (!Uri.TryCreate(target, UriKind.Absolute, out var normalized)) throw new Exception();
        if (!AllowedHosts.Contains(normalized.Host)) throw new Exception();
        return _client.GetStringAsync(normalized);
      }
    }`);
  assert.equal(byCwe(normalizationBeforeValidation, "CWE-918").length, 0);
  assert.equal(normalizationBeforeValidation.assessments.some((item) => item.category === "ssrf" && item.status === "not-exploitable"), true);

  const normalizationAfterValidation = analyze(`
    using System.Net.Http;
    public sealed class Fetcher {
      private static readonly HashSet<string> AllowedHosts = new() { "api.example.test" };
      private HttpClient _client;
      public Task<string> Fetch(string target) {
        var parsed = new Uri(target);
        if (!AllowedHosts.Contains(parsed.Host)) throw new Exception();
        var normalized = new Uri(target);
        return _client.GetStringAsync(normalized);
      }
    }`);
  assert.equal(byCwe(normalizationAfterValidation, "CWE-918").length, 1);

  const requestMessageRequestUri = analyze(`
    using System.Net.Http;
    public sealed class Fetcher {
      private static readonly HashSet<string> AllowedHosts = new() { "api.example.test" };
      private HttpClient _client;
      public Task<HttpResponseMessage> Send(string callback) {
        if (!Uri.TryCreate(callback, UriKind.Absolute, out var uri) || !AllowedHosts.Contains(uri.Host)) throw new Exception();
        var request = new HttpRequestMessage();
        request.RequestUri = uri;
        return _client.SendAsync(request);
      }
    }`);
  assert.equal(byCwe(requestMessageRequestUri, "CWE-918").length, 0);
  assert.equal(requestMessageRequestUri.assessments.some((item) => item.category === "ssrf" && item.status === "not-exploitable"), true);

  const requestMessageRequestUriAfterValidationReassigned = analyze(`
    using System.Net.Http;
    public sealed class Fetcher {
      private static readonly HashSet<string> AllowedHosts = new() { "api.example.test" };
      private HttpClient _client;
      public Task<HttpResponseMessage> Send(string callback) {
        if (!Uri.TryCreate(callback, UriKind.Absolute, out var uri) || !AllowedHosts.Contains(uri.Host)) throw new Exception();
        var request = new HttpRequestMessage();
        request.RequestUri = new Uri(callback);
        return _client.SendAsync(request);
      }
    }`);
  assert.equal(byCwe(requestMessageRequestUriAfterValidationReassigned, "CWE-918").length, 1);

  const urlReassignedAfterValidation = analyze(`
    using System.Net.Http;
    public sealed class Fetcher {
      private static readonly HashSet<string> AllowedHosts = new() { "api.example.test" };
      private HttpClient _client;
      public Task<string> Fetch(string target) {
        var uri = new Uri(target);
        if (!AllowedHosts.Contains(uri.Host)) throw new Exception();
        uri = new Uri(target);
        return _client.GetStringAsync(uri);
      }
    }`);
  assert.equal(byCwe(urlReassignedAfterValidation, "CWE-918").length, 1);

  const httpsOnly = analyze(`
    using System.Net.Http;
    public sealed class Fetcher {
      private HttpClient _client;
      public Task<string> Fetch(string target) {
        if (!Uri.TryCreate(target, UriKind.Absolute, out var uri) || uri.Scheme != Uri.UriSchemeHttps) throw new Exception();
        return _client.GetStringAsync(uri);
      }
    }`);
  assert.equal(byCwe(httpsOnly, "CWE-918").length, 1);
});
