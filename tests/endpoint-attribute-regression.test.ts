// endpoint-attribute-regression.test.ts
import { test } from "node:test";
import assert from "node:assert/strict";
import { buildSemanticProjectGraph } from "../src/lib/security-tools/semantic-graph.ts";
import * as fs from "node:fs";
import * as path from "node:path";
import { resolve } from "node:path";

const fixtureDir = resolve(import.meta.dirname, "..", "benchmarks", "synthetic", "deep-dotnet");

function walkFiles(dir: string, base = dir): Array<{ path: string; content: string }> {
  const out: Array<{ path: string; content: string }> = [];
  function walk(d: string) {
    for (const name of fs.readdirSync(d)) {
      const full = path.join(d, name);
      if (fs.statSync(full).isDirectory()) walk(full);
      else {
        const rel = full.slice(base.length + 1).split("\\").join("/");
        out.push({ path: rel, content: fs.readFileSync(full, "utf8") });
      }
    }
  }
  walk(dir);
  return out;
}

const fixtureFiles = walkFiles(fixtureDir).filter((file: any) => file.path !== "expectations.json");

test("semantic graph handles expression-bodied methods with attributes", () => {
  const exprBodyContent = [
    'using Microsoft.AspNetCore.Mvc;',
    'using Deep.Core;',
    '',
    'namespace Deep.Api.Controllers;',
    '[ApiController]',
    '[Route("api/expr")]',
    'public class ExprController : ControllerBase',
    '{',
    '  private readonly string _msg;',
    '  public ExprController(string msg) { _msg = msg; }',
    '  [HttpGet("expr")]',
    '  public IActionResult Index() => Ok("$" + _msg + " processed");',
    '  [HttpPost("expr")]',
    '  public IActionResult Post() { return Ok(); }',
    '}',
  ].join('\n');
  const files = [{ path: 'ExprController.cs', content: exprBodyContent }];
  const graph = buildSemanticProjectGraph(files);
  const endpoints = graph.endpoints.filter((e) => e.file.endsWith('ExprController.cs'));
  assert.equal(endpoints.length, 2, 'expression-bodied methods should produce 2 endpoints');
  assert.ok(endpoints.some((e) => e.route?.includes('expr')), 'should have route with expr');
  assert.ok(endpoints.some((e) => e.effectiveAuthorization !== 'allow-anonymous'), 'expr method should not be allow-anonymous by default');
});

test("semantic graph handles multiple HTTP attributes on a method", () => {
  const multiAttrContent = [
    'using Microsoft.AspNetCore.Mvc;',
    'using Deep.Core;',
    '',
    'namespace Deep.Api.Controllers;',
    '[ApiController]',
    '[Route("api/multi")]',
    'public class MultiAttrController : ControllerBase',
    '{',
    '  [HttpGet, HttpPost]',
    '  public IActionResult Handle() => Ok();',
    '}',
    '',
  ].join('\n');
  const files = [{ path: 'MultiAttrController.cs', content: multiAttrContent }];
  const graph = buildSemanticProjectGraph(files);
  const endpoints = graph.endpoints.filter((e) => e.file.endsWith('MultiAttrController.cs'));
  assert.equal(endpoints.length, 1, 'multiple HTTP attrs should produce 1 endpoint');
  assert.ok(endpoints[0].httpMethod !== undefined, 'should have httpMethod recorded');
});

test("semantic graph distinguishes class-level vs method-level attributes", () => {
  const classVsMethodContent = [
    'using Microsoft.AspNetCore.Authorization;',
    'using Microsoft.AspNetCore.Mvc;',
    'using Deep.Core;',
    '',
    'namespace Deep.Api.Controllers;',
    '[ApiController]',
    '[Route("api/classmethod")]',
    '[Authorize]',  // class-level
    'public class ClassVsMethodController : ControllerBase',
    '{',
    '  [HttpGet]',
    '  [Authorize]',  // method-level override',
    '  public IActionResult Get() => Ok();',
    '  [HttpPost]',
    '  public IActionResult Post() => Ok();',
    '}',
    '',
  ].join('\n');
  const files = [{ path: 'ClassVsMethodController.cs', content: classVsMethodContent }];
  const graph = buildSemanticProjectGraph(files);
  const endpoints = graph.endpoints.filter((e) => e.file.endsWith('ClassVsMethodController.cs'));
  assert.equal(endpoints.length, 2, 'class+method attributes should produce 2 endpoints');
  const getEp = endpoints.find((e) => e.method === 'Get');
  assert.ok(getEp, 'should have Get endpoint');
  if (getEp) {
    assert.ok(getEp.inheritedAttributes.some((a) => /Authorize/i.test(a)), 'class [Authorize] should be inherited');
    assert.ok(getEp.attributes.some((a) => /Authorize/i.test(a)), 'method [Authorize] should be on attributes');
  }
  const postEp = endpoints.find((e) => e.method === 'Post');
  assert.ok(postEp, 'should have Post endpoint');
  if (postEp) {
    assert.ok(postEp.inheritedAttributes.some((a) => /Authorize/i.test(a)), 'class [Authorize] should be inherited on Post');
    assert.strictEqual(postEp.attributes.filter((a) => /Authorize/i.test(a)).length, 0, 'Post should not have method-level [Authorize]');
  }
});

test("semantic graph handles inherited controller class attributes", () => {
  const inheritedContent = [
    'using Microsoft.AspNetCore.Authorization;',
    'using Microsoft.AspNetCore.Mvc;',
    'using Deep.Core;',
    '',
    'namespace Deep.Api.Controllers;',
    '[ApiController]',
    '[Route("api/inherited")]',
    '[Authorize(Roles = "Admin")]',  // base class attribute',
    'public class BaseController : ControllerBase',
    '{',
    '  [HttpGet("base")]',
    '  public IActionResult BaseMethod() => Ok();',
    '}',
    '',
    'public class InheritedController : BaseController',
    '{',
    '  [HttpGet("derived")]',
    '  public IActionResult DerivedMethod() => Ok();',
    '}',
    '',
  ].join('\n');
  const files = [{ path: 'InheritedController.cs', content: inheritedContent }];
  const graph = buildSemanticProjectGraph(files);
  const endpoints = graph.endpoints.filter((e) => e.file.endsWith('InheritedController.cs'));
  assert.equal(endpoints.length, 2, 'inherited controller should produce 2 endpoints');
  const baseEp = endpoints.find((e) => e.method === 'BaseMethod');
  assert.ok(baseEp, 'should have BaseMethod endpoint');
  const derivedEp = endpoints.find((e) => e.method === 'DerivedMethod');
  assert.ok(derivedEp, 'should have DerivedMethod endpoint');
  if (baseEp) {
    assert.ok(baseEp.inheritedAttributes.some((a) => /Authorize/i.test(a)), 'BaseMethod should inherit [Authorize]');
  }
  if (derivedEp) {
    assert.ok(derivedEp.inheritedAttributes.some((a) => /Authorize/i.test(a)), 'DerivedMethod should inherit [Authorize] from base');
  }
});

test("semantic graph handles adjacent methods with different attributes", () => {
  const adjacentContent = [
    'using Microsoft.AspNetCore.Authorization;',
    'using Microsoft.AspNetCore.Mvc;',
    'using Deep.Core;',
    '',
    'namespace Deep.Api.Controllers;',
    '[ApiController]',
    '[Route("api/adjacent")]',
    'public class AdjacentController : ControllerBase',
    '{',
    '  [HttpGet]',
    '  [AllowAnonymous]',
    '  public IActionResult Public() => Ok();',
    '  [HttpPost]',
    '  [Authorize]',
    '  public IActionResult Secure() => Ok();',
    '}',
    '',
  ].join('\n');
  const files = [{ path: 'AdjacentController.cs', content: adjacentContent }];
  const graph = buildSemanticProjectGraph(files);
  const endpoints = graph.endpoints.filter((e) => e.file.endsWith('AdjacentController.cs'));
  assert.equal(endpoints.length, 2, 'adjacent methods should produce 2 endpoints');
  const publicEp = endpoints.find((e) => e.method === 'Public');
  const secureEp = endpoints.find((e) => e.method === 'Secure');
  assert.ok(publicEp, 'should have Public endpoint');
  assert.ok(secureEp, 'should have Secure endpoint');
  if (publicEp) {
    assert.ok(publicEp.attributes.some((a) => /AllowAnonymous/i.test(a)), 'Public should have AllowAnonymous');
    assert.ok(!publicEp.attributes.some((a) => /Authorize/i.test(a)), 'Public should not have Authorize');
  }
  if (secureEp) {
    assert.ok(secureEp.attributes.some((a) => /Authorize/i.test(a)), 'Secure should have Authorize');
    assert.ok(!secureEp.attributes.some((a) => /AllowAnonymous/i.test(a)), 'Secure should not have AllowAnonymous');
  }
});

test("semantic graph handles minimal APIs with MapGroup", () => {
  const minimalContent = [
    'using Microsoft.AspNetCore.Builder;',
    'using Microsoft.AspNetCore.Http;',
    '',
    'var app = ...;',
    'app.MapGroup("api/minimal")',
    '{',
    '  app.MapGet("health", () => "healthy");',
    '  app.MapPost("data", (HttpContext ctx) => { ctx.Response.StatusCode = 200; return ctx.Response.WriteAsync("ok"); });',
    '}',
    '',
  ].join('\n');
  const files = [{ path: 'Program.cs', content: minimalContent }];
  const graph = buildSemanticProjectGraph(files);
  const endpoints = graph.endpoints.filter((e) => e.kind === 'minimal-api');
  assert.equal(endpoints.length, 2, 'MapGroup minimal APIs should produce 2 endpoints');
  const healthEp = endpoints.find((e) => e.route?.includes('health'));
  const dataEp = endpoints.find((e) => e.route?.includes('data'));
  assert.ok(healthEp, 'should have health endpoint');
  assert.ok(dataEp, 'should have data endpoint');
  if (healthEp) {
    assert.equal(healthEp.httpMethod, 'GET', 'health should be GET');
  }
  if (dataEp) {
    assert.equal(dataEp.httpMethod, 'POST', 'data should be POST');
  }
});

test("semantic graph handles multiple endpoints per file (controller)", () => {
  const multiEpContent = [
    'using Microsoft.AspNetCore.Mvc;',
    'using Deep.Core;',
    '',
    'namespace Deep.Api.Controllers;',
    '[ApiController]',
    '[Route("api/multiendpoint")]',
    'public class MultiEndpointController : ControllerBase',
    '{',
    '  [HttpGet("items")]',
    '  public IActionResult GetItems() => Ok();',
    '  [HttpPost("items")]',
    '  public IActionResult CreateItem() => Ok();',
    '  [HttpGet("health")]',
    '  public IActionResult HealthCheck() => Ok();',
    '}',
    '',
  ].join('\n');
  const files = [{ path: 'MultiEndpointController.cs', content: multiEpContent }];
  const graph = buildSemanticProjectGraph(files);
  const endpoints = graph.endpoints.filter((e) => e.file.endsWith('MultiEndpointController.cs'));
  assert.equal(endpoints.length, 3, 'controller with 3 HTTP attrs should produce 3 endpoints');
  const methodNames = endpoints.map((e) => e.method).sort();
  assert.deepStrictEqual(methodNames, ['CreateItem', 'GetItems', 'HealthCheck'].sort(), 'should have 3 endpoints with correct method names');
});

test("semantic graph prevents attribute leakage between adjacent methods", () => {
  const leakageContent = [
    'using Microsoft.AspNetCore.Authorization;',
    'using Microsoft.AspNetCore.Mvc;',
    'using Deep.Core;',
    '',
    'namespace Deep.Api.Controllers;',
    '[ApiController]',
    '[Route("api/leakage")]',
    'public class LeakageController : ControllerBase',
    '{',
    '  [HttpGet]',
    '  public IActionResult Method1() => Ok();',
    '  [HttpPost]',
    '  [Authorize]',
    '  public IActionResult Method2() => Ok();',
    '}',
    '',
  ].join('\n');
  const files = [{ path: 'LeakageController.cs', content: leakageContent }];
  const graph = buildSemanticProjectGraph(files);
  const endpoints = graph.endpoints.filter((e) => e.file.endsWith('LeakageController.cs'));
  assert.equal(endpoints.length, 2, 'leakage test should produce 2 endpoints');
  const m1 = endpoints.find((e) => e.method === 'Method1');
  const m2 = endpoints.find((e) => e.method === 'Method2');
  assert.ok(m1, 'should have Method1');
  assert.ok(m2, 'should have Method2');
  if (m1) {
    const authInM1 = m1.attributes.filter((a) => /Authorize/i.test(a)).length;
    assert.strictEqual(authInM1, 0, 'Method1 should not have Authorize attribute leakage');
  }
  if (m2) {
    const authInM2 = m2.attributes.filter((a) => /Authorize/i.test(a)).length;
    assert.ok(authInM2 > 0, 'Method2 should have Authorize attribute');
  }
});

test("semantic graph handles endpoint attribute on minimal API with MapGet", () => {
  const mapGetContent = [
    'using Microsoft.AspNetCore.Builder;',
    'using Microsoft.AspNetCore.Http;',
    '',
    'var app = ...;',
    'app.MapGet("/api/minimal-get", () => "get response");',
    'app.MapPost("/api/minimal-post", () => "post response");',
    '',
  ].join('\n');
  const files = [{ path: 'Program.cs', content: mapGetContent }];
  const graph = buildSemanticProjectGraph(files);
  const endpoints = graph.endpoints.filter((e) => e.kind === 'minimal-api');
  assert.equal(endpoints.length, 2, 'MapGet/MapPost should produce 2 minimal API endpoints');
  const getEp = endpoints.find((e) => e.httpMethod === 'GET');
  const postEp = endpoints.find((e) => e.httpMethod === 'POST');
  assert.ok(getEp, 'should have GET endpoint');
  assert.ok(postEp, 'should have POST endpoint');
  if (getEp) assert.equal(getEp.route, 'api/minimal-get');
  if (postEp) assert.equal(postEp.route, 'api/minimal-post');
});

test("semantic graph class vs method [Authorize] precedence", () => {
  const precedenceContent = [
    'using Microsoft.AspNetCore.Authorization;',
    'using Microsoft.AspNetCore.Mvc;',
    'using Deep.Core;',
    '',
    'namespace Deep.Api.Controllers;',
    '[ApiController]',
    '[Route("api/precedence")]',
    'public class PrecedenceController : ControllerBase',
    '{',
    '  [Authorize(Roles = "User")]',  // class-level',
    '  [HttpGet]',
    '  [Authorize(Roles = "Admin")]',  // method-level override',
    '  public IActionResult Index() => Ok();',
    '}',
    '',
  ].join('\n');
  const files = [{ path: 'PrecedenceController.cs', content: precedenceContent }];
  const graph = buildSemanticProjectGraph(files);
  const endpoints = graph.endpoints.filter((e) => e.file.endsWith('PrecedenceController.cs'));
  assert.equal(endpoints.length, 1, 'should have 1 endpoint');
  const ep = endpoints[0];
  assert.ok(ep.effectiveAuthorization === 'authorize', 'should have effective authorization');
  const allAuth = [...ep.inheritedAttributes, ...ep.attributes].filter((a) => /Authorize/i.test(a));
  assert.ok(allAuth.length >= 2, 'should have at least 2 Authorize references total');
});

test("semantic graph handles inherited controller with mixed AllowAnonymous/Authorize", () => {
  const mixedInheritContent = [
    'using Microsoft.AspNetCore.Authorization;',
    'using Microsoft.AspNetCore.Mvc;',
    'using Deep.Core;',
    '',
    'namespace Deep.Api.Controllers;',
    '[ApiController]',
    '[Route("api/mixedinherit")]',
    'public class BaseMixed : ControllerBase',
    '{',
    '  [HttpGet("base")]',
    '  public IActionResult Base() => Ok();',
    '}',
    '',
    'public class MixedInherit : BaseMixed',
    '{',
    '  [AllowAnonymous]',
    '  [HttpGet("derived")]',
    '  public IActionResult Derived() => Ok();',
    '}',
    '',
  ].join('\n');
  const files = [{ path: 'MixedInheritController.cs', content: mixedInheritContent }];
  const graph = buildSemanticProjectGraph(files);
  const endpoints = graph.endpoints.filter((e) => e.file.endsWith('MixedInheritController.cs'));
  assert.equal(endpoints.length, 2, 'mixed inheritance should produce 2 endpoints');
  const baseEp = endpoints.find((e) => e.method === 'Base');
  const derivedEp = endpoints.find((e) => e.method === 'Derived');
  assert.ok(baseEp, 'should have Base endpoint');
  assert.ok(derivedEp, 'should have Derived endpoint');
  if (baseEp) {
    const hasAllow = baseEp.attributes.some((a) => /AllowAnonymous/i.test(a));
    assert.strictEqual(hasAllow, false, 'Base method should not have AllowAnonymous');
  }
  if (derivedEp) {
    const hasAllow = derivedEp.attributes.some((a) => /AllowAnonymous/i.test(a));
    assert.ok(hasAllow, 'Derived method should have AllowAnonymous');
  }
});

test("semantic graph resolves DI-aware interface implementations", () => {
  const graph = buildSemanticProjectGraph(fixtureFiles);
  const di = graph.diRegistrations.find((entry) => entry.service === 'IOrderService');
  assert.ok(di, 'should have IOrderService DI registration');
  assert.equal(di.implementation, 'OrderService', 'should have OrderService as implementation');
  const endpoints = graph.endpoints.filter((e) => e.file.includes('OrdersController'));
  assert.ok(endpoints.length > 0, 'should have endpoints in OrdersController');
});
