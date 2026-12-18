/**
 * Source-derived .NET security context.
 *
 * Extracts entry points, authorization controls, tenant/ownership checks,
 * service/repository relationships and data-access operations from C#/.NET
 * source. Relationships are only emitted when a concrete symbol, call or
 * attribute is present; unmatched names are recorded as unresolved, never
 * guessed from filenames. Signatures are short and contain no secrets.
 */

export interface DotnetFileContext {
  path: string;
  kind: "controller" | "service" | "repository" | "security" | "dto" | "configuration" | "other";
  namespaces: string[];
  types: Array<{ name: string; base: string | null; attributes: string[] }>;
  methods: Array<{
    name: string;
    signature: string;
    attributes: string[];
    line: number;
    returnType?: string;
    parameters?: Array<{ type: string; name: string }>;
  }>;
  fields: Array<{ name: string; type: string }>;
  authAnnotations: string[];
  tenantChecks: string[];
  dataAccess: string[];
}

export interface DotnetContextEdge {
  from: string;
  to: string | null; // null = unresolved external/helper target
  relation: "calls" | "inherits" | "injects" | "route-to" | "binds-dto" | "returns-dto" | "uses-type";
  target: string;
  evidence: string;
  confidence: "high" | "medium" | "low";
}

export interface DotnetSecurityContext {
  schema: "codrevia.dotnet-context.v1";
  files: DotnetFileContext[];
  endpoints: Array<{
    file: string;
    method: string;
    route: string | null;
    attributes: string[];
    inheritedAttributes: string[];
    effectiveAttributes: string[];
    effectiveAuthorization: "authorize" | "allow-anonymous" | "none";
    line: number;
  }>;
  authControls: Array<{ file: string; kind: string; evidence: string; line: number }>;
  edges: DotnetContextEdge[];
  unresolvedRelationships: Array<{ file: string; target: string; reason: string }>;
  globalAuthorizationFilters: Array<{ file: string; line: number; evidence: string; kind: string }>;
  limitations: string[];
}

const AUTH_ATTR = /\[(?:Authorize|AllowAnonymous|AuthorizeSystem|RequireAuthorization)[^\]]*\]/i;
const METHOD_DECL = /\b(?:public|private|protected|internal)\s+(?:static\s+)?(?:async\s+)?((?:Task|ValueTask|ActionResult|IActionResult|JsonResult|IResult|void|[A-Za-z_][A-Za-z0-9_]*)[A-Za-z0-9_<>,?\[\]]*)\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([^)]*)\)/g;
const CLASS_DECL = /\b(?:public|private|protected|internal)?\s*(?:sealed\s+|abstract\s+|partial\s+)*class\s+([A-Za-z_][A-Za-z0-9_]*)(?:\s*:\s*([A-Za-z0-9_<>,.?\s]+))?/g;
const FIELD_DECL = /(?:private|protected|internal|public)\s+(?:readonly\s+)?(?:static\s+)?([A-Z][A-Za-z0-9_<>,?\[\]]*)\s+(_?[a-z][A-Za-z0-9_]*)\s*(?:[;=]|\{)/g;
const NAMESPACE_DECL = /\bnamespace\s+([A-Za-z0-9_.]+)/g;

function fileKind(path: string, content: string): DotnetFileContext["kind"] {
  const lower = path.toLowerCase();
  if (/controllers?\//.test(lower) || /controller\.cs$/.test(lower) || /\[(?:ApiController|Controller)\b/.test(content)) return "controller";
  if (/repositories?\//.test(lower) || /repository\.cs$/.test(lower) || /DbContext\b/.test(content)) return "repository";
  if (/(?:^|\/)(?:services?|managers?)\//.test(lower) || /service\.cs$|manager\.cs$/.test(lower)) return "service";
  if (/(?:^|\/)(?:auth|security|middleware|filters?|policies)\//.test(lower)) return "security";
  if (/(?:^|\/)(?:dto|models?|viewmodels?|contracts?)\//.test(lower)) return "dto";
  if (/\.(?:config|csproj|props|targets|json|xml)$/i.test(lower) || /program\.cs$|startup\.cs$/i.test(lower)) return "configuration";
  return "other";
}

function splitParameters(raw: string): Array<{ type: string; name: string }> {
  const parts: string[] = [];
  let depth = 0;
  let current = "";
  for (const char of raw) {
    if (char === "<" || char === "(" || char === "[") depth += 1;
    if (char === ">" || char === ")" || char === "]") depth = Math.max(0, depth - 1);
    if (char === "," && depth === 0) { parts.push(current); current = ""; continue; }
    current += char;
  }
  if (current.trim()) parts.push(current);
  const out: Array<{ type: string; name: string }> = [];
  for (const part of parts) {
    const cleaned = part.replace(/\[[^\]]*\]/g, "").replace(/=.*$/, "").trim();
    const match = cleaned.match(/^(?:(?:ref|out|in|params|this)\s+)?(.+?)\s+([A-Za-z_][A-Za-z0-9_]*)$/);
    if (match) out.push({ type: match[1].trim(), name: match[2] });
  }
  return out;
}

function typeNames(raw: string): string[] {
  return [...new Set([...raw.matchAll(/\b[A-Z][A-Za-z0-9_]*\b/g)].map((m) => m[0]))];
}

function lineOf(content: string, index: number): number {
  return content.slice(0, index).split(/\r?\n/).length;
}

function parseFile(path: string, content: string): DotnetFileContext {
  const namespaces = [...content.matchAll(NAMESPACE_DECL)].map((m) => m[1]);
  const types: DotnetFileContext["types"] = [];
  for (const match of content.matchAll(CLASS_DECL)) {
    const before = content.slice(Math.max(0, (match.index ?? 0) - 200), match.index ?? 0);
    const attrs = [...before.matchAll(/\[([A-Za-z][^\]]*)\]/g)].map((m) => m[1].trim()).slice(-4);
    types.push({ name: match[1], base: match[2]?.trim().split(",")[0].trim() || null, attributes: attrs });
  }
  const fields: DotnetFileContext["fields"] = [];
  for (const match of content.matchAll(FIELD_DECL)) {
    fields.push({ type: match[1], name: match[2] });
  }
  const methods: DotnetFileContext["methods"] = [];
  for (const match of content.matchAll(METHOD_DECL)) {
    const index = match.index ?? 0;
    const before = content.slice(Math.max(0, index - 200), index);
    const attrs = [...before.matchAll(/\[([A-Za-z][^\]]*)\]/g)].map((m) => m[1].trim()).slice(-4);
    methods.push({
      name: match[2],
      returnType: match[1].trim(),
      parameters: splitParameters(match[3] ?? ""),
      signature: (content.slice(index, content.indexOf("{", index) > index ? content.indexOf("{", index) : index + 180)).replace(/\s+/g, " ").trim().slice(0, 220),
      attributes: attrs,
      line: lineOf(content, index),
    });
  }
  const authAnnotations = [...content.matchAll(new RegExp(AUTH_ATTR.source, "gi"))].map((m) => m[0].replace(/\s+/g, " ").trim()).slice(0, 30);
  const tenantChecks = [...content.matchAll(/\b(?:Validate(?:Tenant|Customer|Organization|Membership)[A-Za-z0-9_]*|Check(?:Tenant|Customer|Organization|Membership)[A-Za-z0-9_]*|Ensure(?:Tenant|Customer|Organization|Membership)[A-Za-z0-9_]*|IsMemberOf[A-Za-z0-9_]*|AuthorizeAsync|[A-Za-z0-9_]*Membership\.Validate[A-Za-z0-9_]*|IgnoreQueryFilters(?:\([^)]*\))?|HasQueryFilter\s*\([^)]*\)|TenantId\s*==|OwnerId\s*==)[^;\n]*/gi)].map((m) => m[0].trim().slice(0, 180)).slice(0, 40);
  const dataAccess = [...content.matchAll(/\b(?:FromSqlRaw|FromSqlInterpolated|ExecuteSqlRawAsync|ExecuteSqlRaw|ExecuteSqlInterpolated[Async]*|SqlQueryRaw|SqlQuery|QueryAsync|Query<|QueryFirstOrDefault|ExecuteAsync|Execute\(|SqlCommand|Dapper)\b[^;\n]*|\.(?:Where|Select|OrderBy|Include|AsNoTracking|ToListAsync|FirstOrDefaultAsync|SingleOrDefaultAsync)\s*\([^;\n]*/g)].map((m) => m[0].trim().slice(0, 180)).slice(0, 40);
  return {
    path,
    kind: fileKind(path, content),
    namespaces,
    types,
    methods,
    fields,
    authAnnotations,
    tenantChecks,
    dataAccess,
  };
}

/** Build a context graph from C# source and project/configuration files already indexed. */
export function buildDotnetSecurityContext(input: Array<{ path: string; content: string }>): DotnetSecurityContext {
  const dotnetFiles = input.filter((file) => /\.(?:cs|razor|cshtml|csproj|config|props|targets)$/i.test(file.path) || /(?:^|\/)(?:Web\.config|Directory\.Packages\.props|Directory\.Build\.props|packages\.config)$/i.test(file.path));
  const parsed = dotnetFiles.map((file) => parseFile(file.path, file.content));
  // Declared class names resolve inheritance; base/interface names resolve field
  // injection only to a concrete implementing file that declares that base.
  const declaredTypeFiles = new Map<string, string>();
  const implementedTypeFiles = new Map<string, string>();
  for (const file of parsed) {
    for (const type of file.types) {
      declaredTypeFiles.set(type.name, file.path);
      if (type.base) {
        for (const baseName of type.base.split(",").map((name) => name.trim().split("<")[0])) {
          if (baseName && !implementedTypeFiles.has(baseName)) implementedTypeFiles.set(baseName, file.path);
        }
      }
    }
  }
  const resolveFieldType = (name: string): string | null => declaredTypeFiles.get(name) ?? implementedTypeFiles.get(name) ?? null;
  const parsedByPath = new Map(parsed.map((item) => [item.path, item]));
  const edges: DotnetContextEdge[] = [];
  const seen = new Set<string>();
  const unresolvedRelationships: DotnetSecurityContext["unresolvedRelationships"] = [];
  const addEdge = (edge: DotnetContextEdge) => {
    const key = `${edge.from}|${edge.relation}|${edge.target}`;
    if (seen.has(key)) return;
    seen.add(key);
    edges.push(edge);
  };

  for (let index = 0; index < dotnetFiles.length; index += 1) {
    const file = dotnetFiles[index];
    const ctx = parsed[index];
    const content = file.content;
    for (const type of ctx.types) {
      if (type.base) {
        const baseName = type.base.split("<")[0].trim();
        const targetPath = declaredTypeFiles.get(baseName) ?? null;
        addEdge({ from: file.path, to: targetPath, relation: "inherits", target: type.base, evidence: `class ${type.name} : ${type.base}`, confidence: targetPath ? "high" : "low" });
        if (!targetPath) unresolvedRelationships.push({ file: file.path, target: type.base, reason: "base or interface type is not a parsed class declaration" });
      }
    }
    for (const field of ctx.fields) {
      const targetPath = resolveFieldType(field.type.split("<")[0].replace(/\?$/, ""));
      if (targetPath) {
        addEdge({ from: file.path, to: targetPath, relation: "injects", target: field.type, evidence: `field ${field.name}: ${field.type}`, confidence: "high" });
      }
    }
    // Concrete calls into a field whose type resolves to an indexed file.
    for (const field of ctx.fields) {
      const targetPath = resolveFieldType(field.type.split("<")[0].replace(/\?$/, ""));
      if (!targetPath) continue;
      const call = new RegExp(`\\b${field.name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}\\.([A-Za-z_][A-Za-z0-9_]*)\\s*\\(`, "g");
      for (const match of content.matchAll(call)) {
        const targetCtx = parsedByPath.get(targetPath);
        const methodExists = Boolean(targetCtx?.methods.some((method) => method.name === match[1]));
        if (!methodExists) {
          unresolvedRelationships.push({ file: file.path, target: `${field.name}.${match[1]}`, reason: "call target method not found in resolved file; relationship kept medium confidence" });
        }
        addEdge({
          from: file.path, to: targetPath, relation: "calls", target: `${field.name}.${match[1]}`,
          evidence: `${file.path} -> ${field.name}.${match[1]}()`, confidence: methodExists ? "high" : "medium",
        });
      }
    }
    // Parameter/return type contracts (DTO binding, service method mapping, EF/Dapper runner types).
    const addTypeEdge = (rawType: string, mode: "binds" | "returns", evidencePrefix: string) => {
      let resolved = false;
      for (const name of typeNames(rawType)) {
        const targetPath = declaredTypeFiles.get(name);
        if (!targetPath || targetPath === file.path) continue;
        resolved = true;
        const targetKind = parsedByPath.get(targetPath)?.kind;
        const relation = mode === "binds" ? (targetKind === "dto" ? "binds-dto" : "uses-type") : (targetKind === "dto" ? "returns-dto" : "uses-type");
        addEdge({ from: file.path, to: targetPath, relation, target: name, evidence: `${evidencePrefix} references ${rawType}`, confidence: "high" });
      }
      if (!resolved && /(?:Dto|Request|Response|Model|ViewModel)$/i.test(rawType.trim())) {
        unresolvedRelationships.push({ file: file.path, target: rawType.trim(), reason: "contract type has no parsed declaration in the indexed files" });
      }
    };
    for (const method of ctx.methods) {
      for (const parameter of method.parameters ?? []) {
        addTypeEdge(parameter.type, "binds", `method ${method.name} parameter ${parameter.name}`);
      }
      if (method.returnType) addTypeEdge(method.returnType, "returns", `method ${method.name} return type`);
    }
    for (const match of content.matchAll(/\b(?:QueryAsync|Query|FromSqlRaw|SqlQueryRaw|SqlQuery)\s*<\s*([A-Z][A-Za-z0-9_]*)\s*>/g)) {
      addTypeEdge(match[1], "returns", "query generic type");
    }
    for (const attr of ctx.authAnnotations) {
      addEdge({ from: file.path, to: null, relation: "route-to", target: attr, evidence: `${file.path} authorization metadata`, confidence: "high" });
    }
  }

  const endpoints: DotnetSecurityContext["endpoints"] = [];
  for (const ctx of parsed) {
    if (ctx.kind !== "controller" && ctx.kind !== "security" && ctx.kind !== "other") continue;
    const file = dotnetFiles.find((entry) => entry.path === ctx.path)!;
    const classAttrs = ctx.types.flatMap((type) => type.attributes);
    const routeAttr = [...classAttrs, ...ctx.methods.flatMap((method) => method.attributes)].map((attr) => attr.match(/Route\s*\(\s*"([^"]+)"/i)?.[1]).find(Boolean) ?? null;
    for (const method of ctx.methods) {
      const attrs = method.attributes;
      if (!attrs.some((attr) => /Http(?:Get|Post|Put|Delete|Patch)|Route|ApiController|Controller|Authorize|AllowAnonymous/i.test(attr)) && !/controller/i.test(file.path)) continue;
      const httpVerb = attrs.map((attr) => attr.match(/Http(Get|Post|Put|Delete|Patch)/i)?.[1]).find(Boolean) ?? null;
      const template = attrs.map((attr) => attr.match(/(?:Route|Http(?:Get|Post|Put|Delete|Patch))\s*\(\s*"([^"]+)"/i)?.[1]).find(Boolean);
      const effectiveAttributes = [...classAttrs, ...attrs];
      const effectiveAuthorization = effectiveAttributes.some((attr) => /AllowAnonymous/.test(attr))
        ? "allow-anonymous"
        : effectiveAttributes.some((attr) => /Authorize|RequireAuthorization/.test(attr))
          ? "authorize"
          : "none";
      endpoints.push({
        file: ctx.path, method: method.name,
        route: template ? `${httpVerb ? `${httpVerb.toUpperCase()} ` : ""}${template}` : routeAttr,
        attributes: attrs, inheritedAttributes: classAttrs, effectiveAttributes, effectiveAuthorization, line: method.line,
      });
    }
  }

  const authControls: DotnetSecurityContext["authControls"] = [];
  const globalAuthorizationFilters: DotnetSecurityContext["globalAuthorizationFilters"] = [];
  for (const file of dotnetFiles) {
    const lines = file.content.split(/\r?\n/);
    for (let i = 0; i < lines.length; i += 1) {
      const line = lines[i];
      const globalFilter = /(?:Filters\.Add\s*\([^;]*Authorize|AuthorizeFilter|FallbackPolicy\b|SetFallbackPolicy|DefaultPolicy\b)/.test(line);
      const inheritedAttr = /\[\s*(?:Authorize|AllowAnonymous|AuthorizeSystem|RequireAuthorization)[^\]]*\]/.test(line);
      if (globalFilter || /\b(?:AddAuthentication|AddAuthorization|AddJwtBearer|SetFallbackPolicy|AddPolicy|RequireAuthorization|AuthorizeAsync|IAuthorizationHandler|TypeFilterAttribute|ServiceFilter|HasQueryFilter|IgnoreQueryFilters|ShouldHaveTenantId|TenantId\s*==|OwnerId\s*==)/.test(line)) {
        const kind = /IgnoreQueryFilters/.test(line) ? "query-filter-bypass"
          : /HasQueryFilter/.test(line) ? "query-filter"
          : globalFilter ? "global-authorization-filter"
          : /AddJwtBearer|AddAuthentication|AddAuthorization|SetFallbackPolicy|AddPolicy/.test(line) ? "authentication-policy"
          : "authorization-check";
        const control = { file: file.path, kind, evidence: line.trim().slice(0, 180), line: i + 1 };
        authControls.push(control);
        if (globalFilter) globalAuthorizationFilters.push(control);
      }
      if (inheritedAttr) {
        authControls.push({ file: file.path, kind: "authorization-attribute", evidence: line.trim().slice(0, 180), line: i + 1 });
      }
    }
  }

  const limitations = [
    "Context is derived from source text patterns, not a full Roslyn semantic model; unresolved calls and dynamic dispatch may be missed.",
    "A helper or attribute name is recorded as evidence only; its correctness is not proven.",
    "Cross-assembly, generated, or external package code is not resolved.",
  ];
  return { schema: "codrevia.dotnet-context.v1", files: parsed, endpoints, authControls, edges, unresolvedRelationships, globalAuthorizationFilters, limitations };
}

/** Short signatures/contracts for related files, safe to add to a consented AI prompt. */
export function relatedContextSnippets(context: DotnetSecurityContext, files: string[], limit = 24): Array<{ path: string; lines: string[] }> {
  const fileSet = new Set(files);
  const related = new Map<string, Set<string>>();
  for (const edge of context.edges) {
    if (!edge.to) continue;
    if (fileSet.has(edge.from) && !fileSet.has(edge.to)) {
      const set = related.get(edge.to) ?? new Set<string>();
      set.add(`${edge.from} --${edge.relation}--> ${edge.target}`);
      related.set(edge.to, set);
    } else if (fileSet.has(edge.to) && !fileSet.has(edge.from)) {
      const set = related.get(edge.from) ?? new Set<string>();
      set.add(`${edge.target} --${edge.relation}--> ${edge.to}`);
      related.set(edge.from, set);
    }
  }
  const out: Array<{ path: string; lines: string[] }> = [];
  for (const [path, reasons] of [...related.entries()].slice(0, limit)) {
    const file = context.files.find((entry) => entry.path === path);
    if (!file) continue;
    const lines = [
      ...reasons,
      ...file.types.map((type) => `type ${type.name}${type.base ? ` : ${type.base}` : ""}${type.attributes.length ? ` [${type.attributes.join(", ")}]` : ""}`),
      ...file.methods.slice(0, 12).map((method) => `L${method.line}: ${method.signature}`),
      ...file.authAnnotations.slice(0, 8).map((attr) => `auth: ${attr}`),
    ].slice(0, 24);
    out.push({ path, lines });
  }
  return out;
}
