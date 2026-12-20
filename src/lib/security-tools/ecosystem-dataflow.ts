/**
 * Evidence-backed cross-file dataflow and semantic graph contribution for
 * Python (Flask/FastAPI/Django request idioms) and JavaScript/TypeScript
 * (Express/Next.js/Node idioms).
 *
 * This is a deterministic source-text analyzer. It does NOT execute project
 * code, use a compiler/AST runtime, or claim runtime proof. It recognizes a
 * documented subset of framework sources, sensitive sinks, sanitizers and
 * guards, and records explicit limitations for unsupported constructs.
 *
 * The .NET analyzer in taint-analysis.ts is preserved unchanged. This module
 * adds a second frontend that returns the same DataflowResult contract so the
 * orchestrator, AI context planner and reconciliation work on one result type.
 */

import type {
  DataflowAssessment,
  DataflowFinding,
  DataflowResult,
  DataflowStep,
  DataflowStatus,
} from "./taint-analysis.ts";

interface SourceFile {
  path: string;
  content: string;
}

export type EcosystemLanguage = "python" | "javascript" | "typescript";

export interface EcosystemEndpoint {
  file: string;
  line: number;
  method: string;
  route: string | null;
  httpMethod: string | null;
  kind: "python-route" | "express-route" | "nextjs-route";
  language: EcosystemLanguage;
  framework: string | null;
  effectiveAuthorization: "authorize" | "allow-anonymous" | "none" | "unknown";
  authEvidence: Array<{ file: string; line: number; evidence: string }>;
  parameters: Array<{ name: string; type: string; binding: string | null; source: boolean }>;
}

export interface EcosystemGraphSymbol {
  file: string;
  name: string;
  kind: "function" | "class";
  line: number;
  baseTypes: string[];
  attributes: string[];
}

export interface EcosystemGraphRelationship {
  from: string;
  to: string | null;
  target: string;
  type: "calls" | "endpoint-to-service" | "service-to-repository" | "route-to" | "http-client" | "auth-attribute";
  provenance: { file: string; line: number; evidence: string };
  confidence: "high" | "medium" | "low";
  limitations: string[];
}

export interface EcosystemGraphContribution {
  analyzedFiles: number;
  symbols: EcosystemGraphSymbol[];
  endpoints: EcosystemEndpoint[];
  relationships: EcosystemGraphRelationship[];
  unresolved: Array<{ file: string; target: string; relation: string; reason: string; line?: number }>;
  limitations: string[];
}

interface ParamInfo {
  name: string;
  type: string;
  binding: string | null;
  source: boolean;
}

interface FunctionInfo {
  file: string;
  language: EcosystemLanguage;
  owner: string | null;
  name: string;
  line: number;
  endLine: number;
  params: ParamInfo[];
  decorators: string[];
  body: string;
  bodyStartLine: number;
  endpoint?: EcosystemEndpoint;
  languageFramework?: string | null;
}

interface ImportBinding {
  targetFile: string | null;
  targetName: string | null;
  sourceModule: string;
  external: boolean;
}

interface FileModel {
  path: string;
  language: EcosystemLanguage;
  content: string;
  functions: FunctionInfo[];
  classes: string[];
  imports: Map<string, ImportBinding>;
  classFields: Map<string, string>;
}

interface ParsedProject {
  files: Map<string, FileModel>;
  functions: FunctionInfo[];
  functionsByFile: Map<string, FunctionInfo[]>;
  functionsByName: Map<string, FunctionInfo[]>;
  functionsByOwner: Map<string, FunctionInfo[]>;
  sourceFiles: SourceFile[];
}

const PY_EXT = /\.py$/i;
const JS_EXT = /\.(?:js|jsx|mjs|cjs|ts|tsx)$/i;
const SOURCE_CONTAINER_NAMES = new Set(["request", "req", "ctx", "event"]);

function languageOf(path: string): EcosystemLanguage | null {
  if (PY_EXT.test(path)) return "python";
  if (/\.tsx?$/i.test(path)) return "typescript";
  if (/\.(?:js|jsx|mjs|cjs)$/i.test(path)) return "javascript";
  return null;
}

function lineOf(content: string, index: number): number {
  return content.slice(0, Math.max(0, index)).split(/\r?\n/).length;
}

function lineAt(content: string, line: number): string {
  return (content.split(/\r?\n/)[line - 1] ?? "").trim();
}

function escapeRe(text: string): string {
  return text.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
}

function containsIdentifier(expr: string, name: string): boolean {
  if (!name) return false;
  if (/[.$]/.test(name)) {
    return new RegExp(`(?:^|[^A-Za-z0-9_$])${escapeRe(name)}(?:$|[^A-Za-z0-9_$])`).test(expr);
  }
  return new RegExp(`(?:^|[^A-Za-z0-9_$])${escapeRe(name)}(?:$|[^A-Za-z0-9_$])`).test(expr);
}

function normalizePath(parts: string[]): string {
  const out: string[] = [];
  for (const part of parts) {
    if (!part || part === ".") continue;
    if (part === "..") out.pop();
    else out.push(part);
  }
  return out.join("/");
}

function dirOf(path: string): string {
  const index = path.lastIndexOf("/");
  return index >= 0 ? path.slice(0, index) : "";
}

function baseName(path: string): string {
  const index = path.lastIndexOf("/");
  return index >= 0 ? path.slice(index + 1) : path;
}

function stripLineComment(line: string, language: EcosystemLanguage): string {
  let quote: string | null = null;
  let escaped = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (quote) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "\"" || ch === "'" || ch === "`") {
      quote = ch;
      continue;
    }
    if (language === "python" && ch === "#") return line.slice(0, i);
    if (language !== "python" && ch === "/" && line[i + 1] === "/") return line.slice(0, i);
  }
  return line;
}

function splitTopLevel(raw: string): string[] {
  const out: string[] = [];
  let depth = 0;
  let quote: string | null = null;
  let escaped = false;
  let current = "";
  for (const ch of raw) {
    if (quote) {
      current += ch;
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "\"" || ch === "'" || ch === "`") {
      quote = ch;
      current += ch;
      continue;
    }
    if ("([{".includes(ch)) depth += 1;
    if (")]}".includes(ch)) depth = Math.max(0, depth - 1);
    if (ch === "," && depth === 0) {
      out.push(current.trim());
      current = "";
      continue;
    }
    current += ch;
  }
  if (current.trim() || raw.trim()) out.push(current.trim());
  return out;
}

function findMatchingBrace(text: string, openIndex: number, open = "{", close = "}"): number {
  let depth = 0;
  let quote: string | null = null;
  let escaped = false;
  for (let i = openIndex; i < text.length; i += 1) {
    const ch = text[i];
    if (quote) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "\"" || ch === "'" || ch === "`") {
      quote = ch;
      continue;
    }
    if (ch === "/" && text[i + 1] === "/") {
      const nl = text.indexOf("\n", i);
      if (nl < 0) return depth === 0 ? i : -1;
      i = nl;
      continue;
    }
    if (ch === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      if (end < 0) return -1;
      i = end + 1;
      continue;
    }
    if (ch === open) depth += 1;
    else if (ch === close) {
      depth -= 1;
      if (depth === 0) return i;
    }
  }
  return -1;
}

function parsePythonParams(raw: string): ParamInfo[] {
  const out: ParamInfo[] = [];
  for (const item of splitTopLevel(raw)) {
    const cleaned = item.trim();
    if (!cleaned || cleaned === "*" || cleaned === "/") continue;
    const eqIndex = cleaned.indexOf("=");
    const head = (eqIndex >= 0 ? cleaned.slice(0, eqIndex) : cleaned).trim().replace(/^\*+/, "");
    const defaultExpr = eqIndex >= 0 ? cleaned.slice(eqIndex + 1).trim() : "";
    const match = head.match(/^([A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*([\s\S]+?))?\s*$/);
    if (!match) continue;
    const name = match[1];
    if (name === "self" || name === "cls") continue;
    const type = (match[2] ?? "Any").trim();
    const binding = /Depends\s*\(/.test(defaultExpr) || /Depends\s*\(/.test(type) ? "dependency"
      : /Query\s*\(/.test(defaultExpr) || /Query\s*\(/.test(type) ? "query"
      : /Body\s*\(/.test(defaultExpr) || /Body\s*\(/.test(type) ? "body"
      : /Path\s*\(/.test(defaultExpr) || /Path\s*\(/.test(type) ? "route"
      : /Form\s*\(/.test(defaultExpr) || /Form\s*\(/.test(type) ? "form"
      : /File\s*\(/.test(defaultExpr) || /File\s*\(/.test(type) ? "file"
      : /Header\s*\(/.test(defaultExpr) || /Header\s*\(/.test(type) ? "header"
      : /Cookie\s*\(/.test(defaultExpr) || /Cookie\s*\(/.test(type) ? "cookie"
      : null;
    const source = binding === "dependency" ? false : Boolean(binding) || /^(?:str|int|float|bool|bytes|Any|list\[.*\]|dict\[.*\]|Optional\[.*\])$/i.test(type);
    out.push({ name, type, binding, source });
  }
  return out;
}

function parseJsParams(raw: string): ParamInfo[] {
  const out: ParamInfo[] = [];
  for (const item of splitTopLevel(raw)) {
    const cleaned = item.trim().replace(/^\.\.\./, "").replace(/\s*=\s*[\s\S]*$/, "");
    if (!cleaned) continue;
    const brace = cleaned.match(/^\{([\s\S]*)\}$/);
    if (brace) {
      for (const part of splitTopLevel(brace[1])) {
        const name = part.trim().split(":")[0].replace(/\s*=\s*[\s\S]*$/, "").trim();
        if (/^[A-Za-z_$][\w$]*$/.test(name)) out.push({ name, type: "any", binding: "destructured", source: false });
      }
      continue;
    }
    const match = cleaned.match(/^([A-Za-z_$][\w$]*)\s*(?::\s*([^=]+))?$/);
    if (match) out.push({ name: match[1], type: (match[2] ?? "any").trim(), binding: null, source: false });
  }
  return out;
}

function parsePythonFile(file: SourceFile, models: Map<string, FileModel>): FileModel {
  const content = file.content;
  const lines = content.split(/\r?\n/);
  const functions: FunctionInfo[] = [];
  const classes: string[] = [];
  const imports = new Map<string, ImportBinding>();
  const classStack: Array<{ name: string; indent: number }> = [];

  for (let i = 0; i < lines.length; i += 1) {
    const raw = lines[i];
    const trimmed = raw.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;
    const indent = raw.length - raw.trimStart().length;
    while (classStack.length > 0 && indent <= classStack[classStack.length - 1].indent) classStack.pop();
    const classMatch = trimmed.match(/^class\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:\(([^)]*)\))?\s*:/);
    if (classMatch) {
      classes.push(classMatch[1]);
      classStack.push({ name: classMatch[1], indent });
      continue;
    }
    if (/^(?:async\s+)?def\s+[A-Za-z_][A-Za-z0-9_]*\s*\(/.test(trimmed)) {
      const defMatch = trimmed.match(/^(?:async\s+)?def\s+([A-Za-z_][A-Za-z0-9_]*)\s*\(([\s\S]*?)\)\s*(?:->\s*[^:]+)?\s*:/);
      if (!defMatch) continue;
      let end = i;
      for (let j = i + 1; j < lines.length; j += 1) {
        if (!lines[j].trim()) continue;
        const lineIndent = lines[j].length - lines[j].trimStart().length;
        if (lineIndent <= indent) break;
        end = j;
      }
      const decorators: string[] = [];
      for (let back = i - 1; back >= 0; back -= 1) {
        const t = lines[back].trim();
        if (!t) continue;
        if (t.startsWith("@")) decorators.unshift(t);
        else break;
      }
      const owner = classStack.length > 0 ? classStack[classStack.length - 1].name : null;
      const body = lines.slice(i, end + 1).join("\n");
      functions.push({
        file: file.path,
        language: "python",
        owner,
        name: defMatch[1],
        line: i + 1,
        endLine: end + 1,
        params: parsePythonParams(defMatch[2]),
        decorators,
        body,
        bodyStartLine: i + 1,
      });
    }
    const importAlias = trimmed.match(/^import\s+([A-Za-z0-9_.]+)(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?$/);
    if (importAlias) {
      const moduleName = importAlias[1];
      const local = importAlias[2] ?? moduleName.split(".")[0];
      imports.set(local, { targetFile: null, targetName: null, sourceModule: moduleName, external: false });
      if (importAlias[2]) imports.set(local, { targetFile: null, targetName: null, sourceModule: moduleName, external: false });
      else if (moduleName.includes(".")) {
        imports.set(moduleName, { targetFile: null, targetName: null, sourceModule: moduleName, external: false });
        imports.delete(local === moduleName.split(".")[0] ? "" : "__never__");
      }
    }
    const fromImport = trimmed.match(/^from\s+([.A-Za-z0-9_]+)\s+import\s+(.+)$/);
    if (fromImport) {
      const moduleName = fromImport[1];
      let importList = fromImport[2].trim();
      if (importList.startsWith("(") && !importList.includes(")")) {
        const collected: string[] = [];
        for (let j = i + 1; j < lines.length; j += 1) {
          const next = lines[j].trim();
          if (next.includes(")")) {
            collected.push(next.replace(/\)[\s\S]*$/, ""));
            i = j;
            break;
          }
          collected.push(next);
        }
        importList = collected.join(" ");
      }
      importList = importList.replace(/^\(/, "").replace(/\)\s*$/, "");
      for (const part of importList.split(",")) {
        const item = part.trim();
        if (!item || item === "*") continue;
        const aliasMatch = item.match(/^([A-Za-z_][A-Za-z0-9_]*)(?:\s+as\s+([A-Za-z_][A-Za-z0-9_]*))?$/);
        if (!aliasMatch) continue;
        const local = aliasMatch[2] ?? aliasMatch[1];
        imports.set(local, { targetFile: null, targetName: aliasMatch[1], sourceModule: moduleName, external: false });
      }
    }
  }

  const model: FileModel = { path: file.path, language: "python", content, functions, classes, imports, classFields: new Map() };
  models.set(file.path, model);
  return model;
}

function parseJsFile(file: SourceFile, language: EcosystemLanguage, models: Map<string, FileModel>): FileModel {
  const content = file.content;
  const functions: FunctionInfo[] = [];
  const classes: string[] = [];
  const imports = new Map<string, ImportBinding>();
  const topLevelRanges: Array<{ start: number; end: number; name: string }> = [];

  // Classes and methods.
  for (const classMatch of content.matchAll(/\bclass\s+([A-Za-z_$][\w$]*)(?:\s+extends\s+([A-Za-z_$][\w$]*))?\s*\{/g)) {
    const name = classMatch[1];
    const open = content.indexOf("{", classMatch.index ?? 0);
    const close = findMatchingBrace(content, open);
    if (close < 0) continue;
    classes.push(name);
    topLevelRanges.push({ start: classMatch.index ?? 0, end: close, name });
    const body = content.slice(open + 1, close);
    const methodRe = /(?:^|\n)\s*(?:public\s+|private\s+|protected\s+)?(?:static\s+)?(?:async\s+)?([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*(?::\s*[^{]+)?\{/g;
    for (const methodMatch of body.matchAll(methodRe)) {
      if (["if", "for", "while", "switch", "catch", "function", "return"].includes(methodMatch[1])) continue;
      const methodOpen = body.indexOf("{", methodMatch.index ?? 0);
      const methodClose = findMatchingBrace(body, methodOpen);
      if (methodClose < 0) continue;
      const absoluteOpen = open + 1 + methodOpen;
      const line = lineOf(content, absoluteOpen);
      const decorators: string[] = [];
      const prefixLines = content.slice(0, absoluteOpen).split(/\r?\n/).slice(-4, -1);
      for (const decorator of prefixLines) {
        const trimmed = decorator.trim();
        if (trimmed.startsWith("@")) decorators.push(trimmed);
      }
      functions.push({
        file: file.path,
        language,
        owner: name,
        name: methodMatch[1],
        line,
        endLine: lineOf(content, open + 1 + methodClose),
        params: parseJsParams(methodMatch[2] ?? ""),
        decorators,
        body: body.slice(methodOpen, methodClose + 1),
        bodyStartLine: line,
      });
    }
  }

  const insideClass = (index: number): boolean => topLevelRanges.some((range) => index >= range.start && index <= range.end);
  const addJsFunction = (name: string, rawParams: string, bodyOpenIndex: number, bodyEndIndex: number, startIndex: number, decorators: string[] = []) => {
    if (insideClass(startIndex)) return;
    const body = content.slice(bodyOpenIndex, bodyEndIndex + 1);
    const line = lineOf(content, startIndex);
    functions.push({
      file: file.path,
      language,
      owner: null,
      name,
      line,
      endLine: lineOf(content, bodyEndIndex),
      params: parseJsParams(rawParams),
      decorators,
      body,
      bodyStartLine: lineOf(content, bodyOpenIndex),
    });
  };

  for (const fnMatch of content.matchAll(/\b(?:async\s+)?function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)\s*(?::\s*[^{]+)?\{/g)) {
    const open = content.indexOf("{", fnMatch.index ?? 0);
    const close = findMatchingBrace(content, open);
    if (close < 0) continue;
    addJsFunction(fnMatch[1], fnMatch[2] ?? "", open, close, fnMatch.index ?? 0);
  }

  for (const arrowMatch of content.matchAll(/(?:^|\n)\s*(?:export\s+)?(?:const|let|var)\s+([A-Za-z_$][\w$]*)\s*=\s*(?:async\s*)?(?:\(([^)]*)\)|([A-Za-z_$][\w$]*))\s*=>\s*/g)) {
    const name = arrowMatch[1];
    const startIndex = (arrowMatch.index ?? 0) + (arrowMatch[0].startsWith("\n") ? 1 : 0);
    const after = (arrowMatch.index ?? 0) + arrowMatch[0].length;
    if (insideClass(startIndex)) continue;
    let cursor = after;
    while (cursor < content.length && /\s/.test(content[cursor])) cursor += 1;
    if (content[cursor] === "{") {
      const close = findMatchingBrace(content, cursor);
      if (close < 0) continue;
      addJsFunction(name, arrowMatch[2] ?? arrowMatch[3] ?? "", cursor, close, startIndex);
    } else {
      const lineEnd = content.indexOf("\n", cursor);
      const end = lineEnd < 0 ? content.length - 1 : lineEnd - 1;
      const body = `{ ${content.slice(cursor, Math.max(cursor, end + 1)).replace(/;?\s*$/, "")}; }`;
      const line = lineOf(content, startIndex);
      functions.push({
        file: file.path,
        language,
        owner: null,
        name,
        line,
        endLine: lineOf(content, Math.max(cursor, end)),
        params: parseJsParams(arrowMatch[2] ?? arrowMatch[3] ?? ""),
        decorators: [],
        body,
        bodyStartLine: lineOf(content, cursor),
      });
    }
  }

  // CommonJS and ESM imports.
  for (const esm of content.matchAll(/\bimport\s+([\s\S]*?)\s+from\s+["']([^"']+)["']/g)) {
    const clause = esm[1].trim();
    const moduleName = esm[2];
    const namespace = clause.match(/\*\s+as\s+([A-Za-z_$][\w$]*)/);
    if (namespace) imports.set(namespace[1], { targetFile: null, targetName: null, sourceModule: moduleName, external: false });
    const named = clause.match(/\{([\s\S]*?)\}/);
    if (named) {
      for (const part of named[1].split(",")) {
        const item = part.trim();
        if (!item) continue;
        const alias = item.match(/^([A-Za-z_$][\w$]*)(?:\s+as\s+([A-Za-z_$][\w$]*))?$/);
        if (alias) imports.set(alias[2] ?? alias[1], { targetFile: null, targetName: alias[1], sourceModule: moduleName, external: false });
      }
    }
    const beforeNamed = clause.replace(/\{[\s\S]*?\}/, "").replace(/\*\s+as\s+[A-Za-z_$][\w$]*/, "").replace(/,/g, " ").trim();
    if (/^[A-Za-z_$][\w$]*$/.test(beforeNamed)) imports.set(beforeNamed, { targetFile: null, targetName: "default", sourceModule: moduleName, external: false });
  }
  for (const req of content.matchAll(/\b(?:const|let|var)\s+(?:\{([^}]*)\}|([A-Za-z_$][\w$]*))\s*=\s*require\s*\(\s*["']([^"']+)["']\s*\)/g)) {
    const moduleName = req[3];
    if (req[2]) imports.set(req[2], { targetFile: null, targetName: null, sourceModule: moduleName, external: false });
    if (req[1]) {
      for (const part of req[1].split(",")) {
        const alias = part.trim().match(/^([A-Za-z_$][\w$]*)(?:\s*:\s*([A-Za-z_$][\w$]*))?$/);
        if (alias) imports.set(alias[2] ?? alias[1], { targetFile: null, targetName: alias[1], sourceModule: moduleName, external: false });
      }
    }
  }

  const model: FileModel = { path: file.path, language, content, functions, classes, imports, classFields: new Map() };
  models.set(file.path, model);
  return model;
}

function resolvePythonModule(models: Map<string, FileModel>, fromFile: string, moduleName: string): string | null {
  const pythonFiles = [...models.values()].filter((file) => file.language === "python").map((file) => file.path);
  if (moduleName.startsWith(".")) {
    const dots = moduleName.match(/^\.+/)?.[0].length ?? 1;
    const rest = moduleName.slice(dots).replace(/\./g, "/");
    const baseParts = dirOf(fromFile).split("/").filter(Boolean);
    for (let i = 1; i < dots; i += 1) baseParts.pop();
    const candidate = normalizePath([...baseParts, rest]);
    return pythonFiles.includes(`${candidate}.py`) ? `${candidate}.py`
      : pythonFiles.includes(`${candidate}/__init__.py`) ? `${candidate}/__init__.py` : null;
  }
  const pathSpec = moduleName.replace(/\./g, "/");
  const candidates = pythonFiles.filter((path) => path === `${pathSpec}.py` || path.endsWith(`/${pathSpec}.py`) || path === `${pathSpec}/__init__.py` || path.endsWith(`/${pathSpec}/__init__.py`));
  return candidates.length === 1 ? candidates[0] : candidates.sort((a, b) => a.length - b.length)[0] ?? null;
}

function resolveJsModule(models: Map<string, FileModel>, fromFile: string, moduleName: string): string | null {
  const jsFiles = [...models.values()].filter((file) => file.language !== "python").map((file) => file.path);
  const tryExtensions = (base: string): string | null => {
    const direct = jsFiles.find((path) => path === base);
    if (direct) return direct;
    for (const ext of [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]) {
      const candidate = jsFiles.find((path) => path === `${base}${ext}`);
      if (candidate) return candidate;
    }
    for (const ext of [".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs"]) {
      const candidate = jsFiles.find((path) => path === `${base}/index${ext}`);
      if (candidate) return candidate;
    }
    return null;
  };
  if (moduleName.startsWith(".")) {
    const base = normalizePath([...dirOf(fromFile).split("/").filter(Boolean), ...moduleName.split("/")]);
    return tryExtensions(base);
  }
  if (moduleName.startsWith("@/")) return tryExtensions(moduleName.slice(2));
  return null;
}

function resolveImports(project: ParsedProject): void {
  for (const model of project.files.values()) {
    for (const [local, binding] of model.imports) {
      if (model.language === "python") {
        const targetFile = resolvePythonModule(project.files, model.path, binding.sourceModule);
        if (targetFile) {
          let targetName = binding.targetName;
          if (!targetName && binding.sourceModule.includes(".")) targetName = null;
          model.imports.set(local, { ...binding, targetFile, external: false, targetName });
          // `from package import module` resolves to the module file itself.
          if (binding.targetName) {
            const nested = resolvePythonModule(project.files, model.path, `${binding.sourceModule}.${binding.targetName}`);
            if (nested && !project.functionsByName.get(binding.targetName)?.some((fn) => fn.file === targetFile)) {
              model.imports.set(local, { ...binding, targetFile: nested, external: false, targetName: null });
            }
          }
        } else {
          model.imports.set(local, { ...binding, targetFile: null, external: true });
        }
      } else {
        const targetFile = resolveJsModule(project.files, model.path, binding.sourceModule);
        model.imports.set(local, { ...binding, targetFile, external: !targetFile });
      }
    }
  }
}

function pythonDecoratorRoute(decorators: string[]): { route: string | null; method: string | null; framework: string | null; kind: "python-route" | null; auth: string[] } {
  let route: string | null = null;
  let method: string | null = null;
  let framework: string | null = null;
  const auth: string[] = [];
  for (const raw of decorators) {
    const decorator = raw.trim();
    if (/login_required|requires_auth|require_auth|jwt_required|permission_required|Depends\s*\(\s*(?:get_current|current_user|verify|require|auth)/i.test(decorator)) auth.push(decorator);
    const match = decorator.match(/^@([A-Za-z_][A-Za-z0-9_]*)\.(route|get|post|put|delete|patch|api_route|websocket)\s*\(\s*["']([^"']+)["']([\s\S]*)\)\s*$/);
    if (match) {
      const receiverLooksFastApi = /router|api/i.test(match[1]) || match[2] === "api_route";
      const decoratorHasFastApiType = /Query|Body|Path|Depends/.test(decorator);
      framework = receiverLooksFastApi || decoratorHasFastApiType ? "fastapi" : "flask";
      route = match[3];
      if (match[2] === "route") {
        const methods = match[4].match(/methods\s*=\s*\[([^\]]+)\]/);
        method = methods ? (methods[1].match(/["']([A-Z]+)["']/)?.[1] ?? "GET") : "GET";
      } else {
        method = match[2].toUpperCase();
      }
      continue;
    }
    if (/^@(?:app|router)\.(get|post|put|delete|patch)\s*\(/.test(decorator)) {
      framework = "fastapi";
      const m = decorator.match(/["']([^"']+)["']/);
      if (m) route = m[1];
      method = decorator.match(/^@[A-Za-z_]+\.(get|post|put|delete|patch)/i)?.[1]?.toUpperCase() ?? null;
    }
    if (/^@(?:require_http_methods|api_view|csrf_exempt)/.test(decorator)) {
      framework = framework ?? "django";
      if (!method) method = "GET";
    }
  }
  return { route, method, framework, kind: route ? "python-route" : null, auth };
}

function jsRouteAuth(middleware: string[]): string[] {
  return middleware.filter((name) => /(?:require|ensure|verify|check)?(?:user|auth|login|role|permission|token|session|admin)|authenticate|authorize|passport|jwt|isAuthenticated/i.test(name));
}

function parseExpressRoutes(fileModel: FileModel): FunctionInfo[] {
  if (fileModel.language === "python") return [];
  const added: FunctionInfo[] = [];
  const routeRe = /\b([A-Za-z_$][\w$]*)\s*\.\s*(get|post|put|delete|patch|all)\s*\(/g;
  for (const match of fileModel.content.matchAll(routeRe)) {
    const receiver = match[1];
    if (!["app", "router", "server", "api", "routes"].includes(receiver) && !/router|app|routes?/i.test(receiver)) continue;
    const open = fileModel.content.indexOf("(", match.index ?? 0);
    const close = findMatchingBrace(fileModel.content, open, "(", ")");
    if (close < 0) continue;
    const rawArgs = fileModel.content.slice(open + 1, close);
    const args = splitTopLevel(rawArgs);
    if (args.length < 2) continue;
    const routeArg = args[0];
    const route = routeArg.match(/^["'`]([^"'`]+)["'`]$/)?.[1] ?? null;
    if (!route) continue;
    const handlerRaw = args[args.length - 1];
    const middlewareRaw = args.slice(1, -1).join(", ");
    const middlewareNames = [...middlewareRaw.matchAll(/\b([A-Za-z_$][\w$]*)\b/g)].map((m) => m[1]).filter((name) => !["async", "function", "req", "res", "next"].includes(name));
    const auth = jsRouteAuth(middlewareNames);
    const routeLine = lineOf(fileModel.content, match.index ?? 0);
    const named = handlerRaw.match(/^([A-Za-z_$][\w$]*)$/);
    if (named) {
      const target = fileModel.functions.find((fn) => fn.name === named[1]);
      if (target) {
        const endpoint: EcosystemEndpoint = {
          file: target.file,
          line: target.line,
          method: target.name,
          route,
          httpMethod: match[2].toUpperCase(),
          kind: "express-route",
          language: target.language,
          framework: "express",
          effectiveAuthorization: auth.length > 0 ? "authorize" : "none",
          authEvidence: auth.map((name) => ({ file: fileModel.path, line: routeLine, evidence: `Express middleware ${name}` })),
          parameters: target.params.map((param) => ({ ...param, binding: /^req|request|ctx/i.test(param.name) ? "request" : param.binding, source: /^req|request|ctx/i.test(param.name) || param.source })),
        };
        target.endpoint = endpoint;
        target.languageFramework = "express";
      }
      continue;
    }
    const inlineArrow = handlerRaw.match(/^(?:async\s*)?\(([^)]*)\)\s*=>\s*([\s\S]+)$/) ?? handlerRaw.match(/^(?:async\s*)?([A-Za-z_$][\w$]*)\s*=>\s*([\s\S]+)$/);
    const inlineFunction = handlerRaw.match(/^(?:async\s+)?function\s*([A-Za-z_$][\w$]*)?\s*\(([^)]*)\)\s*\{([\s\S]*)\}$/);
    let paramRaw = "";
    let body = "";
    let name = `route_${route.replace(/[^A-Za-z0-9_]/g, "_")}_${routeLine}`;
    const handlerOffset = fileModel.content.indexOf(handlerRaw, open);
    if (inlineArrow) {
      paramRaw = inlineArrow[1] ?? inlineArrow[2] ?? "";
      const rest = inlineArrow[inlineArrow[2] !== undefined && inlineArrow[1] === undefined ? 2 : 2];
      body = rest.trim().startsWith("{") ? rest.trim() : `{ return ${rest.trim()}; }`;
    } else if (inlineFunction) {
      name = inlineFunction[1] ?? name;
      paramRaw = inlineFunction[2] ?? "";
      body = `{${inlineFunction[3]}}`;
    } else {
      continue;
    }
    const line = handlerOffset >= 0 ? lineOf(fileModel.content, handlerOffset) : routeLine;
    const params = parseJsParams(paramRaw).map((param) => ({ ...param, binding: /^req|request|ctx/i.test(param.name) ? "request" : param.binding, source: /^req|request|ctx/i.test(param.name) || param.source }));
    const endpoint: EcosystemEndpoint = {
      file: fileModel.path,
      line,
      method: name,
      route,
      httpMethod: match[2].toUpperCase(),
      kind: "express-route",
      language: fileModel.language,
      framework: "express",
      effectiveAuthorization: auth.length > 0 ? "authorize" : "none",
      authEvidence: auth.map((authName) => ({ file: fileModel.path, line: routeLine, evidence: `Express middleware ${authName}` })),
      parameters: params,
    };
    const fn: FunctionInfo = {
      file: fileModel.path,
      language: fileModel.language,
      owner: null,
      name,
      line,
      endLine: line + body.split(/\r?\n/).length - 1,
      params,
      decorators: [],
      body,
      bodyStartLine: line,
      endpoint,
      languageFramework: "express",
    };
    added.push(fn);
  }
  return added;
}

function nextRouteForPath(path: string): string | null {
  if (!/(?:^|\/)(?:app|src\/app)\/.*route\.[jt]sx?$/i.test(path)) return null;
  const withoutPrefix = path.replace(/^(?:src\/)?app\//i, "").replace(/route\.[jt]sx?$/i, "").replace(/\/$/, "");
  const route = `/${withoutPrefix.split("/").filter(Boolean).map((segment) => {
    const dynamic = segment.match(/^\[(?:\.\.\.)?([^\]]+)\]$/);
    return dynamic ? `:${dynamic[1]}` : segment;
  }).join("/")}`;
  return route === "/" ? "/" : route;
}

function parseNextRoutes(fileModel: FileModel): void {
  const route = nextRouteForPath(fileModel.path);
  if (!route) return;
  for (const fn of fileModel.functions) {
    if (!/^(GET|POST|PUT|DELETE|PATCH|HEAD|OPTIONS)$/.test(fn.name)) continue;
    const params = fn.params.map((param) => ({ ...param, binding: /^req|request/i.test(param.name) ? "request" : param.binding, source: /^req|request/i.test(param.name) || param.source }));
    fn.endpoint = {
      file: fn.file,
      line: fn.line,
      method: fn.name,
      route,
      httpMethod: fn.name,
      kind: "nextjs-route",
      language: fn.language,
      framework: "next",
      effectiveAuthorization: "none",
      authEvidence: [],
      parameters: params,
    };
    fn.params = params;
    fn.languageFramework = "next";
  }
}

function buildProject(files: SourceFile[]): ParsedProject {
  const models = new Map<string, FileModel>();
  const sourceFiles = files.filter((file) => languageOf(file.path) !== null);
  for (const file of sourceFiles) {
    const language = languageOf(file.path);
    if (!language) continue;
    if (language === "python") parsePythonFile(file, models);
    else parseJsFile(file, language, models);
  }
  for (const model of models.values()) {
    if (model.language !== "python") {
      const routes = parseExpressRoutes(model);
      model.functions.push(...routes);
      parseNextRoutes(model);
    } else {
      for (const fn of model.functions) {
        const routeInfo = pythonDecoratorRoute(fn.decorators);
        if (routeInfo.route) {
          const framework = routeInfo.framework ?? "flask";
          const isFastApi = /fastapi/i.test(framework) || fn.decorators.some((d) => /Query|Body|Path|Depends/.test(d));
          const signatureLine = fn.body.split(/\r?\n/)[0] ?? "";
          const signatureAuth = [...signatureLine.matchAll(/\bDepends\s*\(\s*([A-Za-z_][A-Za-z0-9_]*)/g)]
            .map((match) => match[1])
            .filter((name) => /^(?:get_current|current_user|verify|require|auth)/i.test(name));
          const authEvidence = [
            ...routeInfo.auth.map((evidence) => ({ file: fn.file, line: fn.line, evidence })),
            ...signatureAuth.map((name) => ({ file: fn.file, line: fn.line, evidence: `FastAPI Depends(${name})` })),
          ];
          const params = fn.params.map((param) => ({
            ...param,
            source: isFastApi ? param.binding !== "dependency" : param.source,
            binding: param.binding ?? (isFastApi ? "query-or-body" : null),
          }));
          fn.params = params;
          fn.endpoint = {
            file: fn.file,
            line: fn.line,
            method: fn.name,
            route: routeInfo.route,
            httpMethod: routeInfo.method,
            kind: "python-route",
            language: "python",
            framework: isFastApi ? "fastapi" : framework,
            effectiveAuthorization: authEvidence.length > 0 ? "authorize" : "none",
            authEvidence,
            parameters: params.map((param) => ({ name: param.name, type: param.type, binding: param.binding, source: param.source })),
          };
          fn.languageFramework = isFastApi ? "fastapi" : framework;
        } else if (/(?:^|\/)views\.py$/i.test(fn.file) && fn.params.some((param) => param.name === "request")) {
          fn.endpoint = {
            file: fn.file,
            line: fn.line,
            method: fn.name,
            route: null,
            httpMethod: null,
            kind: "python-route",
            language: "python",
            framework: "django",
            effectiveAuthorization: fn.decorators.some((d) => /login_required|permission_required|requires_auth/i.test(d)) ? "authorize" : "none",
            authEvidence: fn.decorators.filter((d) => /login_required|permission_required|requires_auth/i.test(d)).map((d) => ({ file: fn.file, line: fn.line, evidence: d })),
            parameters: fn.params.map((param) => ({ ...param, binding: param.name === "request" ? "request" : param.binding, source: param.name === "request" || param.source })),
          };
          fn.languageFramework = "django";
        }
      }
    }
  }
  const project: ParsedProject = {
    files: models,
    functions: [],
    functionsByFile: new Map(),
    functionsByName: new Map(),
    functionsByOwner: new Map(),
    sourceFiles,
  };
  for (const model of models.values()) {
    const fileFunctions = model.functions.slice();
    project.functions.push(...fileFunctions);
    project.functionsByFile.set(model.path, fileFunctions);
    for (const fn of fileFunctions) {
      const byName = project.functionsByName.get(fn.name) ?? [];
      byName.push(fn);
      project.functionsByName.set(fn.name, byName);
      if (fn.owner) {
        const key = `${fn.file}::${fn.owner}`;
        const list = project.functionsByOwner.get(key) ?? [];
        list.push(fn);
        project.functionsByOwner.set(key, list);
      }
    }
    // Fields initialized with a class/service instance: `self.repo = Repo()` / `this.repo = new Repo()`
    for (const fn of model.functions) {
      for (const line of fn.body.split(/\r?\n/)) {
        const pyField = line.match(/\bself\.([A-Za-z_][A-Za-z0-9_]*)\s*=\s*([A-Z][A-Za-z0-9_]*)\s*\(/);
        if (pyField && fn.owner) model.classFields.set(`${fn.owner}.${pyField[1]}`, pyField[2]);
        const jsField = line.match(/\bthis\.([A-Za-z_$][\w$]*)\s*=\s*new\s+([A-Za-z_$][\w$]*)\s*\(/);
        if (jsField && fn.owner) model.classFields.set(`${fn.owner}.${jsField[1]}`, jsField[2]);
      }
    }
  }
  resolveImports(project);
  return project;
}

function findFunction(project: ParsedProject, file: string, owner: string | null, name: string): FunctionInfo | null {
  if (owner) {
    const owned = project.functionsByOwner.get(`${file}::${owner}`) ?? [];
    const match = owned.find((fn) => fn.name === name);
    if (match) return match;
  }
  const sameFile = project.functionsByFile.get(file) ?? [];
  return sameFile.find((fn) => fn.name === name && (!owner || fn.owner === null || fn.owner === owner)) ?? null;
}

function resolveClassFile(project: ParsedProject, fromFile: string, className: string, imports: Map<string, ImportBinding>): string | null {
  const imported = imports.get(className);
  if (imported?.targetFile) return imported.targetFile;
  const direct = [...project.files.values()].filter((model) => model.classes.includes(className));
  if (direct.length === 1) return direct[0].path;
  const same = direct.find((model) => model.path === fromFile);
  if (same) return same.path;
  return null;
}

function resolveCallTarget(
  project: ParsedProject,
  caller: FunctionInfo,
  receiver: string | null,
  calleeName: string,
  localVarTypes: Map<string, { className: string; file: string }>,
): { fn: FunctionInfo | null; reason: string | null } {
  const model = project.files.get(caller.file);
  if (!model) return { fn: null, reason: "caller module is not indexed" };
  if (!receiver) {
    const local = findFunction(project, caller.file, caller.owner, calleeName);
    if (local && (!caller.owner || local.owner === caller.owner || local.owner === null)) return { fn: local, reason: null };
    const imported = model.imports.get(calleeName);
    if (imported) {
      if (!imported.targetFile) return { fn: null, reason: `import ${calleeName} came from external/unresolved module ${imported.sourceModule}` };
      const targetName = imported.targetName ?? calleeName;
      const target = findFunction(project, imported.targetFile, null, targetName);
      if (target) return { fn: target, reason: null };
      return { fn: null, reason: `imported symbol ${calleeName} was not found in ${imported.targetFile}` };
    }
    return { fn: null, reason: null };
  }
  if (receiver === "this" || receiver === "self") {
    if (!caller.owner) return { fn: null, reason: "this/self call without class owner" };
    const target = findFunction(project, caller.file, caller.owner, calleeName);
    return target ? { fn: target, reason: null } : { fn: null, reason: `method ${calleeName} was not found on class ${caller.owner}` };
  }
  const imported = model.imports.get(receiver);
  if (imported) {
    if (!imported.targetFile) return { fn: null, reason: `receiver ${receiver} came from external/unresolved module ${imported.sourceModule}` };
    const target = findFunction(project, imported.targetFile, null, calleeName)
      ?? findFunction(project, imported.targetFile, imported.targetName, calleeName);
    if (target) return { fn: target, reason: null };
    return { fn: null, reason: `member ${receiver}.${calleeName} was not found in ${imported.targetFile}` };
  }
  const typed = localVarTypes.get(receiver);
  if (typed) {
    const target = findFunction(project, typed.file, typed.className, calleeName);
    return target ? { fn: target, reason: null } : { fn: null, reason: `method ${calleeName} was not found on resolved class ${typed.className}` };
  }
  if (receiver.includes(".")) {
    const parts = receiver.split(".");
    const fieldType = caller.owner ? model.classFields.get(`${caller.owner}.${parts[parts.length - 1]}`) : undefined;
    if (fieldType) {
      const classFile = resolveClassFile(project, caller.file, fieldType, model.imports);
      if (classFile) {
        const target = findFunction(project, classFile, fieldType, calleeName);
        return target ? { fn: target, reason: null } : { fn: null, reason: `method ${calleeName} was not found on field class ${fieldType}` };
      }
    }
    const fieldOwner = caller.owner ? model.classFields.get(`${caller.owner}.${parts[0]}`) : undefined;
    if (fieldOwner) {
      const classFile = resolveClassFile(project, caller.file, fieldOwner, model.imports);
      if (classFile) {
        const target = findFunction(project, classFile, fieldOwner, calleeName);
        return target ? { fn: target, reason: null } : { fn: null, reason: `method ${calleeName} was not found on field class ${fieldOwner}` };
      }
    }
    const owner = caller.owner ? findFunction(project, caller.file, caller.owner, parts[parts.length - 1]) : null;
    if (owner) return { fn: owner, reason: null };
  }
  return { fn: null, reason: null };
}

function findInlineCall(line: string, pattern: RegExp): { match: RegExpExecArray; args: string[]; raw: string; index: number } | null {
  const re = new RegExp(pattern.source, pattern.flags.includes("g") ? pattern.flags : `${pattern.flags}g`);
  const match = re.exec(line);
  if (!match) return null;
  const open = line.indexOf("(", (match.index ?? 0) + match[0].length - 1);
  if (open < 0) return null;
  let depth = 0;
  let quote: string | null = null;
  let escaped = false;
  for (let i = open; i < line.length; i += 1) {
    const ch = line[i];
    if (quote) {
      if (escaped) escaped = false;
      else if (ch === "\\") escaped = true;
      else if (ch === quote) quote = null;
      continue;
    }
    if (ch === "\"" || ch === "'" || ch === "`") {
      quote = ch;
      continue;
    }
    if (ch === "(") depth += 1;
    else if (ch === ")") {
      depth -= 1;
      if (depth === 0) {
        const raw = line.slice(open + 1, i);
        return { match, args: splitTopLevel(raw), raw, index: match.index ?? 0 };
      }
    }
  }
  return null;
}

interface TaintInfo {
  sources: DataflowStep[];
  valueId: string;
  label?: string;
}

interface GuardRecord {
  kind: "path" | "ssrf";
  ids: Set<string>;
  line: number;
  step: DataflowStep;
}

interface AnalyzeContext {
  project: ParsedProject;
  findings: DataflowFinding[];
  assessments: DataflowAssessment[];
  sinkCount: number;
  unresolvedCalls: number;
  guardsRecorded: number;
  valueCounter: number;
}

function uniqueSteps(steps: DataflowStep[]): DataflowStep[] {
  const seen = new Set<string>();
  const out: DataflowStep[] = [];
  for (const step of steps) {
    const key = `${step.kind}|${step.file}|${step.line}|${step.evidence}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(step);
  }
  return out;
}

function uniqueSources(steps: DataflowStep[]): DataflowStep[] {
  return uniqueSteps(steps);
}

function languageRulePrefix(language: EcosystemLanguage): string {
  return language === "python" ? "sec-dataflow-python" : "sec-dataflow-javascript";
}

function sourcePatternFor(expr: string, language: EcosystemLanguage): boolean {
  if (language === "python") {
    return /\b(?:request|req)\.(?:args|form|values|json|GET|POST|FILES|body|data|path|query_params|headers|cookies)\b/i.test(expr)
      || /\b(?:request|req)\.get_json\s*\(/i.test(expr)
      || /\b(?:request|req)\.json\s*\(/i.test(expr);
  }
  return /\b(?:req|request|ctx|event)\.(?:query|body|params|headers|cookies|files)\b/i.test(expr)
    || /\b(?:req|request|ctx)\.(?:json|text|formData)\s*\(/i.test(expr)
    || /\b(?:searchParams|nextUrl\.searchParams)\.get\s*\(/i.test(expr);
}

function fetchSourceAware(line: string, language: EcosystemLanguage): boolean {
  return sourcePatternFor(line, language);
}

function hasExternalSource(expr: string, language: EcosystemLanguage): boolean {
  return sourcePatternFor(expr, language);
}

function extractGuardAbortNearby(lines: string[], index: number): boolean {
  const check = [lines[index] ?? "", lines[index + 1] ?? "", lines[index + 2] ?? ""].join("\n");
  return /\b(?:throw|raise|return|continue|break|next\s*\(\s*new\s+Error|res\.status\s*\(\s*4\d\d)/.test(check);
}

function parseSqlArgument(args: string[]): { queryExpr: string; paramsExpr: string | null } {
  if (args.length === 0) return { queryExpr: "", paramsExpr: null };
  const queryExpr = args[0];
  const paramsExpr = args.length > 1 ? args.slice(1).join(", ") : null;
  return { queryExpr, paramsExpr };
}

function prepareStatements(body: string, startLine: number, language: EcosystemLanguage): Array<{ text: string; line: number }> {
  const rawLines = body.split(/\r?\n/);
  const out: Array<{ text: string; line: number }> = [];
  let buffer = "";
  let start = -1;
  let depth = 0;
  for (let i = 0; i < rawLines.length; i += 1) {
    const raw = rawLines[i];
    const withoutComment = stripLineComment(raw, language);
    const trimmed = withoutComment.trim();
    if (!trimmed && depth === 0) continue;
    if (start < 0) start = startLine + i;
    buffer += `${buffer ? "\n" : ""}${withoutComment}`;
    for (const ch of withoutComment) {
      if (language === "python") {
        if ("([{".includes(ch)) depth += 1;
        else if (")]}".includes(ch)) depth = Math.max(0, depth - 1);
      } else {
        if ("([".includes(ch)) depth += 1;
        else if (")]".includes(ch)) depth = Math.max(0, depth - 1);
      }
    }
    const continuation = language !== "python" && (depth > 0 || trimmed.endsWith(",") || /[+\-*/=&|?:.]$/.test(trimmed));
    if (language === "python") {
      if (depth === 0 && !trimmed.endsWith("\\")) {
        out.push({ text: buffer.trim(), line: start });
        buffer = "";
        start = -1;
      }
    } else if (!continuation) {
      out.push({ text: buffer.trim(), line: start });
      buffer = "";
      start = -1;
    }
  }
  if (buffer.trim()) out.push({ text: buffer.trim(), line: start >= 0 ? start : startLine });
  return out;
}

function localVarType(caller: FunctionInfo, rhs: string, project: ParsedProject): { className: string; file: string } | null {
  const model = project.files.get(caller.file);
  if (!model) return null;
  const pyNew = rhs.match(/\b([A-Z][A-Za-z0-9_]*)\s*\(/);
  const jsNew = rhs.match(/\bnew\s+([A-Za-z_$][\w$]*)\s*\(/);
  const className = jsNew?.[1] ?? pyNew?.[1];
  if (!className || /^(?:URL|Date|Error|Map|Set|Request|Response|URLSearchParams|Path)$/.test(className)) return null;
  const file = resolveClassFile(project, caller.file, className, model.imports);
  if (!file) return null;
  return { className, file };
}

function stripStringContent(expr: string): string {
  let out = "";
  let i = 0;
  const readQuoted = (quote: string, allowInterpolation: "python" | "js" | null): string => {
    i += 1;
    let inner = "";
    while (i < expr.length) {
      const ch = expr[i];
      if (ch === "\\") {
        i += 2;
        continue;
      }
      if (ch === quote) {
        i += 1;
        break;
      }
      if (allowInterpolation === "python" && ch === "{") {
        if (expr[i + 1] === "{") { i += 2; continue; }
        let depth = 1;
        let j = i + 1;
        while (j < expr.length && depth > 0) {
          if (expr[j] === "{") depth += 1;
          else if (expr[j] === "}") depth -= 1;
          j += 1;
        }
        inner += ` ${expr.slice(i + 1, Math.max(i + 1, j - 1))} `;
        i = j;
        continue;
      }
      if (allowInterpolation === "js" && ch === "$" && expr[i + 1] === "{") {
        let depth = 1;
        let j = i + 2;
        while (j < expr.length && depth > 0) {
          if (expr[j] === "{") depth += 1;
          else if (expr[j] === "}") depth -= 1;
          j += 1;
        }
        inner += ` ${expr.slice(i + 2, Math.max(i + 2, j - 1))} `;
        i = j;
        continue;
      }
      i += 1;
    }
    return inner;
  };
  while (i < expr.length) {
    const ch = expr[i];
    if ((ch === "f" || ch === "F") && (expr[i + 1] === "'" || expr[i + 1] === '"')) {
      i += 1;
      const inner = readQuoted(expr[i], "python");
      out += ` ${inner} `;
      continue;
    }
    if (ch === "'" || ch === '"' || ch === "`") {
      const inner = readQuoted(ch, ch === "`" ? "js" : null);
      if (ch === "`") out += ` ${inner} `;
      continue;
    }
    out += ch;
    i += 1;
  }
  return out;
}

function findTaintedExpression(
  expr: string,
  taint: Map<string, TaintInfo>,
  line: number,
  language: EcosystemLanguage,
  isEndpoint: boolean,
  sourceFile: string,
  sourceMethod: string,
): { sources: DataflowStep[]; ids: Set<string>; labels: string[] } | null {
  const matchedSources: DataflowStep[] = [];
  const ids = new Set<string>();
  const labels: string[] = [];
  const comparable = stripStringContent(expr);
  for (const [name, info] of taint) {
    const base = name.endsWith(".") ? name.slice(0, -1) : name;
    if (base && (containsIdentifier(comparable, base) || (name.endsWith(".") && new RegExp(`(?:^|[^A-Za-z0-9_$])${escapeRe(base)}\\b`).test(comparable)))) {
      matchedSources.push(...info.sources);
      ids.add(info.valueId);
      labels.push(base);
    }
  }
  if (isEndpoint && hasExternalSource(expr, language)) {
    matchedSources.push({
      kind: "source",
      file: sourceFile,
      line,
      method: sourceMethod,
      evidence: expr.trim().slice(0, 200),
    });
  }
  if (matchedSources.length === 0 && ids.size === 0) return null;
  return { sources: uniqueSteps(matchedSources), ids, labels };
}

function makeGuardStep(file: string, line: number, method: string, kind: "guard" | "sanitizer", evidence: string): DataflowStep {
  return { kind, file, line, method, evidence: evidence.trim().slice(0, 220) };
}

function addSourceStep(sources: DataflowStep[], step: DataflowStep): DataflowStep[] {
  return uniqueSteps([...sources, step]);
}

function languageLimitText(language: EcosystemLanguage): string[] {
  if (language === "python") {
    return [
      "Python analysis is lexical source-text analysis (no CPython AST/type inference); dynamic imports, decorators, framework DI and ORM query-builder expressions may remain unresolved.",
      "Recognized Python sinks cover SQL execute/raw/query calls, subprocess/os shell calls, filesystem open/Path/os/shutil/send_file, HTTP requests/httpx/urllib/urlopen, and pickle/marshal/dill/unsafe YAML load; other sink APIs remain pattern-rule only.",
      "Guards are honored only when proven pre-sink on the same value (parameterized SQL binding, fixed process arguments with shell disabled, path basename/containment checks, allowlist host/URL checks).",
    ];
  }
  return [
    "JavaScript/TypeScript analysis is lexical source-text analysis (no TypeScript compiler/AST or npm dependency type resolution); dynamic imports, dependency-injected services, ORM query builders and aliased framework wrappers may remain unresolved.",
    "Recognized JS/TS sinks cover SQL query/execute/raw/rawUnsafe/$queryRawUnsafe calls, child_process exec/execSync/execFile/spawn variants, fs read/write/unlink and sendFile paths, fetch/axios/http/https/got requests, and unsafe unserialize calls; other sink APIs remain pattern-rule only.",
    "Guards are honored only when proven pre-sink on the same value (parameterized query parameters, fixed executable + argument array without shell, path basename/containment checks, allowlist host/URL checks).",
  ];
}

function analyzeFunction(
  project: ParsedProject,
  fn: FunctionInfo,
  initialTaint: Map<string, TaintInfo>,
  ctx: AnalyzeContext,
  depth: number,
  callStack: string[],
): Map<string, TaintInfo> {
  if (depth > 8) return new Map();
  const language = fn.language;
  const key = `${fn.file}:${fn.owner ?? ""}.${fn.name}:${fn.line}`;
  if (callStack.includes(key)) return new Map();
  const nextStack = [...callStack, key];
  const taint = new Map<string, TaintInfo>();
  for (const [name, info] of initialTaint) taint.set(name, info);
  const localVarTypes = new Map<string, { className: string; file: string }>();
  const guards: GuardRecord[] = [];
  const isEndpoint = fn.endpoint !== undefined;
  const bodyLines = fn.body.split(/\r?\n/);
  const statements = prepareStatements(fn.body, fn.bodyStartLine, fn.language);
  let returnTaint = new Map<string, TaintInfo>();
  let assignmentCounter = 0;

  const newId = (): string => {
    ctx.valueCounter += 1;
    return `eco-${ctx.valueCounter}`;
  };

  const addTaint = (name: string, sources: DataflowStep[], valueId?: string | null, label?: string): TaintInfo => {
    const info: TaintInfo = { sources: uniqueSteps(sources), valueId: valueId ?? newId(), label };
    taint.set(name, info);
    return info;
  };

  const removeTaint = (name: string): void => {
    taint.delete(name);
    for (const keyName of [...taint.keys()]) {
      if (keyName.startsWith(`${name}.`)) taint.delete(keyName);
    }
  };

  // Initial endpoint parameter sources.
  if (isEndpoint) {
    const endpointLine = fn.line;
    for (const param of fn.params) {
      const isRequestContainer = SOURCE_CONTAINER_NAMES.has(param.name) || /^req$/i.test(param.name);
      if (isRequestContainer) {
        // Request reads are recognized at their exact use line; keep the object itself usable when passed whole.
        addTaint(`${param.name}.`, [{
          kind: "source", file: fn.file, line: endpointLine, method: fn.name,
          evidence: `endpoint request parameter ${param.name}${fn.endpoint?.route ? ` (${fn.endpoint.route})` : ""}`,
        }], null, param.name);
        continue;
      }
      if (param.source) {
        addTaint(param.name, [{
          kind: "source", file: fn.file, line: endpointLine, method: fn.name,
          evidence: `${fn.endpoint?.framework ?? "web"} endpoint parameter ${param.name}: ${param.type}${param.binding ? ` [${param.binding}]` : ""}`,
        }], null, param.name);
      }
    }
  }

  const classifySink = (
    line: string,
    ln: number,
    stmt: string,
  ): void => {
    const rulePrefix = languageRulePrefix(language);
    const emit = (
      category: string,
      ruleSuffix: string,
      cwe: string[],
      severity: DataflowFinding["severity"],
      title: string,
      description: string,
      sinkLine: number,
      evidence: string,
      taintInfo: { sources: DataflowStep[]; ids: Set<string> },
      guardsForSink: DataflowStep[],
      status: DataflowStatus,
    ): void => {
      const guardList = uniqueSteps(guardsForSink);
      const sinkStep: DataflowStep = { kind: "sink", file: fn.file, line: sinkLine, method: fn.name, evidence: evidence.trim().slice(0, 220) };
      const path = uniqueSteps([...taintInfo.sources, sinkStep]);
      const sourceFile = path.find((step) => step.kind === "source")?.file ?? fn.file;
      if (guardList.length > 0) {
        const guardStep = guardList[0];
        ctx.assessments.push({
          file: fn.file,
          line: sinkLine,
          method: fn.name,
          endpoint: `${fn.file}:${fn.line}:${fn.name}`,
          category,
          status: "not-exploitable",
          reason: guardStep.evidence,
          guards: guardList,
        });
        return;
      }
      ctx.sinkCount += 1;
      ctx.findings.push({
        ruleId: `${rulePrefix}-${ruleSuffix}`,
        cwe,
        severity,
        status,
        confidence: status === "confirmed" ? "high" : "medium",
        title,
        description,
        file: fn.file,
        line: sinkLine,
        sinkLine,
        endpoint: `${fn.file}:${fn.line}:${fn.name}`,
        path,
        guards: [],
        sanitizers: [],
        evidence: evidence.trim().slice(0, 240),
        limitations: [
          `${language === "python" ? "Python" : "JavaScript/TypeScript"} source-text analysis; no runtime proof or compiler AST.`,
          `Source file: ${sourceFile}`,
        ],
      });
    };

    const guardFor = (kind: GuardRecord["kind"], ids: Set<string>): DataflowStep[] =>
      guards.filter((guard) => guard.kind === kind && [...guard.ids].some((id) => ids.has(id))).map((guard) => guard.step);

    // ---- SQL sinks ----
    const sqlPatterns = language === "python"
      ? [/\b([A-Za-z_][A-Za-z0-9_]*)\s*\.\s*(execute|executemany|raw|query)\s*\(/, /\bexecute\s*\(/]
      : [/\b([A-Za-z_$][\w$]*)\s*\.\s*(query|execute|raw|rawUnsafe|\$queryRawUnsafe)\s*\(/, /\b\$queryRawUnsafe\s*\(/];
    for (const pattern of sqlPatterns) {
      const call = findInlineCall(line, pattern);
      if (!call) continue;
      const methodName = call.match[2] ?? call.match[1] ?? "";
      const receiver = call.match[2] ? call.match[1] : "";
      const queryTextHint = /\b(?:select|insert|update|delete|from|where)\b/i.test(call.raw)
        || /^(?:sql|query|stmt|statement|rawQuery|sqlQuery|orderBy|filter)\b/i.test(call.args[0] ?? "")
        || /^(?:db|database|pool|conn|connection|client|cursor|session|prisma|knex|sequelize|repository|repo)$/i.test(receiver)
        || /rawUnsafe|\$queryRawUnsafe/i.test(methodName);
      if (!queryTextHint) continue;
      const { queryExpr, paramsExpr } = parseSqlArgument(call.args);
      const queryTaint = findTaintedExpression(queryExpr, taint, ln, language, isEndpoint, fn.file, fn.name);
      const paramTaint = paramsExpr ? findTaintedExpression(paramsExpr, taint, ln, language, isEndpoint, fn.file, fn.name) : null;
      if (queryTaint) {
        emit("sql-injection", "sql-injection", ["CWE-89"], "critical",
          "Request-controlled value reaches SQL query text",
          "A request-derived value reaches a SQL query/execute sink without proven parameterization.",
          ln, stmt, { sources: queryTaint.sources, ids: queryTaint.ids }, [], "strong-evidence");
      } else if (paramTaint && methodName !== "rawUnsafe" && methodName !== "$queryRawUnsafe") {
        const step = makeGuardStep(fn.file, ln, fn.name, "guard", `parameterized SQL binding via ${methodName} with separate parameter expression`);
        ctx.guardsRecorded += 1;
        emit("sql-injection", "sql-injection", ["CWE-89"], "critical",
          "Request-controlled value reaches SQL query text",
          "Request value is bound through a separate SQL parameter expression.",
          ln, stmt, { sources: paramTaint.sources, ids: paramTaint.ids }, [step], "not-exploitable");
      }
      return;
    }

    // ---- Command injection sinks ----
    const commandPatterns = language === "python"
      ? [/\b(?:os\.system|os\.popen|subprocess\.(?:run|Popen|call|check_call|check_output))\s*\(/]
      : [/\b(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\(/, /\bchild_process\.(?:exec|execSync|execFile|execFileSync|spawn|spawnSync)\s*\(/];
    for (const pattern of commandPatterns) {
      const call = findInlineCall(line, pattern);
      if (!call) continue;
      const callee = call.match[0].replace(/\($/, "").trim();
      const args = call.args;
      const first = args[0] ?? "";
      const firstTaint = findTaintedExpression(first, taint, ln, language, isEndpoint, fn.file, fn.name);
      const allTaint = findTaintedExpression(args.join(", "), taint, ln, language, isEndpoint, fn.file, fn.name);
      if (!allTaint) continue;
      if (language === "python") {
        const isOsCommand = /\bos\.(?:system|popen)\b/.test(callee);
        const shellTrue = /\bshell\s*=\s*True\b/.test(call.raw);
        const shellExplicitFalse = /\bshell\s*=\s*False\b/.test(call.raw);
        const listMatch = first.match(/^\s*\[([\s\S]*)\]\s*$/);
        const listFirst = listMatch ? splitTopLevel(listMatch[1])[0] ?? "" : null;
        const listFirstTaint = listFirst ? findTaintedExpression(listFirst, taint, ln, language, isEndpoint, fn.file, fn.name) : null;
        const listWithFixedExecutable = Boolean(listMatch) && Boolean(listFirst) && !listFirstTaint;
        const executableTainted = isOsCommand ? Boolean(firstTaint) : listMatch ? Boolean(listFirstTaint) : Boolean(firstTaint);
        if (isOsCommand && firstTaint) {
          emit("command-injection", "command-injection", ["CWE-78"], "critical",
            "Request-controlled value reaches shell command execution",
            "A request-derived value reaches os.system/os.popen.",
            ln, stmt, { sources: allTaint.sources, ids: allTaint.ids }, [], "strong-evidence");
          return;
        }
        if (shellTrue && allTaint) {
          emit("command-injection", "command-injection", ["CWE-78"], "critical",
            "Request-controlled value reaches shell=True process execution",
            "A request-derived value reaches subprocess with shell=True.",
            ln, stmt, { sources: allTaint.sources, ids: allTaint.ids }, [], "strong-evidence");
          return;
        }
        if (executableTainted) {
          emit("command-injection", "command-injection", ["CWE-78"], "critical",
            "Request-controlled executable or command string reaches process execution",
            "The process executable/first argument is request-controlled.",
            ln, stmt, { sources: (listFirstTaint ?? firstTaint!).sources, ids: (listFirstTaint ?? firstTaint!).ids }, [], "strong-evidence");
          return;
        }
        if (shellExplicitFalse || (!shellTrue && listWithFixedExecutable)) {
          const step = makeGuardStep(fn.file, ln, fn.name, "guard", "fixed process executable with shell disabled and separate argument list");
          ctx.guardsRecorded += 1;
          emit("command-injection", "command-injection", ["CWE-78"], "critical",
            "Request-controlled value reaches process execution",
            "Request value is passed as a separate argument to a fixed executable without a shell.",
            ln, stmt, { sources: allTaint.sources, ids: allTaint.ids }, [step], "not-exploitable");
          return;
        }
      } else {
        const shortName = callee.split(".").pop() ?? callee;
        const fixedExec = /^["'`][^"'`]+["'`]$/.test(first.trim());
        const shellOption = /\bshell\s*:\s*true\b/.test(call.raw);
        const isExecString = /^exec(?:Sync)?$/.test(shortName);
        const isShellInvocation = /^(?:sh|bash|cmd|powershell|zsh)$/i.test(first.replace(/["'`]/g, "").trim()) && args.some((arg) => /^-c$/.test(arg.trim()));
        if (isExecString && firstTaint) {
          emit("command-injection", "command-injection", ["CWE-78"], "critical",
            "Request-controlled value reaches shell command execution",
            "A request-derived value reaches child_process.exec/execSync.",
            ln, stmt, { sources: allTaint.sources, ids: allTaint.ids }, [], "strong-evidence");
          return;
        }
        if (shellOption && allTaint) {
          emit("command-injection", "command-injection", ["CWE-78"], "critical",
            "Request-controlled value reaches process execution with shell enabled",
            "A request-derived value reaches a process spawn with shell: true.",
            ln, stmt, { sources: allTaint.sources, ids: allTaint.ids }, [], "strong-evidence");
          return;
        }
        if ((firstTaint && !fixedExec) || (isShellInvocation && allTaint)) {
          emit("command-injection", "command-injection", ["CWE-78"], "critical",
            "Request-controlled executable reaches process execution",
            "The process executable or shell invocation argument is request-controlled.",
            ln, stmt, { sources: firstTaint!.sources, ids: firstTaint!.ids }, [], "strong-evidence");
          return;
        }
        if (fixedExec && !shellOption && allTaint) {
          const step = makeGuardStep(fn.file, ln, fn.name, "guard", "fixed executable with separate argument array and no shell");
          ctx.guardsRecorded += 1;
          emit("command-injection", "command-injection", ["CWE-78"], "critical",
            "Request-controlled value reaches process execution",
            "Request value is passed as a separate argument to a fixed executable without a shell.",
            ln, stmt, { sources: allTaint.sources, ids: allTaint.ids }, [step], "not-exploitable");
          return;
        }
      }
    }

    // ---- Path traversal sinks ----
    const pathPatterns = language === "python"
      ? [/\b(?:open|send_file)\s*\(/, /\b(?:os\.(?:remove|unlink|rename|replace)|shutil\.(?:copy|copyfile|copy2|move))\s*\(/, /\.\s*(?:read_text|read_bytes|write_text|write_bytes)\s*\(/]
      : [/\bfs\s*\.\s*(?:promises\s*\.\s*)?(?:readFile|readFileSync|writeFile|writeFileSync|createReadStream|unlink|unlinkSync|readdir|readdirSync|stat|statSync)\s*\(/, /\b(?:res|response)\s*\.\s*sendFile\s*\(/, /\bsendFile\s*\(/];
    for (const pattern of pathPatterns) {
      const call = findInlineCall(line, pattern);
      if (!call) continue;
      const pathTaint = findTaintedExpression(call.args[0] ?? "", taint, ln, language, isEndpoint, fn.file, fn.name);
      if (!pathTaint) continue;
      const pathGuards = guardFor("path", pathTaint.ids);
      if (pathGuards.length > 0) {
        emit("path-traversal", "path-traversal", ["CWE-22"], "high",
          "Request-controlled value reaches filesystem path",
          "Request-derived path reaches a filesystem sink but a proven pre-sink containment guard exists.",
          ln, stmt, { sources: pathTaint.sources, ids: pathTaint.ids }, pathGuards, "not-exploitable");
      } else {
        emit("path-traversal", "path-traversal", ["CWE-22"], "high",
          "Request-controlled value reaches filesystem path",
          "A request-derived value reaches a filesystem sink without proven path containment or basename sanitization.",
          ln, stmt, { sources: pathTaint.sources, ids: pathTaint.ids }, [], "strong-evidence");
      }
      return;
    }

    // ---- SSRF sinks ----
    const ssrfPatterns = language === "python"
      ? [/\b(?:requests|httpx)\.(?:get|post|put|delete|patch|head|request)\s*\(/, /\b(?:urlopen|urllib\.request\.urlopen)\s*\(/]
      : [/\bfetch\s*\(/, /\baxios\s*\.\s*(?:get|post|put|delete|patch|request)\s*\(/, /\b(?:http|https)\s*\.\s*(?:get|request)\s*\(/, /\bgot(?:\s*\.\s*(?:get|post))?\s*\(/];
    for (const pattern of ssrfPatterns) {
      const call = findInlineCall(line, pattern);
      if (!call) continue;
      const urlExpr = call.args[0] ?? "";
      const urlTaint = findTaintedExpression(urlExpr, taint, ln, language, isEndpoint, fn.file, fn.name);
      if (!urlTaint) continue;
      const ssrfGuards = guardFor("ssrf", urlTaint.ids);
      if (ssrfGuards.length > 0) {
        emit("ssrf", "ssrf", ["CWE-918"], "high",
          "Request-controlled URL reaches outbound HTTP request",
          "Request-derived URL reaches an outbound request but a proven pre-request allowlist guard exists.",
          ln, stmt, { sources: urlTaint.sources, ids: urlTaint.ids }, ssrfGuards, "not-exploitable");
      } else {
        emit("ssrf", "ssrf", ["CWE-918"], "high",
          "Request-controlled URL reaches outbound HTTP request",
          "A request-derived URL reaches an outbound HTTP client without a proven destination allowlist guard.",
          ln, stmt, { sources: urlTaint.sources, ids: urlTaint.ids }, [], "strong-evidence");
      }
      return;
    }

    // ---- Unsafe deserialization sinks ----
    if (language === "python") {
      const safeDeser = findInlineCall(line, /\b(?:json\.loads|yaml\.safe_load)\s*\(/);
      if (safeDeser) {
        const argTaint = findTaintedExpression(safeDeser.args[0] ?? "", taint, ln, language, isEndpoint, fn.file, fn.name);
        if (argTaint) {
          const step = makeGuardStep(fn.file, ln, fn.name, "sanitizer", `safe data parser used instead of unsafe deserialization: ${stmt}`);
          ctx.guardsRecorded += 1;
          emit("deserialization", "deserialization", ["CWE-502"], "critical",
            "Request-controlled data reaches safe deserialization",
            "Request data is parsed with a safe JSON/YAML parser.",
            ln, stmt, { sources: argTaint.sources, ids: argTaint.ids }, [step], "not-exploitable");
          return;
        }
      }
      const deser = findInlineCall(line, /\b(?:pickle|marshal|dill)\.(?:loads|load)\s*\(/) ?? findInlineCall(line, /\byaml\.(?:load|unsafe_load)\s*\(/);
      if (deser) {
        const isSafeYaml = /safe_load|SafeLoader|BaseLoader/.test(stmt);
        const argTaint = findTaintedExpression(deser.args[0] ?? "", taint, ln, language, isEndpoint, fn.file, fn.name);
        if (argTaint && !isSafeYaml) {
          emit("deserialization", "deserialization", ["CWE-502"], "critical",
            "Request-controlled data reaches unsafe deserialization",
            "Request data reaches pickle/marshal/dill or unsafe YAML load.",
            ln, stmt, { sources: argTaint.sources, ids: argTaint.ids }, [], "strong-evidence");
          return;
        }
      }
    } else {
      const safeDeser = findInlineCall(line, /\bJSON\.parse\s*\(/);
      if (safeDeser) {
        const argTaint = findTaintedExpression(safeDeser.args[0] ?? "", taint, ln, language, isEndpoint, fn.file, fn.name);
        if (argTaint) {
          const step = makeGuardStep(fn.file, ln, fn.name, "sanitizer", `safe data parser used instead of unsafe deserialization: ${stmt}`);
          ctx.guardsRecorded += 1;
          emit("deserialization", "deserialization", ["CWE-502"], "critical",
            "Request-controlled data reaches safe deserialization",
            "Request data is parsed with JSON.parse.",
            ln, stmt, { sources: argTaint.sources, ids: argTaint.ids }, [step], "not-exploitable");
          return;
        }
      }
      const deser = findInlineCall(line, /\bunserialize\s*\(/);
      if (deser) {
        const argTaint = findTaintedExpression(deser.args[0] ?? "", taint, ln, language, isEndpoint, fn.file, fn.name);
        if (argTaint) {
          emit("deserialization", "deserialization", ["CWE-502"], "critical",
            "Request-controlled data reaches unsafe deserialization",
            "Request data reaches an unsafe unserialize call.",
            ln, stmt, { sources: argTaint.sources, ids: argTaint.ids }, [], "strong-evidence");
          return;
        }
      }
    }
  };

  for (const statement of statements) {
    const raw = statement.text;
    const ln = statement.line;
    const line = raw.trim();
    if (!line) continue;
    // Determine if this line/statement is a guard check. Guards recorded first apply only to later sinks (line order).
    const guardAbort = extractGuardAbortNearby(bodyLines, Math.max(0, ln - fn.bodyStartLine));
    if (language === "python") {
      const pathStart = line.match(/\bif\s+(?:not\s+)?([A-Za-z_][A-Za-z0-9_]*)\.startswith\s*\(([^)]*)\)/);
      if (pathStart && guardAbort) {
        const varName = pathStart[1];
        const prefixExpr = pathStart[2];
        const boundary = /os\.sep|Path\.sep|["']\/["']|["']\\\\["']|\+\s*["'][\\/]/.test(prefixExpr);
        const info = taint.get(varName);
        if (info && boundary) {
          const step = makeGuardStep(fn.file, ln, fn.name, "guard", `pre-sink directory-boundary containment check on ${varName}: ${line}`);
          guards.push({ kind: "path", ids: new Set([info.valueId]), line: ln, step });
          ctx.guardsRecorded += 1;
        }
      }
      const relativeGuard = line.match(/\bif\s+.*([A-Za-z_][A-Za-z0-9_]*)\.is_relative_to\s*\(([^)]*)\)/);
      if (relativeGuard && guardAbort) {
        const info = taint.get(relativeGuard[1]);
        if (info) {
          const step = makeGuardStep(fn.file, ln, fn.name, "guard", `pre-sink Path.is_relative_to containment check on ${relativeGuard[1]}: ${line}`);
          guards.push({ kind: "path", ids: new Set([info.valueId]), line: ln, step });
          ctx.guardsRecorded += 1;
        }
      }
      const commonPath = /os\.path\.commonpath\s*\(\s*\[[^\]]*,\s*([A-Za-z_][A-Za-z0-9_]*)\s*\]\s*\)\s*==/.exec(line);
      if (commonPath && guardAbort) {
        const info = taint.get(commonPath[1]);
        if (info) {
          const step = makeGuardStep(fn.file, ln, fn.name, "guard", `pre-sink os.path.commonpath containment check on ${commonPath[1]}: ${line}`);
          guards.push({ kind: "path", ids: new Set([info.valueId]), line: ln, step });
          ctx.guardsRecorded += 1;
        }
      }
      if (/(?:ALLOWED_HOSTS|ALLOWED_DOMAINS|allowed_hosts|allowlist|whitelist|is_allowed_url|isAllowedUrl|validateOutboundUrl|safe_url)/i.test(line) && guardAbort) {
        const matched = findTaintedExpression(line, taint, ln, language, isEndpoint, fn.file, fn.name);
        if (matched) {
          const step = makeGuardStep(fn.file, ln, fn.name, "guard", `pre-request allowlist/host validation: ${line}`);
          guards.push({ kind: "ssrf", ids: matched.ids, line: ln, step });
          ctx.guardsRecorded += 1;
        }
      }
    } else {
      const start = line.match(/\bif\s*\(\s*(?:!\s*)?([A-Za-z_$][\w$]*)(?:\..*?)?\.startsWith\s*\(([^)]*)\)/);
      if (start && guardAbort) {
        const varName = start[1];
        const prefixExpr = start[2];
        const boundary = /path\.sep|["']\/["']|["']\\\\["']|\+\s*["'][\\/]/.test(prefixExpr);
        const info = taint.get(varName);
        if (info && boundary) {
          const step = makeGuardStep(fn.file, ln, fn.name, "guard", `pre-sink directory-boundary containment check on ${varName}: ${line}`);
          guards.push({ kind: "path", ids: new Set([info.valueId]), line: ln, step });
          ctx.guardsRecorded += 1;
        }
      }
      const startsWithRootWithoutBoundary = line.match(/\bif\s*\(\s*(?:!\s*)?([A-Za-z_$][\w$]*)\.startsWith\s*\(\s*([A-Za-z_$][\w$]*)\s*\)/);
      if (startsWithRootWithoutBoundary && guardAbort) {
        // Root prefix confusion: startsWith(root) without directory separator is NOT containment.
      }
      const relCheck = line.match(/path\.relative\s*\([^,]+,\s*([A-Za-z_$][\w$]*)\)[^)]*startsWith\s*\(\s*["']\.\.["']/);
      if (relCheck && guardAbort) {
        const info = taint.get(relCheck[1]);
        if (info) {
          const step = makeGuardStep(fn.file, ln, fn.name, "guard", `pre-sink path.relative traversal rejection on ${relCheck[1]}: ${line}`);
          guards.push({ kind: "path", ids: new Set([info.valueId]), line: ln, step });
          ctx.guardsRecorded += 1;
        }
      }
      if (/(?:ALLOWED_HOSTS|ALLOWED_HOST|allowedHosts|allowed_hosts|allowlist|whitelist|isAllowedUrl|is_allowed_url|validateOutboundUrl|safeUrl|isSafeUrl)/i.test(line) && guardAbort) {
        const matched = findTaintedExpression(line, taint, ln, language, isEndpoint, fn.file, fn.name);
        if (matched) {
          const step = makeGuardStep(fn.file, ln, fn.name, "guard", `pre-request allowlist/host validation: ${line}`);
          guards.push({ kind: "ssrf", ids: matched.ids, line: ln, step });
          ctx.guardsRecorded += 1;
        }
      }
      const starts = line.match(/\bif\s*\(\s*([A-Za-z_$][\w$]*)\s*\)\s*\{?\s*throw/);
      if (starts && /ALLOWED_HOSTS|allowedHosts|allowlist|whitelist/i.test(line)) {
        const matched = findTaintedExpression(line, taint, ln, language, isEndpoint, fn.file, fn.name);
        if (matched) {
          const step = makeGuardStep(fn.file, ln, fn.name, "guard", `pre-request allowlist/host validation: ${line}`);
          guards.push({ kind: "ssrf", ids: matched.ids, line: ln, step });
          ctx.guardsRecorded += 1;
        }
      }
    }

    // Return taint propagation.
    const returnMatch = line.match(/^\s*return\b([\s\S]*)$/);
    if (returnMatch) {
      const expr = returnMatch[1].replace(/;\s*$/, "").trim();
      const ret = findTaintedExpression(expr, taint, ln, language, isEndpoint, fn.file, fn.name);
      if (ret) {
        const info: TaintInfo = { sources: ret.sources, valueId: newId(), label: expr.slice(0, 80) };
        returnTaint.set("return", info);
      }
    }

    // Assignment propagation and inline call taint.
    const assignMatch = language === "python"
      ? line.match(/^\s*(self\.[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[^=]+)?(?:\+=|=)\s*([\s\S]+)$/)
      : line.match(/^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*|self\.[A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[^=]+)?(?:\+=|=)\s*([\s\S]+)$/);
    const destructureMatch = language !== "python"
      ? line.match(/^\s*(?:const|let|var)\s*\{([^}]*)\}\s*=\s*([\s\S]+)$/)
      : null;
    if (destructureMatch) {
      const rhs = destructureMatch[2].replace(/;\s*$/, "").trim();
      const rhsTaint = findTaintedExpression(rhs, taint, ln, language, isEndpoint, fn.file, fn.name);
      if (rhsTaint) {
        for (const part of splitTopLevel(destructureMatch[1])) {
          const name = part.trim().split(":")[0].replace(/\s*=\s*[\s\S]*$/, "").trim();
          if (!/^[A-Za-z_$][\w$]*$/.test(name)) continue;
          removeTaint(name);
          addTaint(name, addSourceStep(rhsTaint.sources, {
            kind: "source", file: fn.file, line: ln, method: fn.name,
            evidence: `destructured request value ${name} from ${rhs}`.slice(0, 200),
          }), null, name);
        }
      }
    } else if (assignMatch && !/^(?:if|for|while|switch|return|throw|function|class)\b/.test(line)) {
      const lhs = assignMatch[1];
      const rhs = assignMatch[2].replace(/;\s*$/, "").trim();
      const type = localVarType(fn, rhs, project);
      if (type) localVarTypes.set(lhs.replace(/^self\./, ""), type);
      const sanitized = /\b(?:path\.basename|os\.path\.basename)\s*\(/.test(rhs)
        || /\bPath\s*\([^)]*\)\s*\.\s*name\b/.test(rhs);
      if (sanitized) {
        removeTaint(lhs);
        continue;
      }
      // Try assigning a return value from a resolved cross-file/helper call.
      const callMatch = rhs.match(/(?:^|[^\w$])(?:([A-Za-z_$][\w$]*)\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\(/);
      let assigned = false;
      if (callMatch) {
        const receiver = callMatch[1] ?? null;
        const calleeName = callMatch[2];
        const callExtract = findInlineCall(rhs, new RegExp(`(?:${receiver ? `${escapeRe(receiver)}\\s*\\.\\s*` : ""})${escapeRe(calleeName)}\\s*\\(`));
        if (callExtract) {
          const target = resolveCallTarget(project, fn, receiver, calleeName, localVarTypes);
          if (target.fn) {
            const argsTaint = new Map<string, TaintInfo>();
            const callStep: DataflowStep = {
              kind: "call", file: fn.file, line: ln, method: fn.name,
              evidence: `calls ${target.fn.owner ? `${target.fn.owner}.` : ""}${target.fn.name}(${callExtract.args.join(", ")})`.slice(0, 220),
            };
            target.fn.params.forEach((param, index) => {
              const arg = callExtract.args[index] ?? "";
              const argTaint = findTaintedExpression(arg, taint, ln, language, isEndpoint, fn.file, fn.name);
              if (argTaint) argsTaint.set(param.name, { sources: addSourceStep(argTaint.sources, callStep), valueId: argTaint.ids.size > 0 ? [...argTaint.ids][0] : newId() });
            });
            const returned = analyzeFunction(project, target.fn, argsTaint, ctx, depth + 1, nextStack);
            const ret = returned.get("return");
            if (ret) {
              removeTaint(lhs);
              addTaint(lhs, ret.sources, newId(), lhs);
              if (type) localVarTypes.set(lhs.replace(/^self\./, ""), type);
              assigned = true;
            }
          } else if (target.reason) {
            ctx.unresolvedCalls += 1;
          }
        }
      }
      if (!assigned) {
        const rhsTaint = findTaintedExpression(rhs, taint, ln, language, isEndpoint, fn.file, fn.name);
        if (rhsTaint) {
          const urlParse = /\b(?:urlparse|urlsplit)\s*\(|\bnew\s+URL\s*\(|\bURL\s*\(/.test(rhs);
          const existingId = urlParse && rhsTaint.ids.size > 0 ? [...rhsTaint.ids][0] : null;
          removeTaint(lhs);
          addTaint(lhs, rhsTaint.sources, existingId, lhs);
          if (type) localVarTypes.set(lhs.replace(/^self\./, ""), type);
        } else {
          removeTaint(lhs);
        }
      }
    }

    // Resolve standalone/nested project function calls on the statement (e.g. res.send(readReport(path))).
    const handledCalls = new Set<string>();
    const callRe = /(?:([A-Za-z_$][\w$]*)\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\(/g;
    for (const call of line.matchAll(callRe)) {
      const receiver = call[1] ?? null;
      const calleeName = call[2];
      if (["if", "for", "while", "switch", "catch", "function", "return", "require", "import", "new", "typeof", "await", "super"].includes(calleeName)) continue;
      const callKey = `${call.index ?? 0}:${receiver ?? ""}:${calleeName}`;
      if (handledCalls.has(callKey)) continue;
      handledCalls.add(callKey);
      const extract = findInlineCall(line.slice(call.index ?? 0), new RegExp(`(?:${receiver ? `${escapeRe(receiver)}\\s*\\.\\s*` : ""})${escapeRe(calleeName)}\\s*\\(`));
      if (!extract) continue;
      const target = resolveCallTarget(project, fn, receiver, calleeName, localVarTypes);
      if (!target.fn || target.fn === fn) continue;
      const argsTaint = new Map<string, TaintInfo>();
      const callStep: DataflowStep = {
        kind: "call", file: fn.file, line: ln, method: fn.name,
        evidence: `calls ${target.fn.owner ? `${target.fn.owner}.` : ""}${target.fn.name}(${extract.args.join(", ")})`.slice(0, 220),
      };
      target.fn.params.forEach((param, index) => {
        const arg = extract.args[index] ?? "";
        const argTaint = findTaintedExpression(arg, taint, ln, language, isEndpoint, fn.file, fn.name);
        if (argTaint) argsTaint.set(param.name, { sources: addSourceStep(argTaint.sources, callStep), valueId: argTaint.ids.size > 0 ? [...argTaint.ids][0] : newId(), label: param.name });
      });
      if (argsTaint.size === 0) continue;
      const returned = analyzeFunction(project, target.fn, argsTaint, ctx, depth + 1, nextStack);
      const ret = returned.get("return");
      if (ret && line.match(/^\s*return\b/)) returnTaint.set("return", { sources: ret.sources, valueId: newId(), label: "return" });
    }

    classifySink(line, ln, line);
  }

  return returnTaint;
}

function buildGraphContribution(project: ParsedProject): EcosystemGraphContribution {
  const symbols: EcosystemGraphSymbol[] = [];
  const endpoints: EcosystemEndpoint[] = [];
  const relationships: EcosystemGraphRelationship[] = [];
  const unresolved: EcosystemGraphContribution["unresolved"] = [];
  const limitations: string[] = [];

  for (const model of project.files.values()) {
    for (const className of model.classes) symbols.push({ file: model.path, name: className, kind: "class", line: 1, baseTypes: [], attributes: [] });
    for (const fn of model.functions) {
      symbols.push({ file: fn.file, name: fn.owner ? `${fn.owner}.${fn.name}` : fn.name, kind: "function", line: fn.line, baseTypes: [], attributes: fn.decorators });
      if (fn.endpoint) endpoints.push(fn.endpoint);
    }
  }

  for (const fn of project.functions) {
    if (fn.language === "python") limitations.push(...[]);
    const lines = prepareStatements(fn.body, fn.bodyStartLine, fn.language);
    const localVarTypes = new Map<string, { className: string; file: string }>();
    for (const statement of lines) {
      const line = statement.text.trim();
      const ln = statement.line;
      if (!line) continue;
      const assignMatch = fn.language === "python"
        ? line.match(/^\s*(self\.[A-Za-z_][A-Za-z0-9_]*|[A-Za-z_][A-Za-z0-9_]*)\s*(?::\s*[^=]+)?=\s*(.+)$/)
        : line.match(/^\s*(?:(?:const|let|var)\s+)?([A-Za-z_$][\w$]*)\s*(?::\s*[^=]+)?=\s*(.+)$/);
      if (assignMatch) {
        const type = localVarType(fn, assignMatch[2], project);
        if (type) localVarTypes.set(assignMatch[1], type);
      }
      const callRe = /(?:([A-Za-z_$][\w$]*)\s*\.\s*)?([A-Za-z_$][\w$]*)\s*\(/g;
      for (const match of line.matchAll(callRe)) {
        const receiver = match[1] ?? null;
        const calleeName = match[2];
        if (["if", "for", "while", "switch", "catch", "function", "return", "require", "import"].includes(calleeName)) continue;
        const target = resolveCallTarget(project, fn, receiver, calleeName, localVarTypes);
        if (target.fn && target.fn !== fn) {
          const relType: EcosystemGraphRelationship["type"] = fn.endpoint
            ? "endpoint-to-service"
            : /repositor|repo|dao|store|data/i.test(`${target.fn.file} ${target.fn.name}`)
              ? "service-to-repository"
              : "calls";
          relationships.push({
            from: fn.file,
            to: target.fn.file,
            target: `${receiver ? `${receiver}.` : ""}${calleeName}`,
            type: relType,
            provenance: { file: fn.file, line: ln, evidence: line.slice(0, 220) },
            confidence: "high",
            limitations: [],
          });
        } else if (!target.fn && target.reason) {
          unresolved.push({ file: fn.file, line: ln, target: `${receiver ? `${receiver}.` : ""}${calleeName}`, relation: "calls", reason: target.reason });
        }
      }
      if (/\b(?:fetch|axios|requests\.|httpx\.|urlopen|http\.get|https\.get)\b/.test(line)) {
        relationships.push({
          from: fn.file, to: null, target: "http-client", type: "http-client",
          provenance: { file: fn.file, line: ln, evidence: line.slice(0, 220) },
          confidence: "medium", limitations: ["external endpoint identity is not resolved"],
        });
      }
    }
  }

  // Deduplicate relationships/unresolved.
  const seenRel = new Set<string>();
  const uniqueRelationships = relationships.filter((rel) => {
    const key = `${rel.from}|${rel.to}|${rel.target}|${rel.type}|${rel.provenance.line}`;
    if (seenRel.has(key)) return false;
    seenRel.add(key);
    return true;
  });
  const unresolvedKeys = new Set<string>();
  const uniqueUnresolved = unresolved.filter((entry) => {
    const key = `${entry.file}|${entry.target}|${entry.relation}|${entry.line ?? 1}`;
    if (unresolvedKeys.has(key)) return false;
    unresolvedKeys.add(key);
    return true;
  });
  if (project.files.size > 0) {
    limitations.push("Python/JS/TS graph is derived from lexical source patterns, imports and route registrations, not a compiler or framework runtime model; dynamic routes, dependency injection containers and aliased imports may remain unresolved.");
  }
  return {
    analyzedFiles: project.files.size,
    symbols,
    endpoints,
    relationships: uniqueRelationships,
    unresolved: uniqueUnresolved,
    limitations,
  };
}

/** Build semantic graph additions for Python and JavaScript/TypeScript files. */
export function analyzeEcosystemGraph(files: SourceFile[]): EcosystemGraphContribution {
  const project = buildProject(files);
  if (project.files.size === 0) {
    return { analyzedFiles: 0, symbols: [], endpoints: [], relationships: [], unresolved: [], limitations: [] };
  }
  return buildGraphContribution(project);
}

function dedupeEcoFindings(findings: DataflowFinding[]): DataflowFinding[] {
  const seen = new Set<string>();
  const out: DataflowFinding[] = [];
  for (const finding of findings) {
    const key = `${finding.ruleId}|${finding.file}|${finding.line}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(finding);
  }
  return out;
}

function dedupeEcoAssessments(assessments: DataflowAssessment[]): DataflowAssessment[] {
  const seen = new Set<string>();
  const out: DataflowAssessment[] = [];
  for (const item of assessments) {
    const key = `${item.category}|${item.file}|${item.line}|${item.status}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(item);
  }
  return out;
}

/** Run source-text interprocedural dataflow analysis over indexed Python and JavaScript/TypeScript files. */
export function analyzeEcosystemDataflow(files: SourceFile[]): DataflowResult {
  const project = buildProject(files);
  const empty: DataflowResult = {
    schema: "codrevia.dataflow.v1",
    findings: [],
    assessments: [],
    stats: { filesAnalyzed: 0, methodsAnalyzed: 0, endpointsAnalyzed: 0, sinksSeen: 0, pathsConfirmed: 0, guardsRecorded: 0, unresolvedCalls: 0 },
    limitations: [],
  };
  if (project.files.size === 0) return empty;

  const ctx: AnalyzeContext = {
    project,
    findings: [],
    assessments: [],
    sinkCount: 0,
    unresolvedCalls: 0,
    guardsRecorded: 0,
    valueCounter: 0,
  };
  const endpoints = project.functions.filter((fn) => fn.endpoint !== undefined);
  let methodsAnalyzed = 0;
  const analyzedKeys = new Set<string>();
  for (const endpoint of endpoints) {
    const initial = new Map<string, TaintInfo>();
    for (const param of endpoint.params) {
      if (SOURCE_CONTAINER_NAMES.has(param.name) || /^req$/i.test(param.name)) continue;
      if (param.source) {
        initial.set(param.name, {
          sources: [{
            kind: "source", file: endpoint.file, line: endpoint.line, method: endpoint.name,
            evidence: `${endpoint.endpoint?.framework ?? "web"} endpoint parameter ${param.name}: ${param.type}${param.binding ? ` [${param.binding}]` : ""}`,
          }],
          valueId: `init-${endpoint.file}-${endpoint.line}-${param.name}`,
          label: param.name,
        });
      }
    }
    analyzeFunction(project, endpoint, initial, ctx, 0, []);
    methodsAnalyzed += 1;
    analyzedKeys.add(`${endpoint.file}:${endpoint.owner ?? ""}.${endpoint.name}:${endpoint.line}`);
  }
  // Standalone exported/public helper functions with direct request reads are analyzed as external boundaries.
  for (const fn of project.functions) {
    if (fn.endpoint) continue;
    if (analyzedKeys.has(`${fn.file}:${fn.owner ?? ""}.${fn.name}:${fn.line}`)) continue;
    if (!/(request\.(?:args|form|values|json|GET|POST|FILES|body|data|path|query_params)|request\.get_json|req\.(?:query|body|params|headers|cookies|files)|request\.(?:json|text|formData)|searchParams\.get)/i.test(fn.body)) continue;
    if (fn.owner && !/^(?:view|handler|controller|route)/i.test(fn.name)) continue;
    analyzeFunction(project, fn, new Map(), ctx, 0, []);
    methodsAnalyzed += 1;
    analyzedKeys.add(`${fn.file}:${fn.owner ?? ""}.${fn.name}:${fn.line}`);
  }

  const findings = dedupeEcoFindings(ctx.findings);
  const assessments = dedupeEcoAssessments(ctx.assessments);
  const languages = new Set([...project.files.values()].map((file) => file.language));
  const limitList: string[] = [];
  for (const language of languages) limitList.push(...languageLimitText(language));
  if (project.files.size > 0) {
    limitList.push("Python/JS/TS dataflow is intentionally limited to the documented source/sink/guard models; unsupported dynamic patterns are not claimed as analyzed and remain available to AI/pattern rules.");
  }
  const ecoEndpoints = project.functions.filter((fn) => fn.endpoint !== undefined).map((fn) => fn.endpoint!);
  return {
    schema: "codrevia.dataflow.v1",
    findings,
    assessments,
    endpoints: ecoEndpoints,
    stats: {
      filesAnalyzed: project.files.size,
      methodsAnalyzed,
      endpointsAnalyzed: endpoints.length,
      sinksSeen: ctx.sinkCount,
      pathsConfirmed: findings.length,
      guardsRecorded: ctx.guardsRecorded,
      unresolvedCalls: ctx.unresolvedCalls,
    },
    limitations: [...new Set(limitList)],
  };
}

/** Merge the preserved .NET dataflow result with the Python/JS/TS dataflow result. */
export function mergeDataflowResults(...results: DataflowResult[]): DataflowResult {
  const findings: DataflowFinding[] = [];
  const assessments: DataflowAssessment[] = [];
  const limitations: string[] = [];
  const endpoints: any[] = [];
  const stats: DataflowResult["stats"] = {
    filesAnalyzed: 0,
    methodsAnalyzed: 0,
    endpointsAnalyzed: 0,
    sinksSeen: 0,
    pathsConfirmed: 0,
    guardsRecorded: 0,
    unresolvedCalls: 0,
  };
  for (const result of results) {
    findings.push(...result.findings);
    assessments.push(...result.assessments);
    if (result.endpoints) endpoints.push(...result.endpoints);
    for (const limitation of result.limitations) limitations.push(limitation);
    stats.filesAnalyzed += result.stats.filesAnalyzed;
    stats.methodsAnalyzed += result.stats.methodsAnalyzed;
    stats.endpointsAnalyzed += result.stats.endpointsAnalyzed;
    stats.sinksSeen += result.stats.sinksSeen;
    stats.pathsConfirmed += result.stats.pathsConfirmed;
    stats.guardsRecorded += result.stats.guardsRecorded;
    stats.unresolvedCalls += result.stats.unresolvedCalls;
  }
  const seenFindings = new Set<string>();
  const uniqueFindings: DataflowFinding[] = [];
  for (const finding of findings) {
    const key = `${finding.ruleId}|${finding.file}|${finding.line}`;
    if (seenFindings.has(key)) continue;
    seenFindings.add(key);
    uniqueFindings.push(finding);
  }
  const seenAssessments = new Set<string>();
  const uniqueAssessments: DataflowAssessment[] = [];
  for (const item of assessments) {
    const key = `${item.category}|${item.file}|${item.line}|${item.status}`;
    if (seenAssessments.has(key)) continue;
    seenAssessments.add(key);
    uniqueAssessments.push(item);
  }
  return {
    schema: "codrevia.dataflow.v1",
    findings: uniqueFindings,
    assessments: uniqueAssessments,
    endpoints,
    stats,
    limitations: [...new Set(limitations)],
  };
}

export type { DataflowFinding, DataflowAssessment, DataflowStatus };
