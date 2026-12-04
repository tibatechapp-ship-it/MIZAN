import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { performance } from "node:perf_hooks";
import { createRequire } from "node:module";

const require = createRequire(import.meta.url);
import ts from "@typescript/typescript6";
import * as acorn from "acorn";
const here = path.dirname(fileURLToPath(import.meta.url));
const outputArg = process.argv.findIndex((value) => value === "--output");
const outputPath = outputArg >= 0 ? process.argv[outputArg + 1] : "results.json";

if (ts.version !== "6.0.3" || acorn.version !== "8.19.0") {
  throw new Error(`Unexpected parser API versions: TypeScript ${ts.version}; Acorn ${acorn.version}`);
}

function readFixture(relativePath) {
  return fs.readFileSync(path.join(here, "fixtures", relativePath), "utf8");
}

function countTypeScriptNodes(root) {
  let count = 0;
  const pending = [root];
  while (pending.length) {
    const node = pending.pop();
    count += 1;
    ts.forEachChild(node, (child) => {
      pending.push(child);
    });
  }
  return count;
}

function countAcornNodes(root) {
  let count = 0;
  const pending = [root];
  const seen = new Set();
  while (pending.length) {
    const value = pending.pop();
    if (!value || typeof value !== "object" || seen.has(value)) continue;
    seen.add(value);
    if (typeof value.type === "string") count += 1;
    for (const [key, child] of Object.entries(value)) {
      if (key === "loc" || key === "start" || key === "end") continue;
      if (Array.isArray(child)) {
        for (const item of child) pending.push(item);
      } else if (child && typeof child === "object") {
        pending.push(child);
      }
    }
  }
  return count;
}

function parseWithTypeScript(relativePath) {
  const source = readFixture(relativePath);
  const started = performance.now();
  // The TypeScript 6 compatibility package exposes the documented compiler API.
  const scriptKind = relativePath.endsWith(".tsx")
    ? ts.ScriptKind.TSX
    : relativePath.endsWith(".ts")
      ? ts.ScriptKind.TS
      : ts.ScriptKind.JS;
  const file = ts.createSourceFile(
    relativePath,
    source,
    ts.ScriptTarget.Latest,
    true,
    scriptKind,
  );
  const durationMs = Number((performance.now() - started).toFixed(3));
  const diagnostics = file.parseDiagnostics ?? [];
  return {
    parser: "typescript",
    status: diagnostics.length === 0 ? "parsed" : "failed",
    nodeCount: countTypeScriptNodes(file),
    diagnosticCount: diagnostics.length,
    diagnosticCodes: diagnostics.map((item) => item.code),
    durationMs,
  };
}

function parseWithAcorn(relativePath) {
  const source = readFixture(relativePath);
  const started = performance.now();
  try {
    const tree = acorn.parse(source, {
      ecmaVersion: "latest",
      sourceType: "module",
      locations: true,
      allowHashBang: true,
    });
    return {
      parser: "acorn",
      status: "parsed",
      nodeCount: countAcornNodes(tree),
      diagnosticCount: 0,
      diagnosticCodes: [],
      durationMs: Number((performance.now() - started).toFixed(3)),
    };
  } catch (error) {
    return {
      parser: "acorn",
      status: "failed",
      nodeCount: 0,
      diagnosticCount: 1,
      diagnosticCodes: [error.name ?? "ParseError"],
      durationMs: Number((performance.now() - started).toFixed(3)),
    };
  }
}

const cases = [
  {
    path: "javascript/valid-modern.mjs",
    expected: "parsed",
    parsers: [
      parseWithAcorn("javascript/valid-modern.mjs"),
      parseWithTypeScript("javascript/valid-modern.mjs"),
    ],
  },
  {
    path: "javascript/invalid.mjs",
    expected: "failed",
    parsers: [
      parseWithAcorn("javascript/invalid.mjs"),
      parseWithTypeScript("javascript/invalid.mjs"),
    ],
  },
  {
    path: "typescript/valid.ts",
    expected: "parsed",
    parsers: [
      parseWithTypeScript("typescript/valid.ts"),
    ],
  },
  {
    path: "typescript/valid.tsx",
    expected: "parsed",
    parsers: [
      parseWithTypeScript("typescript/valid.tsx"),
    ],
  },
  {
    path: "typescript/invalid.ts",
    expected: "failed",
    parsers: [
      parseWithTypeScript("typescript/invalid.ts"),
    ],
  },
];

const failures = [];
for (const item of cases) {
  for (const result of item.parsers) {
    if (result.status !== item.expected) {
      failures.push({
        path: item.path,
        parser: result.parser,
        expected: item.expected,
        actual: result.status,
      });
    }
  }
  if (item.parsers.length === 2 &&
      item.parsers[0].status !== item.parsers[1].status) {
    failures.push({
      path: item.path,
      parser: "cross-parser",
      expected: item.parsers[0].status,
      actual: item.parsers[1].status,
    });
  }
}

const report = {
  schema: "mizan.a1-parser-spike.v1",
  purpose: "bounded fixture smoke; not an accuracy or production-readiness claim",
  runtime: { node: process.version, platform: process.platform, arch: process.arch },
  parsers: { typescript_compat_package: "6.0.2", typescript_api: ts.version, acorn: acorn.version },
  corpus: {
    cases: cases.length,
    javascript: cases.filter((item) => item.path.startsWith("javascript/")).length,
    typescript: cases.filter((item) => item.path.startsWith("typescript/")).length,
  },
  results: cases.map((item) => ({
    path: item.path,
    expected: item.expected,
    parsers: item.parsers,
  })),
  failures,
  passed: failures.length === 0,
};

fs.writeFileSync(outputPath, JSON.stringify(report, null, 2) + "\n", "utf8");
process.stdout.write(JSON.stringify(report, null, 2) + "\n");
if (failures.length) process.exitCode = 1;
