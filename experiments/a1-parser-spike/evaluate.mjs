import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { performance } from "node:perf_hooks";
import { createHash } from "node:crypto";
import ts from "@typescript/typescript6";
import * as acorn from "acorn";

const here = path.dirname(fileURLToPath(import.meta.url));
const manifest = JSON.parse(fs.readFileSync(path.join(here, "corpus", "manifest.json"), "utf8"));
const outputArg = process.argv.findIndex((value) => value === "--output");
const outputPath = outputArg >= 0 ? process.argv[outputArg + 1] : "results.json";

if (ts.version !== "6.0.3" || acorn.version !== "8.19.0") {
  throw new Error("Unexpected parser API versions: TypeScript " + ts.version + "; Acorn " + acorn.version);
}
if (manifest.schema !== "mizan.a1-parser-corpus.v1") throw new Error("Unsupported corpus manifest schema");

const limits = {
  maxFiles: manifest.limits.max_files,
  maxFileBytes: manifest.limits.max_file_bytes,
  maxTotalBytes: manifest.limits.max_total_bytes,
  maxNodes: manifest.limits.max_ast_nodes_per_parser,
};
const entries = [...manifest.samples, ...manifest.controls];
if (entries.length > limits.maxFiles) throw new Error("Corpus file-count budget exceeded");

function gitBlobSha(content) {
  const bytes = Buffer.from(content, "utf8");
  return createHash("sha1").update(Buffer.from("blob " + bytes.length + "\0")).update(bytes).digest("hex");
}

function resolveCorpusPath(relativePath) {
  const normalized = path.posix.normalize(relativePath);
  if (normalized.startsWith("../") || normalized === ".." || path.isAbsolute(relativePath)) {
    throw new Error("Unsafe corpus path: " + relativePath);
  }
  return path.join(here, normalized);
}

const total = { bytes: 0 };
function readBounded(relativePath) {
  const fullPath = resolveCorpusPath(relativePath);
  const stat = fs.statSync(fullPath);
  if (!stat.isFile()) throw new Error("Not a regular corpus file: " + relativePath);
  if (stat.size > limits.maxFileBytes) throw new Error("Per-file byte budget exceeded: " + relativePath);
  total.bytes += stat.size;
  if (total.bytes > limits.maxTotalBytes) throw new Error("Total corpus byte budget exceeded");
  return fs.readFileSync(fullPath, "utf8");
}

function countTypeScriptNodes(root) {
  let count = 0;
  const pending = [root];
  while (pending.length) {
    if (count >= limits.maxNodes) return { count, truncated: true };
    const node = pending.pop();
    count += 1;
    ts.forEachChild(node, (child) => { pending.push(child); });
  }
  return { count, truncated: false };
}

function countAcornNodes(root) {
  let count = 0;
  const pending = [root];
  const seen = new Set();
  while (pending.length) {
    if (count >= limits.maxNodes) return { count, truncated: true };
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
  return { count, truncated: false };
}

function parseWithTypeScript(relativePath, source) {
  const started = performance.now();
  const scriptKind = relativePath.endsWith(".tsx")
    ? ts.ScriptKind.TSX
    : relativePath.endsWith(".jsx")
      ? ts.ScriptKind.JSX
      : relativePath.endsWith(".ts")
        ? ts.ScriptKind.TS
        : ts.ScriptKind.JS;
  const file = ts.createSourceFile(relativePath, source, ts.ScriptTarget.Latest, true, scriptKind);
  const nodes = countTypeScriptNodes(file);
  const diagnostics = file.parseDiagnostics || [];
  const status = nodes.truncated ? "budget_exceeded" : diagnostics.length ? "failed" : "parsed";
  return {
    parser: "typescript",
    status: status,
    nodeCount: nodes.count,
    nodeTraversalTruncated: nodes.truncated,
    diagnosticCount: diagnostics.length,
    diagnosticCodes: diagnostics.map((item) => item.code),
    durationMs: Number((performance.now() - started).toFixed(3)),
  };
}

function parseWithAcorn(relativePath, source) {
  const started = performance.now();
  try {
    const tree = acorn.parse(source, {
      ecmaVersion: "latest",
      sourceType: "module",
      locations: true,
      allowHashBang: true,
    });
    const nodes = countAcornNodes(tree);
    return {
      parser: "acorn",
      status: nodes.truncated ? "budget_exceeded" : "parsed",
      nodeCount: nodes.count,
      nodeTraversalTruncated: nodes.truncated,
      diagnosticCount: 0,
      diagnosticCodes: [],
      durationMs: Number((performance.now() - started).toFixed(3)),
    };
  } catch (error) {
    return {
      parser: "acorn",
      status: "failed",
      nodeCount: 0,
      nodeTraversalTruncated: false,
      diagnosticCount: 1,
      diagnosticCodes: [error.name || "ParseError"],
      durationMs: Number((performance.now() - started).toFixed(3)),
    };
  }
}

for (const repository of manifest.repositories) {
  const licenseText = readBounded(repository.license_copy);
  if (gitBlobSha(licenseText) !== repository.license_blob_sha) {
    throw new Error("License provenance hash mismatch: " + repository.repository);
  }
}

const failures = [];
const results = [];
const metrics = new Map();
function recordMetric(parser, expected, actual) {
  if (!metrics.has(parser)) metrics.set(parser, {
    tested: 0, true_accepts: 0, true_rejects: 0,
    false_accepts: 0, false_rejects: 0, budget_exceeded: 0,
  });
  const item = metrics.get(parser);
  item.tested += 1;
  if (actual === "budget_exceeded") item.budget_exceeded += 1;
  else if (expected === "parsed" && actual === "parsed") item.true_accepts += 1;
  else if (expected === "failed" && actual === "failed") item.true_rejects += 1;
  else if (expected === "failed" && actual === "parsed") item.false_accepts += 1;
  else if (expected === "parsed" && actual === "failed") item.false_rejects += 1;
}

for (const entry of entries) {
  if (!entry.adjudication || entry.adjudication.status !== "reviewed" || !entry.adjudication.method) {
    throw new Error("Missing adjudication metadata: " + entry.id);
  }
  const source = readBounded(entry.path);
  if (entry.source) {
    const pinnedRepo = manifest.repositories.find((item) => item.id === entry.source.repository_id);
    if (!pinnedRepo || pinnedRepo.repository !== entry.source.repository ||
        pinnedRepo.commit !== entry.source.commit) {
      throw new Error("Repository/commit pin mismatch: " + entry.id);
    }
    if (gitBlobSha(source) !== entry.source.git_blob_sha) {
      throw new Error("Upstream Git blob SHA mismatch: " + entry.id);
    }
  }

  const parserResults = [parseWithTypeScript(entry.path, source)];
  if (entry.language === "javascript") parserResults.push(parseWithAcorn(entry.path, source));
  for (const result of parserResults) {
    recordMetric(result.parser, entry.expected, result.status);
    if (result.status !== entry.expected) {
      failures.push({ id: entry.id, parser: result.parser, expected: entry.expected, actual: result.status });
    }
  }
  results.push({
    id: entry.id,
    path: entry.path,
    language: entry.language,
    expected: entry.expected,
    provenance: entry.source || { kind: "hand-authored-control" },
    adjudication: entry.adjudication,
    parsers: parserResults,
  });
}

const report = {
  schema: "mizan.a1-parser-corpus-report.v1",
  purpose: "bounded parser syntax evaluation; not semantic analysis or a production accuracy claim",
  runtime: { node: process.version, platform: process.platform, arch: process.arch },
  parsers: { typescript_compat_package: "6.0.2", typescript_api: ts.version, acorn: acorn.version },
  budgets: { max_files: limits.maxFiles, max_file_bytes: limits.maxFileBytes, max_total_bytes: limits.maxTotalBytes, max_ast_nodes_per_parser: limits.maxNodes, total_bytes_read: total.bytes },
  corpus: {
    files: entries.length,
    real_world_files: manifest.samples.length,
    hand_authored_controls: manifest.controls.length,
    repositories: manifest.repositories.map(({ id, repository, commit, license_spdx }) => ({ id, repository, commit, license_spdx })),
  },
  metrics: Object.fromEntries(metrics),
  results: results,
  failures: failures,
  passed: failures.length === 0,
};

fs.writeFileSync(outputPath, JSON.stringify(report, null, 2) + "\n", "utf8");
process.stdout.write(JSON.stringify(report, null, 2) + "\n");
if (failures.length) process.exitCode = 1;
