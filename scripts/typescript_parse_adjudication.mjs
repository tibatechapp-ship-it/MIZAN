#!/usr/bin/env node
/**
 * Compare Tree-sitter's flagged TypeScript files with the repository's pinned
 * TypeScript compiler parser. This checks syntax diagnostics only; it does not
 * type-check, resolve imports, or certify semantic correctness.
 */
import fs from "node:fs";
import path from "node:path";
import { createRequire } from "node:module";

const [rootArg, reportArg, compilerArg] = process.argv.slice(2);
if (!rootArg || !reportArg || !compilerArg) {
  process.stderr.write(
    "usage: node typescript_parse_adjudication.mjs <repo-root> <tree-sitter-report.json> <typescript-entrypoint>\n",
  );
  process.exit(2);
}

const root = path.resolve(rootArg);
const report = JSON.parse(fs.readFileSync(reportArg, "utf8"));
const require = createRequire(import.meta.url);
const ts = require(path.resolve(compilerArg));
const skipDirs = new Set([
  ".git", ".venv", "venv", "node_modules", "__pycache__", "dist", "build",
]);

function walk(directory, output = []) {
  for (const entry of fs.readdirSync(directory, { withFileTypes: true }).sort(
    (a, b) => a.name.localeCompare(b.name),
  )) {
    const full = path.join(directory, entry.name);
    if (entry.isSymbolicLink()) continue;
    if (entry.isDirectory()) {
      if (!skipDirs.has(entry.name)) walk(full, output);
      continue;
    }
    if (entry.isFile() && /\.tsx?$/i.test(entry.name)) output.push(full);
  }
  return output;
}

const treeErrors = new Set(
  (report.error_files || [])
    .filter((item) => item.language === "typescript" || item.language === "tsx")
    .map((item) => item.path),
);
const compilerErrors = new Map();
for (const filename of walk(root)) {
  const relative = path.relative(root, filename).split(path.sep).join("/");
  const source = fs.readFileSync(filename, "utf8");
  // TypeScript 7's package surface no longer exposes ScriptKind in the
  // same way as 5.x/6.x; the enum values remain TS=3 and TSX=4.
  const kind = filename.toLowerCase().endsWith(".tsx")
    ? (ts.ScriptKind?.TSX ?? 4)
    : (ts.ScriptKind?.TS ?? 3);
  const parsed = ts.createSourceFile(
    filename,
    source,
    ts.ScriptTarget.Latest,
    true,
    kind,
  );
  if (parsed.parseDiagnostics.length) {
    compilerErrors.set(relative, parsed.parseDiagnostics.map((diagnostic) => ({
      code: diagnostic.code,
      line: parsed.getLineAndCharacterOfPosition(diagnostic.start ?? 0).line + 1,
      message: ts.flattenDiagnosticMessageText(diagnostic.messageText, " "),
    })));
  }
}

const compilerSet = new Set(compilerErrors.keys());
const onlyTreeSitter = [...treeErrors].filter((file) => !compilerSet.has(file)).sort();
const onlyCompiler = [...compilerSet].filter((file) => !treeErrors.has(file)).sort();
const both = [...treeErrors].filter((file) => compilerSet.has(file)).sort();
const result = {
  schema: "mizan.typescript-parser-adjudication.v1",
  typescript_version: ts.version,
  tree_sitter_report: path.basename(reportArg),
  typescript_files_checked: walk(root).length,
  tree_sitter_flagged_files: treeErrors.size,
  typescript_compiler_flagged_files: compilerSet.size,
  flagged_by_both: both,
  tree_sitter_only: onlyTreeSitter,
  typescript_compiler_only: onlyCompiler,
  compiler_diagnostics: Object.fromEntries(
    [...compilerErrors.entries()].sort(([a], [b]) => a.localeCompare(b)),
  ),
  limitations: [
    "TypeScript compiler parse diagnostics only; no type checking or module resolution.",
    "A parser agreement is not proof of semantic correctness or security.",
    "Different compiler versions may accept different language syntax.",
  ],
};
process.stdout.write(JSON.stringify(result, null, 2) + "\n");
