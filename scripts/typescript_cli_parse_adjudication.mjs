#!/usr/bin/env node
/**
 * Syntax-only adjudication using a repository's TypeScript CLI.
 * --noCheck disables semantic checking; parse diagnostics (TS1xxx) remain.
 */
import fs from "node:fs";
import path from "node:path";
import { spawnSync } from "node:child_process";

const [rootArg, reportArg, compilerArg] = process.argv.slice(2);
if (!rootArg || !reportArg || !compilerArg) {
  process.stderr.write(
    "usage: node typescript_cli_parse_adjudication.mjs <repo-root> <tree-sitter-report.json> <tsc-executable>\n",
  );
  process.exit(2);
}

const root = path.resolve(rootArg);
const report = JSON.parse(fs.readFileSync(reportArg, "utf8"));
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

const files = walk(root);
const compilerErrors = new Map();
const diagnostics = [];
// Batch to keep argv below platform limits and avoid one compiler process per file.
for (let offset = 0; offset < files.length; offset += 100) {
  const batch = files.slice(offset, offset + 100);
  const args = [
    "--pretty", "false", "--noEmit", "--noResolve", "--noLib",
    "--noCheck", "--skipLibCheck", "--target", "ESNext", "--module", "ESNext",
    ...batch,
  ];
  const result = spawnSync(compilerArg, args, {
    cwd: root, encoding: "utf8", maxBuffer: 32 * 1024 * 1024,
  });
  if (result.error) throw result.error;
  if (result.status === null) throw new Error("TypeScript CLI did not exit normally");
  const output = (result.stdout || "") + "\n" + (result.stderr || "");
  for (const line of output.split(/\r?\n/)) {
    const match = line.match(/^(.*?)\((\d+),(\d+)\): error TS(\d+): (.*)$/);
    if (!match) continue;
    const [, fileArg, row, column, rawCode, message] = match;
    const code = Number(rawCode);
    if (code >= 2000) continue; // Ignore option, resolution, and semantic diagnostics.
    const filename = path.resolve(root, fileArg);
    const relative = path.relative(root, filename).split(path.sep).join("/");
    const item = { code, line: Number(row), column: Number(column), message };
    if (!compilerErrors.has(relative)) compilerErrors.set(relative, []);
    compilerErrors.get(relative).push(item);
    diagnostics.push({ path: relative, ...item });
  }
}

const treeErrors = new Set(
  (report.error_files || [])
    .filter((item) => item.language === "typescript" || item.language === "tsx")
    .map((item) => item.path),
);
const compilerSet = new Set(compilerErrors.keys());
const onlyTreeSitter = [...treeErrors].filter((file) => !compilerSet.has(file)).sort();
const onlyCompiler = [...compilerSet].filter((file) => !treeErrors.has(file)).sort();
const both = [...treeErrors].filter((file) => compilerSet.has(file)).sort();
const version = spawnSync(compilerArg, ["--version"], {
  cwd: root, encoding: "utf8", maxBuffer: 1024 * 1024,
});
const result = {
  schema: "mizan.typescript-cli-parser-adjudication.v1",
  typescript_cli_version: (version.stdout || version.stderr || "").trim(),
  tree_sitter_report: path.basename(reportArg),
  typescript_files_checked: files.length,
  tree_sitter_flagged_files: treeErrors.size,
  typescript_compiler_flagged_files: compilerSet.size,
  flagged_by_both: both,
  tree_sitter_only: onlyTreeSitter,
  typescript_compiler_only: onlyCompiler,
  compiler_diagnostics: Object.fromEntries(
    [...compilerErrors.entries()].sort(([a], [b]) => a.localeCompare(b)),
  ),
  limitations: [
    "TypeScript CLI --noCheck parser diagnostics only; no type checking or module resolution.",
    "Only TS1xxx syntax diagnostics are retained; other compiler diagnostics are ignored.",
    "Parser agreement is not proof of semantic correctness or security.",
  ],
};
process.stdout.write(JSON.stringify(result, null, 2) + "\n");
