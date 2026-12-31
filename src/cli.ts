/**
 * Thin, offline bridge to the installed flagship `remmap` CLI.
 * No VS Code dependency, so it is unit-testable with plain Node.
 * The extension never bundles or re-implements rules: every finding comes from the CLI.
 */
import { spawn } from "child_process";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { CliFinding, CliMcpBudgetResult, CliOptimizeResult, CliRule, CliRuleSyncResult, CliScanResult } from "./types";

export const MIN_CLI_VERSION = "0.4.0";

export interface RunResult {
  code: number | null;
  stdout: string;
  stderr: string;
  timedOut: boolean;
}

export class CliNotFoundError extends Error {}

/**
 * How to start the remmap CLI. Normally the executable itself; for the opt-in uvx fallback,
 * `uvx` with the prefix arguments `remmap==<pinned version>`.
 */
export interface CliRunner {
  command: string;
  prefixArgs: string[];
  label: string;
  viaUvx: boolean;
}

export function runnerFromPath(cliPath: string): CliRunner {
  return { command: cliPath, prefixArgs: [], label: cliPath, viaUvx: false };
}

/** Pinned remmap version used by the opt-in uvx fallback. */
export const UVX_PINNED_VERSION = "0.26.0";

export function uvxRunner(uvxPath: string, version: string = UVX_PINNED_VERSION): CliRunner {
  const spec = `remmap==${version}`;
  return { command: uvxPath, prefixArgs: [spec], label: `uvx ${spec}`, viaUvx: true };
}

function searchDirs(env: NodeJS.ProcessEnv, platform: NodeJS.Platform, home: string): string[] {
  const dirs: string[] = (env.PATH ?? env.Path ?? "").split(path.delimiter).filter(Boolean);
  if (platform === "win32") {
    if (env.USERPROFILE) dirs.push(path.join(env.USERPROFILE, ".local", "bin"));
    dirs.push(path.join(home, ".local", "bin"));
  } else {
    dirs.push(path.join(home, ".local", "bin"), "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin");
  }
  return dirs;
}

/** Locate a helper tool such as `uv`, `uvx`, or `pipx` on PATH or in common per-user locations. */
export function findTool(
  name: string,
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
  home: string = os.homedir()
): string | undefined {
  const names = platform === "win32" ? [`${name}.exe`, `${name}.cmd`] : [name];
  for (const dir of searchDirs(env, platform, home)) {
    for (const n of names) {
      const candidate = path.join(dir, n);
      if (isExecutableFile(candidate)) return candidate;
    }
  }
  return undefined;
}

/** Compare dotted numeric versions; returns <0, 0, >0. Non-numeric suffixes are ignored. */
export function compareVersions(a: string, b: string): number {
  const pa = a.split(".").map((x) => parseInt(x, 10) || 0);
  const pb = b.split(".").map((x) => parseInt(x, 10) || 0);
  for (let i = 0; i < Math.max(pa.length, pb.length); i++) {
    const d = (pa[i] ?? 0) - (pb[i] ?? 0);
    if (d !== 0) return d;
  }
  return 0;
}

/** Parse `remmap 0.4.1` (or `remmap, version 0.4.1`) into `0.4.1`. */
export function parseVersion(output: string): string | undefined {
  const m = /(\d+\.\d+(?:\.\d+)?)/.exec(output);
  return m ? m[1] : undefined;
}

function isExecutableFile(p: string): boolean {
  try {
    return fs.statSync(p).isFile();
  } catch {
    return false;
  }
}

/**
 * Locate the remmap executable. Editors started from the GUI often have a short PATH,
 * so common per-user and package-manager locations are checked after PATH.
 */
export function resolveCli(
  configured: string | undefined,
  env: NodeJS.ProcessEnv = process.env,
  platform: NodeJS.Platform = process.platform,
  home: string = os.homedir()
): string | undefined {
  const wanted = (configured ?? "").trim();
  if (wanted && wanted !== "remmap") {
    const expanded = wanted.startsWith("~") ? path.join(home, wanted.slice(1)) : wanted;
    return isExecutableFile(expanded) ? expanded : undefined;
  }
  const win = platform === "win32";
  const names = win ? ["remmap.exe", "remmap.cmd", "remmap.bat"] : ["remmap"];
  const dirs: string[] = (env.PATH ?? env.Path ?? "").split(path.delimiter).filter(Boolean);
  if (win) {
    if (env.USERPROFILE) dirs.push(path.join(env.USERPROFILE, ".local", "bin"));
    if (env.APPDATA) dirs.push(path.join(env.APPDATA, "Python", "Scripts"));
    dirs.push(path.join(home, "scoop", "shims"));
  } else {
    dirs.push(path.join(home, ".local", "bin"), "/opt/homebrew/bin", "/usr/local/bin", "/usr/bin");
  }
  for (const dir of dirs) {
    for (const name of names) {
      const candidate = path.join(dir, name);
      if (isExecutableFile(candidate)) return candidate;
    }
  }
  return undefined;
}

export function runCli(
  cli: string | CliRunner,
  args: string[],
  options: { cwd?: string; timeoutMs?: number } = {}
): Promise<RunResult> {
  if (!cli) return Promise.reject(new CliNotFoundError("remmap executable not configured"));
  const runner = typeof cli === "string" ? runnerFromPath(cli) : cli;
  return new Promise((resolve, reject) => {
    const child = spawn(runner.command, [...runner.prefixArgs, ...args], {
      cwd: options.cwd,
      shell: false,
      windowsHide: true,
      env: { ...process.env, PYTHONIOENCODING: "utf-8", PYTHONUTF8: "1", NO_COLOR: "1" },
    });
    let stdout = "";
    let stderr = "";
    let timedOut = false;
    const timer = setTimeout(() => {
      timedOut = true;
      child.kill();
    }, options.timeoutMs ?? 30000);
    child.stdout.setEncoding("utf8");
    child.stderr.setEncoding("utf8");
    child.stdout.on("data", (d: string) => (stdout += d));
    child.stderr.on("data", (d: string) => (stderr += d));
    child.on("error", (err: NodeJS.ErrnoException) => {
      clearTimeout(timer);
      if (err.code === "ENOENT") reject(new CliNotFoundError(`remmap executable not found: ${runner.command}`));
      else reject(err);
    });
    child.on("close", (code) => {
      clearTimeout(timer);
      resolve({ code, stdout, stderr, timedOut });
    });
  });
}

export function parseScanJson(stdout: string): CliScanResult {
  const start = stdout.indexOf("{");
  if (start < 0) throw new Error("remmap did not return JSON output");
  const data = JSON.parse(stdout.slice(start)) as CliScanResult;
  if (!Array.isArray(data.findings)) data.findings = [];
  return data;
}

export async function getCliVersion(cli: string | CliRunner): Promise<string | undefined> {
  const res = await runCli(cli, ["--version"], { timeoutMs: 15000 });
  return parseVersion(res.stdout + "\n" + res.stderr);
}

export async function loadRules(cli: string | CliRunner): Promise<Map<string, CliRule>> {
  const res = await runCli(cli, ["rules", "--format", "json"], { timeoutMs: 15000 });
  const start = res.stdout.indexOf("[");
  const map = new Map<string, CliRule>();
  if (start < 0) return map;
  for (const rule of JSON.parse(res.stdout.slice(start)) as CliRule[]) {
    if (rule && typeof rule.rule_id === "string") map.set(rule.rule_id.toUpperCase(), rule);
  }
  return map;
}

/** Scan a file or directory on disk. Exit code 1 (fail-on) is not used; 2 means a scan error. */
export async function scanPath(cli: string | CliRunner, target: string, cwd?: string, extraArgs: string[] = []): Promise<CliScanResult> {
  const res = await runCli(cli, ["scan", target, "--format", "json", ...extraArgs], { cwd, timeoutMs: 60000 });
  if (res.timedOut) throw new Error("remmap scan timed out");
  try {
    return parseScanJson(res.stdout);
  } catch (err) {
    throw new Error(`remmap scan failed (exit ${res.code}): ${(res.stderr || res.stdout).trim().slice(0, 400)}`);
  }
}

/**
 * Build the relative path used for a temporary copy of an editor buffer.
 * Some flagship detections depend on parent folders (for example `.github/workflows/`),
 * so the path below the workspace folder is preserved. Absolute paths and `..` are dropped.
 */
export function mirrorRelativePath(fsPath: string, workspaceRoot: string | undefined, fallbackName: string): string {
  let rel: string | undefined;
  if (workspaceRoot) {
    const r = path.relative(workspaceRoot, fsPath);
    if (r && !r.startsWith("..") && !path.isAbsolute(r)) rel = r;
  }
  if (!rel) {
    // Outside any workspace: keep the last two parent folders, which covers
    // `.github/workflows/x.yml`, `.cursor/mcp.json`, and `skills/<name>/SKILL.md`.
    const parts = fsPath.split(/[\\/]+/).filter((p) => p && !/^[A-Za-z]:$/.test(p));
    rel = parts.slice(-3).join(path.sep) || fallbackName;
  }
  const safe = rel
    .split(/[\\/]+/)
    .filter((p) => p && p !== "." && p !== "..")
    .join(path.sep);
  return safe || fallbackName;
}

/** Scan editor text (including unsaved edits) by writing it to a private temp mirror. */
export async function scanBuffer(
  cli: string | CliRunner,
  text: string,
  relativePath: string,
  options: { tmpRoot?: string; extraArgs?: string[] } = {}
): Promise<CliScanResult> {
  const dir = fs.mkdtempSync(path.join(options.tmpRoot ?? os.tmpdir(), "remmap-vscode-"));
  try {
    const file = path.join(dir, relativePath);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text, "utf8");
    const result = await scanPath(cli, file, dir, options.extraArgs ?? []);
    const base = path.basename(relativePath);
    // Keep only findings for this file; a single-file scan reports the basename as target.
    result.findings = result.findings.filter((f) => !f.target || path.basename(f.target) === base);
    return result;
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}

/** Drop exact duplicate findings (same rule, line, and message). */
export function dedupeFindings(findings: CliFinding[]): CliFinding[] {
  const seen = new Set<string>();
  const out: CliFinding[] = [];
  for (const f of findings) {
    const key = `${f.rule_id}|${f.target ?? ""}|${f.line ?? ""}|${f.message ?? ""}`;
    if (seen.has(key)) continue;
    seen.add(key);
    out.push(f);
  }
  return out;
}

export function buildInlineIgnoreComment(ruleId: string, languageId: string, fileName = ""): string {
  const id = ruleId.trim().toUpperCase();
  const lang = (languageId || "").toLowerCase();
  const ext = path.extname(fileName).toLowerCase();
  if (
    ["javascript", "typescript", "javascriptreact", "typescriptreact", "jsonc", "go", "rust", "java", "c", "cpp", "csharp", "swift", "kotlin"].includes(lang) ||
    [".js", ".ts", ".jsx", ".tsx", ".jsonc", ".go", ".rs", ".java", ".c", ".cpp", ".cs", ".swift", ".kt"].includes(ext)
  ) {
    return `// remmap-ignore: ${id} -- <reason>`;
  }
  if (["html", "xml", "markdown"].includes(lang) || [".html", ".htm", ".xml", ".md"].includes(ext)) {
    return `<!-- remmap-ignore: ${id} -- <reason> -->`;
  }
  if (["sql", "lua", "haskell"].includes(lang) || [".sql", ".lua", ".hs"].includes(ext)) {
    return `-- remmap-ignore: ${id} -- <reason>`;
  }
  return `# remmap-ignore: ${id} -- <reason>`;
}

export async function explainRule(cli: string | CliRunner, ruleId: string): Promise<string> {
  const id = ruleId.trim().toUpperCase();
  const res = await runCli(cli, ["explain", id], { timeoutMs: 15000 });
  if (res.code === 0 && res.stdout.trim()) return res.stdout;
  throw new Error(res.stderr.trim() || `Could not explain rule ${id} (exit ${res.code})`);
}

export async function scanGitDiff(
  cli: string | CliRunner,
  dirPath: string,
  baseRef?: string,
  extraArgs: string[] = []
): Promise<CliScanResult> {
  const args = ["scan", dirPath, "--format", "json"];
  if (baseRef && baseRef.trim()) args.push("--diff", baseRef.trim());
  else args.push("--diff");
  args.push(...extraArgs);
  const res = await runCli(cli, args, { cwd: dirPath, timeoutMs: 60000 });
  if (res.code === 2 && !res.stdout.includes("{")) {
    throw new Error(res.stderr.trim() || "remmap --diff failed");
  }
  const parsed = parseScanJson(res.stdout);
  parsed.findings = dedupeFindings(parsed.findings);
  return parsed;
}

export async function initPolicy(cli: string | CliRunner, dirPath: string): Promise<string> {
  const res = await runCli(cli, ["init", dirPath, "--policy"], { cwd: dirPath, timeoutMs: 30000 });
  if (res.code === 0) return res.stdout.trim() || "Initialized .remmap.toml and .remmapignore.";
  throw new Error(res.stderr.trim() || `remmap init --policy failed (exit ${res.code})`);
}

export async function writeBaseline(cli: string | CliRunner, dirPath: string, baselinePath: string): Promise<string> {
  const res = await runCli(cli, ["scan", dirPath, "--write-baseline", baselinePath, "--format", "json"], { cwd: dirPath, timeoutMs: 60000 });
  if (res.code === 0 || res.code === 1) return res.stderr.trim() || `Wrote baseline to ${baselinePath}`;
  throw new Error(res.stderr.trim() || `remmap --write-baseline failed (exit ${res.code})`);
}

/** Flagship remmap release whose capabilities this extension release targets. */
export const FLAGSHIP_VERSION = "0.26.0";

/** The eleven flagship remmap modules (remmap 0.26.0). */
export const MODULE_NAMES = [
  "ai-security",
  "optimization",
  "finops",
  "redteam",
  "compliance",
  "infra",
  "network",
  "supply-chain",
  "deps",
  "secrets",
  "runtime",
] as const;

export const PROFILE_NAMES = ["agent", "enterprise", "network", "full"] as const;

/** First flagship release that accepts --modules, --disable-modules, and --profile on scan. */
export const MODULE_FLAGS_MIN_VERSION = "0.14.0";

/** First flagship release with the v0.14.0 commands, remmap siem, and CEF/LEEF scan output. */
export const V0140_MIN_VERSION = "0.14.0";

export interface ModuleSelection {
  modules?: string;
  disableModules?: string;
  profile?: string;
}

function splitList(value: string | undefined): string[] {
  return (value ?? "")
    .split(",")
    .map((v) => v.trim().toLowerCase())
    .filter(Boolean);
}

/**
 * Build --modules / --disable-modules / --profile arguments from settings.
 * Unknown names are dropped (and reported) so a typo never breaks scanning.
 * Nothing is passed to a CLI older than 0.14.0, which would reject the flags.
 */
export function moduleArgs(
  selection: ModuleSelection,
  cliVersion: string | undefined
): { args: string[]; ignored: string[]; unsupported: boolean } {
  const known = new Set<string>(MODULE_NAMES);
  const ignored: string[] = [];
  const modules = splitList(selection.modules).filter((m) => (known.has(m) ? true : (ignored.push(m), false)));
  const disabled = splitList(selection.disableModules).filter((m) => (known.has(m) ? true : (ignored.push(m), false)));
  const profile = (selection.profile ?? "").trim().toLowerCase();
  if (profile && !(PROFILE_NAMES as readonly string[]).includes(profile)) ignored.push(profile);
  const args: string[] = [];
  if (modules.length) args.push("--modules", modules.join(","));
  if (disabled.length) args.push("--disable-modules", disabled.join(","));
  if (profile && (PROFILE_NAMES as readonly string[]).includes(profile)) args.push("--profile", profile);
  if (args.length === 0) return { args, ignored, unsupported: false };
  if (!cliVersion || compareVersions(cliVersion, MODULE_FLAGS_MIN_VERSION) < 0) {
    return { args: [], ignored, unsupported: true };
  }
  return { args, ignored, unsupported: false };
}

export function supportsV0140(cliVersion: string | undefined): boolean {
  return !!cliVersion && compareVersions(cliVersion, V0140_MIN_VERSION) >= 0;
}

/** v0.14.0 scanners that take a file or directory target and share the scan output formats. */
export const V0140_SCANNERS: { id: string; label: string; detail: string }[] = [
  { id: "llms-lint", label: "llms-lint", detail: "Lint llms.txt / llms-full.txt (LLMS001-LLMS026)" },
  { id: "schema-audit", label: "schema-audit", detail: "Audit JSON-LD / Schema.org metadata offline (SCH001-SCH029)" },
  { id: "crawl-log", label: "crawl-log", detail: "Analyze access logs for AI crawler activity (ACL001-ACL021)" },
  { id: "telemetry-lint", label: "telemetry-lint", detail: "Audit OpenTelemetry GenAI configs and agent logs (TL000-TL108)" },
  { id: "triage", label: "triage", detail: "Validate read-only first-responder triage snapshots (TRI001-TRI018)" },
];

export const SIEM_PLATFORMS = ["splunk", "elastic", "sentinel", "wazuh", "qradar", "datadog", "list"] as const;

export const EXPORT_FORMATS: { id: string; ext: string; label: string }[] = [
  { id: "sarif", ext: "sarif", label: "SARIF 2.1.0 (GitHub code scanning)" },
  { id: "ocsf", ext: "ocsf.jsonl", label: "OCSF 1.3.0 JSONL" },
  { id: "ecs", ext: "ecs.jsonl", label: "Elastic Common Schema (ECS) JSONL" },
  { id: "cef", ext: "cef", label: "CEF (ArcSight, Microsoft Sentinel)" },
  { id: "leef", ext: "leef", label: "LEEF (IBM QRadar)" },
  { id: "json", ext: "json", label: "RemMap JSON" },
];

async function runText(cli: string | CliRunner, args: string[], cwd?: string): Promise<string> {
  const res = await runCli(cli, args, { cwd, timeoutMs: 120000 });
  if (res.timedOut) throw new Error("remmap " + args[0] + " timed out");
  // Exit 1 means findings at or above --fail-on; the report itself is still valid.
  if (res.code !== 0 && res.code !== 1) {
    throw new Error((res.stderr || res.stdout).trim().slice(0, 400) || "remmap " + args[0] + " failed (exit " + res.code + ")");
  }
  return res.stdout;
}

export async function listModules(cli: string | CliRunner): Promise<string> {
  return runText(cli, ["modules"]);
}

export async function listPacks(cli: string | CliRunner): Promise<string> {
  return runText(cli, ["packs", "list"]);
}

export async function runExtraScanner(
  cli: string | CliRunner,
  scanner: string,
  target: string,
  cwd?: string
): Promise<string> {
  if (!V0140_SCANNERS.some((s) => s.id === scanner)) throw new Error("Unknown scanner " + scanner);
  return runText(cli, [scanner, target], cwd);
}

export async function siemConfig(cli: string | CliRunner, platform: string): Promise<string> {
  if (!(SIEM_PLATFORMS as readonly string[]).includes(platform)) throw new Error("Unknown SIEM platform " + platform);
  return runText(cli, ["siem", platform]);
}

/** Scan a workspace and return the report rendered in a SIEM/export format. */
export async function exportScan(
  cli: string | CliRunner,
  target: string,
  format: string,
  extraArgs: string[] = []
): Promise<string> {
  if (!EXPORT_FORMATS.some((f) => f.id === format)) throw new Error("Unknown export format " + format);
  return runText(cli, ["scan", target, "--format", format, "--fail-on", "none", ...extraArgs], target);
}

export const OPTIMIZE_MIN_VERSION = "0.24.0";
export const RULES_SYNC_MIN_VERSION = "0.23.0";

export function parseOptimizeJson(stdout: string): CliOptimizeResult {
  const parsed = JSON.parse(stdout) as CliOptimizeResult;
  if (!parsed || !Array.isArray(parsed.findings)) {
    throw new Error("Unexpected remmap optimize JSON output (missing findings array)");
  }
  return parsed;
}

/** Run `remmap optimize <target> --format json` and return findings plus Deterministic Offload Score summary. */
export async function optimizePath(
  cli: string | CliRunner,
  target: string,
  cwd?: string,
  extraArgs: string[] = []
): Promise<CliOptimizeResult> {
  const res = await runCli(
    cli,
    ["optimize", target, "--format", "json", "--fail-on", "none", ...extraArgs],
    { cwd }
  );
  if (!res.stdout.trim()) {
    throw new Error(res.stderr.trim() || "remmap optimize exited with code " + res.code);
  }
  return parseOptimizeJson(res.stdout);
}

/** Preview deterministic auto-fixes without writing to disk (`remmap fix <target> --dry-run`). */
export async function previewFixes(
  cli: string | CliRunner,
  target: string,
  cwd?: string
): Promise<string> {
  const res = await runCli(cli, ["fix", target, "--dry-run"], { cwd });
  const combined = (res.stdout || res.stderr || "").trim();
  if (res.code !== 0 && !combined) {
    throw new Error("remmap fix --dry-run exited with code " + res.code);
  }
  return combined;
}

export function parseRulesSyncJson(stdout: string): CliRuleSyncResult {
  const parsed = JSON.parse(stdout) as CliRuleSyncResult;
  if (!parsed || typeof parsed.ok !== "boolean") {
    throw new Error("Unexpected remmap rules sync JSON output");
  }
  return parsed;
}

/** Sync live RemMap rulepacks (`remmap rules sync --format json`). */
export async function syncRules(
  cli: string | CliRunner,
  offline = false
): Promise<CliRuleSyncResult> {
  const args = ["rules", "sync", "--format", "json"];
  if (offline) args.push("--offline");
  const res = await runCli(cli, args);
  if (!res.stdout.trim()) {
    throw new Error(res.stderr.trim() || "remmap rules sync exited with code " + res.code);
  }
  return parseRulesSyncJson(res.stdout);
}

/** Minimum remmap CLI version for --mcp-budget and --format html. */
export const MCP_BUDGET_MIN_VERSION = "0.26.0";
export const HTML_REPORT_MIN_VERSION = "0.26.0";

export function parseMcpBudgetJson(stdout: string): CliMcpBudgetResult {
  const parsed = JSON.parse(stdout) as CliMcpBudgetResult;
  if (!parsed || typeof parsed !== "object" || !parsed.totals) {
    throw new Error("Unexpected remmap optimize --mcp-budget JSON output (missing totals)");
  }
  return parsed;
}

/** Run `remmap optimize <target> --mcp-budget --format json`. */
export async function mcpTokenBudget(
  cli: string | CliRunner,
  target: string,
  cwd?: string
): Promise<CliMcpBudgetResult> {
  const res = await runCli(
    cli,
    ["optimize", target, "--mcp-budget", "--format", "json", "--fail-on", "none"],
    { cwd }
  );
  if (!res.stdout.trim()) {
    throw new Error(res.stderr.trim() || "remmap optimize --mcp-budget exited with code " + res.code);
  }
  return parseMcpBudgetJson(res.stdout);
}

/** Format an MCP Token-Budget result as ranked plain text for the output channel. */
export function formatMcpBudgetReport(budget: CliMcpBudgetResult): string {
  const tot = budget.totals ?? {};
  const lines: string[] = [
    "MCP Tool-Schema Token-Budget Analysis: " + (budget.target ?? "."),
    "  Files analyzed:    " + (budget.files_analyzed ?? 0),
    "  MCP Servers:       " + (tot.server_count ?? 0) + " | Tools: " + (tot.tool_count ?? 0),
    "  Current footprint: ~" + (tot.current_tokens ?? 0).toLocaleString() + " tokens/turn",
    "  Optimized target:  ~" +
      (tot.optimized_tokens ?? 0).toLocaleString() +
      " tokens/turn (reclaimable: ~" +
      (tot.reclaimable_tokens ?? 0).toLocaleString() +
      " tokens, -" +
      (tot.savings_pct ?? 0).toFixed(1) +
      "%)",
  ];

  const servers = [...(budget.servers ?? [])].sort(
    (a, b) => (b.estimated_runtime_tokens ?? 0) - (a.estimated_runtime_tokens ?? 0)
  );
  if (servers.length > 0) {
    lines.push("", "Ranked MCP Servers:");
    for (const s of servers.slice(0, 15)) {
      const scope = s.scoped ? "scoped" : "unscoped";
      lines.push(
        "  - " +
          s.server +
          (s.file ? " (" + s.file + ")" : "") +
          ": ~" +
          (s.estimated_runtime_tokens ?? 0).toLocaleString() +
          " tokens | tools=" +
          (s.tool_count ?? 0) +
          " | " +
          scope +
          " (save ~" +
          (s.reclaimable_tokens ?? 0).toLocaleString() +
          ")"
      );
    }
  }

  const tools = [...(budget.top_token_draining_tools ?? budget.tools ?? [])].sort(
    (a, b) => (b.tokens ?? 0) - (a.tokens ?? 0)
  );
  if (tools.length > 0) {
    lines.push("", "Ranked MCP Tools:");
    for (const t of tools.slice(0, 15)) {
      const flags: string[] = [];
      if (t.oversized_description) flags.push("desc=" + (t.description_chars ?? 0) + "ch");
      if (t.oversized_schema) flags.push("depth=" + (t.schema_depth ?? 0));
      const flagStr = flags.length ? " [" + flags.join(", ") + "]" : "";
      lines.push(
        "  - " +
          t.tool +
          (t.file ? " (" + t.file + ")" : "") +
          ": ~" +
          (t.tokens ?? 0).toLocaleString() +
          " tokens (save ~" +
          (t.reclaimable_tokens ?? 0).toLocaleString() +
          ")" +
          flagStr
      );
    }
  }

  const recs = budget.recommendations ?? [];
  if (recs.length > 0) {
    lines.push("", "Recommendations:");
    for (const r of recs) lines.push("  * " + r);
  }
  return lines.join("\n");
}

function escapeHtml(value: string): string {
  return value
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;")
    .replace(/'/g, "&#39;");
}

/** Render a strict-CSP, zero-script HTML summary of the MCP Token Budget for a VS Code webview. */
export function renderMcpBudgetHtml(budget: CliMcpBudgetResult): string {
  const tot = budget.totals ?? {};
  const servers = [...(budget.servers ?? [])].sort(
    (a, b) => (b.estimated_runtime_tokens ?? 0) - (a.estimated_runtime_tokens ?? 0)
  );
  const tools = [...(budget.top_token_draining_tools ?? budget.tools ?? [])].sort(
    (a, b) => (b.tokens ?? 0) - (a.tokens ?? 0)
  );
  const recs = budget.recommendations ?? [];

  const serverRows = servers.length
    ? servers
        .slice(0, 20)
        .map(
          (s) =>
            "<tr><td><code>" +
            escapeHtml(s.server) +
            "</code></td><td>" +
            escapeHtml(s.file ?? "") +
            "</td><td>" +
            (s.tool_count ?? 0) +
            "</td><td>" +
            (s.scoped ? "Scoped" : "Unscoped") +
            "</td><td>~" +
            (s.estimated_runtime_tokens ?? 0).toLocaleString() +
            "</td><td>~" +
            (s.reclaimable_tokens ?? 0).toLocaleString() +
            "</td></tr>"
        )
        .join("")
    : '<tr><td colspan="6">No MCP server configurations detected in this workspace.</td></tr>';

  const toolRows = tools.length
    ? tools
        .slice(0, 20)
        .map((t) => {
          const flags: string[] = [];
          if (t.oversized_description) flags.push("desc " + (t.description_chars ?? 0) + "ch");
          if (t.oversized_schema) flags.push("depth " + (t.schema_depth ?? 0));
          return (
            "<tr><td><code>" +
            escapeHtml(t.tool) +
            "</code></td><td>" +
            escapeHtml(t.file ?? "") +
            "</td><td>~" +
            (t.tokens ?? 0).toLocaleString() +
            "</td><td>~" +
            (t.reclaimable_tokens ?? 0).toLocaleString() +
            "</td><td>" +
            escapeHtml(flags.join(", ") || "OK") +
            "</td></tr>"
          );
        })
        .join("")
    : '<tr><td colspan="5">No MCP tool schemas detected in this workspace.</td></tr>';

  const recItems = recs.length
    ? "<ul>" + recs.map((r) => "<li>" + escapeHtml(r) + "</li>").join("") + "</ul>"
    : "<p>No immediate MCP token-budget actions required.</p>";

  return (
    "<!DOCTYPE html><html lang=\"en\"><head><meta charset=\"utf-8\">" +
    `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline';">` +
    "<title>RemMap MCP Token Budget</title>" +
    "<style>body{font-family:var(--vscode-font-family,system-ui,sans-serif);color:var(--vscode-foreground,#e2e8f0);background:var(--vscode-editor-background,#0f172a);padding:16px;line-height:1.5}h1,h2{margin:0 0 12px}h2{margin-top:20px;font-size:1.1rem}.cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(160px,1fr));gap:10px;margin:14px 0}.card{border:1px solid var(--vscode-panel-border,#334155);border-radius:6px;padding:10px 12px}.label{font-size:0.8rem;opacity:0.8}.val{font-size:1.3rem;font-weight:700}table{width:100%;border-collapse:collapse;margin-top:8px;font-size:0.9rem}th,td{text-align:left;padding:6px 8px;border-bottom:1px solid var(--vscode-panel-border,#334155)}code{font-family:var(--vscode-editor-font-family,monospace)}</style>" +
    "</head><body>" +
    "<h1>RemMap MCP Token Budget</h1>" +
    "<p>Target: <code>" +
    escapeHtml(budget.target ?? ".") +
    "</code> &middot; Files analyzed: <strong>" +
    (budget.files_analyzed ?? 0) +
    "</strong></p>" +
    '<div class="cards">' +
    '<div class="card"><div class="label">MCP Servers</div><div class="val">' +
    (tot.server_count ?? 0) +
    "</div></div>" +
    '<div class="card"><div class="label">MCP Tools</div><div class="val">' +
    (tot.tool_count ?? 0) +
    "</div></div>" +
    '<div class="card"><div class="label">Current Footprint</div><div class="val">~' +
    (tot.current_tokens ?? 0).toLocaleString() +
    " tok/turn</div></div>" +
    '<div class="card"><div class="label">Reclaimable</div><div class="val">~' +
    (tot.reclaimable_tokens ?? 0).toLocaleString() +
    " (-" +
    (tot.savings_pct ?? 0).toFixed(1) +
    "%)</div></div>" +
    "</div>" +
    "<h2>Ranked MCP Servers</h2><table><thead><tr><th>Server</th><th>File</th><th>Tools</th><th>Scope</th><th>Est. Tokens</th><th>Reclaimable</th></tr></thead><tbody>" +
    serverRows +
    "</tbody></table>" +
    "<h2>Ranked MCP Tools</h2><table><thead><tr><th>Tool</th><th>File</th><th>Tokens</th><th>Reclaimable</th><th>Flags</th></tr></thead><tbody>" +
    toolRows +
    "</tbody></table>" +
    "<h2>Recommendations</h2>" +
    recItems +
    "</body></html>"
  );
}

/** Generate a self-contained zero-CDN dark-mode HTML report via `remmap scan <target> --format html --output <path>`. */
export async function generateHtmlReport(
  cli: string | CliRunner,
  target: string,
  outputPath: string,
  cwd?: string,
  extraArgs: string[] = []
): Promise<string> {
  const res = await runCli(
    cli,
    ["scan", target, "--format", "html", "--fail-on", "none", "--output", outputPath, ...extraArgs],
    { cwd }
  );
  if (res.code !== 0 && res.code !== 1) {
    throw new Error(res.stderr.trim() || "remmap scan --format html exited with code " + res.code);
  }
  return outputPath;
}
