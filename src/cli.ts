/**
 * Thin, offline bridge to the installed flagship `remmap` CLI.
 * No VS Code dependency, so it is unit-testable with plain Node.
 * The extension never bundles or re-implements rules: every finding comes from the CLI.
 */
import { spawn } from "child_process";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { CliFinding, CliRule, CliScanResult } from "./types";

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
export const UVX_PINNED_VERSION = "0.6.0";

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
  options: { tmpRoot?: string } = {}
): Promise<CliScanResult> {
  const dir = fs.mkdtempSync(path.join(options.tmpRoot ?? os.tmpdir(), "remmap-vscode-"));
  try {
    const file = path.join(dir, relativePath);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text, "utf8");
    const result = await scanPath(cli, file, dir);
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
