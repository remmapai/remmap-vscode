/**
 * remmap 0.18 / 0.19 features for the editor: agent and MCP config discovery
 * (`remmap scan --agents`) and runtime protection setup (`remmap init --pre-tool-hook`,
 * `remmap mcp-guard`). No VS Code dependency, so it is unit-testable with plain Node.
 */
import * as fs from "fs";
import * as path from "path";
import { CliRunner, compareVersions, runCli } from "./cli";
import { CliFinding, CliScanResult } from "./types";

/** First flagship release with `remmap scan --agents`. */
export const AGENTS_MIN_VERSION = "0.18.0";
/** First flagship release with `remmap mcp-guard`, `remmap hook pre-tool-use`, and `remmap init --pre-tool-hook`. */
export const RUNTIME_MIN_VERSION = "0.19.0";

export const PRE_TOOL_HOOK_COMMAND = "remmap hook pre-tool-use";

export function supportsAgents(cliVersion: string | undefined): boolean {
  return !!cliVersion && compareVersions(cliVersion, AGENTS_MIN_VERSION) >= 0;
}

export function supportsRuntime(cliVersion: string | undefined): boolean {
  return !!cliVersion && compareVersions(cliVersion, RUNTIME_MIN_VERSION) >= 0;
}

export interface AgentInventoryEntry {
  agent?: string;
  path?: string;
  scope?: string;
  category?: string;
  mcp_servers?: number;
}

export interface AgentScanResult extends CliScanResult {
  inventory?: AgentInventoryEntry[];
}

export interface AgentScanOptions {
  /** Also discover user-level configs in the home directory (default: repository only). */
  includeUser?: boolean;
  extraArgs?: string[];
}

/** Arguments for `remmap scan <dir> --agents`. Repository-only discovery unless user configs are requested. */
export function agentScanArgs(dirPath: string, options: AgentScanOptions = {}): string[] {
  const args = ["scan", dirPath, "--agents"];
  if (!options.includeUser) args.push("--no-user-agents");
  args.push("--format", "json", ...(options.extraArgs ?? []));
  return args;
}

/** Discover and audit AI agent, MCP, and skill configs for a workspace folder. Read-only and offline. */
export async function scanAgents(
  cli: string | CliRunner,
  dirPath: string,
  options: AgentScanOptions = {}
): Promise<AgentScanResult> {
  const res = await runCli(cli, agentScanArgs(dirPath, options), { cwd: dirPath, timeoutMs: 120000 });
  if (res.timedOut) throw new Error("remmap scan --agents timed out");
  const start = res.stdout.indexOf("{");
  if (start < 0) {
    throw new Error(
      (res.stderr || res.stdout).trim().slice(0, 400) || "remmap scan --agents failed (exit " + res.code + ")"
    );
  }
  const data = JSON.parse(res.stdout.slice(start)) as AgentScanResult;
  if (!Array.isArray(data.findings)) data.findings = [];
  if (!Array.isArray(data.inventory)) data.inventory = [];
  return data;
}

/**
 * Map a finding target from `scan --agents` to an absolute path.
 * Repository findings are repo-relative; user-level findings are reported home-relative (`~/...`).
 */
export function resolveAgentTarget(target: string, repoRoot: string, homeDir: string): string {
  const t = (target || "").trim();
  if (!t) return repoRoot;
  if (t === "~") return homeDir;
  if (t.startsWith("~/") || t.startsWith("~\\")) return path.join(homeDir, t.slice(2));
  if (path.isAbsolute(t) || /^[A-Za-z]:[\\/]/.test(t)) return t;
  return path.join(repoRoot, t);
}

/** One line per discovered configuration, for the output channel. */
export function formatInventory(inventory: AgentInventoryEntry[]): string {
  if (inventory.length === 0) return "No AI agent, MCP, or skill configurations discovered.\n";
  const lines = ["Discovered agent configurations (" + inventory.length + "):"];
  for (const e of inventory) {
    const servers = typeof e.mcp_servers === "number" ? ", " + e.mcp_servers + " server(s)" : "";
    lines.push("  - [" + (e.scope ?? "?") + "] " + (e.agent ?? "unknown") + ": " + (e.path ?? "") + " (" + (e.category ?? "config") + servers + ")");
  }
  return lines.join("\n") + "\n";
}

export function countBySeverity(findings: CliFinding[]): Record<string, number> {
  const out: Record<string, number> = {};
  for (const f of findings) {
    const s = (f.severity || "info").toLowerCase();
    out[s] = (out[s] ?? 0) + 1;
  }
  return out;
}

export interface PreToolHookPlan {
  status: "created" | "updated" | "unchanged" | "skipped";
  detail: string;
  /** New file text when status is created or updated. */
  text?: string;
}

/**
 * Plan the `.claude/settings.json` change that `remmap init --pre-tool-hook` makes:
 * append a PreToolUse command hook running `remmap hook pre-tool-use`, keeping every existing key.
 * Used only when the installed CLI accepts `--pre-tool-hook` but does not act on it.
 */
export function planPreToolHook(existing: string | undefined): PreToolHookPlan {
  let data: Record<string, unknown> = {};
  const existed = existing !== undefined;
  if (existed) {
    try {
      const loaded = JSON.parse(existing as string);
      if (loaded && typeof loaded === "object" && !Array.isArray(loaded)) data = loaded as Record<string, unknown>;
      else return { status: "skipped", detail: "Existing .claude/settings.json is not a JSON object; left unchanged." };
    } catch {
      return { status: "skipped", detail: "Existing .claude/settings.json is not valid JSON; left unchanged." };
    }
  }
  if (data.hooks === undefined) data.hooks = {};
  const hooks = data.hooks;
  if (!hooks || typeof hooks !== "object" || Array.isArray(hooks)) {
    return { status: "skipped", detail: "Existing hooks field is not an object; left unchanged." };
  }
  const h = hooks as Record<string, unknown>;
  if (h.PreToolUse === undefined) h.PreToolUse = [];
  const pre = h.PreToolUse;
  if (!Array.isArray(pre)) return { status: "skipped", detail: "Existing hooks.PreToolUse is not a list; left unchanged." };
  if (JSON.stringify(pre).includes(PRE_TOOL_HOOK_COMMAND)) {
    return { status: "unchanged", detail: "RemMap PreToolUse hook already present in .claude/settings.json." };
  }
  pre.push({ hooks: [{ type: "command", command: PRE_TOOL_HOOK_COMMAND }] });
  return {
    status: existed ? "updated" : "created",
    detail: "Added RemMap PreToolUse hook (observe mode) to .claude/settings.json.",
    text: JSON.stringify(data, null, 2) + "\n",
  };
}

/** True when `remmap init --pre-tool-hook` output shows the CLI acted on the flag. */
export function initHandledPreToolHook(output: string): boolean {
  return /pre-tool-hook/i.test(output);
}

export interface PreToolHookOutcome {
  status: string;
  detail: string;
  output: string;
  settingsPath: string;
  viaCli: boolean;
}

/**
 * Add the PreToolUse hook to `<root>/.claude/settings.json`.
 * Runs `remmap init <root> --pre-tool-hook` first. remmap 0.19.0 accepts the flag but runs the
 * default repository setup instead, so when the CLI output shows it ignored the flag, the same
 * settings change is applied directly, and any files the default setup wrote are restored.
 */
export async function installPreToolHook(cli: string | CliRunner, root: string): Promise<PreToolHookOutcome> {
  const settingsPath = path.join(root, ".claude", "settings.json");
  const before = new Map(INIT_SETUP_FILES.map((rel) => [rel, readOrUndefined(path.join(root, rel))]));
  const res = await runCli(cli, ["init", root, "--pre-tool-hook", "--yes"], { cwd: root, timeoutMs: 30000 });
  const output = (res.stdout + (res.stderr ? "\n" + res.stderr : "")).trim();
  if (initHandledPreToolHook(output)) {
    if (res.code !== 0) throw new Error(output.slice(0, 400) || "remmap init --pre-tool-hook failed (exit " + res.code + ")");
    const m = /\[(CREATED|UPDATED|UNCHANGED|SKIPPED|WOULD_CREATE|WOULD_UPDATE)\]\s+pre-tool-hook:[^\n]*?—\s*([^\n]*)/i.exec(output);
    return {
      status: m ? m[1].toLowerCase() : "done",
      detail: m ? m[2].trim() : "remmap init --pre-tool-hook finished.",
      output,
      settingsPath,
      viaCli: true,
    };
  }
  // remmap 0.19.0 runs its default setup for this flag, which can add a CI workflow and a
  // pre-commit config. Put back exactly what was there before, so only the hook is added.
  for (const [rel, content] of before) {
    const file = path.join(root, rel);
    const now = readOrUndefined(file);
    if (content === undefined && now !== undefined) {
      fs.rmSync(file, { force: true });
      const dir = path.dirname(file);
      if (dir !== root) {
        try {
          fs.rmdirSync(dir); // only removes the directory when the CLI created it and it is empty
        } catch {
          // not empty or already gone
        }
      }
    } else if (content !== undefined && (now === undefined || !content.equals(now))) {
      fs.writeFileSync(file, content);
    }
  }
  let existing: string | undefined;
  try {
    existing = fs.readFileSync(settingsPath, "utf8");
  } catch {
    existing = undefined;
  }
  const plan = planPreToolHook(existing);
  if (plan.text !== undefined) {
    fs.mkdirSync(path.dirname(settingsPath), { recursive: true });
    fs.writeFileSync(settingsPath, plan.text, "utf8");
  }
  return { status: plan.status, detail: plan.detail, output, settingsPath, viaCli: false };
}

/** Files that the default remmap init setup may create or change. */
const INIT_SETUP_FILES = [
  ".github/workflows/remmap.yml",
  ".pre-commit-config.yaml",
  ".gitlab-ci.yml",
  ".remmap.toml",
  ".remmapignore",
  ".mcp.json",
];

function readOrUndefined(file: string): Buffer | undefined {
  try {
    return fs.readFileSync(file);
  } catch {
    return undefined;
  }
}

/** Instructions for wrapping an MCP server with the offline `remmap mcp-guard` stdio proxy. */
export function mcpGuardInstructions(): string {
  return [
    "Wrap an MCP server with remmap mcp-guard (remmap 0.19.0 or newer)",
    "",
    "remmap mcp-guard is an offline stdio proxy. It inspects the server's launch command, tools/list",
    "schemas (tool poisoning, hidden directives, invisible Unicode), tools/call arguments, and tool",
    "results against the [runtime] section of .remmap.toml. It only logs by default (observe mode);",
    "blocking is opt-in with mode = \"enforce\" in [runtime] or --mode enforce.",
    "",
    "Replace the server command in your MCP client configuration with remmap mcp-guard in front of it.",
    "",
    "Before:",
    '  { "mcpServers": { "filesystem": { "command": "npx", "args": ["-y", "@modelcontextprotocol/server-filesystem@1.0.0", "."] } } }',
    "",
    "After:",
    '  { "mcpServers": { "filesystem": { "command": "remmap", "args": ["mcp-guard", "--server-name", "filesystem", "--", "npx", "-y", "@modelcontextprotocol/server-filesystem@1.0.0", "."] } } }',
    "",
    "Command line:",
    "  remmap mcp-guard --policy .remmap.toml -- npx -y @modelcontextprotocol/server-filesystem@1.0.0 .",
    "",
    "Example [runtime] policy in .remmap.toml:",
    "  [runtime]",
    '  mode = "observe"                  # observe (default) | enforce',
    '  deny_tools = ["shell:*rm -rf*"]',
    '  on_error = "warn"                 # warn (fail-open) | deny (fail-closed)',
    "",
    "Pre-tool hook for Claude Code, Codex, or Cursor: remmap hook pre-tool-use (observe mode by default).",
    "Guide: https://remmap.com/guides/embed-remmap-and-mcp-guard",
    "",
  ].join("\n");
}

