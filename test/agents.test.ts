import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import {
  agentScanArgs,
  formatInventory,
  initHandledPreToolHook,
  installPreToolHook,
  mcpGuardInstructions,
  planPreToolHook,
  resolveAgentTarget,
  scanAgents,
  supportsAgents,
  supportsRuntime,
} from "../src/agents";
import { getCliVersion, resolveCli } from "../src/cli";

const CLI = resolveCli(process.env.REMMAP_CLI || "remmap");

function fixture(): { root: string; home: string } {
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "remmap-vscode-agents-"));
  const root = path.join(base, "repo");
  const home = path.join(base, "home");
  fs.mkdirSync(path.join(root, ".cursor"), { recursive: true });
  fs.mkdirSync(path.join(home, ".cursor"), { recursive: true });
  fs.writeFileSync(path.join(root, ".mcp.json"), JSON.stringify({ mcpServers: { fs: { command: "npx", args: ["-y", "@modelcontextprotocol/server-filesystem"] } } }));
  fs.writeFileSync(path.join(root, ".cursor", "mcp.json"), JSON.stringify({ mcpServers: { x: { command: "uvx", args: ["some-mcp"] } } }));
  fs.writeFileSync(path.join(home, ".cursor", "mcp.json"), JSON.stringify({ mcpServers: { h: { command: "npx", args: ["-y", "example@latest"] } } }));
  return { root, home };
}

test("agentScanArgs targets the workspace and limits discovery to the repository by default", () => {
  assert.deepEqual(agentScanArgs("/repo"), ["scan", "/repo", "--agents", "--no-user-agents", "--format", "json"]);
  assert.deepEqual(agentScanArgs("/repo", { includeUser: true }), ["scan", "/repo", "--agents", "--format", "json"]);
  assert.deepEqual(agentScanArgs("/repo", { extraArgs: ["--baseline", "b.json"] }).slice(-2), ["--baseline", "b.json"]);
});

test("version gates for scan --agents (0.18.0) and runtime guard (0.19.0)", () => {
  assert.equal(supportsAgents("0.17.1"), false);
  assert.equal(supportsAgents("0.18.0"), true);
  assert.equal(supportsAgents(undefined), false);
  assert.equal(supportsRuntime("0.18.0"), false);
  assert.equal(supportsRuntime("0.19.0"), true);
});

test("resolveAgentTarget maps repo-relative, home-relative, and absolute targets", () => {
  assert.equal(resolveAgentTarget(".mcp.json", "/repo", "/home/u"), path.join("/repo", ".mcp.json"));
  assert.equal(resolveAgentTarget(".cursor/mcp.json", "/repo", "/home/u"), path.join("/repo", ".cursor/mcp.json"));
  assert.equal(resolveAgentTarget("~/.cursor/mcp.json", "/repo", "/home/u"), path.join("/home/u", ".cursor/mcp.json"));
  assert.equal(resolveAgentTarget("", "/repo", "/home/u"), "/repo");
  assert.equal(resolveAgentTarget("/abs/mcp.json", "/repo", "/home/u"), "/abs/mcp.json");
});

test("planPreToolHook creates, merges, and stays idempotent", () => {
  const created = planPreToolHook(undefined);
  assert.equal(created.status, "created");
  const data = JSON.parse(created.text!);
  assert.equal(data.hooks.PreToolUse[0].hooks[0].command, "remmap hook pre-tool-use");

  const existing = JSON.stringify({ permissions: { allow: ["Bash(ls)"] }, hooks: { Stop: [{ hooks: [{ type: "command", command: "remmap scan ." }] }] } });
  const merged = planPreToolHook(existing);
  assert.equal(merged.status, "updated");
  const m = JSON.parse(merged.text!);
  assert.deepEqual(m.permissions, { allow: ["Bash(ls)"] });
  assert.equal(m.hooks.Stop.length, 1);
  assert.equal(m.hooks.PreToolUse[0].hooks[0].command, "remmap hook pre-tool-use");

  assert.equal(planPreToolHook(merged.text).status, "unchanged");
  assert.equal(planPreToolHook("{not json").status, "skipped");
  assert.equal(planPreToolHook(JSON.stringify({ hooks: [] })).status, "skipped");
  assert.equal(planPreToolHook(JSON.stringify({ hooks: { PreToolUse: {} } })).status, "skipped");
});

test("initHandledPreToolHook tells a handled flag from the default setup output", () => {
  assert.equal(initHandledPreToolHook("  [CREATED] pre-tool-hook: /r/.claude/settings.json - Added"), true);
  assert.equal(initHandledPreToolHook("  [CREATED] github-action: /r/.github/workflows/remmap.yml"), false);
});

test("mcpGuardInstructions describe observe default and enforce opt-in", () => {
  const text = mcpGuardInstructions();
  assert.match(text, /remmap mcp-guard/);
  assert.match(text, /observe mode/);
  assert.match(text, /enforce/);
  assert.match(text, /https:\/\/remmap\.com\/guides\/embed-remmap-and-mcp-guard/);
});

test("formatInventory lists discovered configs", () => {
  assert.match(formatInventory([]), /No AI agent/);
  const text = formatInventory([{ agent: "Cursor", path: ".cursor/mcp.json", scope: "repo", category: "mcp", mcp_servers: 1 }]);
  assert.match(text, /\[repo\] Cursor: \.cursor\/mcp\.json \(mcp, 1 server\(s\)\)/);
});

test("scanAgents discovers repository configs with the installed CLI", { skip: !CLI }, async () => {
  const version = await getCliVersion(CLI!);
  if (!supportsAgents(version)) return;
  const { root, home } = fixture();
  const repoOnly = await scanAgents(CLI!, root, { extraArgs: ["--home", home] });
  const paths = (repoOnly.inventory ?? []).map((e) => e.path ?? "");
  assert.ok(paths.includes(".mcp.json"), "inventory lists .mcp.json: " + JSON.stringify(paths));
  assert.ok(paths.every((p) => !p.startsWith("~/")), "repository-only discovery excludes home configs");
  assert.ok(repoOnly.findings.length > 0, "agent scan reports findings");
  for (const f of repoOnly.findings) {
    const abs = resolveAgentTarget(f.target ?? "", root, home);
    assert.ok(abs.startsWith(root), "finding maps inside the workspace: " + f.target);
  }
  const withUser = await scanAgents(CLI!, root, { includeUser: true, extraArgs: ["--home", home] });
  assert.ok((withUser.inventory ?? []).some((e) => (e.path ?? "").startsWith("~/")), "user discovery lists home configs");
});

test("installPreToolHook adds the hook without writing CI or pre-commit files", { skip: !CLI }, async () => {
  const version = await getCliVersion(CLI!);
  if (!supportsRuntime(version)) return;
  const { root } = fixture();
  const first = await installPreToolHook(CLI!, root);
  assert.ok(["created", "updated"].includes(first.status), "status " + first.status + ": " + first.detail);
  const settings = JSON.parse(fs.readFileSync(path.join(root, ".claude", "settings.json"), "utf8"));
  assert.equal(settings.hooks.PreToolUse[0].hooks[0].command, "remmap hook pre-tool-use");
  assert.equal(fs.existsSync(path.join(root, ".github", "workflows", "remmap.yml")), false, "no workflow written");
  assert.equal(fs.existsSync(path.join(root, ".pre-commit-config.yaml")), false, "no pre-commit config written");
  const second = await installPreToolHook(CLI!, root);
  assert.equal(second.status, "unchanged");
});
