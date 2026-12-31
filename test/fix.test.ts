import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { findTool, resolveCli, runCli, uvxRunner, UVX_PINNED_VERSION } from "../src/cli";
import { fixBuffer } from "../src/fix";

const CLI = resolveCli(process.env.REMMAP_CLI || "remmap");
const WF = path.join(".github", "workflows", "noperm.yml");
const NO_PERMS = "name: x\non: push\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n";

test("fixBuffer adds least-privilege workflow permissions", async () => {
  assert.ok(CLI, "remmap CLI not found");
  const fix = await fixBuffer(CLI!, NO_PERMS, WF);
  assert.ok(fix, "expected a fix");
  assert.equal(fix!.text, "name: x\non: push\npermissions:\n  contents: read\n\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n");
  assert.ok(fix!.changes.some((c) => c.fix_id.includes("FIX-GHA-PERMISSIONS")));
});

test("fixBuffer keeps CRLF line endings", async () => {
  const fix = await fixBuffer(CLI!, NO_PERMS.replace(/\n/g, "\r\n"), WF);
  assert.ok(fix);
  assert.ok(fix!.text.includes("permissions:\r\n  contents: read\r\n"));
  assert.equal(/(?<!\r)\n/.test(fix!.text), false);
});

test("fixBuffer upgrades cleartext remote MCP URLs and binds Ollama to loopback", async () => {
  const mcp = '{\n  "mcpServers": {\n    "remote": {\n      "url": "http://example.com/mcp"\n    }\n  }\n}\n';
  const m = await fixBuffer(CLI!, mcp, path.join(".cursor", "mcp.json"));
  assert.ok(m && m.text.includes("https://example.com/mcp") && !m.text.includes("http://example.com"));
  const o = await fixBuffer(CLI!, "OLLAMA_HOST=0.0.0.0:11434\n", "env.txt");
  assert.ok(o && o.text === "OLLAMA_HOST=127.0.0.1:11434\n");
});

test("fixBuffer returns nothing for a clean file and never writes beside the source", async () => {
  const before = fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith("remmap-vscode-fix-")).length;
  const fix = await fixBuffer(CLI!, "name: x\non: push\npermissions:\n  contents: read\njobs: {}\n", WF);
  assert.equal(fix, undefined);
  const after = fs.readdirSync(os.tmpdir()).filter((n) => n.startsWith("remmap-vscode-fix-")).length;
  assert.equal(after, before);
});

test("fixBuffer is idempotent", async () => {
  const first = await fixBuffer(CLI!, NO_PERMS, WF);
  assert.ok(first);
  assert.equal(await fixBuffer(CLI!, first!.text, WF), undefined);
});

test("uvx runner runs the pinned remmap release", async () => {
  const uvx = findTool("uvx");
  if (!uvx) return;
  const runner = uvxRunner(uvx);
  assert.deepEqual(runner.prefixArgs, ["remmap==0.28.3"]);
  const res = await runCli(runner, ["--version"], { timeoutMs: 120000 });
  assert.equal(res.stdout.trim(), "remmap " + UVX_PINNED_VERSION);
});
