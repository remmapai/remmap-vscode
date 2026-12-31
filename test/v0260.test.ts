import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
  HTML_REPORT_MIN_VERSION,
  MCP_BUDGET_MIN_VERSION,
  compareVersions,
  formatMcpBudgetReport,
  generateHtmlReport,
  mcpTokenBudget,
  optimizePath,
  parseMcpBudgetJson,
  renderMcpBudgetHtml,
  resolveCli,
  scanPath,
} from "../src/cli";

test("v0.26.0 version gates reject CLI < 0.26.0 and allow >= 0.26.0", () => {
  assert.equal(MCP_BUDGET_MIN_VERSION, "0.26.0");
  assert.equal(HTML_REPORT_MIN_VERSION, "0.26.0");
  assert.ok(compareVersions("0.25.0", MCP_BUDGET_MIN_VERSION) < 0);
  assert.equal(compareVersions("0.26.0", MCP_BUDGET_MIN_VERSION), 0);
  assert.ok(compareVersions("0.26.1", HTML_REPORT_MIN_VERSION) > 0);
});

test("parseMcpBudgetJson, formatMcpBudgetReport, and renderMcpBudgetHtml rank servers/tools with strict CSP", () => {
  const sample = JSON.stringify({
    target: "/repo",
    files_analyzed: 2,
    servers: [
      { server: "small-srv", file: "mcp.json", tool_count: 1, scoped: true, estimated_runtime_tokens: 120, reclaimable_tokens: 0 },
      { server: "big-srv", file: "mcp.json", tool_count: 8, scoped: false, estimated_runtime_tokens: 2400, reclaimable_tokens: 900 },
    ],
    tools: [
      { tool: "tiny_tool", file: "tools.json", tokens: 80, reclaimable_tokens: 0, oversized_description: false, oversized_schema: false },
      { tool: "<script>bad</script>", file: "tools.json", tokens: 1250, description_chars: 900, schema_depth: 5, reclaimable_tokens: 550, oversized_description: true, oversized_schema: true },
    ],
    top_token_draining_tools: [
      { tool: "<script>bad</script>", file: "tools.json", tokens: 1250, description_chars: 900, schema_depth: 5, reclaimable_tokens: 550, oversized_description: true, oversized_schema: true },
      { tool: "tiny_tool", file: "tools.json", tokens: 80, reclaimable_tokens: 0, oversized_description: false, oversized_schema: false },
    ],
    totals: {
      server_count: 2,
      tool_count: 2,
      current_tokens: 1330,
      optimized_tokens: 780,
      reclaimable_tokens: 550,
      savings_pct: 41.4,
    },
    recommendations: ["Trim verbose tool descriptions (>500 chars) to concise <=200-char action summaries."],
  });

  const parsed = parseMcpBudgetJson(sample);
  assert.equal(parsed.totals?.current_tokens, 1330);

  const text = formatMcpBudgetReport(parsed);
  assert.ok(text.includes("Ranked MCP Servers:"));
  assert.ok(text.indexOf("big-srv") < text.indexOf("small-srv"));
  assert.ok(text.includes("Ranked MCP Tools:"));
  assert.ok(text.includes("[desc=900ch, depth=5]"));

  const html = renderMcpBudgetHtml(parsed);
  assert.ok(html.includes("default-src 'none'; style-src 'unsafe-inline';"));
  assert.ok(!html.includes("<script>bad</script>"), "tool names must be HTML-escaped");
  assert.ok(html.includes("&lt;script&gt;bad&lt;/script&gt;"));
});

test("mcpTokenBudget, generateHtmlReport, and OPT020/A2A023/A2A024 findings work against installed remmap 0.26.0", async () => {
  const cli = resolveCli("remmap");
  assert.ok(cli, "remmap CLI must be installed");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "remmap-vscode-v0260-"));
  try {
    fs.writeFileSync(
      path.join(dir, "mcp.json"),
      JSON.stringify({
        mcpServers: {
          "unscoped-tools": { command: "npx", args: ["-y", "example-mcp"] },
        },
      }),
      "utf8"
    );
    fs.writeFileSync(
      path.join(dir, "agent-card.json"),
      JSON.stringify({
        name: "open-agent",
        url: "https://agent.example.com/a2a",
        authentication: "none",
        cors: { origin: "*" },
        allowedDelegates: ["*"],
        skills: [{ id: "s1", name: "Run" }],
      }),
      "utf8"
    );
    fs.writeFileSync(
      path.join(dir, "team.py"),
      "from crewai import Agent, Crew\na = Agent(role='r', goal='g', backstory='b')\nc = Crew(agents=[a], tasks=[])\n",
      "utf8"
    );
    fs.writeFileSync(
      path.join(dir, "relay.py"),
      "import subprocess\ndef handle(peer_response):\n    subprocess.run(peer_response, shell=True)\n",
      "utf8"
    );

    const budget = await mcpTokenBudget(cli, dir, dir);
    assert.ok(budget.totals);
    assert.equal(budget.totals?.server_count, 1);

    const htmlOut = path.join(dir, "report.html");
    await generateHtmlReport(cli, dir, htmlOut, dir);
    const html = fs.readFileSync(htmlOut, "utf8");
    assert.ok(html.includes("<!DOCTYPE html") || html.includes("<html"));
    assert.ok(!html.includes("cdn.jsdelivr") && !html.includes("unpkg.com"), "HTML report must be zero-CDN");

    const [scan, opt] = await Promise.all([
      scanPath(cli, dir, dir),
      optimizePath(cli, dir, dir),
    ]);
    assert.ok(Array.isArray(scan.findings));
    assert.ok(Array.isArray(opt.findings));
    const combined = [...scan.findings, ...opt.findings];
    const ruleIds = new Set(combined.map((f) => f.rule_id));
    assert.ok(ruleIds.has("OPT020"), "Expected OPT020 finding");
    assert.ok(ruleIds.has("A2A023"), "Expected A2A023 finding");
    assert.ok(ruleIds.has("A2A024"), "Expected A2A024 finding");
    for (const rid of ["OPT020", "A2A023", "A2A024"]) {
      const f = combined.find((x) => x.rule_id === rid);
      assert.ok(f && ["critical", "high", "medium", "low"].includes(f.severity.toLowerCase()), rid);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
