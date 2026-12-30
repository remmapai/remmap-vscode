import test from "node:test";
import assert from "node:assert/strict";
import * as fs from "node:fs";
import * as os from "node:os";
import * as path from "node:path";
import {
  optimizePath,
  parseOptimizeJson,
  parseRulesSyncJson,
  previewFixes,
  resolveCli,
  syncRules,
} from "../src/cli";

test("parseOptimizeJson parses optimization_summary and offload_score", () => {
  const sample = JSON.stringify({
    tool: "remmap",
    version: "0.25.0",
    subcommand: "optimize",
    findings: [
      {
        rule_id: "OPT017",
        severity: "medium",
        title: "Deterministic task routed to LLM",
        target: "agent.py",
        line: 12,
      },
    ],
    optimization_summary: {
      total_findings: 1,
      estimated_tokens_saved_per_turn: 420,
      tokens_per_10k_turns: 4200000,
      offload_score: 65,
      estimated_deterministic_offload_pct: 40.0,
      routing_recommendation: {
        tier1_deterministic_candidates: 1,
        tier2_small_model_candidates: 0,
        tier3_keep_frontier_or_optimize: 0,
        summary: "Offload deterministic formatting to code.",
      },
    },
  });
  const parsed = parseOptimizeJson(sample);
  assert.equal(parsed.findings.length, 1);
  assert.equal(parsed.optimization_summary?.offload_score, 65);
  assert.equal(parsed.optimization_summary?.estimated_tokens_saved_per_turn, 420);
});

test("parseRulesSyncJson parses synced and cached packs", () => {
  const sample = JSON.stringify({
    ok: true,
    source_url: "https://remmap.com/rules/manifest.json",
    synced: ["pulse-threats", "ai-optimization"],
    cached: [],
    warnings: [],
    errors: [],
  });
  const parsed = parseRulesSyncJson(sample);
  assert.equal(parsed.ok, true);
  assert.deepEqual(parsed.synced, ["pulse-threats", "ai-optimization"]);
});

test("optimizePath, previewFixes, and offline syncRules run cleanly against installed CLI", async () => {
  const cli = resolveCli("remmap");
  assert.ok(cli, "remmap CLI must be installed");
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "remmap-vscode-opt-"));
  try {
    const pyPath = path.join(dir, "agent.py");
    const orig = "while True:\n    resp = client.messages.create(model='claude-opus-4-6', messages=[{'role': 'user', 'content': 'Validate this email format with regex'}])\n";
    fs.writeFileSync(pyPath, orig, "utf8");

    const opt = await optimizePath(cli, dir, dir);
    assert.ok(Array.isArray(opt.findings));
    assert.ok(opt.optimization_summary, "optimization_summary should be present");
    assert.equal(typeof opt.optimization_summary?.offload_score, "number");

    const preview = await previewFixes(cli, dir, dir);
    assert.equal(typeof preview, "string");
    // previewFixes must be strictly read-only
    assert.equal(fs.readFileSync(pyPath, "utf8"), orig);

    const sync = await syncRules(cli, true);
    assert.equal(sync.ok, true);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});
