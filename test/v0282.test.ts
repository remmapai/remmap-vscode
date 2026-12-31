import { test } from "node:test";
import * as assert from "node:assert/strict";
import { FLAGSHIP_VERSION, explainRule, getCliVersion, loadRules, resolveCli } from "../src/cli";

const CLI = resolveCli(process.env.REMMAP_CLI || "remmap");
const NEW_RULES = ["MCP036", "MCP037", "MCP038", "MCP039", "MDL042", "OPT023", "OPT024", "OPT025", "MCP040", "MCP041", "OPT026"];

test("loads the remmap 0.28.3 rule catalog and new rule remediation", async () => {
  assert.ok(CLI, "remmap CLI not found on PATH");
  assert.equal(FLAGSHIP_VERSION, "0.28.3");
  assert.equal(await getCliVersion(CLI!), "0.28.3");
  const rules = await loadRules(CLI!);
  assert.equal(rules.size, 935);
  for (const id of NEW_RULES) {
    assert.ok(rules.has(id), "Expected rule " + id);
    const details = await explainRule(CLI!, id);
    assert.ok(details.includes(id), "Expected details for " + id);
    assert.ok(details.includes("Remediation:"), "Expected remediation for " + id);
  }
});
