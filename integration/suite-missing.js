// Missing-CLI scenario: checks that setup command is registered and the extension activates without a CLI.
const vscode = require("vscode");
const assert = require("assert");
async function run() {
  const ext = vscode.extensions.getExtension("remmapai.remmap-vscode");
  assert.ok(ext, "extension not found");
  await ext.activate();
  const cmds = await vscode.commands.getCommands(true);
  assert.ok(cmds.includes("remmap.setupCli"), "setup command missing");
  const cfg = vscode.workspace.getConfiguration("remmap");
  assert.equal(cfg.get("useUvxFallback"), false, "uvx fallback must be off by default");
  assert.equal(cfg.inspect("executablePath").defaultValue, "remmap");
  console.log("MISSING_CLI_SCENARIO_OK");
}
module.exports = { run };
