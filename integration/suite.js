// Runs inside a real VS Code extension host (launched headless by run.js).
const vscode = require("vscode");
const path = require("path");
const assert = require("assert");

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function waitFor(fn, ms, label) {
  const end = Date.now() + ms;
  let last;
  while (Date.now() < end) {
    last = await fn();
    if (last) return last;
    await sleep(250);
  }
  throw new Error("timeout waiting for " + label);
}

function remmapDiags(uri) {
  return vscode.languages.getDiagnostics(uri).filter((d) => d.source === "RemMap");
}

async function run() {
  const root = vscode.workspace.workspaceFolders[0].uri.fsPath;
  const ext = vscode.extensions.getExtension("remmapai.remmap-vscode");
  assert.ok(ext, "extension not found");
  await ext.activate();
  assert.ok(ext.isActive, "extension did not activate");

  const wf = vscode.Uri.file(path.join(root, ".github", "workflows", "ci.yml"));
  const doc = await vscode.workspace.openTextDocument(wf);
  await vscode.window.showTextDocument(doc);
  const diags = await waitFor(() => {
    const d = remmapDiags(wf);
    return d.length >= 2 ? d : undefined;
  }, 20000, "workflow diagnostics");
  const got = diags.map((d) => `${d.code.value}@${d.range.start.line + 1}:${d.severity}`).sort();
  console.log("WORKFLOW", JSON.stringify(got), JSON.stringify(diags.map((d) => d.message)));
  assert.deepEqual(got, ["INF002@11:0", "INF003@3:0"]);

  // Unsaved edit that removes the write-all line's problem: change it in the buffer only.
  const editor = vscode.window.activeTextEditor;
  await editor.edit((b) => {
    const line = doc.lineAt(2);
    b.replace(line.range, "permissions: read-all".replace("read-all", "{}"));
  });
  assert.ok(doc.isDirty);
  const after = await waitFor(() => {
    const d = remmapDiags(wf);
    return !d.some((x) => x.code.value === "INF003") ? d : undefined;
  }, 20000, "buffer re-scan after unsaved edit");
  console.log("AFTER_EDIT", JSON.stringify(after.map((d) => `${d.code.value}@${d.range.start.line + 1}`)));
  await vscode.commands.executeCommand("workbench.action.files.revert");

  const skill = vscode.Uri.file(path.join(root, "skills", "demo", "SKILL.md"));
  await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(skill));
  const sd = await waitFor(() => {
    const d = remmapDiags(skill);
    return d.length ? d : undefined;
  }, 20000, "skill diagnostics");
  console.log("SKILL", JSON.stringify(sd.map((d) => `${d.code.value}@${d.range.start.line + 1}`)));

  await vscode.commands.executeCommand("remmap.scanWorkspace");
  const df = vscode.Uri.file(path.join(root, "Dockerfile"));
  const dd = await waitFor(() => {
    const d = remmapDiags(df);
    return d.length ? d : undefined;
  }, 20000, "workspace Dockerfile diagnostics");
  console.log("DOCKERFILE", JSON.stringify(dd.map((d) => `${d.code.value}@${d.range.start.line + 1}`)));

  // Hover content is produced by the provider; execute the hover command path indirectly by checking codes link to rule pages.
  console.log("HELP", JSON.stringify(diags.map((d) => d.code.target && d.code.target.toString())));
  const cmds = await vscode.commands.getCommands(true);
  for (const c of ["remmap.scanCurrentFile", "remmap.scanWorkspace", "remmap.showOutput"]) assert.ok(cmds.includes(c), c);
  console.log("INTEGRATION_OK");
}

module.exports = { run };
