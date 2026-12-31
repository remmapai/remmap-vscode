import * as vscode from "vscode";
import * as path from "path";
import * as fs from "fs";
import {
  CliRunner,
  MIN_CLI_VERSION,
  HTML_REPORT_MIN_VERSION,
  MCP_BUDGET_MIN_VERSION,
  OPTIMIZE_MIN_VERSION,
  RULES_SYNC_MIN_VERSION,
  UVX_PINNED_VERSION,
  formatMcpBudgetReport,
  generateHtmlReport,
  mcpTokenBudget,
  optimizePath,
  previewFixes,
  renderMcpBudgetHtml,
  syncRules,
  buildInlineIgnoreComment,
  compareVersions,
  explainRule,
  initPolicy,
  writeBaseline,
  scanGitDiff,
  dedupeFindings,
  moduleArgs,
  supportsV0140,
  V0140_SCANNERS,
  SIEM_PLATFORMS,
  EXPORT_FORMATS,
  listModules,
  listPacks,
  runExtraScanner,
  siemConfig,
  exportScan,
  findTool,
  getCliVersion,
  loadRules,
  mirrorRelativePath,
  resolveCli,
  runnerFromPath,
  scanBuffer,
  scanPath,
  uvxRunner,
} from "./cli";
import {
  formatInventory,
  installPreToolHook,
  mcpGuardInstructions,
  resolveAgentTarget,
  scanAgents,
  AGENTS_MIN_VERSION,
  RUNTIME_MIN_VERSION,
} from "./agents";
import * as os from "os";
import { BufferFix, fixBuffer } from "./fix";
import { CliFinding, CliRule } from "./types";

const DIAGNOSTIC_SOURCE = "RemMap";
const DOCS_URL = "https://remmap.com/tools";
const INSTALL_HINT = "Run \"RemMap: Set Up remmap CLI\" to install or locate it.";
const INSTALL_DOCS_URL = "https://github.com/remmapai/remmap#quick-start";

interface StoredFinding {
  finding: CliFinding;
  line: number; // 0-based
}

let collection: vscode.DiagnosticCollection;
let output: vscode.OutputChannel;
let status: vscode.StatusBarItem;
let cli: CliRunner | undefined;
let setupPromptShown = false;
let cliVersion: string | undefined;
let cliProblem: string | undefined;
let rules = new Map<string, CliRule>();
const findingsByUri = new Map<string, StoredFinding[]>();
const timers = new Map<string, NodeJS.Timeout>();
const generations = new Map<string, number>();

function config(): vscode.WorkspaceConfiguration {
  return vscode.workspace.getConfiguration("remmap");
}

function isEnabled(): boolean {
  return config().get<boolean>("enable", true);
}

let moduleWarningShown = false;

/** Module selection arguments from settings, honoring baseline and CLI version support. */
function scanExtraArgs(includeBaseline: boolean): string[] {
  const args: string[] = [];
  if (includeBaseline) {
    const baselinePath = config().get<string>("baselinePath", "").trim();
    if (baselinePath) args.push("--baseline", baselinePath);
  }
  const sel = moduleArgs(
    {
      modules: config().get<string>("modules", ""),
      disableModules: config().get<string>("disableModules", ""),
      profile: config().get<string>("profile", ""),
    },
    cliVersion
  );
  if (sel.ignored.length) output.appendLine("RemMap: ignoring unknown module or profile name(s): " + sel.ignored.join(", "));
  if (sel.unsupported && !moduleWarningShown) {
    moduleWarningShown = true;
    output.appendLine("RemMap: module selection needs remmap 0.14.0 or newer (installed: " + (cliVersion ?? "unknown") + "); scanning with all modules.");
  }
  args.push(...sel.args);
  return args;
}

function disabledRules(): Set<string> {
  return new Set(config().get<string[]>("disabledRules", []).map((r) => r.trim().toUpperCase()).filter(Boolean));
}

function toSeverity(severity: string): vscode.DiagnosticSeverity {
  switch ((severity || "").toLowerCase()) {
    case "critical":
    case "high":
      return vscode.DiagnosticSeverity.Error;
    case "medium":
      return vscode.DiagnosticSeverity.Warning;
    default:
      return vscode.DiagnosticSeverity.Information;
  }
}

function setStatus(text: string, tooltip: string, warn = false): void {
  status.text = text;
  status.tooltip = tooltip;
  status.backgroundColor = warn ? new vscode.ThemeColor("statusBarItem.warningBackground") : undefined;
  status.show();
}

async function detectCli(notify: boolean): Promise<boolean> {
  const found = resolveCli(config().get<string>("executablePath", "remmap"));
  cli = found ? runnerFromPath(found) : undefined;
  cliVersion = undefined;
  rules = new Map();
  const configured = config().get<string>("executablePath", "remmap").trim();
  const customPath = configured !== "" && configured !== "remmap";
  if (!cli && !customPath && config().get<boolean>("useUvxFallback", false)) {
    const uvx = findTool("uvx");
    if (uvx) cli = uvxRunner(uvx);
  }
  if (!cli) {
    cliProblem = "remmap CLI not found";
    setStatus("$(warning) RemMap: CLI not found", `The remmap CLI was not found. ${INSTALL_HINT}`, true);
    status.command = "remmap.setupCli";
    if (notify || !setupPromptShown) {
      setupPromptShown = true;
      void offerSetup(`RemMap: the remmap CLI was not found. ${INSTALL_HINT}`);
    }
    return false;
  }
  try {
    cliVersion = await getCliVersion(cli);
    if (!cliVersion || compareVersions(cliVersion, MIN_CLI_VERSION) < 0) {
      cliProblem = `remmap ${cliVersion ?? "(unknown version)"} is older than ${MIN_CLI_VERSION}`;
      setStatus("$(warning) RemMap: update CLI", `${cliProblem}. Upgrade the remmap CLI to ${MIN_CLI_VERSION} or newer.`, true);
      status.command = "remmap.setupCli";
      if (notify) void offerSetup(`RemMap: ${cliProblem}. Upgrade the remmap CLI.`);
      return false;
    }
    rules = await loadRules(cli);
  } catch (err) {
    cliProblem = `could not run ${cli.label}: ${(err as Error).message}`;
    setStatus("$(warning) RemMap: CLI error", cliProblem, true);
    status.command = "remmap.setupCli";
    output.appendLine(cliProblem);
    return false;
  }
  cliProblem = undefined;
  status.command = "remmap.scanWorkspace";
  const where = cli.viaUvx ? `${cli.label} (uvx fallback)` : cli.label;
  setStatus(`$(shield) RemMap ${cliVersion}`, `Using remmap ${cliVersion} via ${where} (${rules.size} rules). Click to scan the workspace.`);
  return true;
}

async function offerSetup(message: string): Promise<void> {
  const choice = await vscode.window.showWarningMessage(message, "Set Up remmap CLI");
  if (choice === "Set Up remmap CLI") await setupCli();
}

interface SetupChoice extends vscode.QuickPickItem {
  action: "uv" | "pipx" | "uvx" | "locate" | "settings" | "docs";
}

function runInTerminal(command: string): void {
  const term = vscode.window.createTerminal({ name: "RemMap setup" });
  term.show();
  term.sendText(command, true);
  output.appendLine(`RemMap setup: running "${command}" in the "RemMap setup" terminal.`);
}

async function rescanOpenDocuments(): Promise<void> {
  if (await detectCli(false)) {
    for (const doc of vscode.workspace.textDocuments) void scanDocument(doc);
  }
}

/** Offer one-click ways to install or locate the remmap CLI. Nothing is installed without a choice. */
async function setupCli(): Promise<void> {
  const items: SetupChoice[] = [];
  const uv = findTool("uv");
  const pipx = findTool("pipx");
  const uvx = findTool("uvx");
  if (uv) {
    items.push({ label: "$(cloud-download) Install remmap with uv", description: `uv tool install remmap==${UVX_PINNED_VERSION}`, detail: "Runs in a terminal. Installs the remmap command for your user account.", action: "uv" });
  }
  if (pipx) {
    items.push({ label: "$(cloud-download) Install remmap with pipx", description: `pipx install remmap==${UVX_PINNED_VERSION}`, detail: "Runs in a terminal. Installs the remmap command for your user account.", action: "pipx" });
  }
  if (uvx) {
    const on = config().get<boolean>("useUvxFallback", false);
    items.push({
      label: on ? "$(check) uvx fallback is on" : "$(play) Use uvx without installing",
      description: `uvx remmap==${UVX_PINNED_VERSION}`,
      detail: on
        ? "Turn off the uvx fallback."
        : "Opt in to run the pinned remmap release through uvx when the remmap command is not installed. uvx may download that release from PyPI the first time.",
      action: "uvx",
    });
  }
  items.push({ label: "$(folder-opened) Locate remmap...", detail: "Choose the remmap executable if it is installed somewhere unusual.", action: "locate" });
  if (!uv && !pipx) {
    items.push({ label: "$(book) Show install instructions", detail: "Neither uv nor pipx was found. Open the remmap installation guide.", action: "docs" });
  }
  items.push({ label: "$(gear) Open RemMap settings", action: "settings" });

  const picked = await vscode.window.showQuickPick(items, { title: "Set up the remmap CLI", placeHolder: "Choose how to make the remmap CLI available" });
  if (!picked) return;
  switch (picked.action) {
    case "uv":
      runInTerminal(`uv tool install remmap==${UVX_PINNED_VERSION}`);
      void vscode.window.showInformationMessage("RemMap: after the install finishes, run \"RemMap: Scan Current File\" to re-check.", "Re-check Now").then((c) => {
        if (c === "Re-check Now") void rescanOpenDocuments();
      });
      return;
    case "pipx":
      runInTerminal(`pipx install remmap==${UVX_PINNED_VERSION}`);
      void vscode.window.showInformationMessage("RemMap: after the install finishes, run \"RemMap: Scan Current File\" to re-check.", "Re-check Now").then((c) => {
        if (c === "Re-check Now") void rescanOpenDocuments();
      });
      return;
    case "uvx": {
      const on = config().get<boolean>("useUvxFallback", false);
      await config().update("useUvxFallback", !on, vscode.ConfigurationTarget.Global);
      await rescanOpenDocuments();
      return;
    }
    case "locate": {
      const chosen = await vscode.window.showOpenDialog({ canSelectFiles: true, canSelectFolders: false, canSelectMany: false, openLabel: "Use this remmap executable" });
      if (!chosen || chosen.length === 0) return;
      await config().update("executablePath", chosen[0].fsPath, vscode.ConfigurationTarget.Global);
      await rescanOpenDocuments();
      if (cliProblem) void vscode.window.showWarningMessage(`RemMap: ${cliProblem}.`);
      return;
    }
    case "docs":
      await vscode.env.openExternal(vscode.Uri.parse(INSTALL_DOCS_URL));
      return;
    case "settings":
      await vscode.commands.executeCommand("workbench.action.openSettings", "remmap.executablePath");
      return;
  }
}

function clearDocument(document: vscode.TextDocument): void {
  collection.delete(document.uri);
  findingsByUri.delete(document.uri.toString());
}

function publish(uri: vscode.Uri, document: vscode.TextDocument | undefined, findings: CliFinding[]): void {
  const disabled = disabledRules();
  const lineCount = document ? document.lineCount : Number.MAX_SAFE_INTEGER;
  const stored: StoredFinding[] = [];
  const diags: vscode.Diagnostic[] = [];
  for (const f of dedupeFindings(findings)) {
    if (disabled.has(f.rule_id.toUpperCase())) continue;
    const line = Math.min(Math.max((f.line ?? 1) - 1, 0), Math.max(lineCount - 1, 0));
    const range = document
      ? document.lineAt(line).range
      : new vscode.Range(line, 0, line, Number.MAX_SAFE_INTEGER);
    const title = f.title ? `${f.title}: ` : "";
    const diag = new vscode.Diagnostic(range, `${title}${f.message ?? ""}`.trim(), toSeverity(f.severity));
    diag.source = DIAGNOSTIC_SOURCE;
    const help = f.help_uri || rules.get(f.rule_id.toUpperCase())?.help_uri || DOCS_URL;
    diag.code = { value: f.rule_id, target: vscode.Uri.parse(help) };
    stored.push({ finding: f, line });
    diags.push(diag);
  }
  findingsByUri.set(uri.toString(), stored);
  updateStatusForActiveEditor();
  collection.set(uri, diags);
}

async function scanDocument(document: vscode.TextDocument): Promise<void> {
  if (document.uri.scheme !== "file") return;
  if (!isEnabled()) {
    clearDocument(document);
    return;
  }
  if (!cli || cliProblem) return;
  if (Buffer.byteLength(document.getText(), "utf8") > 5 * 1024 * 1024) return;
  const key = document.uri.toString();
  const gen = (generations.get(key) ?? 0) + 1;
  generations.set(key, gen);
  const folder = vscode.workspace.getWorkspaceFolder(document.uri);
  const rel = mirrorRelativePath(document.uri.fsPath, folder?.uri.fsPath, path.basename(document.uri.fsPath));
  const version = document.version;
  try {
    const result = await scanBuffer(cli, document.getText(), rel, { extraArgs: scanExtraArgs(false) });
    if (generations.get(key) !== gen || document.version !== version) return; // stale result
    if (result.files_scanned === 0 && (result.errors ?? []).length === 0) {
      clearDocument(document);
      return;
    }
    publish(document.uri, document, result.findings);
  } catch (err) {
    output.appendLine(`Scan failed for ${document.uri.fsPath}: ${(err as Error).message}`);
  }
}

function scheduleScan(document: vscode.TextDocument): void {
  const key = document.uri.toString();
  const prev = timers.get(key);
  if (prev) clearTimeout(prev);
  const delay = Math.max(100, config().get<number>("scanDelayMs", 500));
  timers.set(
    key,
    setTimeout(() => {
      timers.delete(key);
      void scanDocument(document);
    }, delay)
  );
}

async function scanWorkspace(): Promise<void> {
  if (!(await detectCli(true))) return;
  const folders = vscode.workspace.workspaceFolders ?? [];
  if (folders.length === 0) {
    void vscode.window.showInformationMessage("RemMap: open a folder to scan the workspace.");
    return;
  }
  let total = 0;
  for (const folder of folders) {
    if (folder.uri.scheme !== "file") continue;
    try {
      const extraArgs = scanExtraArgs(true);
      const result = await scanPath(cli!, folder.uri.fsPath, folder.uri.fsPath, extraArgs);
      const byFile = new Map<string, CliFinding[]>();
      for (const f of result.findings) {
        const t = f.target ?? "";
        const abs = path.isAbsolute(t) ? t : path.join(folder.uri.fsPath, t);
        const list = byFile.get(abs) ?? [];
        list.push(f);
        byFile.set(abs, list);
      }
      // Clear earlier workspace results inside this folder before publishing new ones.
      for (const [uriStr] of collection) {
        if (uriStr.scheme === "file" && uriStr.fsPath.startsWith(folder.uri.fsPath + path.sep) && !vscode.workspace.textDocuments.some((d) => d.uri.toString() === uriStr.toString() && d.isDirty)) {
          collection.delete(uriStr);
          findingsByUri.delete(uriStr.toString());
        }
      }
      for (const [abs, list] of byFile) {
        const uri = vscode.Uri.file(abs);
        const open = vscode.workspace.textDocuments.find((d) => d.uri.fsPath === abs);
        if (open && open.isDirty) continue; // the buffer scan owns unsaved files
        publish(uri, open, list);
        total += list.length;
      }
      for (const e of result.errors ?? []) output.appendLine(`remmap: ${e}`);
    } catch (err) {
      output.appendLine(`Workspace scan failed: ${(err as Error).message}`);
    }
  }
  // Refresh open documents from their current buffers.
  for (const doc of vscode.workspace.textDocuments) void scanDocument(doc);
  void vscode.window.showInformationMessage(`RemMap ${cliVersion}: workspace scan finished with ${total} finding(s).`);
}

class HoverProvider implements vscode.HoverProvider {
  provideHover(document: vscode.TextDocument, position: vscode.Position): vscode.Hover | undefined {
    const stored = findingsByUri.get(document.uri.toString());
    if (!stored || stored.length === 0) return undefined;
    const matching = stored.filter((s) => s.line === position.line);
    if (matching.length === 0) return undefined;
    const md = new vscode.MarkdownString();
    md.isTrusted = false;
    for (const { finding: f } of matching) {
      md.appendMarkdown(`**RemMap ${f.rule_id}** (${f.severity})${f.title ? ` — ${f.title}` : ""}\n\n`);
      if (f.message) md.appendMarkdown(`${f.message}\n\n`);
      if (f.remediation) md.appendMarkdown(`**Remediation:** ${f.remediation}\n\n`);
      const tags = [...(f.owasp_agentic ?? []), ...(f.owasp_mcp ?? []), ...(f.mitre_atlas ?? []), ...(f.cwe ?? [])];
      if (tags.length > 0) md.appendMarkdown(`${tags.join(" · ")}\n\n`);
      md.appendMarkdown(`[Rule details](${f.help_uri || DOCS_URL})\n\n`);
    }
    return new vscode.Hover(md);
  }
}


const fixCache = new Map<string, { version: number; fix: Promise<BufferFix | undefined> }>();

/**
 * Quick Fixes from `remmap fix`. A fix is offered only when the CLI proposes a safe deterministic
 * change for this file, and applying it replaces the whole buffer with the CLI's fixed text.
 */
class FixCodeActionProvider implements vscode.CodeActionProvider {
  async provideCodeActions(
    document: vscode.TextDocument,
    _range: vscode.Range | vscode.Selection,
    context: vscode.CodeActionContext
  ): Promise<vscode.CodeAction[]> {
    if (!cli || cliProblem || !isEnabled()) return [];
    const remmapDiags = context.diagnostics.filter((d) => d.source === DIAGNOSTIC_SOURCE);
    if (remmapDiags.length === 0) return [];
    const key = document.uri.toString();
    let cached = fixCache.get(key);
    if (!cached || cached.version !== document.version) {
      const folder = vscode.workspace.getWorkspaceFolder(document.uri);
      const rel = mirrorRelativePath(document.uri.fsPath, folder?.uri.fsPath, path.basename(document.uri.fsPath));
      const text = document.getText();
      cached = { version: document.version, fix: fixBuffer(cli, text, rel).catch((err) => {
        output.appendLine(`remmap fix failed for ${document.uri.fsPath}: ${(err as Error).message}`);
        return undefined;
      }) };
      fixCache.set(key, cached);
    }
    const actions: vscode.CodeAction[] = [];
    const fix = await cached.fix;
    if (fix && document.version === cached.version) {
      const ids = [...new Set(fix.changes.flatMap((c) => c.fix_id.split(",")))].join(", ");
      const descriptions = [...new Set(fix.changes.map((c) => c.description))].join("; ");
      const action = new vscode.CodeAction(`RemMap: ${descriptions} (${ids})`, vscode.CodeActionKind.QuickFix);
      const edit = new vscode.WorkspaceEdit();
      const full = new vscode.Range(document.positionAt(0), document.positionAt(document.getText().length));
      edit.replace(document.uri, full, fix.text);
      action.edit = edit;
      action.diagnostics = remmapDiags;
      action.isPreferred = false;
      actions.push(action);
    }

    const seenRuleIds = new Set<string>();
    for (const diag of remmapDiags) {
      const ruleId = typeof diag.code === "object" && diag.code !== null ? String(diag.code.value) : String(diag.code ?? "");
      if (!ruleId || seenRuleIds.has(ruleId)) continue;
      seenRuleIds.add(ruleId);

      const lineIdx = Math.max(0, diag.range.start.line);
      const lineText = document.lineAt(lineIdx).text;
      const indent = lineText.match(/^\s*/)?.[0] ?? "";
      const comment = buildInlineIgnoreComment(ruleId, document.languageId, document.fileName);
      const suppressAction = new vscode.CodeAction(
        `RemMap: Suppress ${ruleId} with inline comment`,
        vscode.CodeActionKind.QuickFix
      );
      const suppressEdit = new vscode.WorkspaceEdit();
      suppressEdit.insert(document.uri, new vscode.Position(lineIdx, 0), `${indent}${comment}\n`);
      suppressAction.edit = suppressEdit;
      suppressAction.diagnostics = [diag];
      actions.push(suppressAction);

      const explainAction = new vscode.CodeAction(
        `RemMap: Explain rule ${ruleId}`,
        vscode.CodeActionKind.QuickFix
      );
      explainAction.command = {
        command: "remmap.explainRule",
        title: `Explain ${ruleId}`,
        arguments: [ruleId],
      };
      explainAction.diagnostics = [diag];
      actions.push(explainAction);
    }
    return actions;
  }
}


function updateStatusForActiveEditor(): void {
  if (!cli || cliProblem || !isEnabled()) return;
  const editor = vscode.window.activeTextEditor;
  const stored = editor ? findingsByUri.get(editor.document.uri.toString()) ?? [] : [];
  const total = stored.length;
  const severe = stored.filter((s) => ["critical", "high"].includes((s.finding.severity || "").toLowerCase())).length;
  if (total === 0) {
    setStatus(`$(shield) RemMap ${cliVersion ?? ""}`.trim(), `Using remmap ${cliVersion} (${rules.size} rules). Active file is clean. Click to scan workspace.`);
  } else {
    const suffix = severe > 0 ? ` (${severe} high/crit)` : "";
    setStatus(
      `$(shield) RemMap: ${total}${suffix}`,
      `${total} RemMap finding(s) in active file${suffix}. Click to scan workspace.`,
      severe > 0
    );
  }
}

async function runExplainRuleCommand(ruleIdArg?: string): Promise<void> {
  if (!cli && !(await detectCli(true))) return;
  let ruleId = typeof ruleIdArg === "string" ? ruleIdArg.trim() : "";
  if (!ruleId) {
    const picked = await vscode.window.showInputBox({
      prompt: "Enter a RemMap rule ID (e.g. MCP001, SKL002, INF001)",
      placeHolder: "MCP001",
    });
    if (!picked) return;
    ruleId = picked.trim();
  }
  try {
    const text = await explainRule(cli!, ruleId);
    output.clear();
    output.appendLine(text);
    output.show(true);
  } catch (err) {
    void vscode.window.showErrorMessage(`RemMap: ${(err as Error).message}`);
  }
}

async function runScanGitDiffCommand(): Promise<void> {
  if (!cli && !(await detectCli(true))) return;
  const folders = vscode.workspace.workspaceFolders ?? [];
  if (folders.length === 0) {
    void vscode.window.showInformationMessage("RemMap: open a git workspace folder to scan changed files.");
    return;
  }
  const baseRef = config().get<string>("diffBase", "").trim() || undefined;
  const extraArgs = scanExtraArgs(true);
  let total = 0;
  for (const folder of folders) {
    if (folder.uri.scheme !== "file") continue;
    try {
      const result = await scanGitDiff(cli!, folder.uri.fsPath, baseRef, extraArgs);
      const byFile = new Map<string, CliFinding[]>();
      for (const f of result.findings) {
        const t = f.target ?? "";
        const abs = path.isAbsolute(t) ? t : path.join(folder.uri.fsPath, t);
        const list = byFile.get(abs) ?? [];
        list.push(f);
        byFile.set(abs, list);
      }
      for (const [abs, list] of byFile) {
        const uri = vscode.Uri.file(abs);
        const open = vscode.workspace.textDocuments.find((d) => d.uri.fsPath === abs);
        publish(uri, open, list);
        total += list.length;
      }
    } catch (err) {
      output.appendLine(`Git diff scan failed: ${(err as Error).message}`);
      void vscode.window.showWarningMessage(`RemMap git diff scan: ${(err as Error).message}`);
    }
  }
  updateStatusForActiveEditor();
  void vscode.window.showInformationMessage(`RemMap ${cliVersion}: git diff scan finished with ${total} finding(s).`);
}


async function runInitPolicyCommand(): Promise<void> {
  if (!cli && !(await detectCli(true))) return;
  const folder = vscode.workspace.workspaceFolders?.[0];
  if (!folder || folder.uri.scheme !== "file") {
    void vscode.window.showInformationMessage("RemMap: open a folder to initialize .remmap.toml.");
    return;
  }
  try {
    const msg = await initPolicy(cli!, folder.uri.fsPath);
    output.appendLine(msg);
    void vscode.window.showInformationMessage("RemMap: initialized .remmap.toml and .remmapignore.");
  } catch (err) {
    void vscode.window.showErrorMessage(`RemMap: ${(err as Error).message}`);
  }
}

async function runWriteBaselineCommand(): Promise<void> {
  if (!cli && !(await detectCli(true))) return;
  const folder = vscode.workspace.workspaceFolders?.[0];
  if (!folder || folder.uri.scheme !== "file") {
    void vscode.window.showInformationMessage("RemMap: open a folder to write a baseline.");
    return;
  }
  const configured = config().get<string>("baselinePath", "").trim();
  const target = configured || path.join(folder.uri.fsPath, ".remmap-baseline.json");
  try {
    const msg = await writeBaseline(cli!, folder.uri.fsPath, target);
    output.appendLine(msg);
    void vscode.window.showInformationMessage(`RemMap: ${msg}`);
  } catch (err) {
    void vscode.window.showErrorMessage(`RemMap: ${(err as Error).message}`);
  }
}

function showText(title: string, text: string): void {
  output.appendLine("");
  output.appendLine("=== " + title + " ===");
  output.append(text.endsWith("\n") || text === "" ? text : text + "\n");
  output.show(true);
}

async function requireV0140(): Promise<boolean> {
  if (!cli && !(await detectCli(true))) return false;
  if (!cli) return false;
  if (!supportsV0140(cliVersion)) {
    void vscode.window.showWarningMessage(
      "RemMap: this command needs remmap 0.14.0 or newer (installed: " + (cliVersion ?? "unknown") + "). Run \"RemMap: Set Up remmap CLI\" to upgrade."
    );
    return false;
  }
  return true;
}

function firstWorkspaceFolder(): vscode.WorkspaceFolder | undefined {
  return (vscode.workspace.workspaceFolders ?? []).find((f) => f.uri.scheme === "file");
}

async function runListModulesCommand(): Promise<void> {
  if (!(await requireV0140())) return;
  try {
    showText("remmap modules", await listModules(cli!));
  } catch (err) {
    void vscode.window.showErrorMessage("RemMap: " + (err as Error).message);
  }
}

async function runListPacksCommand(): Promise<void> {
  if (!(await requireV0140())) return;
  try {
    showText("remmap packs list", await listPacks(cli!));
  } catch (err) {
    void vscode.window.showErrorMessage("RemMap: " + (err as Error).message);
  }
}

async function runScannerCommand(): Promise<void> {
  if (!(await requireV0140())) return;
  const pick = await vscode.window.showQuickPick(
    V0140_SCANNERS.map((s) => ({ label: s.label, detail: s.detail, id: s.id })),
    { title: "RemMap: Run Scanner", placeHolder: "Choose a remmap scanner" }
  );
  if (!pick) return;
  const editor = vscode.window.activeTextEditor;
  const active = editor && editor.document.uri.scheme === "file" ? editor.document.uri : undefined;
  const folder = firstWorkspaceFolder();
  const choices: (vscode.QuickPickItem & { target?: string; browse?: boolean })[] = [];
  if (active) choices.push({ label: "$(file) Current file", description: path.basename(active.fsPath), target: active.fsPath });
  if (folder) choices.push({ label: "$(folder) Workspace folder", description: folder.uri.fsPath, target: folder.uri.fsPath });
  choices.push({ label: "$(folder-opened) Choose file or folder...", browse: true });
  const where = choices.length === 1 ? choices[0] : await vscode.window.showQuickPick(choices, { title: "RemMap: " + pick.id, placeHolder: "Choose what to scan" });
  if (!where) return;
  let target = where.target;
  if (where.browse || !target) {
    const uris = await vscode.window.showOpenDialog({ canSelectFiles: true, canSelectFolders: true, canSelectMany: false, openLabel: "Scan with remmap " + pick.id });
    if (!uris || uris.length === 0) return;
    target = uris[0].fsPath;
  }
  try {
    const text = await runExtraScanner(cli!, pick.id, target, folder?.uri.fsPath);
    showText("remmap " + pick.id + " " + target, text.trim() ? text : "No output.\n");
  } catch (err) {
    void vscode.window.showErrorMessage("RemMap " + pick.id + ": " + (err as Error).message);
  }
}

async function runExportFindingsCommand(): Promise<void> {
  if (!cli && !(await detectCli(true))) return;
  const folder = firstWorkspaceFolder();
  if (!folder) {
    void vscode.window.showInformationMessage("RemMap: open a folder to export findings.");
    return;
  }
  const formats = EXPORT_FORMATS.filter((f) => supportsV0140(cliVersion) || (f.id !== "cef" && f.id !== "leef"));
  const pick = await vscode.window.showQuickPick(
    formats.map((f) => ({ label: f.id, detail: f.label, ext: f.ext, id: f.id })),
    { title: "RemMap: Export Workspace Findings", placeHolder: "Choose an output format" }
  );
  if (!pick) return;
  const dest = await vscode.window.showSaveDialog({
    defaultUri: vscode.Uri.file(path.join(folder.uri.fsPath, "remmap-findings." + pick.ext)),
    saveLabel: "Export",
  });
  if (!dest) return;
  try {
    const text = await exportScan(cli!, folder.uri.fsPath, pick.id, scanExtraArgs(true));
    fs.writeFileSync(dest.fsPath, text, "utf8");
    output.appendLine("RemMap: exported " + pick.id + " findings to " + dest.fsPath);
    void vscode.window.showInformationMessage("RemMap: exported " + pick.id + " findings to " + path.basename(dest.fsPath) + ".");
  } catch (err) {
    void vscode.window.showErrorMessage("RemMap export: " + (err as Error).message);
  }
}

async function runShowSiemConfigCommand(): Promise<void> {
  if (!(await requireV0140())) return;
  const pick = await vscode.window.showQuickPick([...SIEM_PLATFORMS], {
    title: "RemMap: Show SIEM Ingestion Config",
    placeHolder: "Choose a SIEM platform (configs are local-only)",
  });
  if (!pick) return;
  try {
    showText("remmap siem " + pick, await siemConfig(cli!, pick));
  } catch (err) {
    void vscode.window.showErrorMessage("RemMap siem: " + (err as Error).message);
  }
}


async function requireCliVersion(min: string, feature: string): Promise<boolean> {
  if (!cli && !(await detectCli(true))) return false;
  if (!cli) return false;
  if (!cliVersion || compareVersions(cliVersion, min) < 0) {
    void vscode.window.showWarningMessage(
      "RemMap: " + feature + " needs remmap " + min + " or newer (installed: " + (cliVersion ?? "unknown") + "). Run \"RemMap: Set Up remmap CLI\" to upgrade."
    );
    return false;
  }
  return true;
}

/** Run remmap scan <folder> --agents and show the findings in the Problems panel. */
async function runScanAgentsCommand(): Promise<void> {
  if (!(await requireCliVersion(AGENTS_MIN_VERSION, "scanning agent and MCP configs"))) return;
  const folders = (vscode.workspace.workspaceFolders ?? []).filter((f) => f.uri.scheme === "file");
  if (folders.length === 0) {
    void vscode.window.showInformationMessage("RemMap: open a folder to scan its agent and MCP configs.");
    return;
  }
  const scope = await vscode.window.showQuickPick(
    [
      { label: "$(folder) This workspace only", detail: "remmap scan . --agents --no-user-agents", includeUser: false },
      { label: "$(home) This workspace and user-level configs in your home folder", detail: "remmap scan . --agents (read-only; paths are shown relative to ~)", includeUser: true },
    ],
    { title: "RemMap: Scan Agent and MCP Configs", placeHolder: "Choose which agent, MCP, and skill configs to discover" }
  );
  if (!scope) return;
  let total = 0;
  let discovered = 0;
  output.appendLine("");
  output.appendLine("=== remmap scan --agents ===");
  for (const folder of folders) {
    try {
      const result = await scanAgents(cli!, folder.uri.fsPath, { includeUser: scope.includeUser, extraArgs: scanExtraArgs(true) });
      output.append(formatInventory(result.inventory ?? []));
      discovered += (result.inventory ?? []).length;
      const byFile = new Map<string, CliFinding[]>();
      for (const f of result.findings) {
        const abs = resolveAgentTarget(f.target ?? "", folder.uri.fsPath, os.homedir());
        const list = byFile.get(abs) ?? [];
        list.push(f);
        byFile.set(abs, list);
      }
      for (const [abs, list] of byFile) {
        const uri = vscode.Uri.file(abs);
        const open = vscode.workspace.textDocuments.find((d) => d.uri.fsPath === abs);
        if (open && open.isDirty) continue; // the buffer scan owns unsaved files
        publish(uri, open, list);
        total += list.length;
      }
      for (const e of result.errors ?? []) output.appendLine("remmap: " + e);
    } catch (err) {
      output.appendLine("Agent config scan failed: " + (err as Error).message);
      void vscode.window.showWarningMessage("RemMap agent config scan: " + (err as Error).message);
    }
  }
  updateStatusForActiveEditor();
  const msg = "RemMap " + cliVersion + ": found " + discovered + " agent, MCP, and skill config(s) with " + total + " finding(s).";
  void vscode.window.showInformationMessage(msg, "Show Output").then((c) => {
    if (c === "Show Output") output.show(true);
  });
}

/** Set up the PreToolUse hook (after confirmation) or show how to wrap an MCP server with mcp-guard. */
async function runSetupRuntimeGuardCommand(): Promise<void> {
  if (!(await requireCliVersion(RUNTIME_MIN_VERSION, "MCP guard and pre-tool hook setup"))) return;
  const pick = await vscode.window.showQuickPick(
    [
      { label: "$(shield) Add the PreToolUse hook for Claude Code", detail: "remmap init --pre-tool-hook: adds \"remmap hook pre-tool-use\" to .claude/settings.json (observe mode)", action: "hook" },
      { label: "$(plug) Show how to wrap an MCP server with remmap mcp-guard", detail: "Prints the stdio proxy setup to the RemMap output channel; changes no files", action: "guard" },
    ],
    { title: "RemMap: Set Up MCP Guard / Pre-Tool Hook", placeHolder: "Choose a runtime protection" }
  );
  if (!pick) return;
  if (pick.action === "guard") {
    showText("remmap mcp-guard", mcpGuardInstructions());
    return;
  }
  const folder = firstWorkspaceFolder();
  if (!folder) {
    void vscode.window.showInformationMessage("RemMap: open a folder to set up the pre-tool hook.");
    return;
  }
  const settingsPath = path.join(folder.uri.fsPath, ".claude", "settings.json");
  const confirm = await vscode.window.showWarningMessage(
    "Add the RemMap PreToolUse hook to " + path.relative(folder.uri.fsPath, settingsPath) + "?",
    {
      modal: true,
      detail: "This adds the command \"remmap hook pre-tool-use\" to the PreToolUse hooks in .claude/settings.json and keeps existing settings. The hook runs in observe mode by default: it logs and warns without blocking. Blocking is opt-in with mode = \"enforce\" in the [runtime] section of .remmap.toml.",
    },
    "Add Hook"
  );
  if (confirm !== "Add Hook") return;
  try {
    const outcome = await installPreToolHook(cli!, folder.uri.fsPath);
    output.appendLine("");
    output.appendLine("=== remmap init --pre-tool-hook ===");
    if (outcome.output) output.appendLine(outcome.output);
    output.appendLine(outcome.detail);
    if (outcome.status === "skipped") {
      void vscode.window.showWarningMessage("RemMap: " + outcome.detail);
      return;
    }
    const open = "Open settings.json";
    const choice = await vscode.window.showInformationMessage("RemMap: " + outcome.detail, open);
    if (choice === open && fs.existsSync(outcome.settingsPath)) {
      await vscode.window.showTextDocument(await vscode.workspace.openTextDocument(outcome.settingsPath));
    }
  } catch (err) {
    void vscode.window.showErrorMessage("RemMap: " + (err as Error).message);
  }
}


function formatPackList(packs: Array<string | { id?: string; name?: string; version?: string }> | undefined): string[] {
  if (!Array.isArray(packs)) return [];
  return packs.map((p) => {
    if (typeof p === "string") return p;
    const label = p.id || p.name || "pack";
    return p.version ? label + "@" + p.version : label;
  });
}

/** Run `remmap optimize` on the workspace, publish OPT001-OPT019 diagnostics, and report Deterministic Offload Score. */
async function runOptimizeWorkspaceCommand(): Promise<void> {
  if (!(await requireCliVersion(OPTIMIZE_MIN_VERSION, "AI Optimization and Deterministic Offload Scoring"))) return;
  const folders = vscode.workspace.workspaceFolders;
  if (!folders || folders.length === 0) {
    void vscode.window.showInformationMessage("RemMap: open a workspace folder to run optimization.");
    return;
  }
  let totalFindings = 0;
  let totalTokensSaved = 0;
  let maxOffloadScore = 0;
  output.appendLine("");
  output.appendLine("=== remmap optimize ===");
  for (const folder of folders) {
    try {
      const res = await optimizePath(cli!, folder.uri.fsPath, folder.uri.fsPath);
      const byFile = new Map<string, CliFinding[]>();
      for (const f of res.findings) {
        if (!f.target) continue;
        const abs = path.isAbsolute(f.target) ? f.target : path.resolve(folder.uri.fsPath, f.target);
        const list = byFile.get(abs) ?? [];
        list.push(f);
        byFile.set(abs, list);
      }
      for (const [abs, list] of byFile) {
        const uri = vscode.Uri.file(abs);
        const open = vscode.workspace.textDocuments.find((d) => d.uri.fsPath === abs);
        if (open && open.isDirty) continue;
        publish(uri, open, list);
        totalFindings += list.length;
      }
      const summary = res.optimization_summary;
      const offload = summary?.offload_score ?? 0;
      const tokensPerTurn = summary?.estimated_tokens_saved_per_turn ?? 0;
      const offloadPct = summary?.estimated_deterministic_offload_pct ?? 0;
      if (offload > maxOffloadScore) maxOffloadScore = offload;
      totalTokensSaved += tokensPerTurn;
      output.appendLine("Folder: " + folder.uri.fsPath);
      output.appendLine("  Findings: " + res.findings.length + " | Deterministic Offload Score: " + offload + "/100 (" + offloadPct + "% offloadable)");
      output.appendLine("  Estimated savings: ~" + tokensPerTurn + " tokens/turn (~" + (summary?.tokens_per_10k_turns ?? tokensPerTurn * 10000) + " tokens per 10k turns)");
      if (summary?.routing_recommendation?.summary) {
        output.appendLine("  Routing: " + summary.routing_recommendation.summary);
      }
      for (const e of res.errors ?? []) output.appendLine("  remmap: " + e);
    } catch (err) {
      output.appendLine("Optimization failed for " + folder.uri.fsPath + ": " + (err as Error).message);
      void vscode.window.showWarningMessage("RemMap optimize: " + (err as Error).message);
    }
  }
  updateStatusForActiveEditor();
  const msg =
    "RemMap Optimize: Offload Score " +
    maxOffloadScore +
    "/100 | ~" +
    totalTokensSaved +
    " tokens/turn saved | " +
    totalFindings +
    " finding(s).";
  void vscode.window.showInformationMessage(msg, "Show Output").then((c) => {
    if (c === "Show Output") output.show(true);
  });
}

/** Preview safe deterministic auto-fixes in the RemMap output channel (read-only --dry-run). */
async function runPreviewFixesCommand(): Promise<void> {
  if (!(await detectCli(true))) return;
  const folder = firstWorkspaceFolder();
  if (!folder) {
    void vscode.window.showInformationMessage("RemMap: open a workspace folder to preview auto-fixes.");
    return;
  }
  try {
    const out = await previewFixes(cli!, folder.uri.fsPath, folder.uri.fsPath);
    showText("remmap fix --dry-run (" + folder.name + ")", out || "No deterministic auto-fixes proposed.");
  } catch (err) {
    void vscode.window.showErrorMessage("RemMap preview auto-fixes: " + (err as Error).message);
  }
}

/** Sync live RemMap rulepacks (pulse-threats, ai-optimization) via `remmap rules sync`. */
async function runSyncRulesCommand(): Promise<void> {
  if (!(await requireCliVersion(RULES_SYNC_MIN_VERSION, "Live rulepack sync"))) return;
  try {
    const res = await syncRules(cli!, false);
    const synced = formatPackList(res.synced);
    const cached = formatPackList(res.cached);
    const lines = [
      "Source: " + (res.source_url ?? "https://remmap.com/rules/manifest.json"),
      "Status: " + (res.ok ? "OK" : "FAILED"),
      "Synced packs (" + synced.length + "): " + (synced.length ? synced.join(", ") : "none"),
      "Cached packs (" + cached.length + "): " + (cached.length ? cached.join(", ") : "none"),
    ];
    for (const w of res.warnings ?? []) lines.push("Warning: " + w);
    for (const e of res.errors ?? []) lines.push("Error: " + e);
    showText("remmap rules sync", lines.join("\n"));
    const allPacks = synced.length ? synced : cached;
    const msg = res.ok
      ? "RemMap rules sync: " + (allPacks.length ? allPacks.join(", ") : "up to date") + "."
      : "RemMap rules sync reported errors. See Output for details.";
    void vscode.window.showInformationMessage(msg, "Show Output").then((c) => {
      if (c === "Show Output") output.show(true);
    });
  } catch (err) {
    void vscode.window.showErrorMessage("RemMap rules sync: " + (err as Error).message);
  }
}

/** Run `remmap optimize --mcp-budget --format json` and show ranked server/tool token footprint. */
async function runMcpTokenBudgetCommand(): Promise<void> {
  if (!(await requireCliVersion(MCP_BUDGET_MIN_VERSION, "MCP Token Budget analysis"))) return;
  const folder = firstWorkspaceFolder();
  if (!folder) {
    void vscode.window.showInformationMessage("RemMap: open a workspace folder to analyze MCP token budget.");
    return;
  }
  try {
    const budget = await mcpTokenBudget(cli!, folder.uri.fsPath, folder.uri.fsPath);
    showText("remmap optimize --mcp-budget (" + folder.name + ")", formatMcpBudgetReport(budget));
    const panel = vscode.window.createWebviewPanel(
      "remmapMcpTokenBudget",
      "RemMap: MCP Token Budget (" + folder.name + ")",
      vscode.ViewColumn.Beside,
      { enableScripts: false }
    );
    panel.webview.html = renderMcpBudgetHtml(budget);
  } catch (err) {
    void vscode.window.showErrorMessage("RemMap MCP Token Budget: " + (err as Error).message);
  }
}

/** Generate a self-contained zero-CDN HTML report to a temp file and open it. */
async function runOpenHtmlReportCommand(): Promise<void> {
  if (!(await requireCliVersion(HTML_REPORT_MIN_VERSION, "HTML executive report"))) return;
  const folder = firstWorkspaceFolder();
  if (!folder) {
    void vscode.window.showInformationMessage("RemMap: open a workspace folder to generate an HTML report.");
    return;
  }
  const safeName = folder.name.replace(/[^a-zA-Z0-9._-]/g, "_") || "workspace";
  const outPath = path.join(os.tmpdir(), "remmap-report-" + safeName + "-" + Date.now() + ".html");
  try {
    await generateHtmlReport(cli!, folder.uri.fsPath, outPath, folder.uri.fsPath, scanExtraArgs(true));
    const opened = await vscode.env.openExternal(vscode.Uri.file(outPath));
    output.appendLine("HTML report written to: " + outPath);
    const msg = opened
      ? "RemMap HTML report opened: " + outPath
      : "RemMap HTML report written to " + outPath;
    void vscode.window.showInformationMessage(msg, "Show Output").then((c) => {
      if (c === "Show Output") output.show(true);
    });
  } catch (err) {
    void vscode.window.showErrorMessage("RemMap Open HTML Report: " + (err as Error).message);
  }
}

export async function activate(context: vscode.ExtensionContext): Promise<void> {
  collection = vscode.languages.createDiagnosticCollection(DIAGNOSTIC_SOURCE);
  output = vscode.window.createOutputChannel("RemMap");
  status = vscode.window.createStatusBarItem(vscode.StatusBarAlignment.Right, 100);
  status.command = "remmap.scanWorkspace";
  context.subscriptions.push(collection, output, status);

  const selector: vscode.DocumentSelector = [{ scheme: "file" }];
  context.subscriptions.push(vscode.languages.registerHoverProvider(selector, new HoverProvider()));

  context.subscriptions.push(
    vscode.commands.registerCommand("remmap.scanCurrentFile", async () => {
      const editor = vscode.window.activeTextEditor;
      if (!editor) return;
      if (await detectCli(true)) await scanDocument(editor.document);
    }),
    vscode.commands.registerCommand("remmap.scanWorkspace", () => scanWorkspace()),
    vscode.commands.registerCommand("remmap.scanGitDiff", () => runScanGitDiffCommand()),
    vscode.commands.registerCommand("remmap.explainRule", (ruleId?: string) => runExplainRuleCommand(ruleId)),
    vscode.commands.registerCommand("remmap.initPolicy", () => runInitPolicyCommand()),
    vscode.commands.registerCommand("remmap.writeBaseline", () => runWriteBaselineCommand()),
    vscode.commands.registerCommand("remmap.showOutput", () => output.show()),
    vscode.commands.registerCommand("remmap.setupCli", () => setupCli()),
    vscode.commands.registerCommand("remmap.listModules", () => runListModulesCommand()),
    vscode.commands.registerCommand("remmap.runScanner", () => runScannerCommand()),
    vscode.commands.registerCommand("remmap.exportFindings", () => runExportFindingsCommand()),
    vscode.commands.registerCommand("remmap.showSiemConfig", () => runShowSiemConfigCommand()),
    vscode.commands.registerCommand("remmap.listPacks", () => runListPacksCommand()),
    vscode.commands.registerCommand("remmap.scanAgents", () => runScanAgentsCommand()),
    vscode.commands.registerCommand("remmap.setupRuntimeGuard", () => runSetupRuntimeGuardCommand()),
    vscode.commands.registerCommand("remmap.optimizeWorkspace", () => runOptimizeWorkspaceCommand()),
    vscode.commands.registerCommand("remmap.previewFixes", () => runPreviewFixesCommand()),
    vscode.commands.registerCommand("remmap.syncRules", () => runSyncRulesCommand()),
    vscode.commands.registerCommand("remmap.mcpTokenBudget", () => runMcpTokenBudgetCommand()),
    vscode.commands.registerCommand("remmap.openHtmlReport", () => runOpenHtmlReportCommand())
  );

  context.subscriptions.push(
    vscode.languages.registerCodeActionsProvider({ scheme: "file" }, new FixCodeActionProvider(), {
      providedCodeActionKinds: [vscode.CodeActionKind.QuickFix],
    })
  );

  context.subscriptions.push(
    vscode.window.onDidChangeActiveTextEditor(() => updateStatusForActiveEditor()),
    vscode.workspace.onDidOpenTextDocument((doc) => void scanDocument(doc)),
    vscode.workspace.onDidChangeTextDocument((e) => scheduleScan(e.document)),
    vscode.workspace.onDidSaveTextDocument((doc) => void scanDocument(doc)),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      const key = doc.uri.toString();
      const t = timers.get(key);
      if (t) clearTimeout(t);
      timers.delete(key);
      // Keep workspace results for closed files; only forget the hover cache if nothing is shown.
      if (!collection.has(doc.uri)) findingsByUri.delete(key);
    }),
    vscode.workspace.onDidChangeConfiguration(async (e) => {
      if (!e.affectsConfiguration("remmap")) return;
      if (!isEnabled()) {
        collection.clear();
        findingsByUri.clear();
        return;
      }
      await detectCli(false);
      for (const doc of vscode.workspace.textDocuments) void scanDocument(doc);
    })
  );

  if (await detectCli(false)) {
    for (const doc of vscode.workspace.textDocuments) void scanDocument(doc);
  }
}

export function deactivate(): void {
  for (const t of timers.values()) clearTimeout(t);
  timers.clear();
  findingsByUri.clear();
}
