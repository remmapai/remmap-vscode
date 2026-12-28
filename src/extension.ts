import * as vscode from "vscode";
import * as path from "path";
import {
  MIN_CLI_VERSION,
  compareVersions,
  dedupeFindings,
  getCliVersion,
  loadRules,
  mirrorRelativePath,
  resolveCli,
  scanBuffer,
  scanPath,
} from "./cli";
import { CliFinding, CliRule } from "./types";

const DIAGNOSTIC_SOURCE = "RemMap";
const DOCS_URL = "https://remmap.com/tools";
const INSTALL_HINT = "Install the remmap CLI (for example: uv tool install remmap, pipx install remmap, or brew install remmapai/tap/remmap), then run \"RemMap: Scan Current File\" again.";

interface StoredFinding {
  finding: CliFinding;
  line: number; // 0-based
}

let collection: vscode.DiagnosticCollection;
let output: vscode.OutputChannel;
let status: vscode.StatusBarItem;
let cliPath: string | undefined;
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
  cliPath = resolveCli(config().get<string>("executablePath", "remmap"));
  cliVersion = undefined;
  rules = new Map();
  if (!cliPath) {
    cliProblem = "remmap CLI not found";
    setStatus("$(warning) RemMap: CLI not found", INSTALL_HINT, true);
    if (notify) {
      void vscode.window
        .showWarningMessage(`RemMap: the remmap CLI was not found. ${INSTALL_HINT}`, "Open Settings")
        .then((choice) => {
          if (choice === "Open Settings") void vscode.commands.executeCommand("workbench.action.openSettings", "remmap.executablePath");
        });
    }
    return false;
  }
  try {
    cliVersion = await getCliVersion(cliPath);
    if (!cliVersion || compareVersions(cliVersion, MIN_CLI_VERSION) < 0) {
      cliProblem = `remmap ${cliVersion ?? "(unknown version)"} is older than ${MIN_CLI_VERSION}`;
      setStatus("$(warning) RemMap: update CLI", `${cliProblem}. Upgrade the remmap CLI to ${MIN_CLI_VERSION} or newer.`, true);
      if (notify) void vscode.window.showWarningMessage(`RemMap: ${cliProblem}. Upgrade the remmap CLI.`);
      return false;
    }
    rules = await loadRules(cliPath);
  } catch (err) {
    cliProblem = `could not run ${cliPath}: ${(err as Error).message}`;
    setStatus("$(warning) RemMap: CLI error", cliProblem, true);
    output.appendLine(cliProblem);
    return false;
  }
  cliProblem = undefined;
  setStatus(`$(shield) RemMap ${cliVersion}`, `Using remmap ${cliVersion} at ${cliPath} (${rules.size} rules). Click to scan the workspace.`);
  return true;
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
  collection.set(uri, diags);
}

async function scanDocument(document: vscode.TextDocument): Promise<void> {
  if (document.uri.scheme !== "file") return;
  if (!isEnabled()) {
    clearDocument(document);
    return;
  }
  if (!cliPath || cliProblem) return;
  if (Buffer.byteLength(document.getText(), "utf8") > 5 * 1024 * 1024) return;
  const key = document.uri.toString();
  const gen = (generations.get(key) ?? 0) + 1;
  generations.set(key, gen);
  const folder = vscode.workspace.getWorkspaceFolder(document.uri);
  const rel = mirrorRelativePath(document.uri.fsPath, folder?.uri.fsPath, path.basename(document.uri.fsPath));
  const version = document.version;
  try {
    const result = await scanBuffer(cliPath, document.getText(), rel);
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
      const result = await scanPath(cliPath!, folder.uri.fsPath, folder.uri.fsPath);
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
    vscode.commands.registerCommand("remmap.showOutput", () => output.show())
  );

  context.subscriptions.push(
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
