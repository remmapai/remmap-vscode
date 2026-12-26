import * as vscode from "vscode";
import { analyzeDocument, detectFileKind } from "./rules";
import { RemMapDiagnostic, Severity } from "./types";

const DIAGNOSTIC_SOURCE = "RemMap";
const DOCS_URL = "https://remmap.com/tools";

const diagnosticsByUri = new Map<string, RemMapDiagnostic[]>();

function toVsCodeSeverity(severity: Severity): vscode.DiagnosticSeverity {
  switch (severity) {
    case "error":
      return vscode.DiagnosticSeverity.Error;
    case "warning":
      return vscode.DiagnosticSeverity.Warning;
    default:
      return vscode.DiagnosticSeverity.Information;
  }
}

function getDisabledRules(): Set<string> {
  const cfg = vscode.workspace.getConfiguration("remmap");
  const list = cfg.get<string[]>("disabledRules", []);
  return new Set(list.map((r) => r.trim().toUpperCase()));
}

function isEnabled(): boolean {
  const cfg = vscode.workspace.getConfiguration("remmap");
  return cfg.get<boolean>("enable", true);
}

function scanDocument(
  document: vscode.TextDocument,
  collection: vscode.DiagnosticCollection
): void {
  if (!isEnabled()) {
    collection.delete(document.uri);
    diagnosticsByUri.delete(document.uri.toString());
    return;
  }

  if (detectFileKind(document.uri.fsPath) === "unknown") {
    collection.delete(document.uri);
    diagnosticsByUri.delete(document.uri.toString());
    return;
  }

  const findings = analyzeDocument(
    document.uri.fsPath,
    document.getText(),
    getDisabledRules()
  );
  diagnosticsByUri.set(document.uri.toString(), findings);

  const vsDiagnostics = findings.map((f) => {
    const range = new vscode.Range(
      new vscode.Position(f.line, Math.max(0, f.startCol)),
      new vscode.Position(f.line, Math.max(f.startCol + 1, f.endCol))
    );
    const diag = new vscode.Diagnostic(range, f.message, toVsCodeSeverity(f.severity));
    diag.source = DIAGNOSTIC_SOURCE;
    diag.code = {
      value: f.ruleId,
      target: vscode.Uri.parse(DOCS_URL)
    };
    return diag;
  });

  collection.set(document.uri, vsDiagnostics);
}

class RemMapHoverProvider implements vscode.HoverProvider {
  provideHover(
    document: vscode.TextDocument,
    position: vscode.Position
  ): vscode.Hover | undefined {
    const findings = diagnosticsByUri.get(document.uri.toString());
    if (!findings || findings.length === 0) return undefined;

    const matching = findings.filter(
      (f) =>
        f.line === position.line &&
        position.character >= f.startCol &&
        position.character <= Math.max(f.startCol + 1, f.endCol)
    );
    if (matching.length === 0) return undefined;

    const md = new vscode.MarkdownString();
    md.isTrusted = false;
    for (const f of matching) {
      md.appendMarkdown(
        "**RemMap (" +
          f.ruleId +
          ")** — " +
          f.message +
          "\n\n**Remediation:** " +
          f.remediation +
          "\n\n[RemMap Security Tools](" +
          DOCS_URL +
          ")\n\n"
      );
    }
    return new vscode.Hover(md);
  }
}

class RemMapCodeActionProvider implements vscode.CodeActionProvider {
  static readonly providedCodeActionKinds = [vscode.CodeActionKind.QuickFix];

  provideCodeActions(
    document: vscode.TextDocument,
    range: vscode.Range
  ): vscode.CodeAction[] {
    const findings = diagnosticsByUri.get(document.uri.toString());
    if (!findings || findings.length === 0) return [];

    const actions: vscode.CodeAction[] = [];
    for (const f of findings) {
      if (!f.quickFix) continue;
      if (f.line < range.start.line || f.line > range.end.line) continue;

      const fix = new vscode.CodeAction(
        `RemMap: ${f.quickFix.title}`,
        vscode.CodeActionKind.QuickFix
      );
      const edit = new vscode.WorkspaceEdit();
      edit.replace(
        document.uri,
        new vscode.Range(
          new vscode.Position(f.quickFix.startLine, f.quickFix.startCol),
          new vscode.Position(f.quickFix.endLine, f.quickFix.endCol)
        ),
        f.quickFix.replacement
      );
      fix.edit = edit;
      fix.isPreferred = true;
      actions.push(fix);
    }

    return actions;
  }
}

export function activate(context: vscode.ExtensionContext): void {
  const collection = vscode.languages.createDiagnosticCollection(DIAGNOSTIC_SOURCE);
  context.subscriptions.push(collection);

  const selector: vscode.DocumentSelector = [
    { scheme: "file", pattern: "**/*" }
  ];

  context.subscriptions.push(
    vscode.languages.registerHoverProvider(selector, new RemMapHoverProvider()),
    vscode.languages.registerCodeActionsProvider(
      selector,
      new RemMapCodeActionProvider(),
      { providedCodeActionKinds: RemMapCodeActionProvider.providedCodeActionKinds }
    )
  );

  context.subscriptions.push(
    vscode.commands.registerCommand("remmap.scanCurrentFile", () => {
      const editor = vscode.window.activeTextEditor;
      if (editor) {
        scanDocument(editor.document, collection);
      }
    })
  );

  context.subscriptions.push(
    vscode.workspace.onDidOpenTextDocument((doc) => scanDocument(doc, collection)),
    vscode.workspace.onDidChangeTextDocument((e) => scanDocument(e.document, collection)),
    vscode.workspace.onDidSaveTextDocument((doc) => scanDocument(doc, collection)),
    vscode.workspace.onDidCloseTextDocument((doc) => {
      collection.delete(doc.uri);
      diagnosticsByUri.delete(doc.uri.toString());
    }),
    vscode.workspace.onDidChangeConfiguration((e) => {
      if (e.affectsConfiguration("remmap")) {
        for (const doc of vscode.workspace.textDocuments) {
          scanDocument(doc, collection);
        }
      }
    })
  );

  for (const doc of vscode.workspace.textDocuments) {
    scanDocument(doc, collection);
  }
}

export function deactivate(): void {
  diagnosticsByUri.clear();
}
