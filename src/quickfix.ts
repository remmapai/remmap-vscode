import { QuickFixSpec, RemMapDiagnostic } from "./types";

export function findQuickFixesForRange(
  diagnostics: readonly RemMapDiagnostic[],
  startLine: number,
  endLine: number
): QuickFixSpec[] {
  const fixes: QuickFixSpec[] = [];
  for (const diag of diagnostics) {
    if (!diag.quickFix) continue;
    if (diag.line < startLine || diag.line > endLine) continue;
    fixes.push(diag.quickFix);
  }
  return fixes;
}

export function applyQuickFix(content: string, fix: QuickFixSpec): string {
  const eol = content.includes("\r\n") ? "\r\n" : "\n";
  const lines = content.split(/\r?\n/);
  if (
    fix.startLine < 0 ||
    fix.endLine >= lines.length ||
    fix.startLine > fix.endLine
  ) {
    return content;
  }

  const prefix = lines[fix.startLine].slice(0, Math.max(0, fix.startCol));
  const suffix = lines[fix.endLine].slice(Math.max(0, fix.endCol));
  const replaced = (prefix + fix.replacement + suffix).split(/\r?\n/);

  lines.splice(fix.startLine, fix.endLine - fix.startLine + 1, ...replaced);
  return lines.join(eol);
}
