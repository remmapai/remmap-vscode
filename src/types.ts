export type Severity = "error" | "warning" | "info";

export type FileKind =
  | "mcp"
  | "skill"
  | "workflow"
  | "dockerfile"
  | "terraform"
  | "iam"
  | "kubernetes"
  | "unknown";

export interface QuickFixSpec {
  title: string;
  replacement: string;
  startLine: number;
  startCol: number;
  endLine: number;
  endCol: number;
}

export interface RemMapDiagnostic {
  ruleId: string;
  severity: Severity;
  message: string;
  remediation: string;
  line: number; // 0-based
  startCol: number; // 0-based
  endCol: number; // 0-based
  quickFix?: QuickFixSpec;
}
