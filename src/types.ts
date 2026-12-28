/** Finding shape returned by `remmap scan <target> --format json` (flagship remmap >= 0.4). */
export interface CliFinding {
  rule_id: string;
  scanner?: string;
  title?: string;
  message?: string;
  severity: string;
  target?: string;
  line?: number | null;
  evidence?: string;
  remediation?: string;
  cwe?: string[];
  owasp_agentic?: string[];
  owasp_mcp?: string[];
  mitre_atlas?: string[];
  help_uri?: string;
}

export interface CliScanResult {
  tool?: string;
  version?: string;
  files_scanned?: number;
  errors?: string[];
  findings: CliFinding[];
}

/** Rule metadata returned by `remmap rules --format json`. */
export interface CliRule {
  rule_id: string;
  scanner?: string;
  severity?: string;
  title?: string;
  help_uri?: string;
}
