import { RemMapDiagnostic } from "../types";

interface SecretPattern {
  label: string;
  regex: RegExp;
}

const SECRET_PATTERNS: SecretPattern[] = [
  { label: "AWS Access Key ID", regex: /\b(?:AKIA|ASIA)[0-9A-Z]{16}\b/g },
  { label: "GitHub Personal Access Token", regex: /\b(?:ghp_[A-Za-z0-9]{36}|github_pat_[A-Za-z0-9_]{22,})\b/g },
  { label: "xAI API key", regex: /\bxai-[A-Za-z0-9_-]{20,}\b/g },
  { label: "API secret key (sk-)", regex: /\bsk-(?:proj-|ant-|live-|test-)?[A-Za-z0-9_-]{20,}\b/g },
  { label: "Google API key", regex: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { label: "PEM private key", regex: /-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----/g }
];

const COMMENT_LINE_RE = /^\s*(?:#|\/\/|\/\*)/;

export function scanHardcodedSecrets(content: string): RemMapDiagnostic[] {
  const diagnostics: RemMapDiagnostic[] = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    if (COMMENT_LINE_RE.test(line)) continue;

    for (const pattern of SECRET_PATTERNS) {
      pattern.regex.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = pattern.regex.exec(line)) !== null) {
        const value = match[0];
        if (/^(?:YOUR_|REPLACE_ME|CHANGE_?ME|DUMMY|PLACEHOLDER)/i.test(value)) {
          continue;
        }
        diagnostics.push({
          ruleId: "SECRET_HARDCODED_KEY",
          severity: "error",
          message: `Hardcoded ${pattern.label} detected in configuration file.`,
          remediation:
            "Remove the hardcoded credential immediately, rotate the exposed key, and inject secrets via a secrets manager or environment reference.",
          line: i,
          startCol: match.index,
          endCol: match.index + value.length
        });
      }
    }
  }

  return diagnostics;
}
