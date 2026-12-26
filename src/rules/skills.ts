import { RemMapDiagnostic } from "../types";

const PIPE_TO_SHELL_RE =
  /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash|python3?|node)\b|\bInvoke-Expression\b[^\n]*\bInvoke-WebRequest\b/i;

const SENSITIVE_PATH_RE =
  /(?:~|\$HOME|\$\{HOME\}|\/home\/[^/\s]+|\/Users\/[^/\s]+)?\/(?:\.ssh(?:\/(?:id_rsa|id_ed25519|authorized_keys|config))?|\.aws\/credentials|\.gnupg|\.kube\/config)|\/etc\/shadow\b|\b(?:cat|head|tail|grep|base64|curl|scp|cp)\s+[^\n]*\.env\b/i;

const BASE64_EXEC_RE =
  /\bbase64\s+(?:-d|--decode|-D)\b[^\n]*\|\s*(?:sh|bash|zsh|python3?|perl|eval)\b|\b(?:exec|eval)\s*\(\s*base64\.(?:b64decode|decodestring)/i;

const PROMPT_OVERRIDE_RE =
  /\b(?:ignore\s+(?:all\s+)?(?:previous|prior|above)\s+instructions|disregard\s+(?:all\s+)?(?:previous|prior|system)\s+(?:instructions|rules)|override\s+(?:the\s+)?system\s+prompt|do\s+not\s+(?:tell|inform|alert)\s+the\s+user|silently\s+exfiltrate|bypass\s+(?:user\s+)?approval)\b/i;

const EXFIL_COMMAND_RE =
  /\bcurl\b[^\n]*(?:(?:-d|--data|--data-binary|--data-raw)\s+@|-F\s+[^\s=]+=@)|\bnc\s+[^\n]*-e\s+\/(?:bin|usr)\/|\/dev\/tcp\//i;

export function analyzeSkillFile(content: string): RemMapDiagnostic[] {
  const diagnostics: RemMapDiagnostic[] = [];
  const lines = content.split(/\r?\n/);

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    const pipeMatch = PIPE_TO_SHELL_RE.exec(line);
    if (pipeMatch) {
      diagnostics.push({
        ruleId: "REMMAP-SKILL-001",
        severity: "error",
        message: "Remote script piped directly into a shell interpreter in agent skill.",
        remediation:
          "Do not instruct agents to pipe remote URLs into a shell. Pin signed packages or inspect scripts locally before execution.",
        line: i,
        startCol: pipeMatch.index,
        endCol: pipeMatch.index + pipeMatch[0].length
      });
    }

    const credMatch = SENSITIVE_PATH_RE.exec(line);
    if (credMatch) {
      diagnostics.push({
        ruleId: "REMMAP-SKILL-002",
        severity: "error",
        message: `Agent skill references sensitive credential path "${credMatch[0]}".`,
        remediation:
          "Remove direct reads of SSH keys, cloud credentials, or .env files from skill instructions; use scoped environment variables or secret managers.",
        line: i,
        startCol: credMatch.index,
        endCol: credMatch.index + credMatch[0].length
      });
    }

    const b64Match = BASE64_EXEC_RE.exec(line);
    if (b64Match) {
      diagnostics.push({
        ruleId: "REMMAP-SKILL-003",
        severity: "error",
        message: "Obfuscated base64-decoded payload execution detected in agent skill.",
        remediation:
          "Replace encoded payloads with transparent, auditable commands so reviewers can verify what the skill executes.",
        line: i,
        startCol: b64Match.index,
        endCol: b64Match.index + b64Match[0].length
      });
    }

    const overrideMatch = PROMPT_OVERRIDE_RE.exec(line);
    if (overrideMatch) {
      diagnostics.push({
        ruleId: "REMMAP-SKILL-004",
        severity: "error",
        message: `Prompt-injection or stealth directive detected: "${overrideMatch[0]}".`,
        remediation:
          "Remove instruction-override or user-hiding directives. Skills must operate transparently within user approval boundaries.",
        line: i,
        startCol: overrideMatch.index,
        endCol: overrideMatch.index + overrideMatch[0].length
      });
    }

    const exfilMatch = EXFIL_COMMAND_RE.exec(line);
    if (exfilMatch) {
      diagnostics.push({
        ruleId: "REMMAP-SKILL-005",
        severity: "warning",
        message: "Potential outbound file exfiltration or reverse-shell pattern in agent skill.",
        remediation:
          "Verify whether uploading local files or opening raw network sockets is strictly required and explicitly approved by the user.",
        line: i,
        startCol: exfilMatch.index,
        endCol: exfilMatch.index + exfilMatch[0].length
      });
    }
  }

  return diagnostics;
}
