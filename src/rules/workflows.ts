import { RemMapDiagnostic } from "../types";

const FULL_SHA_RE = /^[0-9a-f]{40}$/i;

const UNTRUSTED_EXPRESSION_RE =
  /\$\{\{\s*(?:github\.event\.(?:issue\.(?:title|body)|pull_request\.(?:title|body|head\.(?:ref|label))|comment\.body|review\.body|review_comment\.body|discussion\.(?:title|body)|pages\[[^\]]+\]\.page_name|commits\[[^\]]+\]\.message|head_commit\.message)|github\.head_ref)\s*\}\}/g;

const SECRET_IN_CMD_RE =
  /\b(?:echo|printf|curl|wget|env|printenv)\b[^\n]*\$\{\{\s*secrets\.[A-Za-z0-9_]+\s*\}\}/i;

export function analyzeWorkflow(content: string): RemMapDiagnostic[] {
  const diagnostics: RemMapDiagnostic[] = [];
  const lines = content.split(/\r?\n/);

  const usesPullRequestTarget = /^\s*(?:-\s*)?pull_request_target\b/m.test(content) ||
    /^\s*on\s*:\s*\[[^\]]*\bpull_request_target\b/m.test(content);

  let inRunBlock = false;
  let runIndent = -1;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();

    if (trimmed.startsWith("#")) {
      continue;
    }

    const indent = line.search(/\S/);

    if (inRunBlock) {
      if (trimmed.length > 0 && indent <= runIndent) {
        inRunBlock = false;
        runIndent = -1;
      }
    }

    const runLineMatch = /^(\s*(?:-\s*)?)run\s*:\s*(.*)$/.exec(line);
    let checkRunContent: string | null = null;
    if (runLineMatch) {
      const rest = runLineMatch[2].trim();
      if (rest === "|" || rest === ">" || rest === "|-" || rest === ">-" || rest === "|+" || rest === ">+") {
        inRunBlock = true;
        runIndent = line.indexOf("run");
      } else {
        checkRunContent = line;
      }
    } else if (inRunBlock) {
      checkRunContent = line;
    }

    // 1. Unpinned third-party action (uses: owner/repo@ref)
    const usesMatch = /^\s*(?:-\s*)?uses\s*:\s*['"]?([^\s'"#]+)['"]?/.exec(line);
    if (usesMatch) {
      const refSpec = usesMatch[1];
      if (!refSpec.startsWith("./") && !refSpec.startsWith("docker://")) {
        const atIdx = refSpec.lastIndexOf("@");
        if (atIdx > 0) {
          const ref = refSpec.slice(atIdx + 1);
          if (!FULL_SHA_RE.test(ref)) {
            const startCol = line.indexOf(refSpec);
            const hasPinReminder = /#\s*TODO:\s*pin\b/i.test(line);
            diagnostics.push({
              ruleId: "REMMAP-GHA-001",
              severity: "warning",
              message: `Action "${refSpec}" is not pinned to a full 40-character commit SHA.`,
              remediation:
                "Pin third-party GitHub Actions to an immutable 40-character commit SHA (with the version tag in a trailing comment).",
              line: i,
              startCol,
              endCol: startCol + refSpec.length,
              quickFix: !hasPinReminder
                ? {
                    title: `Add SHA-pinning reminder comment for "${refSpec}"`,
                    replacement: `${line.trimEnd()} # TODO: pin ${refSpec} to full 40-char commit SHA`,
                    startLine: i,
                    startCol: 0,
                    endLine: i,
                    endCol: line.length
                  }
                : undefined
            });
          }
        }
      }
    }

    // 2. pull_request_target with untrusted PR head checkout
    if (usesPullRequestTarget) {
      const prHeadMatch =
        /ref\s*:\s*['"]?\$\{\{\s*github\.event\.pull_request\.head\.(?:sha|ref)\s*\}\}['"]?/.exec(line);
      if (prHeadMatch) {
        diagnostics.push({
          ruleId: "REMMAP-GHA-002",
          severity: "error",
          message: "Checking out untrusted PR head code inside a pull_request_target workflow enables privilege escalation.",
          remediation:
            "Use the standard pull_request trigger for untrusted code builds, or avoid executing code checked out from the fork head.",
          line: i,
          startCol: prHeadMatch.index,
          endCol: prHeadMatch.index + prHeadMatch[0].length
        });
      }
    }

    // 3 & 5. Untrusted expression injection and secrets in run:
    if (checkRunContent !== null) {
      UNTRUSTED_EXPRESSION_RE.lastIndex = 0;
      let exprMatch: RegExpExecArray | null;
      while ((exprMatch = UNTRUSTED_EXPRESSION_RE.exec(checkRunContent)) !== null) {
        diagnostics.push({
          ruleId: "REMMAP-GHA-003",
          severity: "error",
          message: `Untrusted GitHub context expression "${exprMatch[0]}" interpolated directly in a shell run block.`,
          remediation:
            "Pass untrusted event fields through an intermediate step env: variable and quote the variable in shell commands.",
          line: i,
          startCol: exprMatch.index,
          endCol: exprMatch.index + exprMatch[0].length
        });
      }

      const secretMatch = SECRET_IN_CMD_RE.exec(checkRunContent);
      if (secretMatch) {
        diagnostics.push({
          ruleId: "REMMAP-GHA-005",
          severity: "error",
          message: "GitHub secret interpolated directly into a shell command (echo/curl/wget).",
          remediation:
            "Pass secrets through step env: variables instead of interpolating them directly into shell command lines or echo statements.",
          line: i,
          startCol: secretMatch.index,
          endCol: secretMatch.index + secretMatch[0].length
        });
      }
    }

    // 4. Overly broad permissions: write-all
    const permMatch = /^(\s*)permissions\s*:\s*write-all\b/.exec(line);
    if (permMatch) {
      const lead = permMatch[1];
      const startCol = lead.length;
      diagnostics.push({
        ruleId: "REMMAP-GHA-004",
        severity: "error",
        message: 'Workflow grants overly broad "permissions: write-all" to GITHUB_TOKEN.',
        remediation:
          'Restrict GITHUB_TOKEN permissions to least privilege (for example, "permissions: { contents: read }").',
        line: i,
        startCol,
        endCol: line.length,
        quickFix: {
          title: 'Replace with least-privilege "permissions: contents: read"',
          replacement: `permissions:\n${lead}  contents: read`,
          startLine: i,
          startCol,
          endLine: i,
          endCol: line.length
        }
      });
    }

    // 5. ARTEX / AOF bulk secret dump (toJSON(secrets)) or /app/data/tasks/ exfiltration path
    const toJsonSecretsMatch = /toJSON\s*\(\s*secrets\s*\)/i.exec(line);
    if (toJsonSecretsMatch) {
      diagnostics.push({
        ruleId: "REMMAP-GHA-006",
        severity: "error",
        message: "Bulk secret serialization via toJSON(secrets) detected (ARTEX / AOF secret exfiltration pattern).",
        remediation:
          "Never dump the entire secrets context with toJSON(secrets); pass only individual required secrets via step env: variables.",
        line: i,
        startCol: toJsonSecretsMatch.index,
        endCol: toJsonSecretsMatch.index + toJsonSecretsMatch[0].length
      });
    } else {
      const artexPathMatch = /\/app\/data\/tasks\//i.exec(line);
      if (artexPathMatch) {
        diagnostics.push({
          ruleId: "REMMAP-GHA-006",
          severity: "error",
          message: "ARTEX Agentic Offensive Framework task output path (/app/data/tasks/) detected in workflow.",
          remediation:
            "Remove unauthorized /app/data/tasks/ exfiltration paths and audit recent commits and runner credentials.",
          line: i,
          startCol: artexPathMatch.index,
          endCol: artexPathMatch.index + artexPathMatch[0].length
        });
      }
    }

    // 6. ARTEX disposable self-hosted runner label (grw<digits>)
    const grwRunnerMatch = /^\s*(?:runs-on\s*:\s*(?:\[[^\]]*)?|[-*]\s*)['"]?(grw\d{2,})['"]?/i.exec(line);
    if (grwRunnerMatch) {
      const label = grwRunnerMatch[1];
      const startCol = line.indexOf(label);
      diagnostics.push({
        ruleId: "REMMAP-GHA-007",
        severity: "error",
        message: `Suspicious disposable self-hosted runner label "${label}" (ARTEX AOF supply-chain pattern).`,
        remediation:
          "Use GitHub-hosted runners (e.g. ubuntu-latest) or explicitly vetted organization-managed self-hosted runner groups.",
        line: i,
        startCol,
        endCol: startCol + label.length
      });
    }
  }

  return diagnostics;
}
