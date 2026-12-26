import { RemMapDiagnostic } from "../types";

const PIPE_TO_SHELL_RE = /\b(?:curl|wget)\b[^\n|]*\|\s*(?:sudo\s+)?(?:sh|bash|zsh|dash)\b/i;

const SECRET_ENV_ARG_RE =
  /^\s*(?:ENV|ARG)\s+([A-Za-z_][A-Za-z0-9_]*)(?:=|\s+)(.+)$/i;

const SECRET_NAME_RE =
  /(?:SECRET|TOKEN|API_?KEY|PASSWORD|PASSWD|PRIVATE_?KEY|ACCESS_?KEY)/i;

const PLACEHOLDER_RE =
  /^(?:""|''|\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|YOUR_[A-Z0-9_]+|CHANGEME|REPLACE_ME)$/i;

const CHMOD_777_RE = /\bchmod\s+(?:-[A-Za-z]+\s+)*(?:0?777|a\+rwx)\b/;

export function analyzeDockerfile(content: string): RemMapDiagnostic[] {
  const diagnostics: RemMapDiagnostic[] = [];
  const lines = content.split(/\r?\n/);

  const stageAliases = new Set<string>();
  let lastFromLine = -1;
  let lastFromIsScratch = false;
  let lastStageHasNonRootUser = false;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#")) continue;

    // 1. FROM base image pinning
    const fromMatch = /^\s*FROM\s+(?:--platform=\S+\s+)?(\S+)(?:\s+AS\s+(\S+))?/i.exec(line);
    if (fromMatch) {
      const imageRef = fromMatch[1];
      const alias = fromMatch[2];
      if (alias) {
        stageAliases.add(alias.toLowerCase());
      }

      lastFromLine = i;
      lastFromIsScratch = imageRef.toLowerCase() === "scratch";
      lastStageHasNonRootUser = false;

      if (!lastFromIsScratch && !stageAliases.has(imageRef.toLowerCase()) && !imageRef.startsWith("$")) {
        const hasDigest = imageRef.includes("@sha256:");
        const colonIdx = imageRef.lastIndexOf(":");
        const slashIdx = imageRef.lastIndexOf("/");
        const hasTag = colonIdx > slashIdx;
        const tag = hasTag ? imageRef.slice(colonIdx + 1) : "";

        if (!hasDigest && (!hasTag || tag.toLowerCase() === "latest")) {
          const startCol = line.indexOf(imageRef);
          diagnostics.push({
            ruleId: "REMMAP-DOCKER-001",
            severity: "warning",
            message: `Base image "${imageRef}" is not pinned to a specific version tag or sha256 digest.`,
            remediation:
              'Pin the base image to an explicit version tag or immutable digest (for example, "node:22.12-alpine@sha256:...").',
            line: i,
            startCol,
            endCol: startCol + imageRef.length
          });
        }
      }
      continue;
    }

    // 2. USER root check
    const userMatch = /^\s*USER\s+(\S+)/i.exec(line);
    if (userMatch) {
      const userVal = userMatch[1].split(":")[0].toLowerCase();
      if (userVal === "root" || userVal === "0") {
        lastStageHasNonRootUser = false;
        const startCol = line.indexOf(userMatch[1]);
        diagnostics.push({
          ruleId: "REMMAP-DOCKER-002",
          severity: "warning",
          message: 'Container runs as privileged "root" user.',
          remediation: "Create and switch to a dedicated non-root user (for example, USER appuser or USER 10001).",
          line: i,
          startCol,
          endCol: startCol + userMatch[1].length
        });
      } else {
        lastStageHasNonRootUser = true;
      }
      continue;
    }

    // 3. Pipe to shell in RUN
    if (/^\s*RUN\b/i.test(line) || PIPE_TO_SHELL_RE.test(line)) {
      const pipeMatch = PIPE_TO_SHELL_RE.exec(line);
      if (pipeMatch) {
        diagnostics.push({
          ruleId: "REMMAP-DOCKER-003",
          severity: "error",
          message: "Remote script piped directly into a shell during image build.",
          remediation:
            "Download the installer, verify its SHA-256 checksum, and then execute it instead of piping directly to sh/bash.",
          line: i,
          startCol: pipeMatch.index,
          endCol: pipeMatch.index + pipeMatch[0].length
        });
      }
    }

    // 4. Hardcoded secrets in ENV / ARG
    const envArgMatch = SECRET_ENV_ARG_RE.exec(line);
    if (envArgMatch) {
      const [, varName, rawVal] = envArgMatch;
      const cleanVal = rawVal.trim().replace(/^['"]|['"]$/g, "");
      if (SECRET_NAME_RE.test(varName) && cleanVal.length > 0 && !PLACEHOLDER_RE.test(cleanVal)) {
        const startCol = line.indexOf(varName);
        diagnostics.push({
          ruleId: "REMMAP-DOCKER-004",
          severity: "error",
          message: `Hardcoded secret in Dockerfile ENV/ARG "${varName}" is baked into image layers.`,
          remediation:
            "Remove the literal secret and use BuildKit secret mounts (--mount=type=secret) or runtime environment injection.",
          line: i,
          startCol,
          endCol: line.length
        });
      }
    }

    // 5. ADD with remote URL
    const addUrlMatch = /^\s*ADD\s+(?:--\S+\s+)*(https?:\/\/\S+)/i.exec(line);
    if (addUrlMatch) {
      const url = addUrlMatch[1];
      const startCol = line.indexOf(url);
      diagnostics.push({
        ruleId: "REMMAP-DOCKER-005",
        severity: "warning",
        message: `Dockerfile ADD fetches remote URL "${url}" without checksum verification.`,
        remediation:
          "Use RUN with curl/wget and explicit sha256sum verification, or COPY verified local artifacts.",
        line: i,
        startCol,
        endCol: startCol + url.length
      });
    }

    // 6. chmod 777
    const chmodMatch = CHMOD_777_RE.exec(line);
    if (chmodMatch) {
      const replaced = chmodMatch[0].replace(/0?777|a\+rwx/, "755");
      diagnostics.push({
        ruleId: "REMMAP-DOCKER-006",
        severity: "warning",
        message: "World-writable permissions (chmod 777 / a+rwx) weaken container isolation.",
        remediation: "Use least-privilege permissions such as chmod 755 for executables or chmod 644 for data files.",
        line: i,
        startCol: chmodMatch.index,
        endCol: chmodMatch.index + chmodMatch[0].length,
        quickFix: {
          title: `Replace with "${replaced}"`,
          replacement: replaced,
          startLine: i,
          startCol: chmodMatch.index,
          endLine: i,
          endCol: chmodMatch.index + chmodMatch[0].length
        }
      });
    }
  }

  if (lastFromLine >= 0 && !lastFromIsScratch && !lastStageHasNonRootUser) {
    const alreadyFlaggedRoot = diagnostics.some(
      (d) => d.ruleId === "REMMAP-DOCKER-002" && d.line > lastFromLine
    );
    if (!alreadyFlaggedRoot) {
      diagnostics.push({
        ruleId: "REMMAP-DOCKER-002",
        severity: "warning",
        message: "Final Dockerfile stage has no non-root USER instruction; container defaults to root.",
        remediation: "Add a non-root USER instruction (for example, USER 10001) before ENTRYPOINT/CMD.",
        line: lastFromLine,
        startCol: 0,
        endCol: lines[lastFromLine].length
      });
    }
  }

  return diagnostics;
}
