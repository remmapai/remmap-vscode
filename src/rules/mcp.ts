import { RemMapDiagnostic } from "../types";

const KNOWN_SECRET_VALUE_PATTERNS: RegExp[] = [
  /\bsk-[A-Za-z0-9_-]{16,}\b/,
  /\bsk-ant-[A-Za-z0-9_-]{16,}\b/,
  /\bghp_[A-Za-z0-9]{20,}\b/,
  /\bgho_[A-Za-z0-9]{20,}\b/,
  /\bgithub_pat_[A-Za-z0-9_]{20,}\b/,
  /\bxox[baprs]-[A-Za-z0-9-]{12,}\b/,
  /\bAKIA[0-9A-Z]{16}\b/,
  /\bAIza[0-9A-Za-z_-]{30,}\b/,
  /\bglpat-[A-Za-z0-9_-]{16,}\b/,
  /\bnpm_[A-Za-z0-9]{20,}\b/,
  /\bSG\.[A-Za-z0-9_-]{16,}\.[A-Za-z0-9_-]{16,}\b/
];

const SECRET_KEY_RE =
  /(?:API_?KEY|ACCESS_?TOKEN|AUTH_?TOKEN|SECRET_?KEY|CLIENT_?SECRET|PRIVATE_?KEY|PASSWORD|BEARER|PAT|TOKEN)$/i;

const PLACEHOLDER_RE =
  /^(?:\$\{[^}]+\}|\$[A-Z_][A-Z0-9_]*|<[^>]+>|YOUR_[A-Z0-9_]+|REPLACE_ME|CHANGEME|TODO|EXAMPLE.*|DUMMY.*|TEST_?PLACEHOLDER|)$/i;

const SHELL_META_RE = /(?:\|\s*(?:sh|bash|zsh|dash|pwsh|cmd)\b|;|&&|\|\||`|\$\([^)]+\))/;

const BROAD_ROOT_VALUES = new Set([
  "/",
  "~",
  "~/",
  "$HOME",
  "${HOME}",
  "/Users",
  "/home",
  "C:\\",
  "C:/"
]);

function isLocalUrl(rawUrl: string): boolean {
  return /^https?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i.test(rawUrl) ||
    /^wss?:\/\/(?:localhost|127\.0\.0\.1|\[::1\])(?::\d+)?(?:\/|$)/i.test(rawUrl);
}

function isPinnedPackage(pkg: string): boolean {
  if (pkg.startsWith("@")) {
    const slash = pkg.indexOf("/");
    if (slash === -1) return false;
    const at = pkg.indexOf("@", slash + 1);
    if (at === -1) return false;
    const ver = pkg.slice(at + 1);
    return ver.length > 0 && ver !== "latest" && ver !== "next";
  }
  const at = pkg.indexOf("@");
  if (at === -1) return false;
  const ver = pkg.slice(at + 1);
  return ver.length > 0 && ver !== "latest" && ver !== "next";
}

function findStringSpan(lineText: string, needle: string): { startCol: number; endCol: number } {
  const idx = lineText.indexOf(needle);
  if (idx >= 0) {
    return { startCol: idx, endCol: idx + needle.length };
  }
  const trimmedStart = lineText.search(/\S/);
  const startCol = trimmedStart >= 0 ? trimmedStart : 0;
  return { startCol, endCol: lineText.length };
}

export function analyzeMcpConfig(content: string): RemMapDiagnostic[] {
  const diagnostics: RemMapDiagnostic[] = [];
  const lines = content.split(/\r?\n/);

  let inArgsBlock = false;
  let sawNpx = false;
  let sawNpxYes = false;
  let linesSinceNpx = 0;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];

    if (/"command"\s*:\s*"npx(?:\.cmd)?"/i.test(line)) {
      sawNpx = true;
      sawNpxYes = false;
      linesSinceNpx = 0;
    }

    if (sawNpx && /"args"\s*:\s*\[/.test(line)) {
      inArgsBlock = true;
    }

    // 1. Hardcoded secrets in JSON key/value or string literals
    let flaggedSecretOnLine = false;
    for (const pat of KNOWN_SECRET_VALUE_PATTERNS) {
      const m = pat.exec(line);
      if (m) {
        diagnostics.push({
          ruleId: "REMMAP-MCP-001",
          severity: "error",
          message: "Hardcoded credential or API token detected in MCP configuration.",
          remediation:
            "Remove the literal secret and reference an environment variable (for example, \"${MY_API_KEY}\") or OS keychain.",
          line: i,
          startCol: m.index,
          endCol: m.index + m[0].length
        });
        flaggedSecretOnLine = true;
        break;
      }
    }

    if (!flaggedSecretOnLine) {
      const kvMatch = /"([A-Za-z0-9_.-]+)"\s*:\s*"([^"]+)"/.exec(line);
      if (kvMatch) {
        const [, key, val] = kvMatch;
        if (SECRET_KEY_RE.test(key) && val.length >= 8 && !PLACEHOLDER_RE.test(val.trim())) {
          const span = findStringSpan(line, val);
          diagnostics.push({
            ruleId: "REMMAP-MCP-001",
            severity: "error",
            message: `Possible hardcoded secret in MCP environment key "${key}".`,
            remediation:
              `Store secrets outside mcp.json and inject them via environment variable references such as "${"$"}{${key}}".`,
            line: i,
            startCol: span.startCol,
            endCol: span.endCol
          });
        }
      }
    }

    // 2. Unpinned npx -y / npx --yes (inline or multi-line args)
    const inlineNpx = /npx\s+(?:-y|--yes)\s+([@A-Za-z0-9._/-]+)/.exec(line);
    if (inlineNpx) {
      const pkg = inlineNpx[1];
      if (!isPinnedPackage(pkg)) {
        diagnostics.push({
          ruleId: "REMMAP-MCP-002",
          severity: "warning",
          message: `Unpinned npx package "${pkg}" with auto-install (-y) allows silent supply-chain drift.`,
          remediation: `Pin an exact version (for example, "${pkg}@1.2.3") instead of floating on latest.`,
          line: i,
          startCol: inlineNpx.index,
          endCol: inlineNpx.index + inlineNpx[0].length
        });
      }
    } else if (sawNpx && inArgsBlock) {
      const strMatches = [...line.matchAll(/"([^"]+)"/g)].map((m) => ({
        value: m[1],
        index: m.index ?? 0
      }));
      for (const item of strMatches) {
        if (item.value === "args") continue;
        if (item.value === "-y" || item.value === "--yes") {
          sawNpxYes = true;
          continue;
        }
        if (sawNpxYes && !item.value.startsWith("-")) {
          if (!isPinnedPackage(item.value)) {
            diagnostics.push({
              ruleId: "REMMAP-MCP-002",
              severity: "warning",
              message: `Unpinned npx package "${item.value}" with auto-install (-y) allows silent supply-chain drift.`,
              remediation: `Pin an exact version (for example, "${item.value}@1.2.3") in the MCP args array.`,
              line: i,
              startCol: item.index + 1,
              endCol: item.index + 1 + item.value.length
            });
          }
          sawNpxYes = false;
          sawNpx = false;
          break;
        }
      }
    }

    if (inArgsBlock && line.includes("]")) {
      inArgsBlock = false;
      sawNpx = false;
      sawNpxYes = false;
    }

    if (sawNpx) {
      linesSinceNpx++;
      if (linesSinceNpx > 20) {
        sawNpx = false;
        sawNpxYes = false;
      }
    }

    // 3-6. Quoted string value checks
    const quotedStrings = [...line.matchAll(/"((?:[^"\\]|\\.)*)"/g)];
    for (const qm of quotedStrings) {
      const strVal = qm[1];
      const afterQuote = line.slice((qm.index ?? 0) + qm[0].length).trimStart();
      if (afterQuote.startsWith(":")) continue;

      // 3. Shell metacharacters / command injection
      if (SHELL_META_RE.test(strVal)) {
        const startCol = (qm.index ?? 0) + 1;
        diagnostics.push({
          ruleId: "REMMAP-MCP-003",
          severity: "error",
          message: "Shell metacharacters or command chaining detected in MCP argument.",
          remediation:
            "Invoke executables directly with separate argv elements instead of passing shell pipelines or chained commands.",
          line: i,
          startCol,
          endCol: startCol + strVal.length
        });
      }

      // 4. Non-HTTPS remote URLs
      const urlMatch = /\b((?:http|ws):\/\/[^\s"']+)/i.exec(strVal);
      if (urlMatch && !isLocalUrl(urlMatch[1])) {
        const rawUrl = urlMatch[1];
        const col = (qm.index ?? 0) + 1 + urlMatch.index;
        const secureUrl = rawUrl.replace(/^http:/i, "https:").replace(/^ws:/i, "wss:");
        diagnostics.push({
          ruleId: "REMMAP-MCP-004",
          severity: "warning",
          message: `Insecure cleartext remote MCP endpoint "${rawUrl}".`,
          remediation: "Use HTTPS or WSS for remote MCP endpoints to protect tokens and tool payloads in transit.",
          line: i,
          startCol: col,
          endCol: col + rawUrl.length,
          quickFix: {
            title: `Upgrade endpoint to ${secureUrl.startsWith("wss:") ? "WSS" : "HTTPS"}`,
            replacement: secureUrl,
            startLine: i,
            startCol: col,
            endLine: i,
            endCol: col + rawUrl.length
          }
        });
      }

      // 5. Overly broad filesystem roots
      if (BROAD_ROOT_VALUES.has(strVal)) {
        const col = (qm.index ?? 0) + 1;
        diagnostics.push({
          ruleId: "REMMAP-MCP-005",
          severity: "warning",
          message: `Overly broad filesystem root "${strVal}" granted to MCP server.`,
          remediation: "Restrict filesystem MCP servers to a specific project directory rather than the root or home directory.",
          line: i,
          startCol: col,
          endCol: col + strVal.length
        });
      }

      // 6. Wildcard 0.0.0.0 host binding
      const bindIdx = strVal.indexOf("0.0.0.0");
      if (bindIdx >= 0) {
        const col = (qm.index ?? 0) + 1 + bindIdx;
        diagnostics.push({
          ruleId: "REMMAP-MCP-006",
          severity: "warning",
          message: 'MCP server bound to "0.0.0.0", exposing local tools on all network interfaces.',
          remediation: 'Bind local MCP servers to "127.0.0.1" unless remote network access with authentication is explicitly required.',
          line: i,
          startCol: col,
          endCol: col + "0.0.0.0".length,
          quickFix: {
            title: 'Bind to loopback "127.0.0.1"',
            replacement: "127.0.0.1",
            startLine: i,
            startCol: col,
            endLine: i,
            endCol: col + "0.0.0.0".length
          }
        });
      }
    }
  }

  return diagnostics;
}
