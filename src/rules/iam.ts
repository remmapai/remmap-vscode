import { RemMapDiagnostic } from "../types";
import { scanHardcodedSecrets } from "./secrets";

function toArray<T>(val: T | T[] | undefined): T[] {
  if (val === undefined || val === null) return [];
  return Array.isArray(val) ? val : [val];
}

function findLineMatching(
  lines: string[],
  regex: RegExp,
  fromLine = 0
): { line: number; startCol: number; endCol: number } {
  for (let i = Math.max(0, fromLine); i < lines.length; i++) {
    const m = regex.exec(lines[i]);
    if (m) {
      return { line: i, startCol: m.index, endCol: m.index + m[0].length };
    }
  }
  return { line: Math.max(0, fromLine), startCol: 0, endCol: Math.max(1, (lines[Math.max(0, fromLine)] || "").length) };
}

function hasWildcard(items: unknown[]): boolean {
  return items.some((item) => typeof item === "string" && (item.trim() === "*" || item.trim() === "*:*"));
}

function hasAssumeRoleAction(items: unknown[]): boolean {
  return items.some((item) => {
    if (typeof item !== "string") return false;
    const lower = item.trim().toLowerCase();
    return lower === "sts:assumerole" || lower === "sts:assumerolewithwebidentity" || lower === "sts:assumerolewithsaml" || lower === "sts:*" || lower === "*";
  });
}

function hasPublicPrincipal(principal: unknown): boolean {
  if (principal === "*") return true;
  if (typeof principal === "object" && principal !== null) {
    const rec = principal as Record<string, unknown>;
    for (const val of Object.values(rec)) {
      if (val === "*") return true;
      if (Array.isArray(val) && val.some((v) => v === "*")) return true;
    }
  }
  return false;
}

export function analyzeIamPolicy(content: string): RemMapDiagnostic[] {
  const diagnostics: RemMapDiagnostic[] = [];
  const lines = content.split(/\r?\n/);

  let parsed: unknown;
  try {
    parsed = JSON.parse(content);
  } catch {
    // Even if malformed JSON, still scan for hardcoded secrets.
    return scanHardcodedSecrets(content);
  }

  if (typeof parsed === "object" && parsed !== null) {
    const obj = parsed as Record<string, unknown>;

    // 1. AWS IAM Policy / Trust Policy JSON
    if (obj.Statement !== undefined) {
      const statements = toArray(obj.Statement);
      let searchCursor = 0;

      for (const rawStmt of statements) {
        if (typeof rawStmt !== "object" || rawStmt === null) continue;
        const stmt = rawStmt as Record<string, unknown>;
        const effect = typeof stmt.Effect === "string" ? stmt.Effect.toLowerCase() : "";

        // Advance cursor to next Statement Effect line if possible
        const effectLoc = findLineMatching(lines, /"Effect"\s*:\s*"(?:Allow|Deny)"/i, searchCursor);
        searchCursor = effectLoc.line + 1;

        if (effect !== "allow") {
          continue;
        }

        const actions = toArray(stmt.Action);
        const resources = toArray(stmt.Resource);

        // IAM_WILDCARD_ADMIN: Action: "*" + Resource: "*"
        if (hasWildcard(actions) && hasWildcard(resources)) {
          const loc = findLineMatching(lines, /"Action"\s*:/, Math.max(0, effectLoc.line - 5));
          diagnostics.push({
            ruleId: "IAM_WILDCARD_ADMIN",
            severity: "error",
            message: 'IAM statement grants wildcard administrator access ("Action": "*" on "Resource": "*").',
            remediation:
              "Apply least privilege by scoping Action to specific service operations and Resource to explicit ARNs.",
            line: loc.line,
            startCol: loc.startCol,
            endCol: loc.endCol
          });
        }

        // IAM_PUBLIC_TRUST_POLICY: sts:AssumeRole with Principal "*"
        if (hasPublicPrincipal(stmt.Principal) && (actions.length === 0 || hasAssumeRoleAction(actions))) {
          const loc = findLineMatching(lines, /"Principal"\s*:/, Math.max(0, effectLoc.line - 5));
          diagnostics.push({
            ruleId: "IAM_PUBLIC_TRUST_POLICY",
            severity: "error",
            message: 'IAM trust policy allows wildcard "Principal": "*" to assume role or access resource.',
            remediation:
              "Restrict Principal to explicit AWS account, role, or federated provider ARNs and add Condition guardrails (for example, sts:ExternalId).",
            line: loc.line,
            startCol: loc.startCol,
            endCol: loc.endCol
          });
        }

        // IAM_NOT_ACTION_ALLOW: Effect Allow + NotAction or NotResource
        if (stmt.NotAction !== undefined || stmt.NotResource !== undefined) {
          const keyPattern = stmt.NotAction !== undefined ? /"NotAction"\s*:/ : /"NotResource"\s*:/;
          const loc = findLineMatching(lines, keyPattern, Math.max(0, effectLoc.line - 5));
          diagnostics.push({
            ruleId: "IAM_NOT_ACTION_ALLOW",
            severity: "error",
            message: `IAM statement combines "Effect": "Allow" with "${stmt.NotAction !== undefined ? "NotAction" : "NotResource"}", granting broad implicit permissions.`,
            remediation:
              'Replace "Allow" + "NotAction"/"NotResource" with explicit "Action"/"Resource" allowlists, or use "Deny" with "NotAction" for guardrails.',
            line: loc.line,
            startCol: loc.startCol,
            endCol: loc.endCol
          });
        }
      }
    }

    // 2. Azure Custom Role JSON (permissions + assignableScopes)
    if (Array.isArray(obj.permissions) && Array.isArray(obj.assignableScopes)) {
      const hasRootScope = obj.assignableScopes.some(
        (s) => typeof s === "string" && (s.trim() === "/" || s.trim() === "*")
      );
      const hasWildcardPerm = obj.permissions.some((p) => {
        if (typeof p !== "object" || p === null) return false;
        const perm = p as Record<string, unknown>;
        return hasWildcard(toArray(perm.actions)) || hasWildcard(toArray(perm.dataActions));
      });
      if (hasRootScope && hasWildcardPerm) {
        const loc = findLineMatching(lines, /"actions"\s*:/i, 0);
        diagnostics.push({
          ruleId: "IAM_WILDCARD_ADMIN",
          severity: "error",
          message: 'Azure custom role grants wildcard "*" actions across root scope "/".',
          remediation:
            "Scope actions to specific resource provider operations and restrict assignableScopes to target subscriptions or resource groups.",
          line: loc.line,
          startCol: loc.startCol,
          endCol: loc.endCol
        });
      }
    }

    // 3. GCP IAM Policy JSON (bindings)
    if (Array.isArray(obj.bindings)) {
      let cursor = 0;
      for (const rawBinding of obj.bindings) {
        if (typeof rawBinding !== "object" || rawBinding === null) continue;
        const binding = rawBinding as Record<string, unknown>;
        const role = typeof binding.role === "string" ? binding.role : "";
        const members = toArray(binding.members).filter((m): m is string => typeof m === "string");
        const isPublicMember = members.some(
          (m) => m === "allUsers" || m === "allAuthenticatedUsers"
        );
        if (isPublicMember) {
          const loc = findLineMatching(lines, /"(?:allUsers|allAuthenticatedUsers)"/, cursor);
          cursor = loc.line + 1;
          if (role === "roles/owner" || role === "roles/editor") {
            diagnostics.push({
              ruleId: "IAM_WILDCARD_ADMIN",
              severity: "error",
              message: `GCP IAM binding grants privileged role "${role}" to public principal.`,
              remediation:
                "Remove allUsers/allAuthenticatedUsers and bind least-privilege roles to explicit service accounts or groups.",
              line: loc.line,
              startCol: loc.startCol,
              endCol: loc.endCol
            });
          } else {
            diagnostics.push({
              ruleId: "IAM_PUBLIC_TRUST_POLICY",
              severity: "error",
              message: `GCP IAM binding grants role "${role}" to public principal (allUsers/allAuthenticatedUsers).`,
              remediation:
                "Replace allUsers/allAuthenticatedUsers with explicit IAM principals or groups.",
              line: loc.line,
              startCol: loc.startCol,
              endCol: loc.endCol
            });
          }
        }
      }
    }
  }

  diagnostics.push(...scanHardcodedSecrets(content));
  return diagnostics;
}
