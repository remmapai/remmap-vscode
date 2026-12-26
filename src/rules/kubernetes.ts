import { RemMapDiagnostic } from "../types";
import { scanHardcodedSecrets } from "./secrets";

const SECRET_ENV_NAME_RE =
  /(?:SECRET|TOKEN|API_?KEY|PASSWORD|PASSWD|PRIVATE_?KEY|ACCESS_?KEY|AUTH_?KEY|DB_PASS)/i;

const PLACEHOLDER_VALUE_RE =
  /^(?:""|''|\$\{[^}]+\}|\$\([^)]+\)|\$[A-Z_][A-Z0-9_]*|<[^>]+>|YOUR_[A-Z0-9_]+|CHANGEME|REPLACE_ME)$/i;

const DANGEROUS_CAPS = new Set([
  "ALL",
  "SYS_ADMIN",
  "NET_ADMIN",
  "SYS_PTRACE",
  "DAC_OVERRIDE",
  "SYS_MODULE",
  "NET_RAW"
]);

export function analyzeKubernetes(content: string): RemMapDiagnostic[] {
  const diagnostics: RemMapDiagnostic[] = [];
  const lines = content.split(/\r?\n/);

  let currentKind = "";
  let inRoleRef = false;
  let roleRefIndent = -1;

  let inCapabilities = false;
  let capIndent = -1;
  let inCapAdd = false;
  let capAddIndent = -1;

  let inEnvBlock = false;
  let envIndent = -1;
  let currentEnvName = "";
  let currentEnvItemIndent = -1;

  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();

    // Document separator resets per-document state
    if (trimmed === "---") {
      currentKind = "";
      inRoleRef = false;
      roleRefIndent = -1;
      inCapabilities = false;
      capIndent = -1;
      inCapAdd = false;
      capAddIndent = -1;
      inEnvBlock = false;
      envIndent = -1;
      currentEnvName = "";
      currentEnvItemIndent = -1;
      continue;
    }

    if (!trimmed || trimmed.startsWith("#")) continue;

    const indent = line.search(/\S/);

    // Close scoped blocks when indentation dedents
    if (inRoleRef && indent <= roleRefIndent) {
      inRoleRef = false;
      roleRefIndent = -1;
    }
    if (inCapAdd && indent <= capAddIndent) {
      inCapAdd = false;
      capAddIndent = -1;
    }
    if (inCapabilities && indent <= capIndent) {
      inCapabilities = false;
      capIndent = -1;
    }
    if (inEnvBlock && indent <= envIndent) {
      inEnvBlock = false;
      envIndent = -1;
      currentEnvName = "";
      currentEnvItemIndent = -1;
    }

    // Track document kind
    const kindMatch = /^kind\s*:\s*['"]?([A-Za-z0-9_-]+)['"]?/.exec(trimmed);
    if (kindMatch && indent === 0) {
      currentKind = kindMatch[1];
    }

    // 1. K8S_PRIVILEGED_CONTAINER: privileged: true
    const privMatch = /^(\s*privileged\s*:\s*)(true)\b/.exec(line);
    if (privMatch) {
      const valStart = privMatch[1].length;
      diagnostics.push({
        ruleId: "K8S_PRIVILEGED_CONTAINER",
        severity: "error",
        message: "Container runs in privileged mode (privileged: true), granting full host root capabilities.",
        remediation: "Set securityContext.privileged: false and drop unnecessary Linux capabilities.",
        line: i,
        startCol: valStart,
        endCol: valStart + 4,
        quickFix: {
          title: "Set privileged: false",
          replacement: "false",
          startLine: i,
          startCol: valStart,
          endLine: i,
          endCol: valStart + 4
        }
      });
    }

    // 2. K8S_PRIV_ESCALATION: allowPrivilegeEscalation: true
    const escMatch = /^(\s*allowPrivilegeEscalation\s*:\s*)(true)\b/.exec(line);
    if (escMatch) {
      const valStart = escMatch[1].length;
      diagnostics.push({
        ruleId: "K8S_PRIV_ESCALATION",
        severity: "error",
        message: "Container permits privilege escalation (allowPrivilegeEscalation: true).",
        remediation: "Set securityContext.allowPrivilegeEscalation: false.",
        line: i,
        startCol: valStart,
        endCol: valStart + 4,
        quickFix: {
          title: "Set allowPrivilegeEscalation: false",
          replacement: "false",
          startLine: i,
          startCol: valStart,
          endLine: i,
          endCol: valStart + 4
        }
      });
    }

    // 3. K8S_HOST_NAMESPACE: hostNetwork / hostPID / hostIPC: true
    const hostNsMatch = /^(\s*(hostNetwork|hostPID|hostIPC)\s*:\s*)(true)\b/.exec(line);
    if (hostNsMatch) {
      const valStart = hostNsMatch[1].length;
      const field = hostNsMatch[2];
      diagnostics.push({
        ruleId: "K8S_HOST_NAMESPACE",
        severity: "error",
        message: `Pod shares the node host namespace (${field}: true).`,
        remediation: `Set ${field}: false unless strictly required by a cluster-level system DaemonSet.`,
        line: i,
        startCol: valStart,
        endCol: valStart + 4,
        quickFix: {
          title: `Set ${field}: false`,
          replacement: "false",
          startLine: i,
          startCol: valStart,
          endLine: i,
          endCol: valStart + 4
        }
      });
    }

    // 4. K8S_HOSTPATH_VOLUME: hostPath:
    const hostPathMatch = /^(\s*)(hostPath)\s*:/.exec(line);
    if (hostPathMatch) {
      const startCol = hostPathMatch[1].length;
      diagnostics.push({
        ruleId: "K8S_HOSTPATH_VOLUME",
        severity: "warning",
        message: "Pod mounts a node hostPath volume, exposing host filesystem files to the container.",
        remediation: "Replace hostPath with a PersistentVolumeClaim, emptyDir, ConfigMap, or Secret volume.",
        line: i,
        startCol,
        endCol: startCol + "hostPath:".length
      });
    }

    // 5. K8S_RUN_AS_ROOT: runAsUser: 0 or runAsNonRoot: false
    const runAsUserZero = /^(\s*runAsUser\s*:\s*)(0)(?:\s*(?:#.*)?)?$/.exec(line);
    if (runAsUserZero) {
      const valStart = runAsUserZero[1].length;
      diagnostics.push({
        ruleId: "K8S_RUN_AS_ROOT",
        severity: "error",
        message: "Container explicitly runs as root UID (runAsUser: 0).",
        remediation: "Set runAsNonRoot: true and specify a non-zero UID (for example, runAsUser: 10001).",
        line: i,
        startCol: valStart,
        endCol: valStart + 1,
        quickFix: {
          title: "Set runAsUser: 10001",
          replacement: "10001",
          startLine: i,
          startCol: valStart,
          endLine: i,
          endCol: valStart + 1
        }
      });
    }

    const runAsNonRootFalse = /^(\s*runAsNonRoot\s*:\s*)(false)\b/.exec(line);
    if (runAsNonRootFalse) {
      const valStart = runAsNonRootFalse[1].length;
      diagnostics.push({
        ruleId: "K8S_RUN_AS_ROOT",
        severity: "error",
        message: "Container disables non-root enforcement (runAsNonRoot: false).",
        remediation: "Set securityContext.runAsNonRoot: true.",
        line: i,
        startCol: valStart,
        endCol: valStart + 5,
        quickFix: {
          title: "Set runAsNonRoot: true",
          replacement: "true",
          startLine: i,
          startCol: valStart,
          endLine: i,
          endCol: valStart + 5
        }
      });
    }

    // 6. K8S_READONLY_ROOTFS_FALSE: readOnlyRootFilesystem: false
    const roFsFalse = /^(\s*readOnlyRootFilesystem\s*:\s*)(false)\b/.exec(line);
    if (roFsFalse) {
      const valStart = roFsFalse[1].length;
      diagnostics.push({
        ruleId: "K8S_READONLY_ROOTFS_FALSE",
        severity: "warning",
        message: "Container explicitly allows a writable root filesystem (readOnlyRootFilesystem: false).",
        remediation: "Set securityContext.readOnlyRootFilesystem: true and mount an emptyDir for temporary writes.",
        line: i,
        startCol: valStart,
        endCol: valStart + 5,
        quickFix: {
          title: "Set readOnlyRootFilesystem: true",
          replacement: "true",
          startLine: i,
          startCol: valStart,
          endLine: i,
          endCol: valStart + 5
        }
      });
    }

    // 7. K8S_MUTABLE_IMAGE_TAG: :latest or missing tag without @sha256:
    const imgMatch = /^\s*(?:-\s*)?image\s*:\s*['"]?([^\s'"#]+)['"]?/.exec(line);
    if (imgMatch) {
      const imageRef = imgMatch[1];
      if (!imageRef.startsWith("$") && !imageRef.includes("{{")) {
        const hasDigest = imageRef.includes("@sha256:");
        const colonIdx = imageRef.lastIndexOf(":");
        const slashIdx = imageRef.lastIndexOf("/");
        const hasTag = colonIdx > slashIdx;
        const tag = hasTag ? imageRef.slice(colonIdx + 1) : "";
        if (!hasDigest && (!hasTag || tag.toLowerCase() === "latest")) {
          const startCol = line.indexOf(imageRef);
          diagnostics.push({
            ruleId: "K8S_MUTABLE_IMAGE_TAG",
            severity: "warning",
            message: `Container image "${imageRef}" uses a mutable tag (:latest or untagged) without a sha256 digest.`,
            remediation:
              'Pin container images to an immutable sha256 digest (for example, "registry/app:1.4.2@sha256:...").',
            line: i,
            startCol,
            endCol: startCol + imageRef.length
          });
        }
      }
    }

    // 8. K8S_CLUSTER_ADMIN_BINDING: ClusterRoleBinding/RoleBinding -> roleRef.name: cluster-admin
    if (/^roleRef\s*:/.test(trimmed)) {
      inRoleRef = true;
      roleRefIndent = indent;
      continue;
    }
    if (
      inRoleRef &&
      (currentKind === "ClusterRoleBinding" || currentKind === "RoleBinding")
    ) {
      const adminRef = /^name\s*:\s*['"]?(cluster-admin)['"]?/.exec(trimmed);
      if (adminRef) {
        const startCol = line.indexOf(adminRef[1]);
        diagnostics.push({
          ruleId: "K8S_CLUSTER_ADMIN_BINDING",
          severity: "error",
          message: `${currentKind} grants full cluster-admin privileges.`,
          remediation:
            "Bind subjects to a least-privilege custom Role or ClusterRole instead of cluster-admin.",
          line: i,
          startCol,
          endCol: startCol + adminRef[1].length
        });
      }
    }

    // 9. K8S_DANGEROUS_CAPABILITIES: capabilities.add
    if (/^capabilities\s*:/.test(trimmed)) {
      inCapabilities = true;
      capIndent = indent;
      continue;
    }
    if (inCapabilities) {
      const inlineAdd = /^add\s*:\s*\[([^\]]*)\]/.exec(trimmed);
      if (inlineAdd) {
        const caps = inlineAdd[1]
          .split(",")
          .map((c) => c.trim().replace(/^['"]|['"]$/g, "").toUpperCase())
          .filter(Boolean);
        for (const cap of caps) {
          if (DANGEROUS_CAPS.has(cap)) {
            const idx = line.toUpperCase().indexOf(cap);
            diagnostics.push({
              ruleId: "K8S_DANGEROUS_CAPABILITIES",
              severity: "error",
              message: `Container adds dangerous Linux capability "${cap}".`,
              remediation: 'Drop all capabilities (drop: ["ALL"]) and avoid adding privileged Linux capabilities.',
              line: i,
              startCol: idx >= 0 ? idx : indent,
              endCol: idx >= 0 ? idx + cap.length : line.length
            });
          }
        }
        continue;
      }
      if (/^add\s*:\s*$/.test(trimmed)) {
        inCapAdd = true;
        capAddIndent = indent;
        continue;
      }
      if (inCapAdd) {
        const listCap = /^-\s*['"]?([A-Za-z0-9_]+)['"]?/.exec(trimmed);
        if (listCap) {
          const cap = listCap[1].toUpperCase();
          if (DANGEROUS_CAPS.has(cap)) {
            const idx = line.toUpperCase().indexOf(cap);
            diagnostics.push({
              ruleId: "K8S_DANGEROUS_CAPABILITIES",
              severity: "error",
              message: `Container adds dangerous Linux capability "${cap}".`,
              remediation: 'Drop all capabilities (drop: ["ALL"]) and avoid adding privileged Linux capabilities.',
              line: i,
              startCol: idx >= 0 ? idx : indent,
              endCol: idx >= 0 ? idx + cap.length : line.length
            });
          }
        }
      }
    }

    // 10. K8S_HARDCODED_ENV_SECRET: literal secret value in env:
    if (/^env\s*:\s*$/.test(trimmed)) {
      inEnvBlock = true;
      envIndent = indent;
      currentEnvName = "";
      currentEnvItemIndent = -1;
      continue;
    }
    if (inEnvBlock) {
      const envNameMatch = /^-\s*name\s*:\s*['"]?([A-Za-z_][A-Za-z0-9_]*)['"]?/.exec(trimmed);
      if (envNameMatch) {
        currentEnvName = envNameMatch[1];
        currentEnvItemIndent = indent;
        continue;
      }
      if (currentEnvName && indent >= currentEnvItemIndent) {
        if (/^valueFrom\s*:/.test(trimmed)) {
          currentEnvName = "";
          continue;
        }
        const envValMatch = /^value\s*:\s*(.+)$/.exec(trimmed);
        if (envValMatch && SECRET_ENV_NAME_RE.test(currentEnvName)) {
          const rawVal = envValMatch[1].replace(/\s+#.*$/, "").trim();
          const unquoted = rawVal.replace(/^['"]|['"]$/g, "");
          if (unquoted.length >= 6 && !PLACEHOLDER_VALUE_RE.test(rawVal) && !PLACEHOLDER_VALUE_RE.test(unquoted)) {
            const startCol = line.indexOf(envValMatch[1]);
            diagnostics.push({
              ruleId: "K8S_HARDCODED_ENV_SECRET",
              severity: "error",
              message: `Environment variable "${currentEnvName}" contains a hardcoded secret value.`,
              remediation:
                "Reference secrets via valueFrom.secretKeyRef or an external secrets controller instead of literal values in manifests.",
              line: i,
              startCol: startCol >= 0 ? startCol : indent,
              endCol: line.length
            });
          }
          currentEnvName = "";
        }
      }
    }
  }

  // 11. Hardcoded API keys / private keys anywhere in manifest
  diagnostics.push(...scanHardcodedSecrets(content));

  return diagnostics;
}
