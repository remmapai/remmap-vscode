import { RemMapDiagnostic } from "../types";
import { analyzeIamPolicy } from "./iam";
import { scanHardcodedSecrets } from "./secrets";

function portRangeIncludesSshOrRdp(fromPort: number, toPort: number): number | null {
  const low = Math.min(fromPort, toPort);
  const high = Math.max(fromPort, toPort);
  if (low <= 22 && high >= 22) return 22;
  if (low <= 3389 && high >= 3389) return 3389;
  return null;
}

function checkPortTokenForSshOrRdp(token: string): number | null {
  const trimmed = token.trim().replace(/^['"]|['"]$/g, "");
  if (trimmed === "*") return 22;
  if (/^\d+$/.test(trimmed)) {
    const p = Number(trimmed);
    if (p === 22 || p === 3389) return p;
    return null;
  }
  const rangeMatch = /^(\d+)\s*-\s*(\d+)$/.exec(trimmed);
  if (rangeMatch) {
    return portRangeIncludesSshOrRdp(Number(rangeMatch[1]), Number(rangeMatch[2]));
  }
  return null;
}

interface BlockRange {
  header: string;
  startLine: number;
  endLine: number;
}

function collectBlocks(lines: string[], headerRe: RegExp): BlockRange[] {
  const blocks: BlockRange[] = [];
  for (let i = 0; i < lines.length; i++) {
    const trimmed = lines[i].trim();
    if (trimmed.startsWith("#") || trimmed.startsWith("//")) continue;
    if (!headerRe.test(lines[i])) continue;

    let depth = 0;
    let opened = false;
    let endLine = i;
    for (let j = i; j < lines.length; j++) {
      const l = lines[j];
      for (let k = 0; k < l.length; k++) {
        if (l[k] === "{") {
          depth++;
          opened = true;
        } else if (l[k] === "}") {
          depth--;
        }
      }
      if (opened && depth <= 0) {
        endLine = j;
        break;
      }
    }
    if (opened) {
      blocks.push({ header: lines[i], startLine: i, endLine });
    }
  }
  return blocks;
}

export function analyzeTerraform(content: string): RemMapDiagnostic[] {
  const diagnostics: RemMapDiagnostic[] = [];
  const lines = content.split(/\r?\n/);

  // 1. Line-level deterministic Terraform checks with Quick Fixes
  for (let i = 0; i < lines.length; i++) {
    const line = lines[i];
    const trimmed = line.trim();
    if (!trimmed || trimmed.startsWith("#") || trimmed.startsWith("//")) continue;

    // TF_PUBLIC_S3: public S3 bucket ACL
    const aclMatch = /^(\s*acl\s*=\s*)(["'])(public-read-write|public-read|authenticated-read)\2/.exec(line);
    if (aclMatch) {
      const fullVal = aclMatch[2] + aclMatch[3] + aclMatch[2];
      const valStart = aclMatch[1].length;
      diagnostics.push({
        ruleId: "TF_PUBLIC_S3",
        severity: "error",
        message: `S3 bucket ACL is set to public value "${aclMatch[3]}".`,
        remediation: 'Set S3 bucket ACL to "private" and enforce aws_s3_bucket_public_access_block.',
        line: i,
        startCol: valStart,
        endCol: valStart + fullVal.length,
        quickFix: {
          title: 'Change S3 ACL to "private"',
          replacement: '"private"',
          startLine: i,
          startCol: valStart,
          endLine: i,
          endCol: valStart + fullVal.length
        }
      });
    }

    // TF_S3_PUBLIC_ACCESS_BLOCK_DISABLED
    const pabMatch =
      /^(\s*(block_public_acls|block_public_policy|ignore_public_acls|restrict_public_buckets)\s*=\s*)(false)\b/.exec(
        line
      );
    if (pabMatch) {
      const valStart = pabMatch[1].length;
      diagnostics.push({
        ruleId: "TF_S3_PUBLIC_ACCESS_BLOCK_DISABLED",
        severity: "error",
        message: `S3 public access block setting "${pabMatch[2]}" is disabled (false).`,
        remediation: `Set ${pabMatch[2]} = true to prevent accidental public S3 exposure.`,
        line: i,
        startCol: valStart,
        endCol: valStart + 5,
        quickFix: {
          title: `Set ${pabMatch[2]} = true`,
          replacement: "true",
          startLine: i,
          startCol: valStart,
          endLine: i,
          endCol: valStart + 5
        }
      });
    }

    // TF_UNENCRYPTED_STORAGE: encrypted = false / storage_encrypted = false
    const encMatch = /^(\s*(storage_encrypted|encrypted)\s*=\s*)(false)\b/.exec(line);
    if (encMatch) {
      const valStart = encMatch[1].length;
      diagnostics.push({
        ruleId: "TF_UNENCRYPTED_STORAGE",
        severity: "error",
        message: `Storage encryption is disabled (${encMatch[2]} = false).`,
        remediation: `Enable encryption at rest by setting ${encMatch[2]} = true.`,
        line: i,
        startCol: valStart,
        endCol: valStart + 5,
        quickFix: {
          title: `Enable encryption (${encMatch[2]} = true)`,
          replacement: "true",
          startLine: i,
          startCol: valStart,
          endLine: i,
          endCol: valStart + 5
        }
      });
    }

    // TF_IMDSV1_ENABLED: http_tokens = "optional"
    const imdsMatch = /^(\s*http_tokens\s*=\s*)(["'])(optional)\2/.exec(line);
    if (imdsMatch) {
      const fullVal = imdsMatch[2] + imdsMatch[3] + imdsMatch[2];
      const valStart = imdsMatch[1].length;
      diagnostics.push({
        ruleId: "TF_IMDSV1_ENABLED",
        severity: "warning",
        message: 'EC2 instance metadata allows IMDSv1 (http_tokens = "optional"), increasing SSRF credential-theft risk.',
        remediation: 'Enforce IMDSv2 by setting http_tokens = "required".',
        line: i,
        startCol: valStart,
        endCol: valStart + fullVal.length,
        quickFix: {
          title: 'Enforce IMDSv2 (http_tokens = "required")',
          replacement: '"required"',
          startLine: i,
          startCol: valStart,
          endLine: i,
          endCol: valStart + fullVal.length
        }
      });
    }

    // TF_PUBLIC_DB_ACCESS: publicly_accessible = true
    const dbPubMatch = /^(\s*publicly_accessible\s*=\s*)(true)\b/.exec(line);
    if (dbPubMatch) {
      const valStart = dbPubMatch[1].length;
      diagnostics.push({
        ruleId: "TF_PUBLIC_DB_ACCESS",
        severity: "error",
        message: "Database instance is publicly accessible (publicly_accessible = true).",
        remediation: "Set publicly_accessible = false and place database instances in private subnets.",
        line: i,
        startCol: valStart,
        endCol: valStart + 4,
        quickFix: {
          title: "Disable public database access (publicly_accessible = false)",
          replacement: "false",
          startLine: i,
          startCol: valStart,
          endLine: i,
          endCol: valStart + 4
        }
      });
    }
  }

  // 2. TF_OPEN_SSH_RDP: Open ingress 0.0.0.0/0 or ::/0 on SSH (22) or RDP (3389)
  const ingressBlocks = collectBlocks(
    lines,
    /^\s*(?:ingress\s*\{|resource\s+"(?:aws_security_group_rule|google_compute_firewall|azurerm_network_security_rule)")/
  );
  for (const blk of ingressBlocks) {
    const bodyLines = lines.slice(blk.startLine, blk.endLine + 1);
    const body = bodyLines.join("\n");

    // Skip egress / outbound rules
    if (/\btype\s*=\s*"egress"/i.test(body) || /\bdirection\s*=\s*"(?:EGRESS|Outbound)"/i.test(body)) {
      continue;
    }

    // Check if CIDR is publicly open
    const cidrLineOffset = bodyLines.findIndex(
      (l) =>
        /(?:cidr_blocks|ipv6_cidr_blocks|source_ranges|source_address_prefix(?:es)?)\s*=/.test(l) &&
        /(?:"0\.0\.0\.0\/0"|"::\/0"|"(?:\*)")/.test(l)
    );
    // Also handle multi-line cidr_blocks arrays
    const anyOpenCidrOffset =
      cidrLineOffset >= 0
        ? cidrLineOffset
        : bodyLines.findIndex((l) => /(?:"0\.0\.0\.0\/0"|"::\/0")/.test(l));

    if (anyOpenCidrOffset < 0) continue;

    let exposedPort: number | null = null;

    const fromMatch = /\bfrom_port\s*=\s*(-?\d+)/.exec(body);
    const toMatch = /\bto_port\s*=\s*(-?\d+)/.exec(body);
    const protoAll = /\bprotocol\s*=\s*"-1"/.test(body);

    if (fromMatch && toMatch) {
      const f = Number(fromMatch[1]);
      const t = Number(toMatch[1]);
      if (protoAll && f === 0 && t === 0) {
        exposedPort = 22;
      } else {
        exposedPort = portRangeIncludesSshOrRdp(f, t);
      }
    }

    // GCP firewall ports = ["22", "3389"] or Azure destination_port_range = "22"
    if (exposedPort === null) {
      const gcpPortsMatch = /\bports\s*=\s*\[([^\]]+)\]/.exec(body);
      if (gcpPortsMatch) {
        for (const tok of gcpPortsMatch[1].split(",")) {
          const hit = checkPortTokenForSshOrRdp(tok);
          if (hit !== null) {
            exposedPort = hit;
            break;
          }
        }
      }
    }
    if (exposedPort === null) {
      const azPortMatch = /\bdestination_port_range\s*=\s*"([^"]+)"/.exec(body);
      if (azPortMatch) {
        exposedPort = checkPortTokenForSshOrRdp(azPortMatch[1]);
      }
    }

    if (exposedPort !== null) {
      const reportLineIdx = blk.startLine + anyOpenCidrOffset;
      const reportLine = lines[reportLineIdx];
      const cidrTokenMatch = /"0\.0\.0\.0\/0"|"::\/0"|"\*"/.exec(reportLine);
      const startCol = cidrTokenMatch ? cidrTokenMatch.index : 0;
      const endCol = cidrTokenMatch ? startCol + cidrTokenMatch[0].length : reportLine.length;
      const serviceLabel = exposedPort === 22 ? "SSH (port 22)" : "RDP (port 3389)";
      diagnostics.push({
        ruleId: "TF_OPEN_SSH_RDP",
        severity: "error",
        message: `Security group or firewall allows public internet ingress (0.0.0.0/0 or ::/0) to ${serviceLabel}.`,
        remediation:
          "Restrict ingress CIDR blocks to known corporate/bastion IP ranges or use AWS SSM Session Manager / IAP / Bastion instead of public SSH/RDP.",
        line: reportLineIdx,
        startCol,
        endCol
      });
    }
  }

  // 3. Inline aws_iam_policy_document statement { ... } blocks
  const stmtBlocks = collectBlocks(lines, /^\s*statement\s*\{/);
  for (const blk of stmtBlocks) {
    const bodyLines = lines.slice(blk.startLine, blk.endLine + 1);
    const body = bodyLines.join("\n");
    if (/\beffect\s*=\s*"Deny"/i.test(body)) continue;

    const wildcardAction = /\bactions\s*=\s*\[[^\]]*"\*"[^\]]*\]/.test(body);
    const wildcardResource = /\bresources\s*=\s*\[[^\]]*"\*"[^\]]*\]/.test(body);
    if (wildcardAction && wildcardResource) {
      const offset = bodyLines.findIndex((l) => /\bactions\s*=/.test(l));
      const reportLine = blk.startLine + (offset >= 0 ? offset : 0);
      const lineText = lines[reportLine];
      diagnostics.push({
        ruleId: "IAM_WILDCARD_ADMIN",
        severity: "error",
        message: 'Terraform IAM statement grants wildcard administrator access (actions = ["*"] on resources = ["*"]).',
        remediation:
          "Scope IAM actions to explicit service operations and resources to specific ARNs.",
        line: reportLine,
        startCol: lineText.search(/\S/),
        endCol: lineText.length
      });
    }

    const hasAssumeRole = /\bactions\s*=\s*\[[^\]]*"sts:(?:AssumeRole[^"]*|\*)"[^\]]*\]/i.test(body);
    const hasPublicPrincipal = /\bidentifiers\s*=\s*\[[^\]]*"\*"[^\]]*\]/.test(body);
    if (hasPublicPrincipal && (hasAssumeRole || !/\bactions\s*=/.test(body))) {
      const offset = bodyLines.findIndex((l) => /\bidentifiers\s*=/.test(l));
      const reportLine = blk.startLine + (offset >= 0 ? offset : 0);
      const lineText = lines[reportLine];
      diagnostics.push({
        ruleId: "IAM_PUBLIC_TRUST_POLICY",
        severity: "error",
        message: 'Terraform IAM trust policy allows wildcard principal identifiers = ["*"].',
        remediation:
          "Restrict principal identifiers to explicit AWS account, role, or federated provider ARNs.",
        line: reportLine,
        startCol: lineText.search(/\S/),
        endCol: lineText.length
      });
    }

    if (/\b(?:not_actions|not_resources)\s*=/.test(body)) {
      const offset = bodyLines.findIndex((l) => /\b(?:not_actions|not_resources)\s*=/.test(l));
      const reportLine = blk.startLine + (offset >= 0 ? offset : 0);
      const lineText = lines[reportLine];
      diagnostics.push({
        ruleId: "IAM_NOT_ACTION_ALLOW",
        severity: "error",
        message: "Terraform Allow IAM statement uses not_actions or not_resources, granting broad implicit permissions.",
        remediation: "Use explicit actions and resources allowlists instead of not_actions/not_resources on Allow statements.",
        line: reportLine,
        startCol: lineText.search(/\S/),
        endCol: lineText.length
      });
    }
  }

  // 4. Inline JSON heredoc policies (<<EOF ... EOF) inside .tf files
  for (let i = 0; i < lines.length; i++) {
    const heredocStart = /<<-?([A-Za-z_][A-Za-z0-9_]*)\s*$/.exec(lines[i]);
    if (!heredocStart) continue;
    const tag = heredocStart[1];
    let endIdx = -1;
    for (let j = i + 1; j < lines.length; j++) {
      if (lines[j].trim() === tag) {
        endIdx = j;
        break;
      }
    }
    if (endIdx <= i + 1) continue;
    const embedded = lines.slice(i + 1, endIdx).join("\n");
    if (embedded.includes('"Statement"')) {
      const embeddedFindings = analyzeIamPolicy(embedded).filter(
        (d) => d.ruleId !== "SECRET_HARDCODED_KEY"
      );
      for (const f of embeddedFindings) {
        diagnostics.push({
          ...f,
          line: f.line + i + 1
        });
      }
    }
    i = endIdx;
  }

  // 5. Hardcoded secrets in .tf
  diagnostics.push(...scanHardcodedSecrets(content));

  return diagnostics;
}
