# RemMap Security Auditor for VS Code & Open VSX

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**100% offline** inline security diagnostics, hover remediation guidance, and one-click Quick Fixes across **44 deterministic rules** covering MCP configs, AI agent skills, GitHub Actions workflows, Dockerfiles, Terraform, Cloud IAM policies (AWS/Azure/GCP), and Kubernetes manifests. Zero telemetry, zero external API calls.

## Supported Files & Rules (44 Rules, 15 Quick Fixes)

### MCP Configuration Files (`mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`, `mcp_config.json`)
| Rule ID | Severity | Description | Quick Fix |
| --- | --- | --- | --- |
| `REMMAP-MCP-001` | Error | Hardcoded API keys, tokens, or secrets in `env` or `args` | — |
| `REMMAP-MCP-002` | Warning | Unpinned `npx -y` / `npx --yes` package invocation without explicit version | — |
| `REMMAP-MCP-003` | Error | Shell metacharacters or command chaining in MCP arguments | — |
| `REMMAP-MCP-004` | Warning | Cleartext `http://` or `ws://` remote MCP endpoint | Upgrade to `https://` / `wss://` |
| `REMMAP-MCP-005` | Warning | Overly broad filesystem root (`/`, `~`, `$HOME`, `/Users`, `/home`) | — |
| `REMMAP-MCP-006` | Warning | Wildcard `0.0.0.0` host binding | Bind to `127.0.0.1` |

### AI Agent Skill Files (`SKILL.md`, `*.skill.md`)
| Rule ID | Severity | Description | Quick Fix |
| --- | --- | --- | --- |
| `REMMAP-SKILL-001` | Error | Remote script piped directly into a shell (`curl ... \| bash`) | — |
| `REMMAP-SKILL-002` | Error | Direct access to SSH keys, AWS credentials, `/etc/shadow`, or `.env` files | — |
| `REMMAP-SKILL-003` | Error | Obfuscated base64-decoded payload execution | — |
| `REMMAP-SKILL-004` | Error | Prompt-injection or stealth instruction-override directives | — |
| `REMMAP-SKILL-005` | Warning | Outbound file upload exfiltration or reverse-shell patterns | — |

### GitHub Actions Workflows (`.github/workflows/*.yml`, `*.yaml`)
| Rule ID | Severity | Description | Quick Fix |
| --- | --- | --- | --- |
| `REMMAP-GHA-001` | Warning | Third-party action not pinned to a 40-character commit SHA | Add SHA-pinning reminder comment |
| `REMMAP-GHA-002` | Error | `pull_request_target` combined with untrusted PR head checkout | — |
| `REMMAP-GHA-003` | Error | Untrusted GitHub context expression interpolated in `run:` | — |
| `REMMAP-GHA-004` | Error | Overly broad `permissions: write-all` | Replace with `contents: read` |
| `REMMAP-GHA-005` | Error | Secrets echoed or interpolated directly into shell commands | — |

### Dockerfiles (`Dockerfile`, `Dockerfile.*`, `*.Dockerfile`)
| Rule ID | Severity | Description | Quick Fix |
| --- | --- | --- | --- |
| `REMMAP-DOCKER-001` | Warning | Unpinned base image (`:latest` or missing tag/digest) | — |
| `REMMAP-DOCKER-002` | Warning | Running as `USER root` or missing non-root `USER` in final stage | — |
| `REMMAP-DOCKER-003` | Error | Remote script piped to shell in `RUN` | — |
| `REMMAP-DOCKER-004` | Error | Hardcoded secret in `ENV` or `ARG` | — |
| `REMMAP-DOCKER-005` | Warning | `ADD` fetching a remote HTTP/HTTPS URL without checksum verification | — |
| `REMMAP-DOCKER-006` | Warning | World-writable `chmod 777` / `a+rwx` | Replace with `chmod 755` |

### Terraform (`*.tf`) & Cloud IAM Policies (`*policy*.json`, `*iam*.json`, AWS/Azure/GCP IAM JSON)
| Rule ID | Severity | Description | Quick Fix |
| --- | --- | --- | --- |
| `IAM_WILDCARD_ADMIN` | Error | Wildcard `"Action": "*"` + `"Resource": "*"` (AWS/Terraform/Azure/GCP) | — |
| `IAM_PUBLIC_TRUST_POLICY` | Error | Broad `sts:AssumeRole` with `"Principal": "*"` or GCP `allUsers` | — |
| `IAM_NOT_ACTION_ALLOW` | Error | `"Effect": "Allow"` paired with `NotAction` or `NotResource` | — |
| `TF_OPEN_SSH_RDP` | Error | Security group / firewall ingress `0.0.0.0/0` or `::/0` on SSH (22) or RDP (3389) | — |
| `TF_PUBLIC_S3` | Error | Public S3 bucket ACL (`public-read`, `public-read-write`, `authenticated-read`) | Change to `"private"` |
| `TF_S3_PUBLIC_ACCESS_BLOCK_DISABLED` | Error | S3 public-access block flag explicitly set to `false` | Set to `true` |
| `TF_UNENCRYPTED_STORAGE` | Error | Unencrypted RDS/EBS/storage resource (`encrypted = false` / `storage_encrypted = false`) | Set to `true` |
| `TF_IMDSV1_ENABLED` | Warning | EC2 metadata allows IMDSv1 (`http_tokens = "optional"`) | Enforce `"required"` |
| `TF_PUBLIC_DB_ACCESS` | Error | Database configured with `publicly_accessible = true` | Set to `false` |
| `SECRET_HARDCODED_KEY` | Error | Hardcoded AWS, GitHub, xAI, OpenAI/Anthropic, Google API, or PEM private keys | — |

### Kubernetes Manifests (`*.yaml`, `*.yml` containing `apiVersion:` + `kind:`)
| Rule ID | Severity | Description | Quick Fix |
| --- | --- | --- | --- |
| `K8S_PRIVILEGED_CONTAINER` | Error | Container runs with `privileged: true` | Set `privileged: false` |
| `K8S_PRIV_ESCALATION` | Error | Container permits `allowPrivilegeEscalation: true` | Set `allowPrivilegeEscalation: false` |
| `K8S_HOST_NAMESPACE` | Error | Pod enables `hostNetwork: true`, `hostPID: true`, or `hostIPC: true` | Set to `false` |
| `K8S_HOSTPATH_VOLUME` | Warning | Pod mounts a node `hostPath:` volume | — |
| `K8S_RUN_AS_ROOT` | Error | Container runs with `runAsUser: 0` or `runAsNonRoot: false` | Set `10001` / `true` |
| `K8S_READONLY_ROOTFS_FALSE` | Warning | Container explicitly sets `readOnlyRootFilesystem: false` | Set `true` |
| `K8S_MUTABLE_IMAGE_TAG` | Warning | Container image uses `:latest` or untagged ref without `@sha256:` digest | — |
| `K8S_CLUSTER_ADMIN_BINDING` | Error | `ClusterRoleBinding` / `RoleBinding` referencing `cluster-admin` | — |
| `K8S_HARDCODED_ENV_SECRET` | Error | Hardcoded literal secret/API key in `env:` instead of `valueFrom.secretKeyRef` | — |
| `K8S_DANGEROUS_CAPABILITIES` | Error | Container adds dangerous Linux capabilities (`SYS_ADMIN`, `NET_ADMIN`, `ALL`, etc.) | — |

## Installation

Download the latest `.vsix` package from [GitHub Releases](https://github.com/remmapai/remmap-vscode/releases) and install it via:

```bash
code --install-extension remmap-vscode-0.2.0.vsix
```

## Configuration

- `remmap.enable` (`boolean`, default `true`): Toggle inline diagnostics.
- `remmap.disabledRules` (`string[]`, default `[]`): Suppress specific rule IDs (for example, `["REMMAP-GHA-001", "K8S_MUTABLE_IMAGE_TAG"]`).

## Development & Testing

```bash
npm install
npm test
npm run package
```

## Links

- Website & Tool Catalog: [https://remmap.com/tools](https://remmap.com/tools)
- Security & Contact: [contact@remmap.com](mailto:contact@remmap.com)
- License: [MIT](LICENSE)
