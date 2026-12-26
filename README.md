# RemMap Security Auditor for VS Code & Open VSX

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

**100% offline** inline security diagnostics, hover remediation guidance, and one-click Quick Fixes for modern AI agent and DevSecOps configuration files. Zero telemetry, zero external API calls.

## Supported Files & Rules

### MCP Configuration Files (`mcp.json`, `claude_desktop_config.json`, `.cursor/mcp.json`, `mcp_config.json`)
| Rule ID | Severity | Description |
| --- | --- | --- |
| `REMMAP-MCP-001` | Error | Hardcoded API keys, tokens, or secrets in `env` or `args` |
| `REMMAP-MCP-002` | Warning | Unpinned `npx -y` / `npx --yes` package invocation without explicit version |
| `REMMAP-MCP-003` | Error | Shell metacharacters or command chaining in MCP arguments |
| `REMMAP-MCP-004` | Warning | Cleartext `http://` or `ws://` remote MCP endpoint (Quick Fix available) |
| `REMMAP-MCP-005` | Warning | Overly broad filesystem root (`/`, `~`, `$HOME`, `/Users`, `/home`) |
| `REMMAP-MCP-006` | Warning | Wildcard `0.0.0.0` host binding (Quick Fix to `127.0.0.1`) |

### AI Agent Skill Files (`SKILL.md`, `*.skill.md`)
| Rule ID | Severity | Description |
| --- | --- | --- |
| `REMMAP-SKILL-001` | Error | Remote script piped directly into a shell (`curl ... \| bash`) |
| `REMMAP-SKILL-002` | Error | Direct access to SSH keys, AWS credentials, `/etc/shadow`, or `.env` files |
| `REMMAP-SKILL-003` | Error | Obfuscated base64-decoded payload execution |
| `REMMAP-SKILL-004` | Error | Prompt-injection or stealth instruction-override directives |
| `REMMAP-SKILL-005` | Warning | Outbound file upload exfiltration or reverse-shell patterns |

### GitHub Actions Workflows (`.github/workflows/*.yml`, `*.yaml`)
| Rule ID | Severity | Description |
| --- | --- | --- |
| `REMMAP-GHA-001` | Warning | Third-party action not pinned to a 40-character commit SHA |
| `REMMAP-GHA-002` | Error | `pull_request_target` combined with untrusted PR head checkout |
| `REMMAP-GHA-003` | Error | Untrusted GitHub context expression interpolated in `run:` |
| `REMMAP-GHA-004` | Error | Overly broad `permissions: write-all` (Quick Fix to `contents: read`) |
| `REMMAP-GHA-005` | Error | Secrets echoed or interpolated directly into shell commands |

### Dockerfiles (`Dockerfile`, `Dockerfile.*`, `*.Dockerfile`)
| Rule ID | Severity | Description |
| --- | --- | --- |
| `REMMAP-DOCKER-001` | Warning | Unpinned base image (`:latest` or missing tag/digest) |
| `REMMAP-DOCKER-002` | Warning | Running as `USER root` or missing non-root `USER` in final stage |
| `REMMAP-DOCKER-003` | Error | Remote script piped to shell in `RUN` |
| `REMMAP-DOCKER-004` | Error | Hardcoded secret in `ENV` or `ARG` |
| `REMMAP-DOCKER-005` | Warning | `ADD` fetching a remote HTTP/HTTPS URL without checksum verification |
| `REMMAP-DOCKER-006` | Warning | World-writable `chmod 777` / `a+rwx` (Quick Fix to `755`) |

## Installation

Download the latest `.vsix` package from [GitHub Releases](https://github.com/remmapai/remmap-vscode/releases) and install it via:

```bash
code --install-extension remmap-vscode-0.1.0.vsix
```

## Configuration

- `remmap.enable` (`boolean`, default `true`): Toggle inline diagnostics.
- `remmap.disabledRules` (`string[]`, default `[]`): Suppress specific rule IDs (for example, `["REMMAP-GHA-001"]`).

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
