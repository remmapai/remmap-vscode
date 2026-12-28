# RemMap for VS Code & Open VSX

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Inline security diagnostics and hover remediation for AI agents, MCP configs, agent skills, GitHub Actions workflows, Dockerfiles, Kubernetes, Terraform, Snowflake, OpenAPI, and more. The extension runs the **remmap CLI** installed on your machine and shows its findings in the Problems panel, so the editor always reports the same rule IDs and results as `remmap scan` on the command line and in CI.

Everything runs locally. The extension makes no network requests and collects no telemetry.

## Requirements

- VS Code 1.85 or newer (or a compatible editor such as VSCodium or Cursor).
- The [remmap CLI](https://github.com/remmapai/remmap) 0.4.0 or newer on your machine. For example:

```bash
uv tool install remmap
# or
pipx install remmap
# or
brew install remmapai/tap/remmap
```

If the CLI is not found, the status bar shows **RemMap: CLI not found**. Set `remmap.executablePath` if remmap is installed somewhere unusual.

## Features

- Scans a file when it is opened or saved, and re-scans shortly after edits, including unsaved changes.
- **RemMap: Scan Workspace** scans the whole workspace folder in one pass.
- Findings use the flagship rule IDs (for example `INF002`, `SKL003`, `MCP001`) and link to the matching rule page on [remmap.com/tools](https://remmap.com/tools).
- Hover over a finding to see the rule title, details, remediation, and OWASP / MITRE ATLAS / CWE mappings.
- Severity mapping: critical and high are shown as errors, medium as warnings, and low and info as information.

Run `remmap rules` to list every rule the CLI knows.

## Installation

Download the latest `.vsix` package from [GitHub Releases](https://github.com/remmapai/remmap-vscode/releases) and install it:

```bash
code --install-extension remmap-vscode-0.3.0.vsix
```

## Configuration

| Setting | Default | Description |
| --- | --- | --- |
| `remmap.enable` | `true` | Enable inline RemMap diagnostics. |
| `remmap.executablePath` | `"remmap"` | Path to the remmap CLI executable (0.4.0 or newer). |
| `remmap.disabledRules` | `[]` | Flagship rule IDs to hide, for example `["INF001", "SKL003"]`. |
| `remmap.scanDelayMs` | `500` | Delay before re-scanning a file after edits. |

## Upgrading from 0.2.x

Versions up to 0.2.1 bundled their own copy of 44 rules with IDs such as `REMMAP-GHA-001` and `K8S_PRIVILEGED_CONTAINER`. Version 0.3.0 uses the flagship CLI instead, so those IDs no longer appear. If `remmap.disabledRules` lists old IDs, replace them with the matching flagship IDs from `remmap rules`. The one-click Quick Fixes from 0.2.x are not included in 0.3.0; use `remmap fix` (dry-run by default) to preview safe fixes from the CLI.

## Development & Testing

```bash
npm install
npm test
npm run package
```

## Links

- remmap CLI: [https://github.com/remmapai/remmap](https://github.com/remmapai/remmap)
- Website & Tool Catalog: [https://remmap.com/tools](https://remmap.com/tools)
- Security & Contact: [contact@remmap.com](mailto:contact@remmap.com)
- License: [MIT](LICENSE)
