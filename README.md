# RemMap for VS Code & Open VSX

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

Inline security diagnostics and hover remediation for AI agents, MCP configs, agent skills, GitHub Actions workflows, Dockerfiles, Kubernetes, Terraform, Snowflake, OpenAPI, network configs, and more. With remmap 0.26.0 the CLI provides **912 built-in rules across 11 modules** and 27 MCP tools. The extension runs the **remmap CLI** installed on your machine and shows its findings in the Problems panel, so the editor always reports the same rule IDs and results as `remmap scan` on the command line and in CI.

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

If the CLI is not found, the status bar shows **RemMap: CLI not found**. Click it, or run **RemMap: Set Up remmap CLI**, to install remmap with uv or pipx, locate an existing remmap executable, or opt in to run the pinned `uvx remmap==0.26.0` release when uvx is available. The uvx fallback is off by default; uvx may download that release from PyPI the first time it runs.

## Features

- Scans a file when it is opened or saved, and re-scans shortly after edits, including unsaved changes.
- **RemMap: Scan Workspace** scans the whole workspace folder in one pass.
- **RemMap: Optimize & Deterministic Offload Score** runs `remmap optimize` across the workspace, reports `OPT001`–`OPT019` token/context waste findings in the Problems panel, and shows the **0–100 Deterministic Offload Score** plus estimated tokens saved per turn.
- **RemMap: Preview Auto-Fixes** runs read-only `remmap fix --dry-run` and displays deterministic unified fix diffs in the RemMap output channel.
- **RemMap: MCP Token Budget** runs `remmap optimize --mcp-budget --format json` on the workspace and opens a ranked per-server and per-tool token-footprint view (with strict CSP and zero remote scripts) plus full output-channel breakdown. Requires `remmap 0.26.0` or newer.
- **RemMap: Open HTML Report** generates a self-contained zero-CDN dark-mode executive HTML report (`remmap scan --format html`) in a temporary file and opens it in your browser. Requires `remmap 0.26.0` or newer.
- **RemMap: Sync Live Rulepacks** runs `remmap rules sync` to fetch verified `pulse-threats` and `ai-optimization` rulepacks.
- Findings use the flagship rule IDs (for example `INF002`, `SKL003`, `MCP001`) and link to the matching rule page on [remmap.com/tools](https://remmap.com/tools).
- Hover over a finding to see the rule title, details, remediation, and OWASP / MITRE ATLAS / CWE mappings.
- Quick Fixes apply the safe, deterministic changes that `remmap fix` proposes for the current file. The fix is computed on a temporary copy, then applied to the editor buffer, so it can be undone and is not written to disk until you save. A Quick Fix is offered only when `remmap fix` proposes a change.
- Severity mapping: critical and high are shown as errors, medium as warnings, and low and info as information.

Run `remmap rules` to list every rule the CLI knows.

## Installation

Install from [Open VSX](https://open-vsx.org/extension/remmapai/remmap-vscode) (v0.9.0). In VSCodium and other Open VSX-based editors, search for **RemMap** in the Extensions view. From the command line:

```bash
codium --install-extension remmapai.remmap-vscode
```

Or download the latest `.vsix` package from [GitHub Releases](https://github.com/remmapai/remmap-vscode/releases) and install it:

```bash
code --install-extension remmap-vscode-0.9.0.vsix
```

## Configuration

| Setting | Default | Description |
| --- | --- | --- |
| `remmap.enable` | `true` | Enable inline RemMap diagnostics. |
| `remmap.executablePath` | `"remmap"` | Path to the remmap CLI executable (0.4.0 or newer). |
| `remmap.disabledRules` | `[]` | Flagship rule IDs to hide, for example `["INF001", "SKL003"]`. |
| `remmap.scanDelayMs` | `500` | Delay before re-scanning a file after edits. |
| `remmap.useUvxFallback` | `false` | When the remmap command is not installed and uvx is available, run `uvx remmap==0.26.0`. |
| `remmap.baselinePath` | `""` | Optional baseline JSON file used to suppress pre-existing findings in workspace and git diff scans. |
| `remmap.diffBase` | `""` | Optional git base ref for **RemMap: Scan Git Diff**. |
| `remmap.modules` | `""` | Comma-separated flagship modules to enable: `ai-security`, `finops`, `redteam`, `compliance`, `infra`, `network`, `supply-chain`, `deps`, `secrets`, `runtime`. Requires remmap 0.14.0 or newer. |
| `remmap.disableModules` | `""` | Comma-separated flagship modules to disable. Requires remmap 0.14.0 or newer. |
| `remmap.profile` | `""` | Named module preset: `agent`, `enterprise`, `network`, or `full`. Requires remmap 0.14.0 or newer. |

## Commands for remmap 0.14.0

These commands call the installed CLI and write their report to the **RemMap** output channel. They need remmap 0.14.0 or newer.

- **RemMap: List Modules** shows the 10 flagship modules, their rule counts, and preset profiles (`remmap modules`).
- **RemMap: Run Scanner** runs `llms-lint`, `schema-audit`, `crawl-log`, `telemetry-lint`, or `triage` on the current file, the workspace folder, or a file or folder you choose.
- **RemMap: Export Workspace Findings** saves a workspace scan as SARIF 2.1.0, OCSF 1.3.0, ECS, CEF, LEEF, or JSON for SIEM ingestion.
- **RemMap: Show SIEM Ingestion Config** prints the local-only `remmap siem <platform>` configuration for Splunk, Elastic, Sentinel, Wazuh, QRadar, or Datadog.
- **RemMap: List Security Packs** lists the bundled Semgrep, OPA, Nuclei, and Promptfoo packs and `.remmap.toml` profiles (`remmap packs list`).

The `cra` and `crosswalk` commands need their own inputs (timestamps, framework queries), so run them from a terminal.

## Agent configs and runtime protection (remmap 0.18 and 0.19)

- **RemMap: Scan Agent and MCP Configs** runs `remmap scan . --agents` on the workspace. It discovers AI agent, MCP, and skill configurations (for example `.mcp.json`, `.cursor/mcp.json`, `.vscode/mcp.json`, `.claude/`, and `SKILL.md` files) and audits them in one read-only, offline pass. Choose **This workspace only** (`--no-user-agents`) or also include user-level configs in your home folder. The discovered inventory is written to the **RemMap** output channel, and findings appear in the Problems panel like other scans. Needs remmap 0.18.0 or newer.
- **RemMap: Set Up MCP Guard / Pre-Tool Hook** offers two choices. **Add the PreToolUse hook for Claude Code** asks for confirmation, then adds the `remmap hook pre-tool-use` hook that `remmap init --pre-tool-hook` configures to `.claude/settings.json` and keeps existing settings. **Show how to wrap an MCP server with remmap mcp-guard** prints the stdio proxy setup, including a before-and-after MCP client configuration, to the output channel and changes no files. Needs remmap 0.26.0 or newer.
- The hook and `remmap mcp-guard` run in observe mode by default: they log and warn without blocking. Blocking is opt-in with `mode = "enforce"` in the `[runtime]` section of `.remmap.toml`. See the [embedding guide](https://remmap.com/guides/embed-remmap-and-mcp-guard).

## Upgrading from 0.2.x

Versions up to 0.2.1 bundled their own copy of 44 rules with IDs such as `REMMAP-GHA-001` and `K8S_PRIVILEGED_CONTAINER`. Version 0.3.0 uses the flagship CLI instead, so those IDs no longer appear. If `remmap.disabledRules` lists old IDs, replace them with the matching flagship IDs from `remmap rules`. Quick Fixes in 0.3.0 come from `remmap fix`, which covers the safe deterministic fixes supported by the CLI (for example adding least-privilege workflow permissions, upgrading cleartext remote MCP URLs to HTTPS, and setting Kubernetes `privileged: false`). They are not the same set as the 15 Quick Fixes in 0.2.x.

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
