# Changelog

## [Unreleased]

- Targets flagship remmap 0.28.4 (942 rules across 11 modules) and updates the pinned uvx fallback to remmap==0.28.4.
- Verified loading and remediation details for the new rules: A2A030, GWY007, MDL043, OPT028, MCP043, MCP044, OPT027.

## [0.9.2] - 2026-12-31

- Targets flagship remmap 0.28.3 (935 rules across 11 modules) and updates the pinned uvx fallback to remmap==0.28.3.
- Verified loading and remediation details for the new rules: MCP040, MCP041, OPT026.

## [0.9.1] - 2026-12-31

- Targets flagship remmap 0.28.2 (932 rules across 11 modules) and updates the pinned uvx fallback to remmap==0.28.2.
- Verified loading and remediation details for the new rules: MCP036, MCP037, MCP038, MCP039, MDL042, OPT023, OPT024, OPT025.

- Targets flagship remmap 0.28.1 (924 rules across 11 modules) and updates the pinned uvx fallback to remmap==0.28.1.

- Targets flagship remmap 0.28.0 (924 rules across 11 modules) and updates the pinned uvx fallback to remmap==0.28.0.

- Targets flagship remmap 0.27.0 (919 rules across 11 modules) and updates the pinned uvx fallback to remmap==0.27.0.

## [0.9.0] - 2026-12-30

### Added
- **RemMap: MCP Token Budget** (`remmap.mcpTokenBudget`): runs `remmap optimize --mcp-budget --format json` on the workspace and displays ranked per-server and per-tool token footprints, reclaimable savings, and recommendations in both the RemMap output channel and a strict-CSP, zero-script webview panel (requires `remmap >= 0.26.0`).
- **RemMap: Open HTML Report** (`remmap.openHtmlReport`): runs `remmap scan --format html` to a temporary file and opens the self-contained zero-CDN dark-mode executive report (requires `remmap >= 0.26.0`).
- Graceful CLI version gating when installed `remmap` is older than `0.26.0`.
- Diagnostic coverage verified for new `v0.26.0` multi-agent and A2A rules (`OPT020`, `A2A023`, `A2A024`).

### Changed
- Targets flagship `remmap 0.26.0` (912 rules across 11 modules) and updates pinned `uvx` fallback to `remmap==0.26.0`.

## [0.8.0] - 2026-12-30

### Added
- **RemMap: Optimize & Deterministic Offload Score** (`remmap.optimizeWorkspace`): runs `remmap optimize <workspace> --format json`, publishes `OPT001`–`OPT019` findings to the Problems panel, and reports the **0–100 Deterministic Offload Score**, estimated tokens saved per turn, and 3-tier routing recommendation.
- **RemMap: Preview Auto-Fixes** (`remmap.previewFixes`): runs read-only `remmap fix <workspace> --dry-run` and displays proposed deterministic fixes in the RemMap output channel.
- **RemMap: Sync Live Rulepacks** (`remmap.syncRules`): runs `remmap rules sync` and reports synced verified rulepacks (`pulse-threats`, `ai-optimization`).
- Added `optimization` to flagship `MODULE_NAMES` (11 modules total) and unit/integration tests in `test/v0250.test.ts`.

### Changed
- Targets flagship `remmap 0.25.0` (909 rules across 11 modules, polyglot AI Optimization + Deterministic Workload Offloading, new MCP CVE rules).
## [0.7.1] - 2026-12-29

- Bump pinned flagship remmap CLI version to 0.19.1 (hardened embed API, mcp-guard proxy, PreToolUse hook, and fixed init --pre-tool-hook --yes).

## [0.7.0] - 2026-12-29

### Added
- **RemMap: Scan Agent and MCP Configs** runs `remmap scan --agents` on the workspace, lists the discovered AI agent, MCP, and skill configurations in the RemMap output channel, and shows the findings in the Problems panel. Discovery covers the workspace only (`--no-user-agents`) or also user-level configs in the home folder. Needs remmap 0.18.0 or newer.
- **RemMap: Set Up MCP Guard / Pre-Tool Hook** adds the `remmap hook pre-tool-use` PreToolUse hook to `.claude/settings.json` after confirmation (`remmap init --pre-tool-hook`), or shows how to wrap an MCP server with the offline `remmap mcp-guard` stdio proxy. Both run in observe mode by default; enforce mode is opt-in through the `[runtime]` section of `.remmap.toml`. Needs remmap 0.19.0 or newer.
- Tests for agent discovery arguments, finding path mapping, inventory formatting, PreToolUse hook planning, and hook setup.

### Changed
- Targets flagship remmap 0.19.0. CI tests against remmap 0.19.0, and the uvx pin tests match the 0.19.0 pin.

## [0.6.3] - 2026-12-29

### Changed
- Targets flagship remmap 0.17.1, which redacts credential values in `remmap fix` previews. The pinned uvx fallback and the setup install commands now use `remmap==0.17.1`.

## [0.6.1] - 2026-12-28

### Changed
- Targets flagship remmap 0.15.2 (880 built-in rules, 10 modules, 25 MCP tools). The pinned uvx fallback and the setup install commands now use `remmap==0.15.2`.
- Module selection accepts the `deps` dependency and supply-chain module added in remmap 0.15.0.
- CI tests against remmap 0.15.2.

## [0.6.0] - 2026-12-28

### Added
- Module selection settings `remmap.modules`, `remmap.disableModules`, and `remmap.profile`, passed to file, workspace, and git diff scans when the installed CLI is remmap 0.14.0 or newer. Unknown names are ignored, and older CLI versions keep scanning with all modules.
- `RemMap: List Modules`, `RemMap: Run Scanner` (llms-lint, schema-audit, crawl-log, telemetry-lint, triage), `RemMap: Export Workspace Findings` (SARIF, OCSF, ECS, CEF, LEEF, JSON), `RemMap: Show SIEM Ingestion Config` (`remmap siem <platform>`), and `RemMap: List Security Packs` commands.
- Tests for module flags, the 864-rule catalog, v0.14.0 scanners, SIEM export formats, and SIEM configs.

### Changed
- Targets flagship remmap 0.14.0 (864 built-in rules, 9 modules, 24 MCP tools). The pinned uvx fallback and the setup install commands now use `remmap==0.14.0`.
- CI tests against remmap 0.14.0. Workflow buffer tests accept the dedicated CI pipeline rule IDs reported by remmap 0.14.0.

## [0.5.0] - 2026-12-28

### Added
- `RemMap: Initialize Policy (.remmap.toml)` and `RemMap: Write Baseline (.remmap-baseline.json)` commands.
- Wired `remmap.baselinePath` into workspace scans so pre-existing findings stay suppressed automatically.
- Updated pinned `uvx` fallback to `remmap==0.6.0`.

## [0.4.0] - 2026-12-28

### Added
- Quick Fix CodeActions to insert language-appropriate inline suppression comments (`remmap-ignore: <RULE-ID> -- <reason>`) and explain any rule (`RemMap: Explain rule <RULE-ID>`).
- Live status bar finding count for the active editor.
- `RemMap: Scan Git Diff` and `RemMap: Explain Rule` commands, plus `remmap.baselinePath` and `remmap.diffBase` settings.
- Pinned `uvx` fallback updated to `remmap==0.5.0`.

### Fixed
- Guarded CLI execution against unconfigured runners with `CliNotFoundError`.
- Isolated temporary mirror directory cleanup test to eliminate parallel-test flakiness.

## [0.3.0] - 2026-12-27

- The extension now runs the installed flagship **remmap CLI** (0.4.0 or newer) and shows its findings, instead of a separate built-in rule set. Editor results now match `remmap scan` and CI, using the flagship rule IDs (for example `INF002`, `SKL003`).
- Covers every file type the installed CLI supports, including MCP configs, agent skills, GitHub Actions, Dockerfiles, Kubernetes, Terraform, Snowflake, OpenAPI, A2A Agent Cards, and LLM gateway configs.
- Scans include unsaved edits and keep workspace folder paths, so path-based detection (such as `.github/workflows/`) works.
- Added **RemMap: Scan Workspace** and **RemMap: Show Output** commands and a status bar indicator that reports the CLI version or a missing CLI.
- New settings `remmap.executablePath` and `remmap.scanDelayMs`.
- Hover text now includes the rule title, remediation, and OWASP / MITRE ATLAS / CWE mappings from the CLI.
- Removed the bundled TypeScript rule engine.
- Restored Quick Fixes using `remmap fix`. The extension computes the fix on a temporary copy of the buffer and applies the result in the editor. Only safe deterministic fixes supported by the CLI are offered.
- Added **RemMap: Set Up remmap CLI**, which can install remmap with uv or pipx, locate an existing executable, or opt in to `uvx remmap==0.4.1` when the remmap command is missing. The uvx fallback is controlled by `remmap.useUvxFallback` and is off by default.

## [0.2.1] - 2026-12-25

- Added **REMMAP-GHA-006** to detect bulk secret exfiltration via `toJSON(secrets)` and ARTEX `/app/data/tasks/` paths in GitHub Actions workflows.
- Added **REMMAP-GHA-007** to detect suspicious disposable self-hosted runner labels (`grw<digits>`) observed in ARTEX Agentic Offensive Framework supply-chain attacks.

## 0.2.0 - 2026-12-25

- Expanded rule library from 22 to **42 offline deterministic security rules**:
  - Added **Terraform (`.tf`) & Cloud IAM JSON** rules: `IAM_WILDCARD_ADMIN`, `IAM_PUBLIC_TRUST_POLICY`, `IAM_NOT_ACTION_ALLOW`, `TF_OPEN_SSH_RDP`, `TF_PUBLIC_S3`, `TF_S3_PUBLIC_ACCESS_BLOCK_DISABLED`, `TF_UNENCRYPTED_STORAGE`, `TF_IMDSV1_ENABLED`, `TF_PUBLIC_DB_ACCESS`, and cross-file `SECRET_HARDCODED_KEY`.
  - Added **Kubernetes YAML** rules: `K8S_PRIVILEGED_CONTAINER`, `K8S_PRIV_ESCALATION`, `K8S_HOST_NAMESPACE`, `K8S_HOSTPATH_VOLUME`, `K8S_RUN_AS_ROOT`, `K8S_READONLY_ROOTFS_FALSE`, `K8S_MUTABLE_IMAGE_TAG`, `K8S_CLUSTER_ADMIN_BINDING`, `K8S_HARDCODED_ENV_SECRET`, and `K8S_DANGEROUS_CAPABILITIES`.
- Expanded one-click VS Code **Quick Fixes** from 4 to **15 deterministic remediations**, backed by a pure, unit-tested Quick Fix engine (`src/quickfix.ts`).
- Added content-aware detection for Cloud IAM JSON and Kubernetes manifests to avoid false positives on unrelated JSON/YAML files.

## 0.1.0 - 2026-12-25

- Initial release of RemMap Security Auditor for VS Code and Open VSX.
- Added 22 offline security rules across MCP configs, AI agent skills, GitHub Actions workflows, and Dockerfiles.
- Added inline Problems-panel diagnostics, hover remediation guidance, and Quick Fixes.
