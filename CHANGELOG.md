# Changelog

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
