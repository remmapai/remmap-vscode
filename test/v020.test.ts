import { describe, it } from "node:test";
import * as assert from "node:assert/strict";
import {
  analyzeDocument,
  analyzeIamPolicy,
  analyzeKubernetes,
  analyzeTerraform,
  analyzeWorkflow,
  detectFileKind
} from "../src/rules";
import { applyQuickFix, findQuickFixesForRange } from "../src/quickfix";

describe("File kind detection (v0.2.0)", () => {
  it("detects Terraform, Cloud IAM JSON, and Kubernetes YAML accurately", () => {
    assert.equal(detectFileKind("/infra/main.tf"), "terraform");
    assert.equal(detectFileKind("/iam/admin-policy.json"), "iam");
    assert.equal(
      detectFileKind("/config/custom.json", '{"Version":"2012-10-17","Statement":[{"Effect":"Allow","Action":"*","Resource":"*"}]}'),
      "iam"
    );
    assert.equal(
      detectFileKind("/k8s/deploy.yaml", "apiVersion: apps/v1\nkind: Deployment\nmetadata:\n  name: web\n"),
      "kubernetes"
    );
  });

  it("ignores non-matching JSON and YAML files", () => {
    assert.equal(detectFileKind("/repo/package.json", '{"name":"demo"}'), "unknown");
    assert.equal(detectFileKind("/repo/docker-compose.yml", "services:\n  web:\n    image: nginx:1.27\n"), "unknown");
  });
});

describe("Terraform rules", () => {
  it("flags insecure Terraform resources, inline IAM policies, and hardcoded keys", () => {
    const insecureTf = [
      'resource "aws_security_group" "bad_ssh" {',
      "  ingress {",
      "    from_port   = 22",
      "    to_port     = 22",
      '    protocol    = "tcp"',
      '    cidr_blocks = ["0.0.0.0/0"]',
      "  }",
      "  ingress {",
      "    from_port   = 3389",
      "    to_port     = 3389",
      '    protocol    = "tcp"',
      '    cidr_blocks = ["0.0.0.0/0"]',
      "  }",
      "}",
      "",
      'resource "aws_s3_bucket_acl" "pub" {',
      '  acl = "public-read"',
      "}",
      "",
      'resource "aws_s3_bucket_public_access_block" "bad_pab" {',
      "  block_public_acls = false",
      "}",
      "",
      'resource "aws_ebs_volume" "unenc" {',
      "  encrypted = false",
      "}",
      "",
      'resource "aws_db_instance" "pub_db" {',
      "  storage_encrypted   = false",
      "  publicly_accessible = true",
      "}",
      "",
      'resource "aws_instance" "imds" {',
      "  metadata_options {",
      '    http_tokens = "optional"',
      "  }",
      "}",
      "",
      'data "aws_iam_policy_document" "bad_iam" {',
      "  statement {",
      '    actions   = ["*"]',
      '    resources = ["*"]',
      "  }",
      "  statement {",
      '    actions = ["sts:AssumeRole"]',
      "    principals {",
      '      type        = "AWS"',
      '      identifiers = ["*"]',
      "    }",
      "  }",
      "  statement {",
      '    not_actions = ["iam:*"]',
      '    resources   = ["*"]',
      "  }",
      "}",
      "",
      'locals {',
      '  aws_key = "AKIA1234567890ABCDEF"',
      '  llm_key = "xai-1234567890abcdefghijklmno"',
      "}"
    ].join("\n");

    const findings = analyzeTerraform(insecureTf);
    const ids = new Set(findings.map((f) => f.ruleId));

    assert.ok(ids.has("TF_OPEN_SSH_RDP"), "expected TF_OPEN_SSH_RDP");
    assert.ok(ids.has("TF_PUBLIC_S3"), "expected TF_PUBLIC_S3");
    assert.ok(ids.has("TF_S3_PUBLIC_ACCESS_BLOCK_DISABLED"), "expected TF_S3_PUBLIC_ACCESS_BLOCK_DISABLED");
    assert.ok(ids.has("TF_UNENCRYPTED_STORAGE"), "expected TF_UNENCRYPTED_STORAGE");
    assert.ok(ids.has("TF_PUBLIC_DB_ACCESS"), "expected TF_PUBLIC_DB_ACCESS");
    assert.ok(ids.has("TF_IMDSV1_ENABLED"), "expected TF_IMDSV1_ENABLED");
    assert.ok(ids.has("IAM_WILDCARD_ADMIN"), "expected IAM_WILDCARD_ADMIN");
    assert.ok(ids.has("IAM_PUBLIC_TRUST_POLICY"), "expected IAM_PUBLIC_TRUST_POLICY");
    assert.ok(ids.has("IAM_NOT_ACTION_ALLOW"), "expected IAM_NOT_ACTION_ALLOW");
    assert.ok(ids.has("SECRET_HARDCODED_KEY"), "expected SECRET_HARDCODED_KEY");
  });

  it("flags embedded JSON heredoc IAM policies in Terraform", () => {
    const heredocTf = [
      'resource "aws_iam_policy" "inline" {',
      "  policy = <<EOF",
      "  {",
      '    "Version": "2012-10-17",',
      '    "Statement": [',
      '      { "Effect": "Allow", "Action": "*", "Resource": "*" }',
      "    ]",
      "  }",
      "  EOF",
      "}"
    ].join("\n");

    const findings = analyzeTerraform(heredocTf);
    assert.equal(findings.length, 1);
    assert.equal(findings[0].ruleId, "IAM_WILDCARD_ADMIN");
  });

  it("produces zero false positives on hardened Terraform", () => {
    const safeTf = [
      'resource "aws_security_group" "web" {',
      "  ingress {",
      "    from_port   = 443",
      "    to_port     = 443",
      '    protocol    = "tcp"',
      '    cidr_blocks = ["0.0.0.0/0"]',
      "  }",
      "  ingress {",
      "    from_port   = 22",
      "    to_port     = 22",
      '    protocol    = "tcp"',
      '    cidr_blocks = ["10.0.0.0/8"]',
      "  }",
      "  egress {",
      "    from_port   = 0",
      "    to_port     = 0",
      '    protocol    = "-1"',
      '    cidr_blocks = ["0.0.0.0/0"]',
      "  }",
      "}",
      "",
      'resource "aws_s3_bucket_acl" "priv" {',
      '  acl = "private"',
      "}",
      "",
      'resource "aws_s3_bucket_public_access_block" "safe_pab" {',
      "  block_public_acls       = true",
      "  block_public_policy     = true",
      "  ignore_public_acls      = true",
      "  restrict_public_buckets = true",
      "}",
      "",
      'resource "aws_db_instance" "safe_db" {',
      "  storage_encrypted   = true",
      "  publicly_accessible = false",
      "}",
      "",
      'resource "aws_instance" "safe_ec2" {',
      "  metadata_options {",
      '    http_tokens = "required"',
      "  }",
      "}",
      "",
      'data "aws_iam_policy_document" "deny_all_guardrail" {',
      "  statement {",
      '    effect    = "Deny"',
      '    actions   = ["*"]',
      '    resources = ["*"]',
      "  }",
      "}"
    ].join("\n");

    const findings = analyzeTerraform(safeTf);
    assert.deepEqual(findings, []);
  });
});

describe("Cloud IAM JSON rules", () => {
  it("flags AWS wildcard admin, public trust policy, and Allow NotAction", () => {
    const badPolicy = JSON.stringify(
      {
        Version: "2012-10-17",
        Statement: [
          { Effect: "Allow", Action: "*", Resource: "*" },
          { Effect: "Allow", Principal: { AWS: "*" }, Action: "sts:AssumeRole" },
          { Effect: "Allow", NotAction: "iam:DeleteAccount", Resource: "*" }
        ]
      },
      null,
      2
    );

    const findings = analyzeIamPolicy(badPolicy);
    const ids = new Set(findings.map((f) => f.ruleId));

    assert.ok(ids.has("IAM_WILDCARD_ADMIN"), "expected IAM_WILDCARD_ADMIN");
    assert.ok(ids.has("IAM_PUBLIC_TRUST_POLICY"), "expected IAM_PUBLIC_TRUST_POLICY");
    assert.ok(ids.has("IAM_NOT_ACTION_ALLOW"), "expected IAM_NOT_ACTION_ALLOW");
  });

  it("flags Azure wildcard custom role and GCP public bindings", () => {
    const badAzure = JSON.stringify(
      {
        Name: "TooBroad",
        permissions: [{ actions: ["*"] }],
        assignableScopes: ["/"]
      },
      null,
      2
    );
    assert.equal(analyzeIamPolicy(badAzure)[0]?.ruleId, "IAM_WILDCARD_ADMIN");

    const badGcp = JSON.stringify(
      {
        bindings: [
          { role: "roles/owner", members: ["allUsers"] },
          { role: "roles/storage.objectViewer", members: ["allAuthenticatedUsers"] }
        ]
      },
      null,
      2
    );
    const gcpIds = new Set(analyzeIamPolicy(badGcp).map((f) => f.ruleId));
    assert.ok(gcpIds.has("IAM_WILDCARD_ADMIN"));
    assert.ok(gcpIds.has("IAM_PUBLIC_TRUST_POLICY"));
  });

  it("produces zero false positives on least-privilege IAM policies and Deny guardrails", () => {
    const safePolicy = JSON.stringify(
      {
        Version: "2012-10-17",
        Statement: [
          {
            Effect: "Allow",
            Action: ["s3:GetObject"],
            Resource: "arn:aws:s3:::remmap-artifacts/*"
          },
          {
            Effect: "Allow",
            Principal: { AWS: "arn:aws:iam::123456789012:role/ci-deployer" },
            Action: "sts:AssumeRole"
          },
          {
            Effect: "Deny",
            Action: "*",
            Resource: "*",
            Condition: { Bool: { "aws:SecureTransport": "false" } }
          }
        ]
      },
      null,
      2
    );

    assert.deepEqual(analyzeIamPolicy(safePolicy), []);
  });
});

describe("Kubernetes YAML rules", () => {
  it("flags all insecure Kubernetes pod/RBAC patterns across multi-doc YAML", () => {
    const insecureK8s = [
      "apiVersion: apps/v1",
      "kind: Deployment",
      "metadata:",
      "  name: agent-runner",
      "spec:",
      "  template:",
      "    spec:",
      "      hostNetwork: true",
      "      hostPID: true",
      "      hostIPC: true",
      "      volumes:",
      "        - name: host-root",
      "          hostPath:",
      "            path: /",
      "      containers:",
      "        - name: worker",
      "          image: ghcr.io/example/agent:latest",
      "          securityContext:",
      "            privileged: true",
      "            allowPrivilegeEscalation: true",
      "            runAsUser: 0",
      "            runAsNonRoot: false",
      "            readOnlyRootFilesystem: false",
      "            capabilities:",
      '              add: ["SYS_ADMIN"]',
      "          env:",
      "            - name: OPENAI_API_KEY",
      '              value: "sk-proj-1234567890abcdefghijklmnop"',
      "---",
      "apiVersion: rbac.authorization.k8s.io/v1",
      "kind: ClusterRoleBinding",
      "metadata:",
      "  name: overly-broad-binding",
      "roleRef:",
      "  apiGroup: rbac.authorization.k8s.io",
      "  kind: ClusterRole",
      "  name: cluster-admin",
      "subjects:",
      "  - kind: ServiceAccount",
      "    name: default",
      "    namespace: default"
    ].join("\n");

    const findings = analyzeKubernetes(insecureK8s);
    const ids = new Set(findings.map((f) => f.ruleId));

    assert.ok(ids.has("K8S_PRIVILEGED_CONTAINER"));
    assert.ok(ids.has("K8S_PRIV_ESCALATION"));
    assert.ok(ids.has("K8S_HOST_NAMESPACE"));
    assert.ok(ids.has("K8S_HOSTPATH_VOLUME"));
    assert.ok(ids.has("K8S_RUN_AS_ROOT"));
    assert.ok(ids.has("K8S_READONLY_ROOTFS_FALSE"));
    assert.ok(ids.has("K8S_MUTABLE_IMAGE_TAG"));
    assert.ok(ids.has("K8S_DANGEROUS_CAPABILITIES"));
    assert.ok(ids.has("K8S_HARDCODED_ENV_SECRET"));
    assert.ok(ids.has("K8S_CLUSTER_ADMIN_BINDING"));
    assert.ok(ids.has("SECRET_HARDCODED_KEY"));
  });

  it("produces zero false positives on hardened Kubernetes manifests", () => {
    const safeK8s = [
      "apiVersion: apps/v1",
      "kind: Deployment",
      "metadata:",
      "  name: secure-api",
      "spec:",
      "  template:",
      "    spec:",
      "      hostNetwork: false",
      "      hostPID: false",
      "      hostIPC: false",
      "      containers:",
      "        - name: api",
      "          image: ghcr.io/remmapai/api:1.2.3@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "          securityContext:",
      "            privileged: false",
      "            allowPrivilegeEscalation: false",
      "            runAsNonRoot: true",
      "            runAsUser: 10001",
      "            readOnlyRootFilesystem: true",
      "            capabilities:",
      '              drop: ["ALL"]',
      "          env:",
      "            - name: OPENAI_API_KEY",
      "              valueFrom:",
      "                secretKeyRef:",
      "                  name: llm-secrets",
      "                  key: api-key",
      "---",
      "apiVersion: rbac.authorization.k8s.io/v1",
      "kind: RoleBinding",
      "metadata:",
      "  name: read-pods",
      "roleRef:",
      "  apiGroup: rbac.authorization.k8s.io",
      "  kind: Role",
      "  name: pod-reader"
    ].join("\n");

    const findings = analyzeDocument("/k8s/secure.yaml", safeK8s);
    assert.deepEqual(findings, []);
  });
});

describe("Quick Fix engine (end-to-end apply + re-scan)", () => {
  it("resolves Kubernetes securityContext and hostNamespace findings cleanly", () => {
    let manifest = [
      "apiVersion: v1",
      "kind: Pod",
      "metadata:",
      "  name: test-pod",
      "spec:",
      "  hostNetwork: true",
      "  hostPID: true",
      "  hostIPC: true",
      "  containers:",
      "    - name: app",
      "      image: ghcr.io/remmapai/app:1.0.0@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef",
      "      securityContext:",
      "        privileged: true",
      "        allowPrivilegeEscalation: true",
      "        runAsNonRoot: false",
      "        runAsUser: 0",
      "        readOnlyRootFilesystem: false"
    ].join("\n");

    // Apply all Quick Fixes bottom-up so line numbers remain stable
    const initialFindings = analyzeKubernetes(manifest);
    assert.equal(initialFindings.length, 8);
    const fixes = findQuickFixesForRange(initialFindings, 0, 100);
    assert.equal(fixes.length, 8);

    for (const fix of [...fixes].sort((a, b) => b.startLine - a.startLine)) {
      manifest = applyQuickFix(manifest, fix);
    }

    assert.ok(manifest.includes("privileged: false"));
    assert.ok(manifest.includes("allowPrivilegeEscalation: false"));
    assert.ok(manifest.includes("runAsNonRoot: true"));
    assert.ok(manifest.includes("runAsUser: 10001"));
    assert.ok(manifest.includes("readOnlyRootFilesystem: true"));
    assert.ok(manifest.includes("hostNetwork: false"));
    assert.ok(manifest.includes("hostPID: false"));
    assert.ok(manifest.includes("hostIPC: false"));

    assert.deepEqual(analyzeKubernetes(manifest), []);
  });

  it("resolves Terraform Quick Fixes cleanly", () => {
    let tf = [
      'resource "aws_s3_bucket_acl" "b" {',
      '  acl = "public-read"',
      "}",
      'resource "aws_s3_bucket_public_access_block" "p" {',
      "  block_public_acls = false",
      "}",
      'resource "aws_ebs_volume" "v" {',
      "  encrypted = false",
      "}",
      'resource "aws_db_instance" "d" {',
      "  publicly_accessible = true",
      "}",
      'resource "aws_instance" "i" {',
      "  metadata_options {",
      '    http_tokens = "optional"',
      "  }",
      "}"
    ].join("\n");

    const initial = analyzeTerraform(tf);
    assert.equal(initial.length, 5);
    const fixes = findQuickFixesForRange(initial, 0, 100);
    assert.equal(fixes.length, 5);

    for (const fix of [...fixes].sort((a, b) => b.startLine - a.startLine)) {
      tf = applyQuickFix(tf, fix);
    }

    assert.ok(tf.includes('acl = "private"'));
    assert.ok(tf.includes("block_public_acls = true"));
    assert.ok(tf.includes("encrypted = true"));
    assert.ok(tf.includes("publicly_accessible = false"));
    assert.ok(tf.includes('http_tokens = "required"'));
    assert.deepEqual(analyzeTerraform(tf), []);
  });

  it("offers SHA-pinning reminder Quick Fix for mutable GitHub Actions refs", () => {
    const wf = [
      "name: CI",
      "on: [push]",
      "jobs:",
      "  build:",
      "    runs-on: ubuntu-latest",
      "    steps:",
      "      - uses: actions/checkout@v4"
    ].join("\n");

    const findings = analyzeWorkflow(wf);
    const gha001 = findings.find((f) => f.ruleId === "REMMAP-GHA-001");
    assert.ok(gha001?.quickFix, "expected Quick Fix on REMMAP-GHA-001");

    const patched = applyQuickFix(wf, gha001!.quickFix!);
    assert.ok(patched.includes("# TODO: pin actions/checkout@v4 to full 40-char commit SHA"));

    // Re-scanning keeps warning until pinned to SHA, but does not offer duplicate reminder Quick Fix
    const after = analyzeWorkflow(patched);
    assert.equal(after.length, 1);
    assert.equal(after[0].quickFix, undefined);
  });
});
