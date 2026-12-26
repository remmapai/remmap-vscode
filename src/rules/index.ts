import * as path from "path";
import { FileKind, RemMapDiagnostic } from "../types";
import { analyzeMcpConfig } from "./mcp";
import { analyzeSkillFile } from "./skills";
import { analyzeWorkflow } from "./workflows";
import { analyzeDockerfile } from "./dockerfile";
import { analyzeTerraform } from "./terraform";
import { analyzeIamPolicy } from "./iam";
import { analyzeKubernetes } from "./kubernetes";

const EXCLUDED_JSON_BASENAMES = new Set([
  "package.json",
  "package-lock.json",
  "tsconfig.json",
  "jsconfig.json",
  "composer.json"
]);

function looksLikeIamJson(content: string): boolean {
  if (
    /"Statement"\s*:/.test(content) &&
    /"(?:Effect|Action|Principal|NotAction|Resource)"\s*:/.test(content)
  ) {
    return true;
  }
  if (/"assignableScopes"\s*:/.test(content) && /"permissions"\s*:/.test(content)) {
    return true;
  }
  if (/"bindings"\s*:/.test(content) && /"members"\s*:/.test(content) && /"role"\s*:/.test(content)) {
    return true;
  }
  return false;
}

function looksLikeKubernetesYaml(content: string): boolean {
  return /^\s*apiVersion\s*:\s*\S+/m.test(content) && /^\s*kind\s*:\s*\S+/m.test(content);
}

export function detectFileKind(filePath: string, content?: string): FileKind {
  const normalized = filePath.replace(/\\/g, "/");
  const baseName = path.posix.basename(normalized);
  const lowerBase = baseName.toLowerCase();

  if (
    lowerBase === "mcp.json" ||
    lowerBase === "claude_desktop_config.json" ||
    lowerBase === "mcp_config.json" ||
    lowerBase.endsWith(".mcp.json")
  ) {
    return "mcp";
  }

  if (lowerBase === "skill.md" || lowerBase.endsWith(".skill.md")) {
    return "skill";
  }

  if (
    normalized.includes("/.github/workflows/") &&
    (lowerBase.endsWith(".yml") || lowerBase.endsWith(".yaml"))
  ) {
    return "workflow";
  }

  if (
    baseName === "Dockerfile" ||
    baseName.startsWith("Dockerfile.") ||
    lowerBase.endsWith(".dockerfile")
  ) {
    return "dockerfile";
  }

  if (lowerBase.endsWith(".tf")) {
    return "terraform";
  }

  if (lowerBase.endsWith(".json") && !EXCLUDED_JSON_BASENAMES.has(lowerBase)) {
    if (
      /(?:policy|iam|trust|role|permission)/.test(lowerBase) ||
      (content !== undefined && looksLikeIamJson(content))
    ) {
      return "iam";
    }
  }

  if (lowerBase.endsWith(".yml") || lowerBase.endsWith(".yaml")) {
    if (content !== undefined && looksLikeKubernetesYaml(content)) {
      return "kubernetes";
    }
  }

  return "unknown";
}

export function analyzeDocument(
  filePath: string,
  content: string,
  disabledRules: ReadonlySet<string> = new Set()
): RemMapDiagnostic[] {
  const kind = detectFileKind(filePath, content);
  let results: RemMapDiagnostic[];

  switch (kind) {
    case "mcp":
      results = analyzeMcpConfig(content);
      break;
    case "skill":
      results = analyzeSkillFile(content);
      break;
    case "workflow":
      results = analyzeWorkflow(content);
      break;
    case "dockerfile":
      results = analyzeDockerfile(content);
      break;
    case "terraform":
      results = analyzeTerraform(content);
      break;
    case "iam":
      results = analyzeIamPolicy(content);
      break;
    case "kubernetes":
      results = analyzeKubernetes(content);
      break;
    default:
      return [];
  }

  if (disabledRules.size === 0) {
    return results;
  }
  return results.filter((d) => !disabledRules.has(d.ruleId.toUpperCase()));
}

export {
  analyzeMcpConfig,
  analyzeSkillFile,
  analyzeWorkflow,
  analyzeDockerfile,
  analyzeTerraform,
  analyzeIamPolicy,
  analyzeKubernetes
};
