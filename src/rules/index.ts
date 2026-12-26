import * as path from "path";
import { FileKind, RemMapDiagnostic } from "../types";
import { analyzeMcpConfig } from "./mcp";
import { analyzeSkillFile } from "./skills";
import { analyzeWorkflow } from "./workflows";
import { analyzeDockerfile } from "./dockerfile";

export function detectFileKind(filePath: string): FileKind {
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

  return "unknown";
}

export function analyzeDocument(
  filePath: string,
  content: string,
  disabledRules: ReadonlySet<string> = new Set()
): RemMapDiagnostic[] {
  const kind = detectFileKind(filePath);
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
    default:
      return [];
  }

  if (disabledRules.size === 0) {
    return results;
  }
  return results.filter((d) => !disabledRules.has(d.ruleId));
}

export { analyzeMcpConfig, analyzeSkillFile, analyzeWorkflow, analyzeDockerfile };
