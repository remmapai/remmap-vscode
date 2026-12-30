/** Finding shape returned by `remmap scan <target> --format json` (flagship remmap >= 0.4). */
export interface CliFinding {
  rule_id: string;
  scanner?: string;
  title?: string;
  message?: string;
  severity: string;
  target?: string;
  line?: number | null;
  evidence?: string;
  remediation?: string;
  cwe?: string[];
  owasp_agentic?: string[];
  owasp_mcp?: string[];
  mitre_atlas?: string[];
  help_uri?: string;
}

export interface CliScanResult {
  tool?: string;
  version?: string;
  files_scanned?: number;
  errors?: string[];
  findings: CliFinding[];
}

/** Rule metadata returned by `remmap rules --format json`. */
export interface CliRule {
  rule_id: string;
  scanner?: string;
  severity?: string;
  title?: string;
  help_uri?: string;
}

export interface OptimizationRoutingRecommendation {
  tier1_deterministic_candidates?: number;
  tier2_small_model_candidates?: number;
  tier3_keep_frontier_or_optimize?: number;
  summary?: string;
}

export interface OptimizationSummary {
  total_findings?: number;
  estimated_tokens_saved_per_turn?: number;
  tokens_per_10k_turns?: number;
  by_category?: Record<string, number>;
  offload_score?: number;
  estimated_deterministic_offload_pct?: number;
  routing_recommendation?: OptimizationRoutingRecommendation;
}

/** Result returned by `remmap optimize <target> --format json` (flagship remmap >= 0.24.0). */
export interface CliOptimizeResult extends CliScanResult {
  subcommand?: string;
  target?: string;
  scanners_run?: string[];
  optimization_summary?: OptimizationSummary;
}

export interface CliRulePackInfo {
  id?: string;
  name?: string;
  version?: string;
  rules?: number;
  rule_count?: number;
}

/** Result returned by `remmap rules sync --format json` (flagship remmap >= 0.23.0). */
export interface CliRuleSyncResult {
  ok: boolean;
  source_url?: string;
  cache_dir?: string;
  offline?: boolean;
  fallback_used?: boolean;
  synced?: Array<string | CliRulePackInfo>;
  cached?: Array<string | CliRulePackInfo>;
  warnings?: string[];
  errors?: string[];
}
