import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import {
  EXPORT_FORMATS,
  MODULE_NAMES,
  SIEM_PLATFORMS,
  UVX_PINNED_VERSION,
  V0140_SCANNERS,
  exportScan,
  getCliVersion,
  listModules,
  listPacks,
  loadRules,
  moduleArgs,
  resolveCli,
  runExtraScanner,
  scanBuffer,
  siemConfig,
  supportsV0140,
} from "../src/cli";

const CLI = resolveCli(process.env.REMMAP_CLI || "remmap");

test("uvx fallback pins the flagship 0.28.3 release", () => {
  assert.equal(UVX_PINNED_VERSION, "0.28.3");
});

test("moduleArgs builds module flags only for remmap 0.14.0 or newer", () => {
  assert.equal(MODULE_NAMES.length, 11);
  assert.ok((MODULE_NAMES as readonly string[]).includes("deps"));
  assert.deepEqual(moduleArgs({}, "0.14.0").args, []);
  assert.deepEqual(moduleArgs({ modules: "infra, network", profile: "full" }, "0.14.0").args, [
    "--modules",
    "infra,network",
    "--profile",
    "full",
  ]);
  assert.deepEqual(moduleArgs({ disableModules: "secrets" }, "0.15.2").args, ["--disable-modules", "secrets"]);
  const typo = moduleArgs({ modules: "infra,bogus" }, "0.14.0");
  assert.deepEqual(typo.args, ["--modules", "infra"]);
  assert.deepEqual(typo.ignored, ["bogus"]);
  const old = moduleArgs({ profile: "agent" }, "0.7.1");
  assert.deepEqual(old.args, []);
  assert.equal(old.unsupported, true);
  assert.equal(supportsV0140("0.13.0"), false);
  assert.equal(supportsV0140("0.14.0"), true);
});

test("flagship exposes the rule catalog and every module the extension knows", async () => {
  assert.ok(CLI, "remmap CLI not found on PATH");
  const v = await getCliVersion(CLI!);
  if (!supportsV0140(v)) return; // older pinned CLI in other environments
  const rules = await loadRules(CLI!);
  // 0.14.x shipped 864 rules across 9 modules; 0.15.0 added the deps module (880 rules, 10 modules).
  if (v && v.startsWith("0.14.")) assert.equal(rules.size, 864);
  else assert.ok(rules.size >= 880, "expected at least 880 rules, got " + rules.size);
  const modules = await listModules(CLI!);
  for (const m of MODULE_NAMES) assert.ok(modules.includes(m), "missing module " + m);
});

test("module selection is passed through to buffer scans", async () => {
  const v = await getCliVersion(CLI!);
  if (!supportsV0140(v)) return;
  const workflow = "name: x\non: pull_request_target\npermissions: write-all\njobs:\n  a:\n    runs-on: ubuntu-latest\n    steps:\n      - run: echo hi\n";
  const all = await scanBuffer(CLI!, workflow, path.join(".github", "workflows", "ci.yml"));
  assert.ok(all.findings.length > 0, "expected workflow findings");
  const only = await scanBuffer(CLI!, workflow, path.join(".github", "workflows", "ci.yml"), {
    extraArgs: moduleArgs({ modules: "network" }, v).args,
  });
  assert.ok(only.findings.length < all.findings.length, "network-only module selection should drop infra workflow findings");
});

test("v0.14.0 scanners run offline on a workspace target", async () => {
  const v = await getCliVersion(CLI!);
  if (!supportsV0140(v)) return;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "remmap-vscode-w4-"));
  try {
    fs.writeFileSync(path.join(dir, "llms.txt"), "# Example\n\n> Summary\n\n## Docs\n\n- [Guide](https://example.com/guide)\n");
    for (const s of V0140_SCANNERS) {
      const out = await runExtraScanner(CLI!, s.id, dir, dir);
      assert.equal(typeof out, "string", s.id);
    }
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("workspace findings export in SARIF, OCSF, ECS, CEF, and LEEF", async () => {
  const v = await getCliVersion(CLI!);
  if (!supportsV0140(v)) return;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "remmap-vscode-exp-"));
  try {
    fs.mkdirSync(path.join(dir, ".github", "workflows"), { recursive: true });
    fs.writeFileSync(path.join(dir, ".github", "workflows", "ci.yml"), "name: x\non: pull_request_target\npermissions: write-all\n");
    for (const f of EXPORT_FORMATS) {
      const out = await exportScan(CLI!, dir, f.id);
      assert.ok(out.trim().length > 0, "empty " + f.id + " export");
    }
    const cef = await exportScan(CLI!, dir, "cef");
    assert.match(cef, /CEF:/);
    const leef = await exportScan(CLI!, dir, "leef");
    assert.match(leef, /LEEF:/);
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
});

test("SIEM ingestion configs and security pack list are available", async () => {
  const v = await getCliVersion(CLI!);
  if (!supportsV0140(v)) return;
  for (const p of SIEM_PLATFORMS) {
    const out = await siemConfig(CLI!, p);
    assert.ok(out.trim().length > 0, "empty siem " + p);
  }
  const packs = await listPacks(CLI!);
  for (const name of ["semgrep", "opa", "nuclei", "promptfoo"]) assert.ok(packs.toLowerCase().includes(name), "missing pack " + name);
});
