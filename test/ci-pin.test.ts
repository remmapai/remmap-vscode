import { test } from "node:test";
import * as assert from "node:assert/strict";
import * as fs from "node:fs";
import * as path from "node:path";
import { UVX_PINNED_VERSION } from "../src/cli";

test("CI installs the same remmap release as the extension's uvx pin", () => {
  const root = path.resolve(__dirname, "../..");
  const workflow = fs.readFileSync(path.join(root, ".github", "workflows", "ci.yml"), "utf8");
  const pins = [...workflow.matchAll(/remmap==([0-9]+.[0-9]+.[0-9]+)/g)].map((m) => m[1]);
  assert.deepEqual(pins, [UVX_PINNED_VERSION]);
});
