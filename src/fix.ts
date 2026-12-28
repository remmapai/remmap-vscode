/**
 * Quick Fix support built on `remmap fix` (dry-run by default, safe deterministic fixes only).
 * No VS Code dependency, so it is unit-testable with plain Node.
 *
 * The fixed text is produced by running `remmap fix --apply` on a private temporary copy of the
 * editor buffer, never on the user's file. The extension then replaces the buffer text itself,
 * so the change goes through the editor's undo history and unsaved edits are respected.
 */
import * as fs from "fs";
import * as os from "os";
import * as path from "path";
import { CliRunner, runCli } from "./cli";

export interface FixChangeSummary {
  fix_id: string;
  path: string;
  description: string;
}

export interface BufferFix {
  /** Full replacement text for the buffer, with the buffer's own line endings. */
  text: string;
  changes: FixChangeSummary[];
}

interface FixJson {
  mode?: string;
  changes?: FixChangeSummary[];
  errors?: string[];
}

function parseFixJson(stdout: string): FixJson {
  const start = stdout.indexOf("{");
  if (start < 0) throw new Error("remmap fix did not return JSON output");
  return JSON.parse(stdout.slice(start)) as FixJson;
}

/**
 * Compute the safe deterministic fixes for an editor buffer.
 * Returns undefined when remmap proposes no change.
 */
export async function fixBuffer(
  cli: string | CliRunner,
  text: string,
  relativePath: string
): Promise<BufferFix | undefined> {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "remmap-vscode-fix-"));
  try {
    const file = path.join(dir, relativePath);
    fs.mkdirSync(path.dirname(file), { recursive: true });
    fs.writeFileSync(file, text, "utf8");

    const preview = await runCli(cli, ["fix", file, "--format", "json"], { cwd: dir, timeoutMs: 60000 });
    if (preview.timedOut) throw new Error("remmap fix timed out");
    const plan = parseFixJson(preview.stdout);
    if (!plan.changes || plan.changes.length === 0) return undefined;

    const applied = await runCli(cli, ["fix", file, "--apply", "--format", "json"], { cwd: dir, timeoutMs: 60000 });
    if (applied.timedOut) throw new Error("remmap fix timed out");
    const done = parseFixJson(applied.stdout);
    if (!done.changes || done.changes.length === 0 || (done.errors ?? []).length > 0) return undefined;

    let fixed = fs.readFileSync(file, "utf8");
    // `remmap fix` writes LF line endings; keep CRLF when the buffer uses CRLF throughout.
    const crlf = (text.match(/\r\n/g) ?? []).length;
    const bareLf = (text.match(/(?<!\r)\n/g) ?? []).length;
    if (crlf > 0 && bareLf === 0) fixed = fixed.replace(/\r?\n/g, "\r\n");
    if (fixed === text) return undefined;
    return {
      text: fixed,
      changes: done.changes.map((c) => ({ fix_id: c.fix_id, path: c.path, description: c.description })),
    };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
