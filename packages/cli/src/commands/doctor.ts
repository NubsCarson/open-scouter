import { createHash } from "node:crypto";
import fs from "node:fs";
import { createRequire } from "node:module";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { pathToFileURL } from "node:url";
import { gunzipSync } from "node:zlib";
import { PGlite } from "@electric-sql/pglite";
import { defineCommand } from "../runner.ts";

export interface DoctorCheckResult {
  readonly name: string;
  readonly ok: boolean;
  readonly detail: string;
}

export interface DoctorReport {
  readonly ok: boolean;
  readonly nodeVersion: string;
  readonly checks: readonly DoctorCheckResult[];
}

interface ProvenanceEntry {
  readonly address: string;
  readonly elf_sha256: string;
}

const SENSITIVE_FILE_RE = /(?:\.sqlite3?$|browser-session-key$|runtime\.env$|config\.json$|migration-manifest\.json$)/;

export function verifyFixturesProvenance(rootDir: string): DoctorCheckResult {
  const fixturesDir = path.join(rootDir, "fixtures");
  const provenancePath = path.join(fixturesDir, "program-provenance.json");
  if (!fs.existsSync(provenancePath)) {
    return { name: "fixtures", ok: false, detail: `Missing ${provenancePath}` };
  }
  const entries = JSON.parse(fs.readFileSync(provenancePath, "utf8")) as readonly ProvenanceEntry[];
  const verified: string[] = [];
  for (const entry of entries) {
    const elfGzPath = path.join(fixturesDir, `${entry.address}.elf.gz`);
    if (!fs.existsSync(elfGzPath)) {
      return { name: "fixtures", ok: false, detail: `Missing ELF fixture ${entry.address}.elf.gz` };
    }
    const rawElf = gunzipSync(fs.readFileSync(elfGzPath));
    const digest = createHash("sha256").update(rawElf).digest("hex");
    if (digest !== entry.elf_sha256) {
      return {
        name: "fixtures",
        ok: false,
        detail: `ELF SHA-256 mismatch for ${entry.address}: expected ${entry.elf_sha256}, got ${digest}`,
      };
    }
    verified.push(entry.address);
  }
  return { name: "fixtures", ok: true, detail: `Verified ${verified.length} ELF provenance SHA-256 hashes` };
}

async function checkLiteSvm(rootDir: string): Promise<DoctorCheckResult> {
  const anchors = [
    path.join(rootDir, "packages/solana/package.json"),
    path.join(rootDir, "package.json"),
  ];
  for (const anchor of anchors) {
    if (!fs.existsSync(anchor)) continue;
    try {
      const req = createRequire(anchor);
      const resolved = req.resolve("litesvm");
      const mod = (await import(pathToFileURL(resolved).href)) as { readonly LiteSVM?: new () => unknown };
      if (typeof mod.LiteSVM === "function") {
        new mod.LiteSVM();
        return { name: "litesvm", ok: true, detail: "LiteSVM native prebuild initialized cleanly" };
      }
    } catch {
      continue;
    }
  }
  return { name: "litesvm", ok: false, detail: "Unable to resolve or instantiate litesvm" };
}

async function checkPglite(): Promise<DoctorCheckResult> {
  const db = new PGlite();
  try {
    const result = await db.query<{ readonly sum: number }>("SELECT 1 + 1 AS sum");
    const sum = result.rows[0]?.sum;
    return sum === 2
      ? { name: "pglite", ok: true, detail: "PGlite runtime query SELECT 1+1 = 2 passed" }
      : { name: "pglite", ok: false, detail: `Unexpected PGlite query result: ${String(sum)}` };
  } finally {
    await db.close();
  }
}

function checkNodeSqlite(): DoctorCheckResult {
  const db = new DatabaseSync(":memory:");
  try {
    const row = db.prepare("SELECT 1 AS ok").get() as { readonly ok?: number } | undefined;
    return row?.ok === 1
      ? { name: "node:sqlite", ok: true, detail: "Node 26 built-in node:sqlite DatabaseSync operational" }
      : { name: "node:sqlite", ok: false, detail: "node:sqlite query returned unexpected result" };
  } finally {
    db.close();
  }
}

export function checkStatePermissions(stateDir: string): DoctorCheckResult {
  const resolved = path.resolve(stateDir);
  if (!fs.existsSync(resolved)) {
    return { name: "state_permissions", ok: false, detail: `State directory does not exist: ${resolved}` };
  }
  const rootStat = fs.statSync(resolved);
  if (!rootStat.isDirectory()) {
    return { name: "state_permissions", ok: false, detail: `State path is not a directory: ${resolved}` };
  }
  const issues: string[] = [];
  if ((rootStat.mode & 0o077) !== 0) {
    issues.push(`${resolved} has mode ${(rootStat.mode & 0o777).toString(8)} (expected 700)`);
  }
  const walk = (dir: string, depth: number) => {
    if (depth > 5) return;
    for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
      const fullPath = path.join(dir, entry.name);
      if (entry.isSymbolicLink()) continue;
      const stat = fs.statSync(fullPath);
      if (entry.isDirectory()) {
        if ((stat.mode & 0o077) !== 0 && !entry.name.startsWith("dependency-backups")) {
          issues.push(`${fullPath} dir mode ${(stat.mode & 0o777).toString(8)} (expected 700)`);
        }
        walk(fullPath, depth + 1);
      } else if (SENSITIVE_FILE_RE.test(entry.name) && (stat.mode & 0o077) !== 0) {
        issues.push(`${fullPath} file mode ${(stat.mode & 0o777).toString(8)} (expected 600)`);
      }
    }
  };
  walk(resolved, 0);
  return issues.length === 0
    ? { name: "state_permissions", ok: true, detail: `Private permissions verified (0700/0600) under ${resolved}` }
    : { name: "state_permissions", ok: false, detail: issues.slice(0, 5).join("; ") };
}

export async function runDoctor(options: {
  readonly rootDir: string;
  readonly stateDir?: string;
}): Promise<DoctorReport> {
  const nodeVersion = process.versions.node;
  const major = Number.parseInt(nodeVersion.split(".")[0] ?? "0", 10);
  const checks: DoctorCheckResult[] = [
    {
      name: "node",
      ok: major >= 26,
      detail: major >= 26 ? `Node v${nodeVersion} (>= 26)` : `Node v${nodeVersion} is below required >= 26`,
    },
    verifyFixturesProvenance(options.rootDir),
    await checkLiteSvm(options.rootDir),
    await checkPglite(),
    checkNodeSqlite(),
  ];
  if (options.stateDir) {
    checks.push(checkStatePermissions(options.stateDir));
  }
  return {
    ok: checks.every((item) => item.ok),
    nodeVersion,
    checks,
  };
}

export const doctorCommand = defineCommand({
  name: "doctor",
  summary: "Check Node 26, ELF fixture provenance, LiteSVM, PGlite, node:sqlite, and state permissions",
  usage: "pnpm cli doctor [--state <dir>] [--json]",
  flags: {
    state: { kind: "string", description: "Optional state directory to verify private 0700/0600 permissions" },
  },
  run: async ({ flags }, ctx) => {
    const stateDir = flags.state ? path.resolve(ctx.cwd, flags.state) : undefined;
    const report = await runDoctor({ rootDir: ctx.rootDir, ...(stateDir ? { stateDir } : {}) });
    const lines = report.checks.map((check) => `[${check.ok ? "ok" : "fail"}] ${check.name}: ${check.detail}`);
    if (!report.ok) {
      return { ok: false, message: "One or more doctor checks failed.", data: report, lines, exitCode: 1 };
    }
    return { ok: true, data: report, lines };
  },
});
