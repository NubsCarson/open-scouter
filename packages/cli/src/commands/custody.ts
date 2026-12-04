import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  STEWARD_DEFAULT_TENANT_ID,
  parseWalletAddress,
  type CustodyHandle,
  type StewardWalletRecord,
} from "@open-scouter/core";
import {
  StewardWalletStore,
  createEmbeddedCustodyHandle,
  pubkeyHexToBase58,
} from "@open-scouter/custody";
import { Effect } from "effect";
import { defineCommand } from "../runner.ts";

export interface CustodyVerifyReport {
  readonly ledgerDir: string;
  readonly walletCount: number;
  readonly verifiedPubkeys: readonly string[];
}

export interface CustodyRewrapReport {
  readonly ledgerDir: string;
  readonly sourceTenant: string;
  readonly targetTenant: string;
  readonly dryRun: boolean;
  readonly walletCount: number;
  readonly rewrappedCount: number;
  readonly skippedAlreadyTarget: number;
  readonly verifiedPubkeys: readonly string[];
}

interface StewardWalletRow {
  readonly owner: string;
  readonly record: string;
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false;
  try {
    process.kill(pid, 0);
    return true;
  } catch (error: unknown) {
    return (error as NodeJS.ErrnoException).code === "EPERM";
  }
}

function acquireExclusiveLockFile(lockPath: string): () => void {
  const tryOpen = (): number => fs.openSync(lockPath, "wx", 0o600);
  let fd: number;
  try {
    fd = tryOpen();
  } catch (error: unknown) {
    if ((error as NodeJS.ErrnoException).code !== "EEXIST") throw error;
    let existingRaw = "";
    try {
      existingRaw = fs.readFileSync(lockPath, "utf8").trim();
    } catch (readErr: unknown) {
      if ((readErr as NodeJS.ErrnoException).code !== "ENOENT") throw readErr;
    }
    const existingPid = Number.parseInt(existingRaw, 10);
    if (Number.isInteger(existingPid) && existingPid > 0 && isProcessAlive(existingPid)) {
      throw new Error(`Lock file ${lockPath} is currently held by live process ${existingPid}.`, { cause: error });
    }
    fs.rmSync(lockPath, { force: true });
    fd = tryOpen();
  }
  try {
    fs.writeFileSync(fd, `${process.pid}\n`, "utf8");
  } catch (error: unknown) {
    try {
      fs.closeSync(fd);
    } finally {
      fs.rmSync(lockPath, { force: true });
    }
    throw error;
  }
  return () => {
    try {
      fs.closeSync(fd);
    } finally {
      fs.rmSync(lockPath, { force: true });
    }
  };
}

function readStewardRows(db: DatabaseSync): readonly StewardWalletRow[] {
  const tableExists = db
    .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'steward_wallets'")
    .get() as { readonly name?: string } | undefined;
  if (!tableExists?.name) return [];
  return db.prepare("SELECT owner, record FROM steward_wallets ORDER BY owner ASC").all() as unknown as StewardWalletRow[];
}

async function withCustodyPort<T>(
  options: {
    readonly password?: string;
    readonly tenantId: string;
    readonly custodyPort?: Pick<CustodyHandle, "verifyRecord" | "rewrapRecord">;
  },
  fn: (port: Pick<CustodyHandle, "verifyRecord" | "rewrapRecord">) => Promise<T>,
): Promise<T> {
  if (options.custodyPort) {
    return await fn(options.custodyPort);
  }
  if (!options.password) {
    throw new Error("OPEN_SCOUTER_STEWARD_PASSWORD is required for Steward custody operations.");
  }
  const store = new StewardWalletStore({ dbPath: ":memory:", tenantId: options.tenantId });
  try {
    const handle = await Effect.runPromise(
      createEmbeddedCustodyHandle({
        password: options.password,
        store,
      }),
    );
    return await fn(handle);
  } finally {
    store.close();
  }
}

export async function verifyLedgerCustody(options: {
  readonly ledgerDir: string;
  readonly password?: string;
  readonly tenantId?: string;
  readonly custodyPort?: Pick<CustodyHandle, "verifyRecord" | "rewrapRecord">;
}): Promise<CustodyVerifyReport> {
  const resolvedDir = path.resolve(options.ledgerDir);
  const dbPath = path.join(resolvedDir, "application.sqlite3");
  if (!fs.existsSync(dbPath)) {
    throw new Error(`Ledger database not found: ${dbPath}`);
  }
  const tenantId = options.tenantId ?? STEWARD_DEFAULT_TENANT_ID;
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const rows = readStewardRows(db);
    if (rows.length === 0) {
      return { ledgerDir: resolvedDir, walletCount: 0, verifiedPubkeys: [] };
    }
    return await withCustodyPort({ password: options.password, tenantId, custodyPort: options.custodyPort }, async (port) => {
      const verifiedPubkeys: string[] = [];
      for (const row of rows) {
        const ownerAddress = parseWalletAddress(row.owner);
        if (!ownerAddress) {
          throw new Error(`Corrupted Steward wallet owner address: ${row.owner}`);
        }
        const parsed = JSON.parse(row.record) as StewardWalletRecord;
        const verifiedBase58 = await Effect.runPromise(
          port.verifyRecord(ownerAddress, parsed),
        );
        if (verifiedBase58 !== pubkeyHexToBase58(parsed.pubkey)) {
          throw new Error("Verified Steward public key does not match persisted record.");
        }
        verifiedPubkeys.push(parsed.pubkey);
      }
      return {
        ledgerDir: resolvedDir,
        walletCount: rows.length,
        verifiedPubkeys,
      };
    });
  } finally {
    db.close();
  }
}

export async function rewrapLedgerCustody(options: {
  readonly ledgerDir: string;
  readonly sourceTenant: string;
  readonly targetTenant?: string;
  readonly password?: string;
  readonly dryRun?: boolean;
  readonly custodyPort?: Pick<CustodyHandle, "verifyRecord" | "rewrapRecord">;
}): Promise<CustodyRewrapReport> {
  const resolvedDir = path.resolve(options.ledgerDir);
  const dbPath = path.join(resolvedDir, "application.sqlite3");
  if (!fs.existsSync(dbPath)) {
    throw new Error(`Ledger database not found: ${dbPath}`);
  }
  if (!options.sourceTenant.trim()) {
    throw new Error("A non-empty --source-tenant is required for custody rewrap.");
  }
  if (!options.custodyPort && !options.password) {
    throw new Error("OPEN_SCOUTER_STEWARD_PASSWORD is required to rewrap Steward custody records.");
  }
  const targetTenant = options.targetTenant ?? STEWARD_DEFAULT_TENANT_ID;
  const dryRun = options.dryRun ?? false;
  const releaseLock = dryRun ? () => undefined : acquireExclusiveLockFile(path.join(resolvedDir, "worker.lock"));
  let db: DatabaseSync | null = null;
  try {
    db = new DatabaseSync(dbPath, { readOnly: dryRun });
    const activeDb = db;
    const integrity = activeDb.prepare("PRAGMA integrity_check").get() as { readonly integrity_check?: string } | undefined;
    if (integrity?.integrity_check !== "ok") {
      throw new Error("Ledger SQLite integrity check failed.");
    }
    const rows = readStewardRows(activeDb);
    return await withCustodyPort({ password: options.password, tenantId: targetTenant, custodyPort: options.custodyPort }, async (port) => {
      let rewrappedCount = 0;
      let skippedAlreadyTarget = 0;
      const verifiedPubkeys: string[] = [];
      const updates: { readonly owner: string; readonly previous: string; readonly next: string }[] = [];

      for (const row of rows) {
        const ownerAddress = parseWalletAddress(row.owner);
        if (!ownerAddress) {
          throw new Error(`Corrupted Steward wallet owner address: ${row.owner}`);
        }
        const record = JSON.parse(row.record) as StewardWalletRecord;
        let alreadyTarget = false;
        try {
          const verifiedBase58 = await Effect.runPromise(
            port.verifyRecord(ownerAddress, record),
          );
          if (verifiedBase58 === pubkeyHexToBase58(record.pubkey)) {
            alreadyTarget = true;
          }
        } catch {
          alreadyTarget = false;
        }
        if (alreadyTarget) {
          skippedAlreadyTarget += 1;
          verifiedPubkeys.push(record.pubkey);
          continue;
        }
        const migrated = await Effect.runPromise(
          port.rewrapRecord(ownerAddress, record, options.sourceTenant),
        );
        if (migrated.pubkey !== record.pubkey) {
          throw new Error("Custody rewrap changed a wallet public key.");
        }
        updates.push({ owner: row.owner, previous: row.record, next: JSON.stringify(migrated) });
        verifiedPubkeys.push(migrated.pubkey);
        rewrappedCount += 1;
      }

      if (!dryRun && updates.length > 0) {
        activeDb.exec("BEGIN IMMEDIATE");
        try {
          const stmt = activeDb.prepare("UPDATE steward_wallets SET record = ? WHERE owner = ? AND record = ?");
          for (const item of updates) {
            const res = stmt.run(item.next, item.owner, item.previous);
            if (Number(res.changes) !== 1) {
              throw new Error(`Concurrent custody modification detected while rewrapping ${item.owner}.`);
            }
          }
          activeDb.exec("COMMIT");
        } catch (error: unknown) {
          activeDb.exec("ROLLBACK");
          throw error;
        }
      }

      return {
        ledgerDir: resolvedDir,
        sourceTenant: options.sourceTenant,
        targetTenant,
        dryRun,
        walletCount: rows.length,
        rewrappedCount,
        skippedAlreadyTarget,
        verifiedPubkeys,
      };
    });
  } finally {
    try {
      db?.close();
    } finally {
      releaseLock();
    }
  }
}

export const custodyCommand = defineCommand({
  name: "custody",
  summary: "Verify or rewrap Steward custody records without changing Ed25519 public keys",
  usage: "pnpm cli custody <verify|rewrap> --ledger <dir> [--source-tenant <t>] [--dry-run] [--json]",
  flags: {
    ledger: { kind: "string", description: "Path to ledger directory containing application.sqlite3" },
    "source-tenant": { kind: "string", description: "Source Steward tenant ID for rewrap" },
    "dry-run": { kind: "boolean", description: "Validate rewrap without mutating SQLite" },
  },
  run: async ({ flags, positionals }, ctx) => {
    const subcommand = positionals[0];
    if (subcommand !== "verify" && subcommand !== "rewrap") {
      return {
        ok: false,
        message: 'Expected subcommand "verify" or "rewrap". Usage: pnpm cli custody <verify|rewrap> --ledger <dir>',
        exitCode: 2,
      };
    }
    if (!flags.ledger) {
      return { ok: false, message: "Missing required --ledger <dir> option.", exitCode: 2 };
    }
    const ledgerDir = path.resolve(ctx.cwd, flags.ledger);
    const password = ctx.env.OPEN_SCOUTER_STEWARD_PASSWORD;
    if (subcommand === "verify") {
      const report = await verifyLedgerCustody({ ledgerDir, password });
      return {
        ok: true,
        data: report,
        lines: [`Verified ${report.walletCount} Steward wallet record(s) in ${report.ledgerDir}.`],
      };
    }
    if (!flags["source-tenant"]) {
      return { ok: false, message: "Missing required --source-tenant <tenant> option for custody rewrap.", exitCode: 2 };
    }
    const report = await rewrapLedgerCustody({
      ledgerDir,
      sourceTenant: flags["source-tenant"],
      password,
      dryRun: flags["dry-run"],
    });
    return {
      ok: true,
      data: report,
      lines: [
        `${report.dryRun ? "[dry-run] " : ""}Rewrapped ${report.rewrappedCount} wallet record(s) (${report.skippedAlreadyTarget} already on ${report.targetTenant}). Public keys verified.`,
      ],
    };
  },
});
