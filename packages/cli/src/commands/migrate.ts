import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { PGlite } from "@electric-sql/pglite";
import {
  OPEN_SCOUTER_VERSION,
  STEWARD_DEFAULT_TENANT_ID,
  type CustodyHandle,
  type SwapDirectionName,
} from "@open-scouter/core";
import { LocalChain } from "@open-scouter/solana";
import { defineCommand } from "../runner.ts";
import { rewrapLedgerCustody, verifyLedgerCustody } from "./custody.ts";

const SAFE_SQL_IDENT_RE = /^[A-Za-z_][A-Za-z0-9_]*$/;
const STALE_PGLITE_LOCKS: readonly string[] = ["postmaster.pid", "eliza-pglite.lock"];

export const REQUIRED_ENV_VAR_NAMES: readonly string[] = [
  "OPEN_SCOUTER_STEWARD_PASSWORD",
  "OPEN_SCOUTER_BRIDGE_KEY",
  "OPEN_SCOUTER_BROWSER_IDENTITY_NAMESPACE",
  "OPEN_SCOUTER_TELEGRAM_NAMESPACE",
];

export const REQUIRED_KEYCHAIN_ITEMS: readonly string[] = ["open-scouter-telegram"];

export interface SqliteMigrationSummary {
  readonly present: boolean;
  readonly sourceRelativePath: string;
  readonly targetRelativePath: string;
  readonly walCopied: boolean;
  readonly shmCopied: boolean;
  readonly integrityOk: boolean;
  readonly rowCounts: Readonly<Record<string, number>>;
  readonly targetSha256: string | null;
}

export interface PgliteMigrationSummary {
  readonly present: boolean;
  readonly sourceRelativePath: string;
  readonly targetRelativePath: string;
  readonly pgVersion: string | null;
  readonly removedTargetLocks: readonly string[];
  readonly readable: boolean;
  readonly tables: readonly string[];
  readonly rowCounts: Readonly<Record<string, number>>;
}

export interface ChainReplaySummary {
  readonly attempted: boolean;
  readonly ok: boolean;
  readonly direction: SwapDirectionName | null;
  readonly replayedTransactions: number;
}

export interface MigrationManifest {
  readonly version: string;
  readonly migratedAt: string;
  readonly dryRun: boolean;
  readonly sourceDir: string;
  readonly targetDir: string;
  readonly sqlite: {
    readonly application: SqliteMigrationSummary;
    readonly chain: SqliteMigrationSummary;
    readonly browserAuth: SqliteMigrationSummary;
  };
  readonly chainReplay: ChainReplaySummary;
  readonly pglite: {
    readonly agentMemory: PgliteMigrationSummary;
    readonly sharedAccounts: PgliteMigrationSummary;
  };
  readonly browserSessionKey: {
    readonly present: boolean;
    readonly copied: boolean;
    readonly bytes: number;
    readonly mode: string;
  };
  readonly telegramActivation: {
    readonly present: boolean;
    readonly copied: boolean;
  };
  readonly vision: {
    readonly present: boolean;
    readonly mode: "read-only-reference" | "copied";
    readonly path: string;
  };
  readonly custody: {
    readonly requested: boolean;
    readonly verified: boolean;
    readonly rewrappedCount: number;
    readonly walletPubkeys: readonly string[];
  };
  readonly requiredEnvVars: readonly string[];
  readonly requiredKeychainItems: readonly string[];
}

export interface MigrateStateOptions {
  readonly sourceDir: string;
  readonly targetDir: string;
  readonly fixturesDir?: string;
  readonly sourceTenant?: string;
  readonly verifyCustody?: boolean;
  readonly copyVision?: boolean;
  readonly dryRun?: boolean;
  readonly stewardPassword?: string;
  readonly custodyPort?: Pick<CustodyHandle, "verifyRecord" | "rewrapRecord">;
}

function ensurePrivateDir(dirPath: string): void {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  fs.chmodSync(dirPath, 0o700);
}

function canonicalizePath(targetPath: string): string {
  const resolved = path.resolve(targetPath);
  const missingSegments: string[] = [];
  let probe = resolved;
  while (!fs.existsSync(probe)) {
    const parent = path.dirname(probe);
    if (parent === probe) return resolved;
    missingSegments.unshift(path.basename(probe));
    probe = parent;
  }
  const realBase = fs.realpathSync(probe);
  return missingSegments.length > 0 ? path.join(realBase, ...missingSegments) : realBase;
}

function isRegularFileNoFollow(filePath: string): boolean {
  try {
    return fs.lstatSync(filePath).isFile();
  } catch {
    return false;
  }
}

function isRealDirectoryNoFollow(dirPath: string): boolean {
  try {
    return fs.lstatSync(dirPath).isDirectory();
  } catch {
    return false;
  }
}

function copyFilePrivate(src: string, dst: string): void {
  const srcStat = fs.lstatSync(src);
  if (!srcStat.isFile()) {
    throw new Error(`Refusing to copy non-regular or symlinked file: ${src}`);
  }
  ensurePrivateDir(path.dirname(dst));
  const data = fs.readFileSync(src);
  const fd = fs.openSync(dst, "w", 0o600);
  try {
    fs.writeFileSync(fd, data);
  } finally {
    fs.closeSync(fd);
  }
  fs.chmodSync(dst, 0o600);
}

function copyDirectoryRecursivePrivate(srcDir: string, dstDir: string): void {
  ensurePrivateDir(dstDir);
  for (const entry of fs.readdirSync(srcDir, { withFileTypes: true })) {
    if (entry.isSymbolicLink()) continue;
    const srcPath = path.join(srcDir, entry.name);
    const dstPath = path.join(dstDir, entry.name);
    if (entry.isDirectory()) {
      copyDirectoryRecursivePrivate(srcPath, dstPath);
    } else if (entry.isFile()) {
      copyFilePrivate(srcPath, dstPath);
    }
  }
}

function enforcePrivatePermissionsRecursive(rootPath: string): void {
  if (!fs.existsSync(rootPath)) return;
  const stat = fs.lstatSync(rootPath);
  if (stat.isSymbolicLink()) return;
  if (stat.isDirectory()) {
    fs.chmodSync(rootPath, 0o700);
    for (const entry of fs.readdirSync(rootPath, { withFileTypes: true })) {
      enforcePrivatePermissionsRecursive(path.join(rootPath, entry.name));
    }
  } else if (stat.isFile()) {
    fs.chmodSync(rootPath, 0o600);
  }
}

function sha256File(filePath: string): string {
  return createHash("sha256").update(fs.readFileSync(filePath)).digest("hex");
}

function validateSourceAndTarget(sourceDir: string, targetDir: string): {
  readonly resolvedSource: string;
  readonly resolvedTarget: string;
} {
  const rawSource = path.resolve(sourceDir);
  if (!fs.existsSync(rawSource) || !fs.statSync(rawSource).isDirectory()) {
    throw new Error(`Source state directory does not exist: ${rawSource}`);
  }
  const resolvedSource = fs.realpathSync(rawSource);
  const resolvedTarget = canonicalizePath(targetDir);
  if (
    resolvedSource === resolvedTarget ||
    resolvedTarget.startsWith(`${resolvedSource}${path.sep}`) ||
    resolvedSource.startsWith(`${resolvedTarget}${path.sep}`)
  ) {
    throw new Error("Target directory must not equal, contain, or be nested inside the read-only source directory.");
  }
  if (fs.existsSync(resolvedTarget)) {
    const stat = fs.lstatSync(resolvedTarget);
    if (!stat.isDirectory()) {
      throw new Error(`Target path exists and is not a regular directory: ${resolvedTarget}`);
    }
    if (fs.readdirSync(resolvedTarget).length > 0) {
      throw new Error(`Refusing to migrate into non-empty target directory: ${resolvedTarget}`);
    }
  }
  return { resolvedSource, resolvedTarget };
}

function migrateSqliteFile(
  resolvedSource: string,
  resolvedTarget: string,
  sourceRel: string,
  targetRel: string,
  dryRun: boolean,
): SqliteMigrationSummary {
  const srcMain = path.join(resolvedSource, sourceRel);
  const srcWal = `${srcMain}-wal`;
  const srcShm = `${srcMain}-shm`;
  const present = isRegularFileNoFollow(srcMain);
  const walExists = isRegularFileNoFollow(srcWal);
  const shmExists = isRegularFileNoFollow(srcShm);
  if (!present || dryRun) {
    return {
      present,
      sourceRelativePath: sourceRel,
      targetRelativePath: targetRel,
      walCopied: present && walExists,
      shmCopied: present && shmExists,
      integrityOk: false,
      rowCounts: {},
      targetSha256: null,
    };
  }
  const dstMain = path.join(resolvedTarget, targetRel);
  copyFilePrivate(srcMain, dstMain);
  if (walExists) copyFilePrivate(srcWal, `${dstMain}-wal`);
  if (shmExists) copyFilePrivate(srcShm, `${dstMain}-shm`);

  const db = new DatabaseSync(dstMain);
  const rowCounts: Record<string, number> = {};
  let integrityOk: boolean;
  try {
    db.exec("PRAGMA wal_checkpoint(TRUNCATE)");
    const checkRow = db.prepare("PRAGMA integrity_check").get() as { readonly integrity_check?: string } | undefined;
    integrityOk = checkRow?.integrity_check === "ok";
    if (!integrityOk) {
      throw new Error(`SQLite integrity check failed for copied database ${targetRel}.`);
    }
    const tables = db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name NOT LIKE 'sqlite_%' ORDER BY name ASC")
      .all() as unknown as readonly { readonly name: string }[];
    for (const table of tables) {
      if (!SAFE_SQL_IDENT_RE.test(table.name)) continue;
      const countRow = db.prepare(`SELECT COUNT(*) AS count FROM "${table.name}"`).get() as
        | { readonly count?: number | bigint }
        | undefined;
      rowCounts[table.name] = Number(countRow?.count ?? 0);
    }
  } finally {
    db.close();
  }
  fs.chmodSync(dstMain, 0o600);
  if (fs.existsSync(`${dstMain}-wal`)) fs.chmodSync(`${dstMain}-wal`, 0o600);
  if (fs.existsSync(`${dstMain}-shm`)) fs.chmodSync(`${dstMain}-shm`, 0o600);

  return {
    present: true,
    sourceRelativePath: sourceRel,
    targetRelativePath: targetRel,
    walCopied: walExists,
    shmCopied: shmExists,
    integrityOk,
    rowCounts,
    targetSha256: sha256File(dstMain),
  };
}

async function migratePgliteDirectory(
  resolvedSource: string,
  resolvedTarget: string,
  sourceRel: string,
  targetRel: string,
  dryRun: boolean,
): Promise<PgliteMigrationSummary> {
  const srcDir = path.join(resolvedSource, sourceRel);
  const present = isRealDirectoryNoFollow(srcDir);
  if (!present) {
    return {
      present: false,
      sourceRelativePath: sourceRel,
      targetRelativePath: targetRel,
      pgVersion: null,
      removedTargetLocks: [],
      readable: false,
      tables: [],
      rowCounts: {},
    };
  }
  const pgVersionPath = path.join(srcDir, "PG_VERSION");
  const pgVersion = fs.existsSync(pgVersionPath) ? fs.readFileSync(pgVersionPath, "utf8").trim() : null;
  const detectedLocks = STALE_PGLITE_LOCKS.filter((lockName) => fs.existsSync(path.join(srcDir, lockName)));
  if (dryRun) {
    return {
      present: true,
      sourceRelativePath: sourceRel,
      targetRelativePath: targetRel,
      pgVersion,
      removedTargetLocks: detectedLocks,
      readable: false,
      tables: [],
      rowCounts: {},
    };
  }

  const dstDir = path.join(resolvedTarget, targetRel);
  copyDirectoryRecursivePrivate(srcDir, dstDir);
  const removedTargetLocks: string[] = [];
  for (const lockName of STALE_PGLITE_LOCKS) {
    const targetLock = path.join(dstDir, lockName);
    if (fs.existsSync(targetLock)) {
      fs.rmSync(targetLock, { force: true });
      removedTargetLocks.push(lockName);
    }
  }

  const tables: string[] = [];
  const rowCounts: Record<string, number> = {};
  let readable: boolean;
  const pg = new PGlite(dstDir);
  try {
    const res = await pg.query<{ readonly table_name: string }>(
      "SELECT table_name FROM information_schema.tables WHERE table_schema = 'public' ORDER BY table_name ASC",
    );
    readable = true;
    for (const row of res.rows) {
      if (!SAFE_SQL_IDENT_RE.test(row.table_name)) continue;
      tables.push(row.table_name);
      const countRes = await pg.query<{ readonly count: string }>(
        `SELECT COUNT(*)::text AS count FROM "${row.table_name}"`,
      );
      rowCounts[row.table_name] = Number.parseInt(countRes.rows[0]?.count ?? "0", 10);
    }
  } finally {
    await pg.close();
  }
  enforcePrivatePermissionsRecursive(dstDir);

  return {
    present: true,
    sourceRelativePath: sourceRel,
    targetRelativePath: targetRel,
    pgVersion,
    removedTargetLocks,
    readable,
    tables,
    rowCounts,
  };
}

async function verifyCopiedChainJournalReplay(
  copiedChainPath: string,
  fixturesDir?: string,
): Promise<ChainReplaySummary> {
  if (!fs.existsSync(copiedChainPath)) {
    return { attempted: false, ok: false, direction: null, replayedTransactions: 0 };
  }
  const inspectDb = new DatabaseSync(copiedChainPath, { readOnly: true });
  let direction: SwapDirectionName | null = null;
  let hasSignedColumn: boolean;
  let txCount = 0;
  try {
    const dirRow = inspectDb.prepare("SELECT direction FROM fixture LIMIT 1").get() as
      | { readonly direction?: string }
      | undefined;
    if (dirRow?.direction === "sol-to-usdc" || dirRow?.direction === "usdc-to-sol") {
      direction = dirRow.direction;
    }
    const cols = inspectDb.prepare("PRAGMA table_info(transactions)").all() as Array<{ readonly name: string }>;
    hasSignedColumn = cols.some((col) => col.name === "signed");
    if (hasSignedColumn) {
      const countRow = inspectDb.prepare("SELECT COUNT(*) AS count FROM transactions").get() as
        | { readonly count?: number | bigint }
        | undefined;
      txCount = Number(countRow?.count ?? 0);
    }
  } finally {
    inspectDb.close();
  }
  if (!direction || !hasSignedColumn) {
    return { attempted: false, ok: false, direction, replayedTransactions: 0 };
  }
  const replayed = await LocalChain.create(direction, {
    fixturesDir,
    journalPath: copiedChainPath,
  });
  replayed.close();
  fs.chmodSync(copiedChainPath, 0o600);
  if (fs.existsSync(`${copiedChainPath}-wal`)) fs.chmodSync(`${copiedChainPath}-wal`, 0o600);
  if (fs.existsSync(`${copiedChainPath}-shm`)) fs.chmodSync(`${copiedChainPath}-shm`, 0o600);
  return {
    attempted: true,
    ok: true,
    direction,
    replayedTransactions: txCount,
  };
}

export async function migrateStateDirectory(options: MigrateStateOptions): Promise<MigrationManifest> {
  const { resolvedSource, resolvedTarget } = validateSourceAndTarget(options.sourceDir, options.targetDir);
  const dryRun = options.dryRun ?? false;
  const copyVision = options.copyVision ?? false;
  const verifyCustody = options.verifyCustody ?? false;

  if (!dryRun) {
    ensurePrivateDir(resolvedTarget);
  }

  const application = migrateSqliteFile(
    resolvedSource,
    resolvedTarget,
    "ledger/application.sqlite3",
    "ledger/application.sqlite3",
    dryRun,
  );
  const chain = migrateSqliteFile(
    resolvedSource,
    resolvedTarget,
    "ledger/chain.sqlite3",
    "ledger/chain.sqlite3",
    dryRun,
  );
  const browserAuth = migrateSqliteFile(
    resolvedSource,
    resolvedTarget,
    "shared-local/browser-auth.sqlite",
    "auth/browser-auth.sqlite",
    dryRun,
  );

  const srcSessionKey = path.join(resolvedSource, "shared-local/browser-session-key");
  const sessionKeyPresent = isRegularFileNoFollow(srcSessionKey);
  const sessionKeyBytes = sessionKeyPresent ? fs.lstatSync(srcSessionKey).size : 0;
  if (sessionKeyPresent && !dryRun) {
    copyFilePrivate(srcSessionKey, path.join(resolvedTarget, "auth/browser-session-key"));
  }

  const agentMemory = await migratePgliteDirectory(
    resolvedSource,
    resolvedTarget,
    "eliza-telegram-home/pglite",
    "agent/pglite",
    dryRun,
  );
  const sharedAccounts = await migratePgliteDirectory(
    resolvedSource,
    resolvedTarget,
    "shared-local/accounts",
    "auth/accounts-pglite",
    dryRun,
  );

  const srcActivation = path.join(resolvedSource, "telegram-activation");
  const activationPresent = isRegularFileNoFollow(srcActivation);
  if (activationPresent && !dryRun) {
    copyFilePrivate(srcActivation, path.join(resolvedTarget, "agent/telegram-activation"));
  }

  const srcVision = path.join(resolvedSource, "vision");
  const visionPresent = isRealDirectoryNoFollow(srcVision);
  const targetVisionPath = path.join(resolvedTarget, "vision");
  if (visionPresent && copyVision && !dryRun) {
    copyDirectoryRecursivePrivate(srcVision, targetVisionPath);
  }
  const visionMode: "read-only-reference" | "copied" = copyVision && visionPresent ? "copied" : "read-only-reference";
  const visionConfigPath = visionMode === "copied" ? targetVisionPath : srcVision;

  let custodyVerified = false;
  let rewrappedCount = 0;
  let walletPubkeys: readonly string[] = [];
  if (verifyCustody && !dryRun && application.present) {
    const targetLedgerDir = path.join(resolvedTarget, "ledger");
    if (options.sourceTenant && options.sourceTenant !== STEWARD_DEFAULT_TENANT_ID) {
      const rewrap = await rewrapLedgerCustody({
        ledgerDir: targetLedgerDir,
        sourceTenant: options.sourceTenant,
        password: options.stewardPassword,
        custodyPort: options.custodyPort,
      });
      custodyVerified = true;
      rewrappedCount = rewrap.rewrappedCount;
      walletPubkeys = rewrap.verifiedPubkeys;
    } else {
      const verify = await verifyLedgerCustody({
        ledgerDir: targetLedgerDir,
        password: options.stewardPassword,
        custodyPort: options.custodyPort,
      });
      custodyVerified = true;
      walletPubkeys = verify.verifiedPubkeys;
    }
  }

  const chainReplay: ChainReplaySummary =
    !dryRun && chain.present
      ? await verifyCopiedChainJournalReplay(
          path.join(resolvedTarget, "ledger/chain.sqlite3"),
          options.fixturesDir,
        )
      : { attempted: false, ok: false, direction: null, replayedTransactions: 0 };

  const manifest: MigrationManifest = {
    version: OPEN_SCOUTER_VERSION,
    migratedAt: new Date().toISOString(),
    dryRun,
    sourceDir: resolvedSource,
    targetDir: resolvedTarget,
    sqlite: { application, chain, browserAuth },
    chainReplay,
    pglite: { agentMemory, sharedAccounts },
    browserSessionKey: {
      present: sessionKeyPresent,
      copied: sessionKeyPresent && !dryRun,
      bytes: sessionKeyBytes,
      mode: "0600",
    },
    telegramActivation: {
      present: activationPresent,
      copied: activationPresent && !dryRun,
    },
    vision: {
      present: visionPresent,
      mode: visionMode,
      path: visionConfigPath,
    },
    custody: {
      requested: verifyCustody,
      verified: custodyVerified,
      rewrappedCount,
      walletPubkeys,
    },
    requiredEnvVars: REQUIRED_ENV_VAR_NAMES,
    requiredKeychainItems: REQUIRED_KEYCHAIN_ITEMS,
  };

  if (!dryRun) {
    const configPayload = {
      version: OPEN_SCOUTER_VERSION,
      stateDir: resolvedTarget,
      ledgerDir: path.join(resolvedTarget, "ledger"),
      authDir: path.join(resolvedTarget, "auth"),
      agentDir: path.join(resolvedTarget, "agent"),
      vision: {
        mode: visionMode,
        path: visionConfigPath,
        readOnly: visionMode === "read-only-reference",
      },
      requiredEnvVars: REQUIRED_ENV_VAR_NAMES,
      requiredKeychainItems: REQUIRED_KEYCHAIN_ITEMS,
    };
    const configPath = path.join(resolvedTarget, "config.json");
    fs.writeFileSync(configPath, `${JSON.stringify(configPayload, null, 2)}\n`, { mode: 0o600 });
    fs.chmodSync(configPath, 0o600);

    const manifestPath = path.join(resolvedTarget, "migration-manifest.json");
    fs.writeFileSync(manifestPath, `${JSON.stringify(manifest, null, 2)}\n`, { mode: 0o600 });
    fs.chmodSync(manifestPath, 0o600);
  }

  return manifest;
}

export const migrateCommand = defineCommand({
  name: "migrate",
  summary: "Read-only WAL-safe migration of an Open Scouter local state directory into a clean target",
  usage:
    "pnpm cli migrate --source <dir> --target <dir> [--source-tenant <t>] [--verify-custody] [--copy-vision] [--dry-run] [--json]",
  flags: {
    source: { kind: "string", description: "Read-only source state directory (never modified)" },
    target: { kind: "string", description: "Empty or non-existent target state directory" },
    "source-tenant": { kind: "string", description: "Optional source Steward tenant for target-only rewrap" },
    "verify-custody": { kind: "boolean", description: "Decrypt-verify Steward wallet records in target copy" },
    "copy-vision": { kind: "boolean", description: "Copy vision/ GGUFs instead of referencing source read-only" },
    "dry-run": { kind: "boolean", description: "Inspect source read-only without writing to target" },
  },
  run: async ({ flags }, ctx) => {
    if (!flags.source || !flags.target) {
      return { ok: false, message: "Both --source <dir> and --target <dir> are required.", exitCode: 2 };
    }
    const manifest = await migrateStateDirectory({
      sourceDir: path.resolve(ctx.cwd, flags.source),
      targetDir: path.resolve(ctx.cwd, flags.target),
      fixturesDir: path.join(ctx.rootDir, "fixtures"),
      sourceTenant: flags["source-tenant"],
      verifyCustody: flags["verify-custody"],
      copyVision: flags["copy-vision"],
      dryRun: flags["dry-run"],
      stewardPassword: ctx.env.OPEN_SCOUTER_STEWARD_PASSWORD,
    });
    return {
      ok: true,
      data: manifest,
      lines: [
        `${manifest.dryRun ? "[dry-run] " : ""}Migrated read-only source ${manifest.sourceDir} -> ${manifest.targetDir}`,
        `SQLite: application=${String(manifest.sqlite.application.present)}, chain=${String(manifest.sqlite.chain.present)}, browser-auth=${String(manifest.sqlite.browserAuth.present)}`,
        `LiteSVM replay: attempted=${String(manifest.chainReplay.attempted)}, ok=${String(manifest.chainReplay.ok)}, transactions=${String(manifest.chainReplay.replayedTransactions)}`,
        `PGlite: agent-memory=${String(manifest.pglite.agentMemory.readable)}, shared-accounts=${String(manifest.pglite.sharedAccounts.readable)}`,
        `Vision: ${manifest.vision.mode} (${manifest.vision.path})`,
      ],
    };
  },
});
