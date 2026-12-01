// spec/custody/index.md, "Story: Enforce Steward-only custody, isolated secrets, and owner-only policy controls"; spec/ledger/index.md, "Story: Persist signed-before-broadcast Steward swap actions with strict idempotency"; spec/web/index.md, "Story: Unify account, Steward custody, pairing, swap review, and receipts in one workspace"
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import fs from "node:fs";
import net from "node:net";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import { Readable } from "node:stream";
import { PGlite } from "@electric-sql/pglite";
import { DEFAULT_STEWARD_POLICY_CAPS, WRAPPED_SOL_MINT, type MarketResearchHandle, type WalletAddress } from "@open-scouter/core";
import { Effect } from "effect";
import { describe, expect, test } from "vitest";
import {
  MCP_PROTOCOL_VERSION,
  buildServiceEnvironment,
  commands,
  createStewardWalletRecord,
  runCli,
  runMarketQuery,
  runMcpStdioLoop,
  runNlQuote,
  validateServiceConfigs,
  type CliIo,
  type CliNlQuoteReport,
  type JsonRpcResponse,
  type MarketQueryReport,
  type MigrationManifest,
  type RuntimeStatusSnapshot,
  type SupervisedServiceConfig,
} from "../src/index.ts";

const repoRoot = path.resolve(import.meta.dirname, "../../..");
const mainPath = path.resolve(import.meta.dirname, "../src/main.ts");

function createRecorder(): { readonly io: CliIo; readonly out: () => string; readonly err: () => string } {
  const stdout: string[] = [];
  const stderr: string[] = [];
  return {
    io: {
      writeOut: (text) => {
        stdout.push(text);
      },
      writeErr: (text) => {
        stderr.push(text);
      },
    },
    out: () => stdout.join(""),
    err: () => stderr.join(""),
  };
}

async function runJson(
  argv: readonly string[],
  env: Readonly<Record<string, string | undefined>> = process.env,
): Promise<{ readonly code: number; readonly raw: string; readonly json: Record<string, unknown> }> {
  const rec = createRecorder();
  const code = await runCli({
    argv: [...argv, "--json"],
    commands,
    rootDir: repoRoot,
    cwd: repoRoot,
    io: rec.io,
    env,
  });
  const raw = rec.out();
  return { code, raw, json: JSON.parse(raw) as Record<string, unknown> };
}

function snapshotTree(rootDir: string): Readonly<Record<string, string>> {
  const result: Record<string, string> = {};
  const walk = (dir: string) => {
    for (const entry of fs.readdirSync(dir, { withFileTypes: true }).sort((a, b) => a.name.localeCompare(b.name))) {
      const full = path.join(dir, entry.name);
      const rel = path.relative(rootDir, full).split(path.sep).join("/");
      if (entry.isDirectory()) {
        walk(full);
      } else if (entry.isFile()) {
        result[rel] = createHash("sha256").update(fs.readFileSync(full)).digest("hex");
      }
    }
  };
  walk(rootDir);
  return result;
}

function getFreePort(): Promise<number> {
  return new Promise((resolve, reject) => {
    const server = net.createServer();
    server.listen(0, "127.0.0.1", () => {
      const addr = server.address();
      if (!addr || typeof addr === "string") {
        server.close();
        reject(new Error("Could not bind ephemeral port"));
        return;
      }
      const port = addr.port;
      server.close(() => resolve(port));
    });
    server.on("error", reject);
  });
}

describe('Open Scouter CLI operational levers (spec/custody/index.md, "Story: Enforce Steward-only custody, isolated secrets, and owner-only policy controls")', () => {
  test('lists commands, rejects unknown commands/flags with exit code 2, and runs directly via Node 26 main.ts (spec/custody/index.md, "Story: Enforce Steward-only custody, isolated secrets, and owner-only policy controls")', async () => {
    const helpRes = await runJson(["help"]);
    expect(helpRes.code).toBe(0);
    const listed = (helpRes.json.data as { readonly commands: readonly { readonly name: string }[] }).commands.map(
      (cmd) => cmd.name,
    );
    expect(listed).toEqual(["doctor", "migrate", "custody", "serve", "market", "mcp", "quote", "up", "status", "rehearse"]);

    const unknown = await runJson(["does-not-exist"]);
    expect(unknown.code).toBe(2);
    expect(unknown.json.ok).toBe(false);

    const badFlag = await runJson(["doctor", "--unknown-flag"]);
    expect(badFlag.code).toBe(2);

    const stdout = execFileSync(process.execPath, [mainPath, "status", "--json"], {
      cwd: repoRoot,
      encoding: "utf8",
    });
    const parsed = JSON.parse(stdout) as { readonly ok: boolean; readonly command: string };
    expect(parsed.ok).toBe(true);
    expect(parsed.command).toBe("status");
  });

  test('doctor verifies Node 26, ELF provenance SHA-256, LiteSVM, PGlite, node:sqlite, and private state permissions (spec/ledger/index.md, "Story: Persist signed-before-broadcast Steward swap actions with strict idempotency")', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "open-scouter-doctor-"));
    const privateState = path.join(tmpRoot, "private-state");
    const openState = path.join(tmpRoot, "open-state");
    fs.mkdirSync(privateState, { mode: 0o700 });
    fs.chmodSync(privateState, 0o700);
    fs.writeFileSync(path.join(privateState, "config.json"), "{}\n", { mode: 0o600 });
    fs.chmodSync(path.join(privateState, "config.json"), 0o600);

    fs.mkdirSync(openState, { mode: 0o755 });
    fs.chmodSync(openState, 0o755);

    try {
      const okRes = await runJson(["doctor", "--state", privateState]);
      expect(okRes.code).toBe(0);
      expect(okRes.json.ok).toBe(true);
      const checks = (okRes.json.data as { readonly checks: readonly { readonly name: string; readonly ok: boolean }[] }).checks;
      expect(checks.every((check) => check.ok)).toBe(true);
      expect(checks.map((check) => check.name)).toEqual([
        "node",
        "fixtures",
        "litesvm",
        "pglite",
        "node:sqlite",
        "state_permissions",
      ]);

      const badRes = await runJson(["doctor", "--state", openState]);
      expect(badRes.code).toBe(1);
      expect(badRes.json.ok).toBe(false);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  test('migrate copies WAL-bearing SQLite and PGlite read-only without mutating source, preserves browser-auth WAL rows, cleans stale locks only in target, verifies custody, and emits zero secrets (spec/custody/index.md, "Story: Enforce Steward-only custody, isolated secrets, and owner-only policy controls")', async () => {
    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "open-scouter-migrate-"));
    const sourceDir = path.join(tmpRoot, "source-nov6");
    const targetDir = path.join(tmpRoot, "target-vibestack");
    const stewardPassword = "super-secret-steward-passphrase-2026-xyz";
    const sessionKeySecret = "SESSION_KEY_SECRET_43_CHARS_NEVER_LEAK_1234";
    const owner = "BQ72nSv9f3PRyRKCBnHLVrerrv37CYTHm5h3s9VSGQDV";
    const legacyTenant = "legacy-scouter-tenant";

    fs.mkdirSync(path.join(sourceDir, "ledger"), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(sourceDir, "shared-local"), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(sourceDir, "eliza-telegram-home/pglite"), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(sourceDir, "shared-local/accounts"), { recursive: true, mode: 0o700 });
    fs.mkdirSync(path.join(sourceDir, "vision"), { recursive: true, mode: 0o700 });

    let browserAuthLiveHandle: DatabaseSync | null = null;
    try {
      const walletRecord = createStewardWalletRecord(owner, stewardPassword, legacyTenant);

      const appDb = new DatabaseSync(path.join(sourceDir, "ledger/application.sqlite3"));
      appDb.exec(`
        PRAGMA journal_mode = WAL;
        CREATE TABLE steward_wallets (owner TEXT PRIMARY KEY, record TEXT NOT NULL);
        CREATE TABLE plans (id TEXT PRIMARY KEY);
        CREATE TABLE actions (id TEXT PRIMARY KEY);
        CREATE TABLE chat_links (id TEXT PRIMARY KEY);
        CREATE TABLE chat_events (id TEXT PRIMARY KEY);
        CREATE TABLE sessions (id TEXT PRIMARY KEY);
      `);
      appDb.prepare("INSERT INTO steward_wallets (owner, record) VALUES (?, ?)").run(owner, JSON.stringify(walletRecord));
      appDb.prepare("INSERT INTO plans (id) VALUES (?)").run("p1");
      appDb.prepare("INSERT INTO plans (id) VALUES (?)").run("p2");
      appDb.prepare("INSERT INTO actions (id) VALUES (?)").run("a1");
      appDb.prepare("INSERT INTO chat_links (id) VALUES (?)").run("cl1");
      appDb.close();

      const chainDb = new DatabaseSync(path.join(sourceDir, "ledger/chain.sqlite3"));
      chainDb.exec(`
        PRAGMA journal_mode = WAL;
        CREATE TABLE fixture (direction TEXT PRIMARY KEY);
        CREATE TABLE transactions (sequence INTEGER PRIMARY KEY, signature TEXT NOT NULL);
      `);
      chainDb.prepare("INSERT INTO fixture (direction) VALUES (?)").run("sol-to-usdc");
      chainDb.prepare("INSERT INTO transactions (sequence, signature) VALUES (?, ?)").run(1, "sig-1");
      chainDb.prepare("INSERT INTO transactions (sequence, signature) VALUES (?, ?)").run(2, "sig-2");
      chainDb.close();

      const browserAuthPath = path.join(sourceDir, "shared-local/browser-auth.sqlite");
      browserAuthLiveHandle = new DatabaseSync(browserAuthPath);
      browserAuthLiveHandle.exec(`
        PRAGMA journal_mode = WAL;
        PRAGMA wal_autocheckpoint = 0;
        CREATE TABLE login_links (id TEXT PRIMARY KEY, status TEXT NOT NULL);
        CREATE TABLE browser_sessions (id TEXT PRIMARY KEY, user_id TEXT NOT NULL);
      `);
      browserAuthLiveHandle.exec("PRAGMA wal_checkpoint(TRUNCATE)");
      const insertLink = browserAuthLiveHandle.prepare("INSERT INTO login_links (id, status) VALUES (?, ?)");
      for (let i = 1; i <= 4; i += 1) {
        insertLink.run(`link-${i}`, "consumed");
      }
      browserAuthLiveHandle.prepare("INSERT INTO browser_sessions (id, user_id) VALUES (?, ?)").run("sess-1", "u-1");
      expect(fs.statSync(`${browserAuthPath}-wal`).size).toBeGreaterThan(0);

      fs.writeFileSync(path.join(sourceDir, "shared-local/browser-session-key"), sessionKeySecret, { mode: 0o600 });
      fs.writeFileSync(path.join(sourceDir, "telegram-activation"), "1730940000\n", { mode: 0o600 });
      fs.writeFileSync(path.join(sourceDir, "vision/model.gguf"), "vision-placeholder-bytes", { mode: 0o600 });

      const agentPg = new PGlite(path.join(sourceDir, "eliza-telegram-home/pglite"));
      await agentPg.exec(`
        CREATE TABLE messages (id SERIAL PRIMARY KEY, content TEXT NOT NULL);
        CREATE TABLE facts (id SERIAL PRIMARY KEY, fact TEXT NOT NULL);
        INSERT INTO messages (content) VALUES ('hello'), ('quote check'), ('receipt verified');
        INSERT INTO facts (fact) VALUES ('owner prefers steward-only');
      `);
      await agentPg.close();
      fs.writeFileSync(path.join(sourceDir, "eliza-telegram-home/pglite/postmaster.pid"), "18240\n", { mode: 0o600 });
      fs.writeFileSync(path.join(sourceDir, "eliza-telegram-home/pglite/eliza-pglite.lock"), "18240\n", { mode: 0o600 });

      const acctPg = new PGlite(path.join(sourceDir, "shared-local/accounts"));
      await acctPg.exec(`
        CREATE TABLE organizations (id TEXT PRIMARY KEY);
        CREATE TABLE users (id TEXT PRIMARY KEY);
        CREATE TABLE user_identities (id TEXT PRIMARY KEY);
        INSERT INTO organizations (id) VALUES ('org-1');
        INSERT INTO users (id) VALUES ('u-1');
        INSERT INTO user_identities (id) VALUES ('tg-111');
      `);
      await acctPg.close();
      fs.writeFileSync(path.join(sourceDir, "shared-local/accounts/postmaster.pid"), "18241\n", { mode: 0o600 });

      const sourceSnapshotBefore = snapshotTree(sourceDir);

      const dryRun = await runJson(["migrate", "--source", sourceDir, "--target", targetDir, "--dry-run"]);
      expect(dryRun.code).toBe(0);
      expect(fs.existsSync(targetDir)).toBe(false);
      expect((dryRun.json.data as MigrationManifest).sqlite.browserAuth.walCopied).toBe(true);

      const liveMigrate = await runJson(
        [
          "migrate",
          "--source",
          sourceDir,
          "--target",
          targetDir,
          "--source-tenant",
          legacyTenant,
          "--verify-custody",
        ],
        { ...process.env, OPEN_SCOUTER_STEWARD_PASSWORD: stewardPassword },
      );
      expect(liveMigrate.code).toBe(0);
      expect(liveMigrate.json.ok).toBe(true);

      const manifest = liveMigrate.json.data as MigrationManifest;
      expect(manifest.sqlite.application.integrityOk).toBe(true);
      expect(manifest.sqlite.application.rowCounts.steward_wallets).toBe(1);
      expect(manifest.sqlite.application.rowCounts.plans).toBe(2);
      expect(manifest.sqlite.chain.rowCounts.transactions).toBe(2);
      expect(manifest.sqlite.browserAuth.walCopied).toBe(true);
      expect(manifest.sqlite.browserAuth.integrityOk).toBe(true);
      expect(manifest.sqlite.browserAuth.rowCounts.login_links).toBe(4);
      expect(manifest.sqlite.browserAuth.rowCounts.browser_sessions).toBe(1);

      expect(manifest.pglite.agentMemory.readable).toBe(true);
      expect(manifest.pglite.agentMemory.removedTargetLocks).toEqual(["postmaster.pid", "eliza-pglite.lock"]);
      expect(manifest.pglite.agentMemory.rowCounts.messages).toBe(3);
      expect(manifest.pglite.agentMemory.rowCounts.facts).toBe(1);

      expect(manifest.pglite.sharedAccounts.readable).toBe(true);
      expect(manifest.pglite.sharedAccounts.removedTargetLocks).toEqual(["postmaster.pid"]);
      expect(manifest.pglite.sharedAccounts.rowCounts.users).toBe(1);

      expect(manifest.custody.verified).toBe(true);
      expect(manifest.custody.rewrappedCount).toBe(1);
      expect(manifest.custody.walletPubkeys).toEqual([walletRecord.pubkey]);

      expect(manifest.vision.mode).toBe("read-only-reference");
      expect(fs.existsSync(path.join(targetDir, "vision"))).toBe(false);

      expect(fs.existsSync(path.join(sourceDir, "eliza-telegram-home/pglite/postmaster.pid"))).toBe(true);
      expect(fs.existsSync(path.join(sourceDir, "eliza-telegram-home/pglite/eliza-pglite.lock"))).toBe(true);
      expect(fs.existsSync(path.join(targetDir, "agent/pglite/postmaster.pid"))).toBe(false);
      expect(fs.existsSync(path.join(targetDir, "agent/pglite/eliza-pglite.lock"))).toBe(false);

      expect(snapshotTree(sourceDir)).toEqual(sourceSnapshotBefore);

      const manifestDisk = fs.readFileSync(path.join(targetDir, "migration-manifest.json"), "utf8");
      const configDisk = fs.readFileSync(path.join(targetDir, "config.json"), "utf8");
      for (const outputText of [liveMigrate.raw, manifestDisk, configDisk]) {
        expect(outputText).not.toContain(stewardPassword);
        expect(outputText).not.toContain(sessionKeySecret);
      }

      const secondMigrate = await runJson(["migrate", "--source", sourceDir, "--target", targetDir]);
      expect(secondMigrate.code).toBe(1);
      expect(String(secondMigrate.json.error)).toContain("non-empty target");

      const verifyRes = await runJson(["custody", "verify", "--ledger", path.join(targetDir, "ledger")], {
        ...process.env,
        OPEN_SCOUTER_STEWARD_PASSWORD: stewardPassword,
      });
      expect(verifyRes.code).toBe(0);
      expect(verifyRes.raw).not.toContain(stewardPassword);

      const idempotentRewrap = await runJson(
        ["custody", "rewrap", "--ledger", path.join(targetDir, "ledger"), "--source-tenant", legacyTenant],
        { ...process.env, OPEN_SCOUTER_STEWARD_PASSWORD: stewardPassword },
      );
      expect(idempotentRewrap.code).toBe(0);
      expect((idempotentRewrap.json.data as { readonly skippedAlreadyTarget: number }).skippedAlreadyTarget).toBe(1);

      const doctorTarget = await runJson(["doctor", "--state", targetDir]);
      expect(doctorTarget.code).toBe(0);
    } finally {
      browserAuthLiveHandle?.close();
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  test('supervisor enforces env_keys allowlist, dependency ordering, loopback-only probes, process-group cleanup, and status/rehearse (spec/ledger/index.md, "Story: Persist signed-before-broadcast Steward swap actions with strict idempotency")', async () => {
    expect(() =>
      validateServiceConfigs([
        { name: "b-svc", command: ["node", "-v"], cwd: repoRoot, depends_on: ["a-svc"] },
        { name: "a-svc", command: ["node", "-v"], cwd: repoRoot },
      ]),
    ).toThrow(/must precede/);

    expect(() =>
      validateServiceConfigs([
        {
          name: "remote-bad",
          command: ["node", "-v"],
          cwd: repoRoot,
          health: { url: "http://example.com:8080/health", expect: { ok: true } },
        },
      ]),
    ).toThrow(/127\.0\.0\.1 loopback/);

    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "open-scouter-sup-"));
    const stateDir = path.join(tmpRoot, "state");
    fs.mkdirSync(stateDir, { mode: 0o700 });
    fs.chmodSync(stateDir, 0o700);

    try {
      const envFile = path.join(stateDir, "runtime.env");
      fs.writeFileSync(
        envFile,
        "export ALLOWED_KEY=safe-value-123\nexport FORBIDDEN_SECRET=never-expose-999\n",
        { mode: 0o600 },
      );
      const builtEnv = buildServiceEnvironment(
        {
          name: "probe-svc",
          command: ["node", "-v"],
          cwd: stateDir,
          env_file: envFile,
          env_keys: ["ALLOWED_KEY"],
        },
        { PATH: process.env.PATH, HOME: process.env.HOME, AMBIENT_SECRET: "parent-leak-999" },
      );
      expect(builtEnv.ALLOWED_KEY).toBe("safe-value-123");
      expect(builtEnv.FORBIDDEN_SECRET).toBeUndefined();
      expect(builtEnv.AMBIENT_SECRET).toBeUndefined();

      const port = await getFreePort();
      const serverScript = path.join(stateDir, "mock-health.mjs");
      fs.writeFileSync(
        serverScript,
        `import http from "node:http";
const server = http.createServer((_req, res) => {
  res.writeHead(200, { "content-type": "application/json" });
  res.end(JSON.stringify({ ok: true, envAllowed: process.env.ALLOWED_KEY === "safe-value-123", envLeaked: Boolean(process.env.FORBIDDEN_SECRET) }));
});
server.listen(${port}, "127.0.0.1");
process.on("SIGTERM", () => server.close(() => process.exit(0)));
`,
        { mode: 0o600 },
      );
      const workerScript = path.join(stateDir, "mock-worker.mjs");
      fs.writeFileSync(
        workerScript,
        `process.stdout.write("WORKER_READY\\n");
setInterval(() => {}, 1000);
process.on("SIGTERM", () => process.exit(0));
`,
        { mode: 0o600 },
      );

      const services: readonly SupervisedServiceConfig[] = [
        {
          name: "api",
          command: [process.execPath, serverScript],
          cwd: stateDir,
          env_file: envFile,
          env_keys: ["ALLOWED_KEY"],
          health: {
            url: `http://127.0.0.1:${port}/health`,
            expect: { ok: true, envAllowed: true, envLeaked: false },
          },
        },
        {
          name: "worker",
          command: [process.execPath, workerScript],
          cwd: stateDir,
          depends_on: ["api"],
          ready_marker: "WORKER_READY",
        },
      ];
      fs.writeFileSync(path.join(stateDir, "services.json"), `${JSON.stringify(services, null, 2)}\n`, { mode: 0o600 });

      const upRes = await runJson(["up", "--state", stateDir, "--once", "--poll-ms", "200"]);
      expect(upRes.code).toBe(0);
      const snapshot = upRes.json.data as RuntimeStatusSnapshot;
      expect(snapshot.launch_agent).toBe(false);
      expect(snapshot.services.api?.ready).toBe(true);
      expect(snapshot.services.worker?.pid).toBeTruthy();
      expect(fs.existsSync(path.join(stateDir, "supervisor.lock"))).toBe(false);
      expect(fs.existsSync(path.join(stateDir, "runtime-status.json"))).toBe(true);

      const statusRes = await runJson(["status", "--state", stateDir]);
      expect(statusRes.code).toBe(0);
      expect((statusRes.json.data as { readonly launchAgent: boolean }).launchAgent).toBe(false);

      const rehearseRes = await runJson(["rehearse", "--state", stateDir]);
      expect(rehearseRes.code).toBe(0);
      expect(rehearseRes.json.ok).toBe(true);
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });

  test('market command queries offline and live-mocked token, protocol TVL, and portfolio with port injection and zero secret leakage (spec/solana/index.md, "Story: Qualify only verified Jupiter route_v2 Orca Whirlpool swaps")', async () => {
    const missingTarget = await runJson(["market"]);
    expect(missingTarget.code).toBe(2);

    const birdeyeSecret = "birdeye-secret-api-key-never-leak-999";
    const offlineRes = await runJson(
      [
        "market",
        "--token",
        "SOL",
        "--protocol",
        "jupiter",
        "--portfolio",
        "BLjtCRN7w2x6y3A8f8T7gH5qU1vN4kP9mR6sW2xZ1APy",
        "--offline",
      ],
      { ...process.env, BIRDEYE_API_KEY: birdeyeSecret },
    );
    expect(offlineRes.code).toBe(0);
    expect(offlineRes.raw).not.toContain(birdeyeSecret);
    const offlineData = offlineRes.json.data as MarketQueryReport;
    expect(offlineData.token?.symbol).toBe("SOL");
    expect(offlineData.token?.source).toBe("dexscreener");
    expect(offlineData.protocol?.slug).toBe("jupiter");
    expect(offlineData.protocol?.source).toBe("defillama");
    expect(offlineData.portfolio?.mode).toBe("offline-fixture");

    const mockFetch: typeof fetch = (input) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.href : input.url;
      if (url.includes("dexscreener.com")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              pairs: [
                {
                  chainId: "solana",
                  dexId: "orca",
                  pairAddress: "pool-sol-usdc",
                  baseToken: { address: WRAPPED_SOL_MINT, symbol: "SOL", name: "Wrapped SOL" },
                  priceUsd: "94.25",
                  priceChange: { h24: 4.5 },
                  volume: { h24: 2_500_000_000 },
                  liquidity: { usd: 380_000_000 },
                  fdv: 55_000_000_000,
                },
              ],
            }),
            { status: 200, headers: { "content-type": "application/json" } },
          ),
        );
      }
      return Promise.resolve(
        new Response(
          JSON.stringify({
            name: "Orca",
            chains: ["Solana", "Eclipse"],
            tvl: [{ totalLiquidityUSD: 512_000_000 }],
            change_1d: 2.1,
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        ),
      );
    };

    const liveMocked = await runMarketQuery(
      { token: "SOL", protocol: "orca" },
      { fetchFn: mockFetch, birdeyeApiKey: birdeyeSecret },
    );
    expect(liveMocked.token?.priceUsd).toBe(94.25);
    expect(liveMocked.protocol?.tvlUsd).toBe(512_000_000);
    expect(JSON.stringify(liveMocked)).not.toContain(birdeyeSecret);

    const injectedPort: MarketResearchHandle = {
      getTokenSnapshot: () =>
        Effect.succeed({
          mint: WRAPPED_SOL_MINT,
          symbol: "SOL",
          name: "Injected SOL",
          priceUsd: 101.0,
          priceChange24hPct: 1.0,
          volume24hUsd: 100,
          liquidityUsd: 100,
          fdvUsd: 100,
          topPool: "injected-pool",
          source: "birdeye",
          fetchedAt: "2026-12-01T04:00:00.000Z",
          coverageLimit: null,
        }),
      getProtocolTvl: () =>
        Effect.succeed({
          slug: "jupiter",
          name: "Injected Jupiter",
          tvlUsd: 2_000_000_000,
          change1dPct: 1.5,
          chains: ["Solana"],
          source: "defillama",
          fetchedAt: "2026-12-01T04:00:00.000Z",
        }),
      getPortfolioSnapshot: (wallet: WalletAddress) =>
        Effect.succeed({
          wallet,
          mode: "live-rpc",
          solBalanceLamports: "5000000000",
          tokens: [],
          totalValueUsd: 505.0,
          fetchedAt: "2026-12-01T04:00:00.000Z",
          coverageNote: "Injected live RPC port",
        }),
    };
    const injectedReport = await runMarketQuery(
      { token: "SOL", protocol: "jupiter", portfolio: "BLjtCRN7w2x6y3A8f8T7gH5qU1vN4kP9mR6sW2xZ1APy" },
      { marketPort: injectedPort },
    );
    expect(injectedReport.token?.name).toBe("Injected SOL");
    expect(injectedReport.token?.source).toBe("birdeye");
    expect(injectedReport.portfolio?.mode).toBe("live-rpc");
  });

  test('quote command parses natural-language swaps into ready OB-02 previews, structured clarifications, or rejections with mainnetSendEnabled=false (spec/solana/index.md, "Story: Qualify only verified Jupiter route_v2 Orca Whirlpool swaps")', async () => {
    const missingText = await runJson(["quote"]);
    expect(missingText.code).toBe(2);

    const readyRes = await runJson(["quote", "swap 0.1 SOL to USDC max 50 bps"]);
    expect(readyRes.code).toBe(0);
    const readyData = readyRes.json.data as CliNlQuoteReport;
    expect(readyData.parse.status).toBe("ready");
    expect(readyData.verificationTier).toBe("strict-whirlpool-route-v2");
    expect(readyData.mainnetSendEnabled).toBe(false);
    expect(readyData.stewardApprovalRequired).toBe(true);
    expect(readyData.quotePreview?.verificationTier).toBe("strict-whirlpool-route-v2");
    expect(readyData.quotePreview?.quotedOutputAtomic).toBe("9014047");
    expect(readyData.quotePreview?.minimumOutputAtomic).toBe("8968977");

    let liveQuoteRequestedUrl = "";
    const liveBonkQuote = await runNlQuote(
      { rootDir: repoRoot, text: "swap 0.1 SOL to BONK max 50 bps", mode: "live-quote" },
      {
        fetchFn: (input) => {
          liveQuoteRequestedUrl = String(input);
          const url = new URL(liveQuoteRequestedUrl);
          return Promise.resolve(
            new Response(
              JSON.stringify({
                inputMint: url.searchParams.get("inputMint"),
                outputMint: url.searchParams.get("outputMint"),
                inAmount: url.searchParams.get("amount"),
                outAmount: "50000000000",
                otherAmountThreshold: "49750000000",
                slippageBps: 50,
                swapMode: "ExactIn",
                routePlan: [{ swapInfo: { label: "Meteora DLMM" } }],
              }),
              { status: 200, headers: { "content-type": "application/json" } },
            ),
          );
        },
      },
    );
    expect(liveQuoteRequestedUrl).not.toContain("dexes=Whirlpool");
    expect(liveBonkQuote.verificationTier).toBe("general-jupiter-sim");
    expect(liveBonkQuote.mainnetSendEnabled).toBe(false);
    expect(liveBonkQuote.stewardApprovalRequired).toBe(true);
    expect(liveBonkQuote.quotePreview?.verificationTier).toBe("general-jupiter-sim");
    expect(liveBonkQuote.quotePreview?.venue).toBe("jupiter-v2-general");
    expect(liveBonkQuote.quotePreview?.routeLabels).toEqual(["Meteora DLMM"]);
    expect(liveBonkQuote.quotePreview?.minimumOutputAtomic).toBe("49750000000");

    const badVerifyMode = await runJson(["quote", "swap 0.1 SOL to USDC", "--verify-sim"]);
    expect(badVerifyMode.code).toBe(2);
    const badVerifyTaker = await runJson([
      "quote",
      "swap 0.1 SOL to USDC",
      "--mode",
      "live-quote",
      "--verify-sim",
    ]);
    expect(badVerifyTaker.code).toBe(2);

    const unknownMint = "MEW1gQWJ3nEXg2qgERiKu7FAFj79PHvQVREQUzScPP5";
    const unknownOffline = await runJson(["quote", `swap 100 ${unknownMint} to SOL`]);
    expect(unknownOffline.code).toBe(0);
    expect((unknownOffline.json.data as CliNlQuoteReport).parse.status).toBe("clarify");

    const unknownLive = await runNlQuote(
      { rootDir: repoRoot, text: `swap 100 ${unknownMint} to SOL max 50 bps`, mode: "live-quote" },
      {
        fetchFn: (input, init) => {
          const url = String(input);
          if (url.includes("/swap/v2/quote")) {
            const parsed = new URL(url);
            return Promise.resolve(
              new Response(
                JSON.stringify({
                  inputMint: parsed.searchParams.get("inputMint"),
                  outputMint: parsed.searchParams.get("outputMint"),
                  inAmount: parsed.searchParams.get("amount"),
                  outAmount: "416724",
                  otherAmountThreshold: "414641",
                  slippageBps: 50,
                  swapMode: "ExactIn",
                  routePlan: [{ swapInfo: { label: "Raydium" } }],
                }),
                { status: 200, headers: { "content-type": "application/json" } },
              ),
            );
          }
          const body = JSON.parse(typeof init?.body === "string" ? init.body : "{}") as {
            readonly method?: string;
          };
          if (body.method === "getAccountInfo") {
            return Promise.resolve(
              new Response(
                JSON.stringify({
                  jsonrpc: "2.0",
                  id: 1,
                  result: {
                    value: {
                      owner: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
                      data: { parsed: { type: "mint", info: { decimals: 5 } } },
                    },
                  },
                }),
                { status: 200, headers: { "content-type": "application/json" } },
              ),
            );
          }
          return Promise.resolve(new Response("not found", { status: 404 }));
        },
      },
    );
    expect(unknownLive.parse.status).toBe("ready");
    if (unknownLive.parse.status === "ready") {
      expect(unknownLive.parse.intent.inputAmountAtomic).toBe("10000000");
      expect(unknownLive.parse.intent.direction).toBe("mew1gq-to-sol");
    }
    expect(unknownLive.quotePreview?.minimumOutputAtomic).toBe("414641");

    const clarifyRes = await runJson(["quote", "swap .1"]);
    expect(clarifyRes.code).toBe(0);
    const clarifyData = clarifyRes.json.data as CliNlQuoteReport;
    expect(clarifyData.parse.status).toBe("clarify");
    expect(clarifyData.quotePreview).toBeNull();

    const rejectedRes = await runJson(["quote", "swap 0.1 SOL to USDC max 900 bps"]);
    expect(rejectedRes.code).toBe(1);
    expect(rejectedRes.json.ok).toBe(false);

    const customParse = await runNlQuote(
      { rootDir: repoRoot, text: "custom" },
      {
        parseIntent: () => ({
          status: "clarify",
          question: "Injected parser clarification.",
          missingFields: ["amount"],
        }),
      },
    );
    expect(customParse.parse.status).toBe("clarify");
  });

  test('mcp command exposes 6 airgap-safe JSON-RPC 2.0 stdio tools with zero signing/mutation tools and zero secret leaks (spec/custody/index.md, "Story: Enforce Steward-only custody, isolated secrets, and owner-only policy controls")', async () => {
    const describeRes = await runJson(["mcp", "--describe"]);
    expect(describeRes.code).toBe(0);
    const catalog = describeRes.json.data as {
      readonly protocolVersion: string;
      readonly airgap: { readonly signingToolsExposed: number; readonly policyMutationToolsExposed: number };
      readonly tools: readonly { readonly name: string }[];
    };
    expect(catalog.protocolVersion).toBe(MCP_PROTOCOL_VERSION);
    expect(catalog.airgap.signingToolsExposed).toBe(0);
    expect(catalog.airgap.policyMutationToolsExposed).toBe(0);
    expect(catalog.tools.map((t) => t.name)).toEqual([
      "open_scouter_quote",
      "open_scouter_market_token",
      "open_scouter_market_protocol",
      "open_scouter_portfolio",
      "open_scouter_status",
      "open_scouter_policy_read",
    ]);

    const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "open-scouter-mcp-"));
    const stateDir = path.join(tmpRoot, "state");
    const ledgerDir = path.join(stateDir, "ledger");
    fs.mkdirSync(ledgerDir, { recursive: true, mode: 0o700 });
    fs.chmodSync(stateDir, 0o700);
    const ownerWallet = "BLjtCRN7w2x6y3A8f8T7gH5qU1vN4kP9mR6sW2xZ1APy";
    const db = new DatabaseSync(path.join(ledgerDir, "application.sqlite3"));
    db.exec(`
      CREATE TABLE custody_policies(
        owner TEXT PRIMARY KEY,
        policy_version TEXT NOT NULL,
        caps TEXT NOT NULL,
        rules TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );
    `);
    const customCaps = { ...DEFAULT_STEWARD_POLICY_CAPS, maxSlippageBps: 35, dailyCapLamports: "500000000" };
    db.prepare(
      "INSERT INTO custody_policies(owner, policy_version, caps, rules, updated_at) VALUES (?, ?, ?, ?, ?)",
    ).run(ownerWallet, "v-mcp-test-2", JSON.stringify(customCaps), "[]", 1_765_000_000);
    db.close();

    const stewardSecret = "steward-password-never-leak-mcp-999";
    const bridgeSecret = "bridge-key-never-leak-mcp-888";
    const birdeyeSecret = "birdeye-key-never-leak-mcp-777";
    const responses: JsonRpcResponse[] = [];
    const lines = [
      JSON.stringify({ jsonrpc: "2.0", id: 1, method: "initialize", params: { protocolVersion: MCP_PROTOCOL_VERSION } }),
      JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }),
      JSON.stringify({ jsonrpc: "2.0", id: 2, method: "ping" }),
      JSON.stringify({ jsonrpc: "2.0", id: 3, method: "tools/list" }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 4,
        method: "tools/call",
        params: { name: "open_scouter_quote", arguments: { text: "swap 0.1 SOL to USDC max 50 bps" } },
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 5,
        method: "tools/call",
        params: { name: "open_scouter_quote", arguments: { text: "swap .1" } },
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 6,
        method: "tools/call",
        params: { name: "open_scouter_market_token", arguments: { query: "SOL", offline: true } },
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 7,
        method: "tools/call",
        params: { name: "open_scouter_market_protocol", arguments: { slug: "jupiter", offline: true } },
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 8,
        method: "tools/call",
        params: { name: "open_scouter_portfolio", arguments: { wallet: ownerWallet, offline: true } },
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 9,
        method: "tools/call",
        params: { name: "open_scouter_status", arguments: { stateDir } },
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 10,
        method: "tools/call",
        params: { name: "open_scouter_policy_read", arguments: { stateDir, owner: ownerWallet } },
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 11,
        method: "tools/call",
        params: { name: "open_scouter_sign_swap", arguments: {} },
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 12,
        method: "tools/call",
        params: { name: "open_scouter_policy_update", arguments: {} },
      }),
      JSON.stringify({
        jsonrpc: "2.0",
        id: 13,
        method: "tools/call",
        params: {
          name: "open_scouter_quote",
          arguments: { text: "swap 10 USDC to JUP max 25 bps", mode: "live-quote" },
        },
      }),
    ];

    try {
      const loopResult = await runMcpStdioLoop({
        input: Readable.from([`${lines.join("\n")}\n`]),
        writeOut: (chunk) => {
          responses.push(JSON.parse(chunk) as JsonRpcResponse);
        },
        runtime: {
          rootDir: repoRoot,
          cwd: repoRoot,
          defaultOffline: true,
          fetchFn: (input) => {
            const url = new URL(typeof input === "string" ? input : input instanceof URL ? input.href : input.url);
            return Promise.resolve(
              new Response(
                JSON.stringify({
                  inputMint: url.searchParams.get("inputMint"),
                  outputMint: url.searchParams.get("outputMint"),
                  inAmount: url.searchParams.get("amount"),
                  outAmount: "20000000",
                  otherAmountThreshold: "19950000",
                  slippageBps: 25,
                  swapMode: "ExactIn",
                  routePlan: [{ swapInfo: { label: "Raydium CLMM" } }],
                }),
                { status: 200, headers: { "content-type": "application/json" } },
              ),
            );
          },
          env: {
            OPEN_SCOUTER_STEWARD_PASSWORD: stewardSecret,
            OPEN_SCOUTER_BRIDGE_KEY: bridgeSecret,
            BIRDEYE_API_KEY: birdeyeSecret,
          },
        },
      });
      expect(loopResult.requestsHandled).toBe(13);
      expect(responses).toHaveLength(13);

      const serializedAll = JSON.stringify(responses);
      expect(serializedAll).not.toContain(stewardSecret);
      expect(serializedAll).not.toContain(bridgeSecret);
      expect(serializedAll).not.toContain(birdeyeSecret);

      const byId = new Map(responses.map((res) => [res.id, res]));
      const initResult = byId.get(1)?.result as { readonly protocolVersion: string; readonly serverInfo: { readonly name: string } };
      expect(initResult.protocolVersion).toBe(MCP_PROTOCOL_VERSION);
      expect(initResult.serverInfo.name).toBe("open-scouter-mcp");
      expect(byId.get(2)?.result).toEqual({});

      const listed = (byId.get(3)?.result as { readonly tools: readonly { readonly name: string }[] }).tools.map((t) => t.name);
      expect(listed).toHaveLength(6);
      expect(listed.some((name) => /sign|approve|policy_update|policy_write|secret|key/i.test(name))).toBe(false);

      const quoteReady = (byId.get(4)?.result as { readonly structuredContent: CliNlQuoteReport }).structuredContent;
      expect(quoteReady.parse.status).toBe("ready");
      expect(quoteReady.mainnetSendEnabled).toBe(false);
      expect(quoteReady.stewardApprovalRequired).toBe(true);
      expect(quoteReady.quotePreview?.minimumOutputAtomic).toBe("8968977");

      const quoteClarify = (byId.get(5)?.result as { readonly structuredContent: CliNlQuoteReport }).structuredContent;
      expect(quoteClarify.parse.status).toBe("clarify");

      const tokenResult = (byId.get(6)?.result as { readonly structuredContent: { readonly symbol: string; readonly source: string } }).structuredContent;
      expect(tokenResult.symbol).toBe("SOL");
      expect(tokenResult.source).toBe("dexscreener");

      const protoResult = (byId.get(7)?.result as { readonly structuredContent: { readonly slug: string; readonly source: string } }).structuredContent;
      expect(protoResult.slug).toBe("jupiter");
      expect(protoResult.source).toBe("defillama");

      const portfolioResult = (byId.get(8)?.result as { readonly structuredContent: { readonly wallet: string; readonly mode: string } }).structuredContent;
      expect(portfolioResult.wallet).toBe(ownerWallet);
      expect(portfolioResult.mode).toBe("offline-fixture");

      const statusResult = (byId.get(9)?.result as { readonly structuredContent: { readonly custody: string; readonly mainnetSendEnabled: boolean } }).structuredContent;
      expect(statusResult.custody).toBe("steward");
      expect(statusResult.mainnetSendEnabled).toBe(false);

      const policyResult = (byId.get(10)?.result as {
        readonly structuredContent: {
          readonly source: string;
          readonly policyVersion: string;
          readonly mutatingAllowed: boolean;
          readonly caps: { readonly maxSlippageBps: number };
        };
      }).structuredContent;
      expect(policyResult.source).toBe("sqlite");
      expect(policyResult.policyVersion).toBe("v-mcp-test-2");
      expect(policyResult.caps.maxSlippageBps).toBe(35);
      expect(policyResult.mutatingAllowed).toBe(false);

      expect(byId.get(11)?.error?.code).toBe(-32602);
      expect(byId.get(12)?.error?.code).toBe(-32602);

      const liveJupQuote = (byId.get(13)?.result as { readonly structuredContent: CliNlQuoteReport }).structuredContent;
      expect(liveJupQuote.mode).toBe("live-quote");
      expect(liveJupQuote.verificationTier).toBe("general-jupiter-sim");
      expect(liveJupQuote.mainnetSendEnabled).toBe(false);
      expect(liveJupQuote.stewardApprovalRequired).toBe(true);
      expect(liveJupQuote.quotePreview?.verificationTier).toBe("general-jupiter-sim");
      expect(liveJupQuote.quotePreview?.venue).toBe("jupiter-v2-general");
      expect(liveJupQuote.quotePreview?.minimumOutputAtomic).toBe("19950000");
    } finally {
      fs.rmSync(tmpRoot, { recursive: true, force: true });
    }
  });
});
