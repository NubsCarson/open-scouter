import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import {
  createLoopbackBridgeClient,
  createOpenScouterElizaPlugin,
  createRemoteAgentInvoker,
  type LoopbackBridgeClient,
  type OpenScouterElizaPlugin,
} from "@open-scouter/agent";
import {
  AuthStore,
  createAuthHandle,
  type SendLoginApprovalFn,
} from "@open-scouter/auth";
import {
  DEFAULT_BROWSER_IDENTITY_NAMESPACE,
  OPEN_SCOUTER_VERSION,
  STEWARD_DEFAULT_TENANT_ID,
  type AuthHandle,
  type CustodyHandle,
  type LedgerHandle,
  type MarketResearchHandle,
  type SolanaChainHandle,
  type SwapDirectionName,
} from "@open-scouter/core";
import {
  StewardWalletStore,
  createEmbeddedCustodyHandle,
} from "@open-scouter/custody";
import {
  LedgerDatabase,
  chainJournalFromLocalChain,
  createLoopbackHttpServer,
  makeLedgerHandle,
  type LoopbackHttpServerHandle,
} from "@open-scouter/ledger";
import {
  LiveJupiterClient,
  LiveSolanaRpcClient,
  LocalChain,
  makeMarketResearchHandle,
  makeSolanaChainHandle,
  resolveDefaultFixturesDir,
  type FetchLike,
} from "@open-scouter/solana";
import { Effect } from "effect";
import { defineCommand } from "../runner.ts";

export interface ComposedStackOptions {
  readonly stateDir: string;
  readonly port?: number;
  readonly direction?: SwapDirectionName;
  readonly fixturesDir?: string;
  readonly webDir?: string;
  readonly stewardPassword: string;
  readonly tenantId?: string;
  readonly bridgeKey: string;
  readonly browserIdentityNamespace?: string;
  readonly signingKey?: string;
  readonly sendLoginApproval?: SendLoginApprovalFn;
  readonly fetchImpl?: FetchLike;
  readonly birdeyeApiKey?: string;
  readonly jupiterApiBase?: string;
  readonly solanaRpcUrl?: string;
  readonly allowMainnetSend?: boolean;
  readonly nowMs?: () => number;
  readonly nowSeconds?: () => number;
}

export interface ComposedStackHandle {
  readonly origin: string;
  readonly host: string;
  readonly port: number;
  readonly stateDir: string;
  readonly direction: SwapDirectionName;
  readonly staticDir: string | null;
  readonly db: LedgerDatabase;
  readonly chain: LocalChain;
  readonly chainHandle: SolanaChainHandle;
  readonly custody: CustodyHandle;
  readonly auth: AuthHandle;
  readonly ledger: LedgerHandle;
  readonly market: MarketResearchHandle;
  readonly liveJupiter: LiveJupiterClient;
  readonly bridgeClient: LoopbackBridgeClient;
  readonly plugin: OpenScouterElizaPlugin;
  readonly httpServer: LoopbackHttpServerHandle;
  readonly close: () => Promise<void>;
}

function ensurePrivateDir(dirPath: string): void {
  fs.mkdirSync(dirPath, { recursive: true, mode: 0o700 });
  fs.chmodSync(dirPath, 0o700);
}

function loadOrCreateSessionSigningKey(stateDir: string, explicitKey?: string): string {
  if (explicitKey) {
    return explicitKey;
  }
  const keyPath = path.join(stateDir, "auth", "browser-session-key");
  if (fs.existsSync(keyPath)) {
    const stat = fs.lstatSync(keyPath);
    if (!stat.isFile()) {
      throw new Error(`Session signing key path must be a regular non-symlink file: ${keyPath}`);
    }
    if ((stat.mode & 0o077) !== 0) {
      throw new Error(`Session signing key must have private permissions (0600): ${keyPath}`);
    }
    const existing = fs.readFileSync(keyPath, "utf8").trim();
    if (existing.length >= 32) {
      return existing;
    }
  }
  ensurePrivateDir(path.dirname(keyPath));
  const generated = crypto.randomBytes(32).toString("base64url");
  fs.writeFileSync(keyPath, `${generated}\n`, { mode: 0o600, flag: "w" });
  fs.chmodSync(keyPath, 0o600);
  return generated;
}

export async function startComposedStack(
  options: ComposedStackOptions,
): Promise<ComposedStackHandle> {
  if (typeof options.stewardPassword !== "string" || options.stewardPassword.length < 24) {
    throw new Error("OPEN_SCOUTER_STEWARD_PASSWORD must be at least 24 characters.");
  }
  if (typeof options.bridgeKey !== "string" || options.bridgeKey.length < 32) {
    throw new Error("OPEN_SCOUTER_BRIDGE_KEY must be at least 32 characters.");
  }

  const resolvedState = path.resolve(options.stateDir);
  ensurePrivateDir(resolvedState);
  const ledgerDir = path.join(resolvedState, "ledger");
  ensurePrivateDir(ledgerDir);

  const direction: SwapDirectionName = options.direction ?? "sol-to-usdc";
  const fixturesDir = options.fixturesDir ?? resolveDefaultFixturesDir();
  const browserIdentityNamespace =
    options.browserIdentityNamespace ?? DEFAULT_BROWSER_IDENTITY_NAMESPACE;
  const tenantId = options.tenantId ?? STEWARD_DEFAULT_TENANT_ID;
  const nowMs = options.nowMs ?? (() => Date.now());
  const nowSeconds = options.nowSeconds ?? (() => Math.floor(nowMs() / 1000));
  const signingKey = loadOrCreateSessionSigningKey(resolvedState, options.signingKey);

  const staticDir =
    options.webDir && fs.existsSync(options.webDir) && fs.statSync(options.webDir).isDirectory()
      ? path.resolve(options.webDir)
      : null;

  const db = new LedgerDatabase(ledgerDir);
  const authDir = path.join(resolvedState, "auth");
  ensurePrivateDir(authDir);
  let authStore: AuthStore | null = null;
  let chain: LocalChain | null = null;
  let httpServer: LoopbackHttpServerHandle | null = null;

  try {
    authStore = new AuthStore({ dbPath: path.join(authDir, "browser-auth.sqlite") });
    const activeAuthStore = authStore;
    chain = await LocalChain.create(direction, {
      fixturesDir,
      journalPath: path.join(ledgerDir, "chain.sqlite3"),
      nowSeconds,
    });
    const activeChain = chain;
    const chainHandle = makeSolanaChainHandle(activeChain);
    const journal = chainJournalFromLocalChain(activeChain);

    const walletStore = new StewardWalletStore({
      db: db.db,
      tenantId,
      now: nowMs,
    });
    const custody = await Effect.runPromise(
      createEmbeddedCustodyHandle({
        password: options.stewardPassword,
        store: walletStore,
        now: nowMs,
      }),
    );

    const ledger = makeLedgerHandle(chainHandle, custody, {
      db,
      journal,
      nowSeconds,
    });
    const liveRpc = new LiveSolanaRpcClient({
      rpcUrl: options.solanaRpcUrl,
      fetchImpl: options.fetchImpl,
      allowMainnetSend: options.allowMainnetSend ?? false,
    });
    const market = makeMarketResearchHandle({
      localChain: activeChain,
      fetchImpl: options.fetchImpl,
      birdeyeApiKey: options.birdeyeApiKey,
      rpc: liveRpc,
      nowMs,
    });
    const liveJupiter = new LiveJupiterClient({
      baseUrl: options.jupiterApiBase,
      fetchImpl: options.fetchImpl,
    });

    let authHandle: AuthHandle | null = null;
    httpServer = await createLoopbackHttpServer({
      port: options.port ?? 0,
      browserIdentityNamespace,
      bridgeKey: options.bridgeKey,
      db,
      staticDir: staticDir ?? undefined,
      market,
      liveJupiter,
      liveRpc,
      portsFactory: async (boundOrigin) => {
        const createdAuth = await Effect.runPromise(
          createAuthHandle({
            store: activeAuthStore,
            origin: boundOrigin,
            signingKey,
            browserIdentityNamespace,
            sendApproval: options.sendLoginApproval,
            now: nowMs,
          }),
        );
        authHandle = createdAuth;
        return {
          chain: chainHandle,
          custody,
          ledger,
          auth: createdAuth,
          market,
          liveJupiter,
          liveRpc,
        };
      },
    });

    if (!authHandle) {
      throw new Error("Auth handle failed to initialize during loopback bind.");
    }
    const activeAuth = authHandle;
    const activeServer = httpServer;
    const bridgeClient = createLoopbackBridgeClient({
      origin: activeServer.origin,
      bridgeKey: options.bridgeKey,
    });
    const invoker = createRemoteAgentInvoker({
      origin: activeServer.origin,
      bridgeKey: options.bridgeKey,
    });
    const plugin = createOpenScouterElizaPlugin({
      invoker,
      knownSecrets: [options.bridgeKey],
    });

    let closed = false;
    const close = async (): Promise<void> => {
      if (closed) return;
      closed = true;
      try {
        await activeServer.close();
      } finally {
        try {
          activeChain.close();
        } finally {
          try {
            activeAuthStore.close();
          } finally {
            db.close();
          }
        }
      }
    };

    return {
      origin: activeServer.origin,
      host: activeServer.host,
      port: activeServer.port,
      stateDir: resolvedState,
      direction,
      staticDir,
      db,
      chain: activeChain,
      chainHandle,
      custody,
      auth: activeAuth,
      ledger,
      market,
      liveJupiter,
      bridgeClient,
      plugin,
      httpServer: activeServer,
      close,
    };
  } catch (error) {
    if (httpServer) {
      await httpServer.close().catch(() => undefined);
    }
    try {
      chain?.close();
    } finally {
      try {
        authStore?.close();
      } finally {
        db.close();
      }
    }
    throw error;
  }
}

export const serveCommand = defineCommand({
  name: "serve",
  summary: "Run the unified loopback Open Scouter server (Solana LiteSVM + Steward custody + ledger + auth + built web UI)",
  usage:
    "pnpm cli serve --state <dir> [--port <n>] [--direction sol-to-usdc|usdc-to-sol] [--web-dir <dir>] [--once] [--json]",
  flags: {
    state: { kind: "string", description: "Private state directory (mode 0700)" },
    port: { kind: "string", description: "Loopback 127.0.0.1 TCP port (default 0 / ephemeral)" },
    direction: { kind: "string", description: "Fixture swap direction: sol-to-usdc or usdc-to-sol" },
    "web-dir": { kind: "string", description: "Optional static web dist directory (defaults to apps/web/dist)" },
    once: { kind: "boolean", description: "Boot, self-probe /v1/fixture and static index, and shut down cleanly" },
  },
  run: async ({ flags }, ctx) => {
    if (!flags.state) {
      return { ok: false, message: "Missing required --state <dir> option.", exitCode: 2 };
    }
    const password = ctx.env.OPEN_SCOUTER_STEWARD_PASSWORD;
    if (!password || password.length < 24) {
      return {
        ok: false,
        message: "OPEN_SCOUTER_STEWARD_PASSWORD (at least 24 characters) is required.",
        exitCode: 1,
      };
    }
    const bridgeKey = ctx.env.OPEN_SCOUTER_BRIDGE_KEY ?? crypto.randomBytes(32).toString("hex");
    const port = flags.port !== undefined ? Number.parseInt(flags.port, 10) : 0;
    if (!Number.isInteger(port) || port < 0 || port > 65_535) {
      return { ok: false, message: "--port must be an integer between 0 and 65535.", exitCode: 2 };
    }
    const direction: SwapDirectionName =
      flags.direction === "usdc-to-sol" ? "usdc-to-sol" : "sol-to-usdc";
    if (flags.direction && flags.direction !== "sol-to-usdc" && flags.direction !== "usdc-to-sol") {
      return { ok: false, message: '--direction must be "sol-to-usdc" or "usdc-to-sol".', exitCode: 2 };
    }

    const defaultWebDir = path.join(ctx.rootDir, "apps", "web", "dist");
    const webDir = flags["web-dir"]
      ? path.resolve(ctx.cwd, flags["web-dir"])
      : fs.existsSync(defaultWebDir)
        ? defaultWebDir
        : undefined;

    const stack = await startComposedStack({
      stateDir: path.resolve(ctx.cwd, flags.state),
      port,
      direction,
      fixturesDir: path.join(ctx.rootDir, "fixtures"),
      webDir,
      stewardPassword: password,
      bridgeKey,
      browserIdentityNamespace: ctx.env.OPEN_SCOUTER_BROWSER_IDENTITY_NAMESPACE,
      birdeyeApiKey: ctx.env.BIRDEYE_API_KEY,
      jupiterApiBase: ctx.env.OPEN_SCOUTER_JUPITER_API_BASE,
      solanaRpcUrl: ctx.env.OPEN_SCOUTER_SOLANA_RPC_URL,
    });

    if (flags.once) {
      try {
        const fixtureRes = await fetch(`${stack.origin}/v1/fixture`, {
          headers: { Accept: "application/json" },
          redirect: "error",
          signal: AbortSignal.timeout(3_000),
        });
        const fixtureJson = (await fixtureRes.json()) as { readonly custody?: string };
        const skillRes = await fetch(`${stack.origin}/SKILL.md`, {
          redirect: "error",
          signal: AbortSignal.timeout(3_000),
        });
        const skillText = await skillRes.text();
        const skillOk =
          skillRes.status === 200 &&
          skillText.includes("name: open-scouter") &&
          skillText.includes(stack.origin);
        let webIndexStatus: number | null = null;
        if (stack.staticDir) {
          const webRes = await fetch(`${stack.origin}/`, {
            redirect: "error",
            signal: AbortSignal.timeout(3_000),
          });
          webIndexStatus = webRes.status;
        }
        const ok =
          fixtureRes.ok &&
          fixtureJson.custody === "steward" &&
          skillOk &&
          (webIndexStatus === null || webIndexStatus === 200);
        const data = {
          version: OPEN_SCOUTER_VERSION,
          origin: stack.origin,
          direction: stack.direction,
          custody: fixtureJson.custody ?? null,
          skillOk,
          staticDir: stack.staticDir,
          webIndexStatus,
          launchAgent: false,
        };
        return ok
          ? {
              ok: true,
              data,
              lines: [`Open Scouter served and verified on ${stack.origin} (custody=steward).`],
            }
          : { ok: false, message: "Self-probe verification failed.", data, exitCode: 1 };
      } finally {
        await stack.close();
      }
    }

    const readyLine = `Open Scouter listening on ${stack.origin} (custody=steward, direction=${stack.direction})\n`;
    if (ctx.json) {
      ctx.io.writeErr(readyLine);
    } else {
      ctx.io.writeOut(readyLine);
    }
    await new Promise<void>((resolve) => {
      const stop = () => {
        process.off("SIGINT", stop);
        process.off("SIGTERM", stop);
        resolve();
      };
      process.on("SIGINT", stop);
      process.on("SIGTERM", stop);
    });
    await stack.close();
    return {
      ok: true,
      data: {
        version: OPEN_SCOUTER_VERSION,
        origin: stack.origin,
        direction: stack.direction,
        stopped: true,
        launchAgent: false,
      },
      lines: [`Stopped Open Scouter on ${stack.origin}.`],
    };
  },
});
