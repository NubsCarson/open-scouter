import {
  MarketResearchError,
  USDC_MINT,
  WRAPPED_SOL_MINT,
  isWalletAddress,
  type MarketResearchHandle,
  type MarketTokenSnapshot,
  type PortfolioSnapshot,
  type ProtocolTvlSnapshot,
  type WalletAddress,
} from "@open-scouter/core";
import { LiveSolanaRpcClient, makeMarketResearchHandle } from "@open-scouter/solana";
import { Effect } from "effect";
import { defineCommand } from "../runner.ts";

const JUP_MINT = "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN";
const BONK_MINT = "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263";

interface OfflineTokenEntry {
  readonly mint: string;
  readonly symbol: string;
  readonly name: string;
  readonly priceUsd: number;
  readonly priceChange24hPct: number;
  readonly volume24hUsd: number;
  readonly liquidityUsd: number;
  readonly fdvUsd: number;
  readonly topPool: string;
}

const OFFLINE_TOKENS: readonly OfflineTokenEntry[] = [
  {
    mint: WRAPPED_SOL_MINT,
    symbol: "SOL",
    name: "Wrapped SOL",
    priceUsd: 90.14,
    priceChange24hPct: 2.84,
    volume24hUsd: 2_845_000_000,
    liquidityUsd: 412_500_000,
    fdvUsd: 52_900_000_000,
    topPool: "Orca Whirlpool SOL/USDC",
  },
  {
    mint: USDC_MINT,
    symbol: "USDC",
    name: "USD Coin",
    priceUsd: 1.0,
    priceChange24hPct: 0.01,
    volume24hUsd: 4_120_000_000,
    liquidityUsd: 1_250_000_000,
    fdvUsd: 38_400_000_000,
    topPool: "Orca Whirlpool SOL/USDC",
  },
  {
    mint: JUP_MINT,
    symbol: "JUP",
    name: "Jupiter",
    priceUsd: 0.74,
    priceChange24hPct: 4.12,
    volume24hUsd: 118_400_000,
    liquidityUsd: 29_800_000,
    fdvUsd: 7_400_000_000,
    topPool: "Orca Whirlpool JUP/USDC",
  },
  {
    mint: BONK_MINT,
    symbol: "BONK",
    name: "Bonk",
    priceUsd: 0.0000192,
    priceChange24hPct: -1.45,
    volume24hUsd: 96_200_000,
    liquidityUsd: 18_400_000,
    fdvUsd: 1_780_000_000,
    topPool: "Orca Whirlpool BONK/SOL",
  },
];

const OFFLINE_PROTOCOLS = new Map<
  string,
  { readonly name: string; readonly tvlUsd: number; readonly change1dPct: number; readonly chains: readonly string[] }
>([
  ["jupiter", { name: "Jupiter", tvlUsd: 1_840_000_000, change1dPct: 3.15, chains: ["Solana"] }],
  ["orca", { name: "Orca Whirlpools", tvlUsd: 495_000_000, change1dPct: 1.92, chains: ["Solana", "Eclipse"] }],
  ["jito", { name: "Jito Liquid Staking", tvlUsd: 2_620_000_000, change1dPct: 2.04, chains: ["Solana"] }],
  ["raydium", { name: "Raydium", tvlUsd: 1_510_000_000, change1dPct: -0.68, chains: ["Solana"] }],
  ["kamino", { name: "Kamino Finance", tvlUsd: 2_190_000_000, change1dPct: 1.44, chains: ["Solana"] }],
]);

export interface CliMarketHandleOptions {
  readonly offline?: boolean;
  readonly fetchFn?: typeof fetch;
  readonly birdeyeApiKey?: string;
  readonly solanaRpcUrl?: string;
  readonly nowIso?: () => string;
}

function offlineTokenLookup(query: string, nowIso: () => string): MarketTokenSnapshot | null {
  const clean = query.trim().toLowerCase();
  const matched = OFFLINE_TOKENS.find(
    (item) =>
      item.symbol.toLowerCase() === clean ||
      item.name.toLowerCase() === clean ||
      item.mint.toLowerCase() === clean,
  );
  if (!matched) return null;
  return {
    mint: matched.mint,
    symbol: matched.symbol,
    name: matched.name,
    priceUsd: matched.priceUsd,
    priceChange24hPct: matched.priceChange24hPct,
    volume24hUsd: matched.volume24hUsd,
    liquidityUsd: matched.liquidityUsd,
    fdvUsd: matched.fdvUsd,
    topPool: matched.topPool,
    source: "dexscreener",
    fetchedAt: nowIso(),
    coverageLimit: "Offline fixture snapshot (Birdeye enrichment unconfigured).",
  };
}

function offlineProtocolLookup(slug: string, nowIso: () => string): ProtocolTvlSnapshot | null {
  const clean = slug.trim().toLowerCase();
  const matched = OFFLINE_PROTOCOLS.get(clean);
  if (!matched) return null;
  return {
    slug: clean,
    name: matched.name,
    tvlUsd: matched.tvlUsd,
    change1dPct: matched.change1dPct,
    chains: matched.chains,
    source: "defillama",
    fetchedAt: nowIso(),
  };
}

function offlinePortfolioLookup(wallet: WalletAddress, nowIso: () => string): PortfolioSnapshot {
  return {
    wallet,
    mode: "offline-fixture",
    solBalanceLamports: "1500000000",
    tokens: [
      {
        mint: WRAPPED_SOL_MINT,
        symbol: "SOL",
        amountAtomic: "1500000000",
        uiAmount: "1.5000",
        priceUsd: 90.14,
        valueUsd: 135.21,
      },
      {
        mint: USDC_MINT,
        symbol: "USDC",
        amountAtomic: "25000000",
        uiAmount: "25.00",
        priceUsd: 1.0,
        valueUsd: 25.0,
      },
    ],
    totalValueUsd: 160.21,
    fetchedAt: nowIso(),
    coverageNote: "Offline OB-02 fixture portfolio snapshot (read-only; mainnet send disabled).",
  };
}

export function createCliMarketResearchHandle(options: CliMarketHandleOptions = {}): MarketResearchHandle {
  const offline = options.offline ?? false;
  const nowIso = options.nowIso ?? (() => new Date().toISOString());

  if (!offline) {
    return makeMarketResearchHandle({
      fetchImpl: options.fetchFn,
      birdeyeApiKey: options.birdeyeApiKey,
      rpc: new LiveSolanaRpcClient({
        rpcUrl: options.solanaRpcUrl,
        fetchImpl: options.fetchFn,
        allowMainnetSend: false,
      }),
    });
  }

  return {
    getTokenSnapshot: (queryOrMint: string) =>
      Effect.try({
        try: () => {
          const trimmed = queryOrMint.trim();
          if (!trimmed) {
            throw new MarketResearchError({ code: "invalid_query", message: "Token query must not be empty." });
          }
          const snap = offlineTokenLookup(trimmed, nowIso);
          if (!snap) {
            throw new MarketResearchError({
              code: "not_found",
              message: `Token "${trimmed}" is not in the offline catalog.`,
            });
          }
          return snap;
        },
        catch: (error: unknown) =>
          error instanceof MarketResearchError
            ? error
            : new MarketResearchError({
                code: "unavailable",
                message: error instanceof Error ? error.message : String(error),
              }),
      }),
    getProtocolTvl: (slug: string) =>
      Effect.try({
        try: () => {
          const trimmed = slug.trim();
          if (!trimmed) {
            throw new MarketResearchError({ code: "invalid_query", message: "Protocol slug must not be empty." });
          }
          const snap = offlineProtocolLookup(trimmed, nowIso);
          if (!snap) {
            throw new MarketResearchError({
              code: "not_found",
              message: `Protocol "${trimmed}" is not in the offline catalog.`,
            });
          }
          return snap;
        },
        catch: (error: unknown) =>
          error instanceof MarketResearchError
            ? error
            : new MarketResearchError({
                code: "unavailable",
                message: error instanceof Error ? error.message : String(error),
              }),
      }),
    getPortfolioSnapshot: (wallet: WalletAddress) =>
      Effect.succeed(offlinePortfolioLookup(wallet, nowIso)),
  };
}

export interface MarketQueryOptions {
  readonly token?: string;
  readonly protocol?: string;
  readonly portfolio?: string;
  readonly mode?: "offline-fixture" | "live-rpc";
  readonly offline?: boolean;
}

export interface MarketQueryDeps {
  readonly marketPort?: MarketResearchHandle;
  readonly fetchFn?: typeof fetch;
  readonly birdeyeApiKey?: string;
  readonly solanaRpcUrl?: string;
}

export interface MarketQueryReport {
  readonly token?: MarketTokenSnapshot;
  readonly protocol?: ProtocolTvlSnapshot;
  readonly portfolio?: PortfolioSnapshot;
}

export async function runMarketQuery(
  options: MarketQueryOptions,
  deps: MarketQueryDeps = {},
): Promise<MarketQueryReport> {
  if (!options.token && !options.protocol && !options.portfolio) {
    throw new Error("Specify at least one of --token <query>, --protocol <slug>, or --portfolio <wallet>.");
  }
  const handle =
    deps.marketPort ??
    createCliMarketResearchHandle({
      offline: options.offline ?? false,
      fetchFn: deps.fetchFn,
      birdeyeApiKey: deps.birdeyeApiKey,
      solanaRpcUrl: deps.solanaRpcUrl,
    });
  if (options.portfolio && !isWalletAddress(options.portfolio)) {
    throw new Error(`Invalid Solana wallet address for --portfolio: "${options.portfolio}"`);
  }
  const [token, protocol, portfolio] = await Promise.all([
    options.token ? Effect.runPromise(handle.getTokenSnapshot(options.token)) : Promise.resolve(undefined),
    options.protocol ? Effect.runPromise(handle.getProtocolTvl(options.protocol)) : Promise.resolve(undefined),
    options.portfolio && isWalletAddress(options.portfolio)
      ? Effect.runPromise(handle.getPortfolioSnapshot(options.portfolio, options.mode))
      : Promise.resolve(undefined),
  ]);
  return {
    ...(token ? { token } : {}),
    ...(protocol ? { protocol } : {}),
    ...(portfolio ? { portfolio } : {}),
  };
}

export const marketCommand = defineCommand({
  name: "market",
  summary: "Query read-only Solana token prices, DeFiLlama protocol TVL, or Steward wallet portfolio",
  usage: "pnpm cli market [--token <query>] [--protocol <slug>] [--portfolio <wallet>] [--offline] [--json]",
  flags: {
    token: { kind: "string", description: "Solana token symbol or mint address (DexScreener / Birdeye)" },
    protocol: { kind: "string", description: "DeFi protocol slug for DeFiLlama TVL lookup (e.g. jupiter, orca)" },
    portfolio: { kind: "string", description: "Optional Steward wallet address for read-only balance snapshot" },
    mode: { kind: "string", description: "Portfolio mode: offline-fixture or live-rpc" },
    offline: { kind: "boolean", description: "Use deterministic offline market fixtures without network calls" },
  },
  run: async ({ flags }, ctx) => {
    if (!flags.token && !flags.protocol && !flags.portfolio) {
      return {
        ok: false,
        message: "Specify --token <query>, --protocol <slug>, or --portfolio <wallet>.",
        exitCode: 2,
      };
    }
    const mode: "offline-fixture" | "live-rpc" | undefined =
      flags.mode === "offline-fixture" || flags.mode === "live-rpc" ? flags.mode : undefined;
    if (flags.mode !== undefined && mode === undefined) {
      return { ok: false, message: '--mode must be "offline-fixture" or "live-rpc".', exitCode: 2 };
    }
    const report = await runMarketQuery(
      {
        token: flags.token,
        protocol: flags.protocol,
        portfolio: flags.portfolio,
        mode,
        offline: flags.offline,
      },
      {
        birdeyeApiKey: ctx.env.BIRDEYE_API_KEY,
        solanaRpcUrl: ctx.env.OPEN_SCOUTER_SOLANA_RPC_URL,
      },
    );
    const lines: string[] = [];
    if (report.token) {
      lines.push(
        `Token ${report.token.symbol} (${report.token.name}): $${report.token.priceUsd} [${report.token.source} @ ${report.token.fetchedAt}]`,
      );
    }
    if (report.protocol) {
      lines.push(
        `Protocol ${report.protocol.name} (${report.protocol.slug}): TVL $${report.protocol.tvlUsd.toLocaleString("en-US")} [${report.protocol.source} @ ${report.protocol.fetchedAt}]`,
      );
    }
    if (report.portfolio) {
      lines.push(
        `Portfolio ${report.portfolio.wallet} (${report.portfolio.mode}): total $${report.portfolio.totalValueUsd ?? 0}`,
      );
    }
    return { ok: true, data: report, lines };
  },
});
