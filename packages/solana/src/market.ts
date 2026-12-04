import {
  MarketResearchError,
  MarketResearchPort,
  TOKEN_2022_PROGRAM,
  TOKEN_PROGRAM,
  USDC_MINT,
  WRAPPED_SOL_MINT,
  isWalletAddress,
  type MarketResearchHandle,
  type MarketTokenSnapshot,
  type PortfolioBalanceItem,
  type PortfolioSnapshot,
  type ProtocolTvlSnapshot,
  type WalletAddress,
} from "@open-scouter/core";
import { address } from "@solana/kit";
import { Effect, Layer } from "effect";
import { decodeTokenAccountAmount, deriveAta } from "./jupiter.ts";
import type { FetchLike } from "./live-jupiter.ts";
import type { LiveSolanaRpcClient } from "./live-rpc.ts";
import type { LocalChain } from "./local-chain.ts";
import { formatAtomicAmount, resolveTokenMint } from "./nl-intent.ts";

const DEXSCREENER_BASE = "https://api.dexscreener.com";
const DEFILLAMA_BASE = "https://api.llama.fi";
const BIRDEYE_BASE = "https://public-api.birdeye.so";
const DEFAULT_TIMEOUT_MS = 8_000;
const DEFAULT_CACHE_TTL_MS = 30_000;
const MAX_CACHE_ENTRIES = 512;
const MAX_PRICE_CONCURRENCY = 5;
const PROTOCOL_SLUG_RE = /^[a-z0-9][a-z0-9-]{0,63}$/i;

export interface MarketResearchOptions {
  readonly fetchImpl?: FetchLike;
  readonly timeoutMs?: number;
  readonly cacheTtlMs?: number;
  readonly birdeyeApiKey?: string;
  readonly localChain?: LocalChain;
  readonly rpc?: LiveSolanaRpcClient;
  readonly nowMs?: () => number;
}

interface CacheEntry<T> {
  readonly expiresAt: number;
  readonly value: T;
}

interface MarketContext {
  readonly fetchImpl: FetchLike;
  readonly timeoutMs: number;
  readonly cacheTtlMs: number;
  readonly birdeyeApiKey: string | undefined;
  readonly localChain: LocalChain | undefined;
  readonly rpc: LiveSolanaRpcClient | undefined;
  readonly nowMs: () => number;
  readonly tokenCache: Map<string, CacheEntry<MarketTokenSnapshot>>;
  readonly protocolCache: Map<string, CacheEntry<ProtocolTvlSnapshot>>;
}

interface DexScreenerPair {
  readonly chainId?: string;
  readonly dexId?: string;
  readonly pairAddress?: string;
  readonly baseToken?: { readonly address?: string; readonly symbol?: string; readonly name?: string };
  readonly priceUsd?: string;
  readonly priceChange?: { readonly h24?: number };
  readonly volume?: { readonly h24?: number };
  readonly liquidity?: { readonly usd?: number };
  readonly fdv?: number;
}

interface BirdeyeOverviewResponse {
  readonly success?: boolean;
  readonly data?: {
    readonly price?: number;
    readonly priceChange24hPercent?: number;
    readonly v24hUSD?: number;
    readonly liquidity?: number;
    readonly mc?: number;
  };
}

interface DefiLlamaProtocolResponse {
  readonly name?: string;
  readonly tvl?: number | ReadonlyArray<{ readonly totalLiquidityUSD?: number }>;
  readonly currentChainTvls?: Readonly<Record<string, number>>;
  readonly change_1d?: number;
  readonly chains?: readonly string[];
}

function setBoundedCache<T>(
  cache: Map<string, CacheEntry<T>>,
  key: string,
  value: T,
  expiresAt: number,
  nowMs: number,
): void {
  if (cache.has(key)) {
    cache.delete(key);
  }
  if (cache.size >= MAX_CACHE_ENTRIES) {
    for (const [entryKey, entry] of cache.entries()) {
      if (entry.expiresAt <= nowMs) {
        cache.delete(entryKey);
      }
    }
  }
  while (cache.size >= MAX_CACHE_ENTRIES) {
    const oldestKey = cache.keys().next().value;
    if (oldestKey === undefined) break;
    cache.delete(oldestKey);
  }
  cache.set(key, { expiresAt, value });
}

async function mapWithConcurrency<T, R>(
  items: readonly T[],
  concurrency: number,
  worker: (item: T) => Promise<R>,
): Promise<R[]> {
  if (items.length === 0) return [];
  const results = new Array<R>(items.length);
  let nextIndex = 0;
  const workerCount = Math.max(1, Math.min(concurrency, items.length));
  const runners = Array.from({ length: workerCount }, async () => {
    while (nextIndex < items.length) {
      const current = nextIndex;
      nextIndex += 1;
      results[current] = await worker(items[current]);
    }
  });
  await Promise.all(runners);
  return results;
}

async function fetchMarketJson(
  fetchImpl: FetchLike,
  url: string,
  headers: Record<string, string>,
  timeoutMs: number,
  providerLabel: string,
): Promise<{ readonly status: number; readonly body: unknown }> {
  try {
    const response = await fetchImpl(url, {
      method: "GET",
      headers: { Accept: "application/json", ...headers },
      signal: AbortSignal.timeout(timeoutMs),
    });
    if (response.status === 429) {
      throw new MarketResearchError({
        code: "rate_limited",
        message: `${providerLabel} rate limit reached`,
      });
    }
    if (response.status === 404) {
      return { status: 404, body: null };
    }
    if (!response.ok) {
      throw new MarketResearchError({
        code: "unavailable",
        message: `${providerLabel} returned HTTP ${response.status}`,
      });
    }
    return { status: response.status, body: await response.json() };
  } catch (error) {
    if (error instanceof MarketResearchError) throw error;
    throw new MarketResearchError({
      code: "unavailable",
      message: `${providerLabel} request unavailable`,
    });
  }
}

function selectBestSolanaPair(
  pairs: readonly DexScreenerPair[],
  targetMint: string | null,
): DexScreenerPair | null {
  const solanaPairs = pairs.filter((pair) => pair.chainId === "solana" && pair.baseToken?.address);
  if (solanaPairs.length === 0) return null;
  const matching = targetMint
    ? solanaPairs.filter((pair) => pair.baseToken?.address === targetMint)
    : solanaPairs;
  const pool = matching.length > 0 ? matching : solanaPairs;
  let best = pool[0];
  let bestLiq = best.liquidity?.usd ?? -1;
  for (let i = 1; i < pool.length; i++) {
    const liq = pool[i].liquidity?.usd ?? -1;
    if (liq > bestLiq) {
      best = pool[i];
      bestLiq = liq;
    }
  }
  return best;
}

function extractLlamaTvl(data: DefiLlamaProtocolResponse): number | null {
  if (typeof data.tvl === "number" && Number.isFinite(data.tvl)) {
    return data.tvl;
  }
  if (Array.isArray(data.tvl) && data.tvl.length > 0) {
    const entries: ReadonlyArray<{ readonly totalLiquidityUSD?: number }> = data.tvl;
    const last = entries[entries.length - 1];
    if (typeof last?.totalLiquidityUSD === "number" && Number.isFinite(last.totalLiquidityUSD)) {
      return last.totalLiquidityUSD;
    }
  }
  if (data.currentChainTvls && typeof data.currentChainTvls === "object") {
    let total = 0;
    let found = false;
    for (const [chain, val] of Object.entries(data.currentChainTvls)) {
      if (chain.includes("-") || chain === "borrowed" || chain === "staking") continue;
      if (typeof val === "number" && Number.isFinite(val)) {
        total += val;
        found = true;
      }
    }
    if (found) return total;
  }
  return null;
}

async function fetchTokenSnapshotAsync(
  ctx: MarketContext,
  queryOrMint: string,
): Promise<MarketTokenSnapshot> {
  const trimmed = queryOrMint.trim();
  if (trimmed.length === 0 || trimmed.length > 128) {
    throw new MarketResearchError({
      code: "invalid_query",
      message: "Token query must be between 1 and 128 characters",
    });
  }
  const resolved = resolveTokenMint(trimmed);
  const cacheKey = (resolved ? resolved.mint : trimmed).toLowerCase();
  const cached = ctx.tokenCache.get(cacheKey);
  const currentMs = ctx.nowMs();
  if (cached && cached.expiresAt > currentMs) {
    return cached.value;
  }

  const mintTarget = resolved ? resolved.mint : isWalletAddress(trimmed) ? trimmed : null;
  const url = mintTarget
    ? `${DEXSCREENER_BASE}/latest/dex/tokens/${encodeURIComponent(mintTarget)}`
    : `${DEXSCREENER_BASE}/latest/dex/search?q=${encodeURIComponent(trimmed)}`;

  const dexRes = await fetchMarketJson(ctx.fetchImpl, url, {}, ctx.timeoutMs, "DexScreener");
  const pairs =
    dexRes.body && typeof dexRes.body === "object" && Array.isArray((dexRes.body as { pairs?: unknown }).pairs)
      ? (dexRes.body as { pairs: DexScreenerPair[] }).pairs
      : [];
  const best = selectBestSolanaPair(pairs, mintTarget);
  if (!best || !best.baseToken?.address) {
    throw new MarketResearchError({
      code: "not_found",
      message: `No Solana market pair found for "${trimmed}"`,
    });
  }

  const mint = best.baseToken.address;
  let priceUsd = Number(best.priceUsd ?? 0);
  let priceChange24hPct = typeof best.priceChange?.h24 === "number" ? best.priceChange.h24 : null;
  let volume24hUsd = typeof best.volume?.h24 === "number" ? best.volume.h24 : null;
  let liquidityUsd = typeof best.liquidity?.usd === "number" ? best.liquidity.usd : null;
  let fdvUsd = typeof best.fdv === "number" ? best.fdv : null;
  let source: "dexscreener" | "birdeye" = "dexscreener";
  let coverageLimit: string | null =
    "Birdeye enrichment unconfigured; showing DexScreener Solana pair snapshot.";

  if (ctx.birdeyeApiKey && ctx.birdeyeApiKey.trim().length > 0) {
    try {
      const birdeyeRes = await fetchMarketJson(
        ctx.fetchImpl,
        `${BIRDEYE_BASE}/defi/token_overview?address=${encodeURIComponent(mint)}`,
        { "X-API-KEY": ctx.birdeyeApiKey.trim(), "x-chain": "solana" },
        ctx.timeoutMs,
        "Birdeye",
      );
      const body = birdeyeRes.body as BirdeyeOverviewResponse | null;
      if (body?.success && body.data) {
        if (typeof body.data.price === "number" && Number.isFinite(body.data.price)) {
          priceUsd = body.data.price;
        }
        if (typeof body.data.priceChange24hPercent === "number") {
          priceChange24hPct = body.data.priceChange24hPercent;
        }
        if (typeof body.data.v24hUSD === "number") {
          volume24hUsd = body.data.v24hUSD;
        }
        if (typeof body.data.liquidity === "number") {
          liquidityUsd = body.data.liquidity;
        }
        if (typeof body.data.mc === "number") {
          fdvUsd = body.data.mc;
        }
        source = "birdeye";
        coverageLimit = null;
      }
    } catch {
      coverageLimit = "Birdeye enrichment unavailable; showing DexScreener Solana pair snapshot.";
    }
  }

  const snapshot: MarketTokenSnapshot = {
    mint,
    symbol: best.baseToken.symbol ?? resolved?.symbol ?? mint.slice(0, 6),
    name: best.baseToken.name ?? best.baseToken.symbol ?? mint,
    priceUsd: Number.isFinite(priceUsd) ? priceUsd : 0,
    priceChange24hPct,
    volume24hUsd,
    liquidityUsd,
    fdvUsd,
    topPool:
      best.dexId && best.pairAddress
        ? `${best.dexId}:${best.pairAddress}`
        : (best.pairAddress ?? null),
    source,
    fetchedAt: new Date(currentMs).toISOString(),
    coverageLimit,
  };
  setBoundedCache(ctx.tokenCache, cacheKey, snapshot, currentMs + ctx.cacheTtlMs, currentMs);
  return snapshot;
}

async function fetchProtocolTvlAsync(
  ctx: MarketContext,
  slug: string,
): Promise<ProtocolTvlSnapshot> {
  const trimmed = slug.trim().toLowerCase();
  if (!PROTOCOL_SLUG_RE.test(trimmed)) {
    throw new MarketResearchError({
      code: "invalid_query",
      message: "Protocol slug must be alphanumeric with hyphens (1-64 chars)",
    });
  }
  const cached = ctx.protocolCache.get(trimmed);
  const currentMs = ctx.nowMs();
  if (cached && cached.expiresAt > currentMs) {
    return cached.value;
  }

  const res = await fetchMarketJson(
    ctx.fetchImpl,
    `${DEFILLAMA_BASE}/protocol/${encodeURIComponent(trimmed)}`,
    {},
    ctx.timeoutMs,
    "DeFiLlama",
  );
  if (res.status === 404 || !res.body || typeof res.body !== "object") {
    throw new MarketResearchError({
      code: "not_found",
      message: `Protocol "${trimmed}" not found on DeFiLlama`,
    });
  }
  const data = res.body as DefiLlamaProtocolResponse;
  const tvlUsd = extractLlamaTvl(data);
  if (tvlUsd === null) {
    throw new MarketResearchError({
      code: "not_found",
      message: `No TVL figure available for protocol "${trimmed}"`,
    });
  }
  const snapshot: ProtocolTvlSnapshot = {
    slug: trimmed,
    name: typeof data.name === "string" && data.name.length > 0 ? data.name : trimmed,
    tvlUsd,
    change1dPct:
      typeof data.change_1d === "number" && Number.isFinite(data.change_1d)
        ? data.change_1d
        : null,
    chains: Array.isArray(data.chains)
      ? data.chains.filter((c): c is string => typeof c === "string")
      : [],
    source: "defillama",
    fetchedAt: new Date(currentMs).toISOString(),
  };
  setBoundedCache(ctx.protocolCache, trimmed, snapshot, currentMs + ctx.cacheTtlMs, currentMs);
  return snapshot;
}

async function fetchOfflinePortfolio(
  chain: LocalChain,
  wallet: WalletAddress,
  fetchedAt: string,
): Promise<PortfolioSnapshot> {
  const solRaw = chain.svm.getBalance(address(wallet));
  const solLamports = solRaw === null ? 0n : BigInt(solRaw);
  const usdcAddr = await deriveAta(wallet, USDC_MINT);
  const wsolAddr = await deriveAta(wallet, WRAPPED_SOL_MINT);
  const usdcAcc = chain.svm.getAccount(usdcAddr);
  const wsolAcc = chain.svm.getAccount(wsolAddr);
  const usdcAtomic = usdcAcc.exists ? decodeTokenAccountAmount(new Uint8Array(usdcAcc.data)) : 0n;
  const wsolAtomic = wsolAcc.exists ? decodeTokenAccountAmount(new Uint8Array(wsolAcc.data)) : 0n;

  const tokens: PortfolioBalanceItem[] = [
    {
      mint: WRAPPED_SOL_MINT,
      symbol: "SOL",
      amountAtomic: (solLamports + wsolAtomic).toString(),
      uiAmount: formatAtomicAmount(solLamports + wsolAtomic, 9),
      priceUsd: null,
      valueUsd: null,
    },
    {
      mint: USDC_MINT,
      symbol: "USDC",
      amountAtomic: usdcAtomic.toString(),
      uiAmount: formatAtomicAmount(usdcAtomic, 6),
      priceUsd: 1,
      valueUsd: Number(formatAtomicAmount(usdcAtomic, 6)),
    },
  ];
  return {
    wallet,
    mode: "offline-fixture",
    solBalanceLamports: solLamports.toString(),
    tokens,
    totalValueUsd: null,
    fetchedAt,
    coverageNote:
      solRaw === null
        ? "Steward wallet has not been funded on the offline fixture yet."
        : "Offline LiteSVM fixture balances; SOL USD valuation omitted offline.",
  };
}

async function fetchLiveRpcPortfolio(
  ctx: MarketContext,
  rpc: LiveSolanaRpcClient,
  wallet: WalletAddress,
  fetchedAt: string,
): Promise<PortfolioSnapshot> {
  let solLamports: bigint;
  let splAccounts;
  try {
    const [balance, splLegacy, spl2022] = await Promise.all([
      rpc.getBalance(wallet),
      rpc.getTokenAccountsByOwner(wallet, TOKEN_PROGRAM),
      rpc.getTokenAccountsByOwner(wallet, TOKEN_2022_PROGRAM),
    ]);
    solLamports = balance;
    splAccounts = [...splLegacy, ...spl2022];
  } catch (error) {
    throw new MarketResearchError({
      code: "unavailable",
      message: error instanceof Error ? error.message : "Live RPC portfolio query failed",
    });
  }

  const lookupPrice = async (mint: string): Promise<number | null> => {
    if (mint === USDC_MINT) return 1;
    try {
      const snap = await fetchTokenSnapshotAsync(ctx, mint);
      return snap.priceUsd > 0 ? snap.priceUsd : null;
    } catch {
      return null;
    }
  };

  const uniqueMintsToPrice = new Set<string>([WRAPPED_SOL_MINT]);
  for (const acc of splAccounts) {
    if (acc.mint !== USDC_MINT) {
      uniqueMintsToPrice.add(acc.mint);
    }
  }
  const priceEntries = await mapWithConcurrency(
    [...uniqueMintsToPrice],
    MAX_PRICE_CONCURRENCY,
    async (mint) => [mint, await lookupPrice(mint)] as const,
  );
  const priceByMint = new Map<string, number | null>(priceEntries);
  priceByMint.set(USDC_MINT, 1);

  const tokens: PortfolioBalanceItem[] = [];
  const solPrice = priceByMint.get(WRAPPED_SOL_MINT) ?? null;
  const solUi = formatAtomicAmount(solLamports, 9);
  tokens.push({
    mint: WRAPPED_SOL_MINT,
    symbol: "SOL",
    amountAtomic: solLamports.toString(),
    uiAmount: solUi,
    priceUsd: solPrice,
    valueUsd: solPrice !== null ? Number(solUi) * solPrice : null,
  });

  for (const acc of splAccounts) {
    const known = resolveTokenMint(acc.mint);
    const price = priceByMint.get(acc.mint) ?? null;
    const uiNum = Number(acc.uiAmount);
    tokens.push({
      mint: acc.mint,
      symbol: known?.symbol ?? acc.mint.slice(0, 6),
      amountAtomic: acc.amountAtomic,
      uiAmount: acc.uiAmount,
      priceUsd: price,
      valueUsd: price !== null && Number.isFinite(uiNum) ? uiNum * price : null,
    });
  }

  const valued = tokens.filter((item) => item.valueUsd !== null);
  const totalValueUsd =
    valued.length > 0 ? valued.reduce((sum, item) => sum + (item.valueUsd ?? 0), 0) : null;

  return {
    wallet,
    mode: "live-rpc",
    solBalanceLamports: solLamports.toString(),
    tokens,
    totalValueUsd,
    fetchedAt,
    coverageNote:
      valued.length < tokens.length
        ? "Some token balances could not be priced via live market feeds."
        : null,
  };
}

export function makeMarketResearchHandle(
  options: MarketResearchOptions = {},
): MarketResearchHandle {
  const ctx: MarketContext = {
    fetchImpl: options.fetchImpl ?? globalThis.fetch.bind(globalThis),
    timeoutMs: options.timeoutMs ?? DEFAULT_TIMEOUT_MS,
    cacheTtlMs: options.cacheTtlMs ?? DEFAULT_CACHE_TTL_MS,
    birdeyeApiKey: options.birdeyeApiKey ?? process.env.BIRDEYE_API_KEY,
    localChain: options.localChain,
    rpc: options.rpc,
    nowMs: options.nowMs ?? (() => Date.now()),
    tokenCache: new Map(),
    protocolCache: new Map(),
  };

  return {
    getTokenSnapshot(queryOrMint) {
      return Effect.tryPromise({
        try: () => fetchTokenSnapshotAsync(ctx, queryOrMint),
        catch: (error) =>
          error instanceof MarketResearchError
            ? error
            : new MarketResearchError({ code: "unavailable", message: String(error) }),
      });
    },
    getProtocolTvl(slug) {
      return Effect.tryPromise({
        try: () => fetchProtocolTvlAsync(ctx, slug),
        catch: (error) =>
          error instanceof MarketResearchError
            ? error
            : new MarketResearchError({ code: "unavailable", message: String(error) }),
      });
    },
    getPortfolioSnapshot(wallet, requestedMode) {
      return Effect.tryPromise({
        try: async () => {
          const mode = requestedMode ?? (ctx.localChain ? "offline-fixture" : "live-rpc");
          const fetchedAt = new Date(ctx.nowMs()).toISOString();
          if (mode === "offline-fixture") {
            if (!ctx.localChain) {
              throw new MarketResearchError({
                code: "unavailable",
                message: "Offline fixture chain is not configured for portfolio inspection",
              });
            }
            return fetchOfflinePortfolio(ctx.localChain, wallet, fetchedAt);
          }
          if (!ctx.rpc) {
            throw new MarketResearchError({
              code: "unavailable",
              message: "Live Solana RPC client is not configured",
            });
          }
          return fetchLiveRpcPortfolio(ctx, ctx.rpc, wallet, fetchedAt);
        },
        catch: (error) =>
          error instanceof MarketResearchError
            ? error
            : new MarketResearchError({ code: "unavailable", message: String(error) }),
      });
    },
  };
}

export function marketResearchLive(options: MarketResearchOptions = {}) {
  return Layer.succeed(MarketResearchPort, makeMarketResearchHandle(options));
}
