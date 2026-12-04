import {
  SolanaPolicyError,
  USDC_MINT,
  WRAPPED_SOL_MINT,
  isWalletAddress,
  type DecodedExactInput,
  type LiveQuotePreviewDto,
  type SwapVerificationTier,
} from "@open-scouter/core";
import {
  defaultMainnetSendEnabled,
  maxNlSlippageBps,
  minNlSlippageBps,
} from "../gen/solana.ts";
import {
  verifyGeneralBuildQuote,
  type DecodedGeneralBuildQuote,
} from "./jupiter-general.ts";
import {
  minimumOutputBigInt,
  verifyBuildQuote,
  type FixtureBuild,
} from "./jupiter.ts";

export const DEFAULT_JUPITER_API_BASE = "https://lite-api.jup.ag";
const DEFAULT_TIMEOUT_MS = 8_000;
const UNSIGNED_INT_RE = /^[0-9]+$/;

export type FetchLike = (
  input: string | URL,
  init?: RequestInit,
) => Promise<Response>;

export interface LiveJupiterOptions {
  readonly baseUrl?: string;
  readonly apiKey?: string;
  readonly timeoutMs?: number;
  readonly fetchImpl?: FetchLike;
  readonly nowIso?: () => string;
}

export interface LiveQuoteParams {
  readonly inputMint: string;
  readonly outputMint: string;
  readonly amountAtomic: string;
  readonly slippageBps: number;
  readonly onlyOrcaWhirlpool?: boolean;
  readonly verificationTier?: SwapVerificationTier;
}

export interface LiveBuildParams extends LiveQuoteParams {
  readonly taker: string;
}

export interface LiveVerifiedBuildResult {
  readonly build: FixtureBuild;
  readonly decoded: DecodedExactInput;
  readonly preview: LiveQuotePreviewDto;
  readonly verificationTier: "strict-whirlpool-route-v2";
}

export interface LiveGeneralBuildResult {
  readonly build: FixtureBuild;
  readonly decoded: DecodedGeneralBuildQuote;
  readonly preview: LiveQuotePreviewDto;
  readonly verificationTier: "general-jupiter-sim";
}

export function assertSafeEndpointUrl(rawUrl: string, label: string): string {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new SolanaPolicyError({
      code: "invalid_route",
      message: `Invalid ${label} URL`,
    });
  }
  const host = parsed.hostname.toLowerCase();
  const isLoopback = host === "127.0.0.1" || host === "localhost" || host === "::1" || host === "[::1]";
  if (parsed.protocol !== "https:" && !(parsed.protocol === "http:" && isLoopback)) {
    throw new SolanaPolicyError({
      code: "invalid_route",
      message: `${label} URL must use https: or loopback http:`,
    });
  }
  return rawUrl.replace(/\/+$/, "");
}

export function sanitizeEndpointError(rawMessage: string, endpointUrl?: string): string {
  let cleaned = rawMessage;
  if (endpointUrl) {
    try {
      const parsed = new URL(endpointUrl);
      const safe = `${parsed.protocol}//${parsed.host}${parsed.pathname}`;
      cleaned = cleaned.split(endpointUrl).join(safe);
    } catch {
      cleaned = cleaned.split(endpointUrl).join("[redacted-url]");
    }
  }
  return cleaned.replace(/https?:\/\/[^\s"'<>]+/gi, (match) => {
    try {
      const parsed = new URL(match);
      return `${parsed.protocol}//${parsed.host}${parsed.pathname}`;
    } catch {
      return "[redacted-url]";
    }
  });
}

export function isStrictWhirlpoolPair(inputMint: string, outputMint: string): boolean {
  return (
    (inputMint === WRAPPED_SOL_MINT && outputMint === USDC_MINT) ||
    (inputMint === USDC_MINT && outputMint === WRAPPED_SOL_MINT)
  );
}

export function isMainnetSendEnabled(
  env: Readonly<Record<string, string | undefined>> = process.env,
): boolean {
  if (defaultMainnetSendEnabled) {
    return true;
  }
  return env.OPEN_SCOUTER_ALLOW_MAINNET_SEND === "true";
}

interface RawJupiterRoutePlanItem {
  readonly swapInfo?: {
    readonly label?: string;
  };
}

interface RawJupiterQuoteResponse {
  readonly inputMint?: string;
  readonly outputMint?: string;
  readonly inAmount?: string;
  readonly outAmount?: string;
  readonly otherAmountThreshold?: string;
  readonly slippageBps?: number;
  readonly swapMode?: string;
  readonly routePlan?: readonly RawJupiterRoutePlanItem[];
}

function parsePositiveAtomicBigInt(raw: string, label: string): bigint {
  if (typeof raw !== "string" || !UNSIGNED_INT_RE.test(raw)) {
    throw new SolanaPolicyError({ code: "invalid_route", message: `Invalid ${label}` });
  }
  const value = BigInt(raw);
  if (value <= 0n) {
    throw new SolanaPolicyError({ code: "invalid_route", message: `${label} must be positive` });
  }
  return value;
}

function validateQuoteParams(params: LiveQuoteParams): bigint {
  if (!isWalletAddress(params.inputMint) || !isWalletAddress(params.outputMint)) {
    throw new SolanaPolicyError({
      code: "invalid_route",
      message: "Input and output mints must be valid Solana base58 addresses",
    });
  }
  if (params.inputMint === params.outputMint) {
    throw new SolanaPolicyError({
      code: "invalid_route",
      message: "Input and output mints must be distinct",
    });
  }
  if (
    !Number.isInteger(params.slippageBps) ||
    params.slippageBps < minNlSlippageBps ||
    params.slippageBps > maxNlSlippageBps
  ) {
    throw new SolanaPolicyError({
      code: "invalid_route",
      message: `Slippage ${params.slippageBps} bps outside allowed range ${minNlSlippageBps}..${maxNlSlippageBps}`,
    });
  }
  return parsePositiveAtomicBigInt(params.amountAtomic, "atomic input amount");
}

function extractRouteLabels(routePlan: readonly RawJupiterRoutePlanItem[] | undefined): readonly string[] {
  if (!routePlan || !Array.isArray(routePlan)) return [];
  const items: readonly RawJupiterRoutePlanItem[] = routePlan;
  const labels: string[] = [];
  for (const item of items) {
    const label = item?.swapInfo?.label;
    if (typeof label === "string" && label.length > 0) {
      labels.push(label);
    }
  }
  return labels;
}

function resolveQuoteVerificationTier(params: LiveQuoteParams): SwapVerificationTier {
  if (params.verificationTier === "general-jupiter-sim" || params.onlyOrcaWhirlpool === false) {
    return "general-jupiter-sim";
  }
  if (params.verificationTier === "strict-whirlpool-route-v2") {
    if (!isStrictWhirlpoolPair(params.inputMint, params.outputMint)) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: "strict-whirlpool-route-v2 tier only supports native SOL and canonical USDC",
      });
    }
    return "strict-whirlpool-route-v2";
  }
  return isStrictWhirlpoolPair(params.inputMint, params.outputMint)
    ? "strict-whirlpool-route-v2"
    : "general-jupiter-sim";
}

async function fetchJsonWithTimeout(
  fetchImpl: FetchLike,
  url: string,
  init: RequestInit,
  timeoutMs: number,
  baseUrl: string,
): Promise<unknown> {
  try {
    const response = await fetchImpl(url, { ...init, signal: AbortSignal.timeout(timeoutMs) });
    if (!response.ok) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: `Jupiter Swap API v2 returned HTTP ${response.status}`,
      });
    }
    return await response.json();
  } catch (error) {
    if (error instanceof SolanaPolicyError) throw error;
    const message = sanitizeEndpointError(
      error instanceof Error ? error.message : String(error),
      baseUrl,
    );
    throw new SolanaPolicyError({
      code: "invalid_route",
      message: `Jupiter Swap API v2 request failed: ${message}`,
    });
  }
}

export class LiveJupiterClient {
  readonly baseUrl: string;
  private readonly apiKey: string | undefined;
  private readonly timeoutMs: number;
  private readonly fetchImpl: FetchLike;
  private readonly nowIso: () => string;

  constructor(options: LiveJupiterOptions = {}) {
    this.baseUrl = assertSafeEndpointUrl(
      options.baseUrl ?? DEFAULT_JUPITER_API_BASE,
      "Jupiter API",
    );
    this.apiKey = options.apiKey;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.nowIso = options.nowIso ?? (() => new Date().toISOString());
  }

  private headers(): Record<string, string> {
    const out: Record<string, string> = { Accept: "application/json" };
    if (this.apiKey && this.apiKey.length > 0) {
      out["x-api-key"] = this.apiKey;
    }
    return out;
  }

  async getQuote(params: LiveQuoteParams): Promise<LiveQuotePreviewDto> {
    const amountBig = validateQuoteParams(params);
    const tier = resolveQuoteVerificationTier(params);
    const query = new URLSearchParams({
      inputMint: params.inputMint,
      outputMint: params.outputMint,
      amount: amountBig.toString(),
      slippageBps: String(params.slippageBps),
      swapMode: "ExactIn",
    });
    if (tier === "strict-whirlpool-route-v2") {
      query.set("dexes", "Whirlpool");
    }

    const raw = (await fetchJsonWithTimeout(
      this.fetchImpl,
      `${this.baseUrl}/swap/v2/quote?${query.toString()}`,
      { method: "GET", headers: this.headers() },
      this.timeoutMs,
      this.baseUrl,
    )) as RawJupiterQuoteResponse;

    if (
      typeof raw !== "object" ||
      raw === null ||
      raw.inputMint !== params.inputMint ||
      raw.outputMint !== params.outputMint ||
      raw.inAmount !== amountBig.toString() ||
      typeof raw.outAmount !== "string" ||
      typeof raw.otherAmountThreshold !== "string" ||
      raw.swapMode !== "ExactIn" ||
      raw.slippageBps !== params.slippageBps
    ) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: "Jupiter v2 quote response does not match requested ExactIn parameters",
      });
    }
    const quotedOut = parsePositiveAtomicBigInt(raw.outAmount, "Jupiter quote outAmount");
    const threshold = parsePositiveAtomicBigInt(
      raw.otherAmountThreshold,
      "Jupiter quote otherAmountThreshold",
    );
    const requiredMinimum = minimumOutputBigInt(quotedOut, params.slippageBps);
    if (threshold < requiredMinimum) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: "Jupiter v2 quote threshold understates ceiling minimum output",
      });
    }

    const routeLabels = extractRouteLabels(raw.routePlan);

    return {
      inputMint: params.inputMint,
      outputMint: params.outputMint,
      inputAmountAtomic: amountBig.toString(),
      quotedOutputAtomic: quotedOut.toString(),
      minimumOutputAtomic: requiredMinimum.toString(),
      slippageBps: params.slippageBps,
      venue: tier === "strict-whirlpool-route-v2" ? "jupiter-orca-whirlpool" : "jupiter-v2-general",
      verificationTier: tier,
      ...(routeLabels.length > 0 ? { routeLabels } : {}),
      mainnetSendEnabled: false,
      fetchedAt: this.nowIso(),
    };
  }

  async getBuild(params: LiveBuildParams): Promise<LiveVerifiedBuildResult> {
    const amountBig = validateQuoteParams(params);
    if (!isStrictWhirlpoolPair(params.inputMint, params.outputMint)) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: "strict-whirlpool-route-v2 tier only supports native SOL and canonical USDC",
      });
    }
    if (!isWalletAddress(params.taker)) {
      throw new SolanaPolicyError({ code: "invalid_route", message: "Invalid taker wallet address" });
    }
    const query = new URLSearchParams({
      inputMint: params.inputMint,
      outputMint: params.outputMint,
      amount: amountBig.toString(),
      taker: params.taker,
      slippageBps: String(params.slippageBps),
      dexes: "Whirlpool",
      wrapAndUnwrapSol: "true",
      transactionVersion: "0",
      maxAccounts: "28",
    });

    const raw = (await fetchJsonWithTimeout(
      this.fetchImpl,
      `${this.baseUrl}/swap/v2/build?${query.toString()}`,
      { method: "GET", headers: this.headers() },
      this.timeoutMs,
      this.baseUrl,
    )) as Omit<FixtureBuild, "taker"> & { readonly taker?: string };

    if (typeof raw !== "object" || raw === null) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: "Jupiter v2 build response was malformed",
      });
    }
    if (raw.taker !== undefined && raw.taker !== params.taker) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: "Jupiter v2 build taker does not match requested wallet",
      });
    }
    const build: FixtureBuild = {
      ...raw,
      taker: raw.taker ?? params.taker,
    };
    if (build.tipInstruction || (build.otherInstructions && build.otherInstructions.length > 0)) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: "Jupiter v2 build contains unsupported extra or tip instructions",
      });
    }
    let decoded: DecodedExactInput;
    try {
      decoded = verifyBuildQuote(
        build,
        params.inputMint,
        params.outputMint,
        amountBig,
        params.slippageBps,
      );
    } catch (error) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: error instanceof Error ? error.message : String(error),
      });
    }

    return {
      build,
      decoded,
      verificationTier: "strict-whirlpool-route-v2",
      preview: {
        inputMint: params.inputMint,
        outputMint: params.outputMint,
        inputAmountAtomic: decoded.inputAmount.toString(),
        quotedOutputAtomic: decoded.quotedOutput.toString(),
        minimumOutputAtomic: decoded.minimumOutput.toString(),
        slippageBps: decoded.slippageBps,
        venue: "jupiter-orca-whirlpool",
        verificationTier: "strict-whirlpool-route-v2",
        mainnetSendEnabled: false,
        fetchedAt: this.nowIso(),
      },
    };
  }

  async getGeneralBuild(params: LiveBuildParams): Promise<LiveGeneralBuildResult> {
    const amountBig = validateQuoteParams(params);
    if (!isWalletAddress(params.taker)) {
      throw new SolanaPolicyError({ code: "invalid_route", message: "Invalid taker wallet address" });
    }
    const query = new URLSearchParams({
      inputMint: params.inputMint,
      outputMint: params.outputMint,
      amount: amountBig.toString(),
      taker: params.taker,
      slippageBps: String(params.slippageBps),
      wrapAndUnwrapSol: "true",
      transactionVersion: "0",
    });

    const raw = (await fetchJsonWithTimeout(
      this.fetchImpl,
      `${this.baseUrl}/swap/v2/build?${query.toString()}`,
      { method: "GET", headers: this.headers() },
      this.timeoutMs,
      this.baseUrl,
    )) as Omit<FixtureBuild, "taker"> & { readonly taker?: string };

    if (typeof raw !== "object" || raw === null) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: "Jupiter v2 general build response was malformed",
      });
    }
    if (raw.taker !== undefined && raw.taker !== params.taker) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: "Jupiter v2 general build taker does not match requested wallet",
      });
    }
    const build: FixtureBuild = {
      ...raw,
      taker: raw.taker ?? params.taker,
    };
    const decoded = verifyGeneralBuildQuote(
      build,
      params.inputMint,
      params.outputMint,
      amountBig,
      params.slippageBps,
      params.taker,
    );

    return {
      build,
      decoded,
      verificationTier: "general-jupiter-sim",
      preview: {
        inputMint: params.inputMint,
        outputMint: params.outputMint,
        inputAmountAtomic: decoded.inputAmount.toString(),
        quotedOutputAtomic: decoded.quotedOutput.toString(),
        minimumOutputAtomic: decoded.minimumOutput.toString(),
        slippageBps: decoded.slippageBps,
        venue: "jupiter-v2-general",
        verificationTier: "general-jupiter-sim",
        ...(decoded.routeLabels.length > 0 ? { routeLabels: decoded.routeLabels } : {}),
        mainnetSendEnabled: false,
        fetchedAt: this.nowIso(),
      },
    };
  }
}
