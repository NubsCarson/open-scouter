import {
  SolanaPolicyError,
  type DecodedExactInput,
  type LiveQuotePreviewDto,
} from "@open-scouter/core";
import {
  defaultMainnetSendEnabled,
  maxNlSlippageBps,
  minNlSlippageBps,
} from "../gen/solana.ts";
import {
  minimumOutputBigInt,
  verifyBuildQuote,
  type FixtureBuild,
} from "./jupiter.ts";

export const DEFAULT_JUPITER_API_BASE = "https://lite-api.jup.ag";
const DEFAULT_TIMEOUT_MS = 8_000;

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
}

export interface LiveBuildParams extends LiveQuoteParams {
  readonly taker: string;
}

export interface LiveVerifiedBuildResult {
  readonly build: FixtureBuild;
  readonly decoded: DecodedExactInput;
  readonly preview: LiveQuotePreviewDto;
}

export function isMainnetSendEnabled(
  env: Readonly<Record<string, string | undefined>> = process.env,
): boolean {
  if (defaultMainnetSendEnabled) {
    return true;
  }
  return env.OPEN_SCOUTER_ALLOW_MAINNET_SEND === "true";
}

interface RawJupiterQuoteResponse {
  readonly inputMint?: string;
  readonly outputMint?: string;
  readonly inAmount?: string;
  readonly outAmount?: string;
  readonly otherAmountThreshold?: string;
  readonly slippageBps?: number;
  readonly swapMode?: string;
}

async function fetchJsonWithTimeout(
  fetchImpl: FetchLike,
  url: string,
  init: RequestInit,
  timeoutMs: number,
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
    const message = error instanceof Error ? error.message : String(error);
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
    this.baseUrl = (options.baseUrl ?? DEFAULT_JUPITER_API_BASE).replace(/\/+$/, "");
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
    let amountBig: bigint;
    try {
      amountBig = BigInt(params.amountAtomic);
    } catch {
      throw new SolanaPolicyError({ code: "invalid_route", message: "Invalid atomic input amount" });
    }
    if (amountBig <= 0n) {
      throw new SolanaPolicyError({ code: "invalid_route", message: "Input amount must be positive" });
    }

    const query = new URLSearchParams({
      inputMint: params.inputMint,
      outputMint: params.outputMint,
      amount: amountBig.toString(),
      slippageBps: String(params.slippageBps),
      swapMode: "ExactIn",
    });
    if (params.onlyOrcaWhirlpool !== false) {
      query.set("dexes", "Whirlpool");
    }

    const raw = (await fetchJsonWithTimeout(
      this.fetchImpl,
      `${this.baseUrl}/swap/v2/quote?${query.toString()}`,
      { method: "GET", headers: this.headers() },
      this.timeoutMs,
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
    const quotedOut = BigInt(raw.outAmount);
    const threshold = BigInt(raw.otherAmountThreshold);
    const requiredMinimum = minimumOutputBigInt(quotedOut, params.slippageBps);
    if (threshold < requiredMinimum) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: "Jupiter v2 quote threshold understates ceiling minimum output",
      });
    }

    return {
      inputMint: params.inputMint,
      outputMint: params.outputMint,
      inputAmountAtomic: amountBig.toString(),
      quotedOutputAtomic: quotedOut.toString(),
      minimumOutputAtomic: requiredMinimum.toString(),
      slippageBps: params.slippageBps,
      venue: "jupiter-orca-whirlpool",
      mainnetSendEnabled: false,
      fetchedAt: this.nowIso(),
    };
  }

  async getBuild(params: LiveBuildParams): Promise<LiveVerifiedBuildResult> {
    let amountBig: bigint;
    try {
      amountBig = BigInt(params.amountAtomic);
    } catch {
      throw new SolanaPolicyError({ code: "invalid_route", message: "Invalid atomic input amount" });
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
    )) as Omit<FixtureBuild, "taker"> & { readonly taker?: string };

    if (typeof raw !== "object" || raw === null) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: "Jupiter v2 build response was malformed",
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
      preview: {
        inputMint: params.inputMint,
        outputMint: params.outputMint,
        inputAmountAtomic: decoded.inputAmount.toString(),
        quotedOutputAtomic: decoded.quotedOutput.toString(),
        minimumOutputAtomic: decoded.minimumOutput.toString(),
        slippageBps: decoded.slippageBps,
        venue: "jupiter-orca-whirlpool",
        mainnetSendEnabled: false,
        fetchedAt: this.nowIso(),
      },
    };
  }
}
