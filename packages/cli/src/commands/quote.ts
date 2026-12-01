import fs from "node:fs";
import path from "node:path";
import {
  FULL_BPS,
  USDC_MINT,
  WRAPPED_SOL_MINT,
  parseWalletAddress,
  type LiveQuotePreviewDto,
  type NlSwapParseResult,
  type SwapVerificationTier,
  type WalletAddress,
} from "@open-scouter/core";
import {
  LiveJupiterClient,
  LiveSolanaRpcClient,
  extractUnknownInputMint,
  parseNlSwapIntent,
  verifyLiveGeneralJupiterSwap,
  type FetchLike,
  type JupiterGeneralRouteKind,
  type ParseNlSwapOptions,
} from "@open-scouter/solana";
import { defineCommand } from "../runner.ts";

export function parseCliNlSwapIntent(
  rawText: string,
  options: ParseNlSwapOptions = {},
): NlSwapParseResult {
  const lower = rawText.trim().toLowerCase();
  if (lower.includes("mainnet send") || lower.includes("broadcast mainnet") || lower.includes("send live")) {
    return parseNlSwapIntent(rawText, { ...options, mainnetSendEnabled: true });
  }
  return parseNlSwapIntent(rawText, { ...options, mainnetSendEnabled: false });
}

interface FixtureBuildJson {
  readonly build: {
    readonly inAmount: string;
    readonly outAmount: string;
  };
}

function computeFixtureQuotePreview(
  rootDir: string,
  intent: Extract<NlSwapParseResult, { readonly status: "ready" }>["intent"],
  nowIso: () => string,
): LiveQuotePreviewDto | null {
  const isFixturePair =
    (intent.inputMint === WRAPPED_SOL_MINT && intent.outputMint === USDC_MINT) ||
    (intent.inputMint === USDC_MINT && intent.outputMint === WRAPPED_SOL_MINT);
  if (!isFixturePair) return null;
  const fixtureFile = path.join(rootDir, "fixtures", `${intent.direction}-local-result.json`);
  if (!fs.existsSync(fixtureFile)) return null;
  const parsed = JSON.parse(fs.readFileSync(fixtureFile, "utf8")) as FixtureBuildJson;
  const baseIn = BigInt(parsed.build.inAmount);
  const baseOut = BigInt(parsed.build.outAmount);
  const requestedIn = BigInt(intent.inputAmountAtomic);
  const scaledQuotedOut = (baseOut * requestedIn) / baseIn;
  const minOut =
    (scaledQuotedOut * BigInt(FULL_BPS - intent.slippageBps) + BigInt(FULL_BPS - 1)) / BigInt(FULL_BPS);
  return {
    inputMint: intent.inputMint,
    outputMint: intent.outputMint,
    inputAmountAtomic: intent.inputAmountAtomic,
    quotedOutputAtomic: scaledQuotedOut.toString(),
    minimumOutputAtomic: minOut.toString(),
    slippageBps: intent.slippageBps,
    venue: "jupiter-orca-whirlpool",
    verificationTier: "strict-whirlpool-route-v2",
    mainnetSendEnabled: false,
    fetchedAt: nowIso(),
  };
}

export interface CliSimulationVerificationSummary {
  readonly verificationTier: "general-jupiter-sim";
  readonly taker: WalletAddress;
  readonly routeKinds: readonly JupiterGeneralRouteKind[];
  readonly outerProgramIds: readonly string[];
  readonly inputSpentAtomic: string;
  readonly outputReceivedAtomic: string;
  readonly minimumOutputAtomic: string;
  readonly effectiveFeeLamports: string;
  readonly rentLockedDeltaLamports: string;
  readonly unitsConsumed: number | null;
  readonly watchedAccountsCount: number;
  readonly executionPayloadDigest: string;
  readonly messageDigest: string;
  readonly grantMinted: true;
  readonly broadcast: false;
}

export interface QuoteCommandDeps {
  readonly parseIntent?: (text: string, options?: ParseNlSwapOptions) => NlSwapParseResult;
  readonly quotePreviewer?: (
    intent: Extract<NlSwapParseResult, { readonly status: "ready" }>["intent"],
  ) => Promise<LiveQuotePreviewDto | null>;
  readonly liveJupiter?: LiveJupiterClient;
  readonly liveRpc?: LiveSolanaRpcClient;
  readonly fetchFn?: FetchLike;
  readonly jupiterApiBase?: string;
  readonly solanaRpcUrl?: string;
  readonly tokenDecimals?: Readonly<Record<string, number>>;
  readonly nowIso?: () => string;
}

export interface CliNlQuoteReport {
  readonly text: string;
  readonly mode: "offline-fixture" | "live-quote";
  readonly verificationTier: SwapVerificationTier;
  readonly parse: NlSwapParseResult;
  readonly quotePreview: LiveQuotePreviewDto | null;
  readonly simulationVerification?: CliSimulationVerificationSummary;
  readonly stewardApprovalRequired: true;
  readonly mainnetSendEnabled: false;
}

function resolveRpcClient(deps: QuoteCommandDeps): LiveSolanaRpcClient {
  return (
    deps.liveRpc ??
    new LiveSolanaRpcClient({
      rpcUrl: deps.solanaRpcUrl,
      fetchImpl: deps.fetchFn,
      allowMainnetSend: false,
    })
  );
}

function resolveJupiterClient(
  deps: QuoteCommandDeps,
  nowIso: () => string,
): LiveJupiterClient {
  return (
    deps.liveJupiter ??
    new LiveJupiterClient({
      baseUrl: deps.jupiterApiBase,
      fetchImpl: deps.fetchFn,
      nowIso,
    })
  );
}

export async function runNlQuote(
  options: {
    readonly rootDir: string;
    readonly text: string;
    readonly mode?: "offline-fixture" | "live-quote";
    readonly verifySim?: boolean;
    readonly taker?: string;
  },
  deps: QuoteCommandDeps = {},
): Promise<CliNlQuoteReport> {
  const mode = options.mode ?? "offline-fixture";
  const verificationTier: SwapVerificationTier =
    mode === "live-quote" ? "general-jupiter-sim" : "strict-whirlpool-route-v2";
  const nowIso = deps.nowIso ?? (() => new Date().toISOString());

  let mergedTokenDecimals: Record<string, number> | undefined = deps.tokenDecimals
    ? { ...deps.tokenDecimals }
    : undefined;
  if (mode === "live-quote") {
    const unknownMint = extractUnknownInputMint(options.text);
    if (unknownMint && mergedTokenDecimals?.[unknownMint] === undefined) {
      const rpc = resolveRpcClient(deps);
      const decimals = await rpc.getMintDecimals(unknownMint);
      mergedTokenDecimals = { ...(mergedTokenDecimals ?? {}), [unknownMint]: decimals };
    }
  }

  const parse = (deps.parseIntent ?? parseCliNlSwapIntent)(options.text, {
    tokenDecimals: mergedTokenDecimals,
  });
  let quotePreview: LiveQuotePreviewDto | null = null;
  let simulationVerification: CliSimulationVerificationSummary | undefined;

  if (parse.status === "ready") {
    if (options.verifySim) {
      if (mode !== "live-quote") {
        throw new Error("--verify-sim requires --mode live-quote.");
      }
      const taker = options.taker ? parseWalletAddress(options.taker.trim()) : undefined;
      if (!taker) {
        throw new Error("--verify-sim requires a valid base58 --taker <pubkey> address.");
      }
      const jupiter = resolveJupiterClient(deps, nowIso);
      const rpc = resolveRpcClient(deps);
      const verified = await verifyLiveGeneralJupiterSwap({
        jupiter,
        rpc,
        taker,
        inputMint: parse.intent.inputMint,
        outputMint: parse.intent.outputMint,
        amountAtomic: parse.intent.inputAmountAtomic,
        slippageBps: parse.intent.slippageBps,
      });
      quotePreview = verified.buildResult.preview;
      simulationVerification = {
        verificationTier: "general-jupiter-sim",
        taker,
        routeKinds: verified.inspection.routeKinds,
        outerProgramIds: verified.inspection.outerProgramIds,
        inputSpentAtomic: verified.simulationProof.inputSpentAtomic.toString(),
        outputReceivedAtomic: verified.simulationProof.outputReceivedAtomic.toString(),
        minimumOutputAtomic: verified.simulationProof.minimumOutputAtomic.toString(),
        effectiveFeeLamports: verified.simulationProof.effectiveFeeLamports.toString(),
        rentLockedDeltaLamports: verified.simulationProof.rentLockedDeltaLamports.toString(),
        unitsConsumed: verified.unitsConsumed,
        watchedAccountsCount: verified.watchedAccountsCount,
        executionPayloadDigest: verified.grant.executionPayloadDigest,
        messageDigest: verified.grant.messageDigest,
        grantMinted: true,
        broadcast: false,
      };
    } else if (deps.quotePreviewer) {
      quotePreview = await deps.quotePreviewer(parse.intent);
    } else if (mode === "live-quote") {
      const client = resolveJupiterClient(deps, nowIso);
      quotePreview = await client.getQuote({
        inputMint: parse.intent.inputMint,
        outputMint: parse.intent.outputMint,
        amountAtomic: parse.intent.inputAmountAtomic,
        slippageBps: parse.intent.slippageBps,
        onlyOrcaWhirlpool: false,
        verificationTier: "general-jupiter-sim",
      });
    } else {
      quotePreview = computeFixtureQuotePreview(options.rootDir, parse.intent, nowIso);
    }
  }
  return {
    text: options.text,
    mode,
    verificationTier,
    parse,
    quotePreview,
    ...(simulationVerification ? { simulationVerification } : {}),
    stewardApprovalRequired: true,
    mainnetSendEnabled: false,
  };
}

export const quoteCommand = defineCommand({
  name: "quote",
  summary: "Parse a natural-language Solana swap request and compute a read-only Steward quote preview",
  usage:
    'pnpm cli quote "<nl-text>" [--mode offline-fixture|live-quote] [--verify-sim --taker <pubkey>] [--json]',
  flags: {
    mode: { kind: "string", description: "Quote mode: offline-fixture (default) or live-quote" },
    "verify-sim": {
      kind: "boolean",
      description:
        "Run live read-only Jupiter v2 build + Solana RPC simulation balance-delta verification (requires --mode live-quote and --taker)",
    },
    taker: {
      kind: "string",
      description: "Base58 Solana wallet public address for read-only --verify-sim simulation",
    },
  },
  run: async ({ flags, positionals }, ctx) => {
    const text = positionals.join(" ").trim();
    if (!text) {
      return {
        ok: false,
        message: 'Provide a swap request string, e.g. pnpm cli quote "swap 0.1 SOL to USDC".',
        exitCode: 2,
      };
    }
    const mode: "offline-fixture" | "live-quote" | undefined =
      flags.mode === "offline-fixture" || flags.mode === "live-quote" ? flags.mode : undefined;
    if (flags.mode !== undefined && mode === undefined) {
      return { ok: false, message: '--mode must be "offline-fixture" or "live-quote".', exitCode: 2 };
    }
    const verifySim = Boolean(flags["verify-sim"]);
    if (verifySim && mode !== "live-quote") {
      return { ok: false, message: "--verify-sim requires --mode live-quote.", exitCode: 2 };
    }
    if (verifySim && (!flags.taker || !parseWalletAddress(flags.taker.trim()))) {
      return {
        ok: false,
        message: "--verify-sim requires a valid base58 --taker <pubkey>.",
        exitCode: 2,
      };
    }
    const report = await runNlQuote(
      {
        rootDir: ctx.rootDir,
        text,
        mode,
        verifySim,
        taker: flags.taker,
      },
      {
        jupiterApiBase: ctx.env.OPEN_SCOUTER_JUPITER_API_BASE,
        solanaRpcUrl: ctx.env.OPEN_SCOUTER_SOLANA_RPC_URL,
      },
    );
    if (report.parse.status === "clarify") {
      return {
        ok: true,
        data: report,
        lines: [`Clarify (${report.parse.missingFields.join(", ")}): ${report.parse.question}`],
      };
    }
    if (report.parse.status === "rejected") {
      return {
        ok: false,
        message: report.parse.reason,
        data: report,
        exitCode: 1,
      };
    }
    const summary = report.simulationVerification
      ? `Simulation verified (${report.verificationTier}, ${report.simulationVerification.routeKinds.join("+")}): spent ${report.simulationVerification.inputSpentAtomic}, received ${report.simulationVerification.outputReceivedAtomic} >= min ${report.simulationVerification.minimumOutputAtomic}, fee ${report.simulationVerification.effectiveFeeLamports} lamports, grant minted (broadcast=false).`
      : report.quotePreview
        ? `Quote ready (${report.mode}, ${report.verificationTier}): ${report.parse.intent.inputDisplay} -> quoted ${report.quotePreview.quotedOutputAtomic}, min ${report.quotePreview.minimumOutputAtomic} (${report.parse.intent.slippageBps} bps, mainnetSendEnabled=false).`
        : `Intent qualified (${report.mode}, ${report.verificationTier}): ${report.parse.intent.inputDisplay} (${report.parse.intent.slippageBps} bps, Steward approval required).`;
    return { ok: true, data: report, lines: [summary] };
  },
});
