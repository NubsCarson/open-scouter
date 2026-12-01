import fs from "node:fs";
import path from "node:path";
import {
  FULL_BPS,
  USDC_MINT,
  WRAPPED_SOL_MINT,
  type LiveQuotePreviewDto,
  type NlSwapParseResult,
  type SwapVerificationTier,
} from "@open-scouter/core";
import { LiveJupiterClient, parseNlSwapIntent, type FetchLike } from "@open-scouter/solana";
import { defineCommand } from "../runner.ts";

export function parseCliNlSwapIntent(rawText: string): NlSwapParseResult {
  const lower = rawText.trim().toLowerCase();
  if (lower.includes("mainnet send") || lower.includes("broadcast mainnet") || lower.includes("send live")) {
    return parseNlSwapIntent(rawText, { mainnetSendEnabled: true });
  }
  return parseNlSwapIntent(rawText, { mainnetSendEnabled: false });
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

export interface QuoteCommandDeps {
  readonly parseIntent?: (text: string) => NlSwapParseResult;
  readonly quotePreviewer?: (
    intent: Extract<NlSwapParseResult, { readonly status: "ready" }>["intent"],
  ) => Promise<LiveQuotePreviewDto | null>;
  readonly liveJupiter?: LiveJupiterClient;
  readonly fetchFn?: FetchLike;
  readonly jupiterApiBase?: string;
  readonly nowIso?: () => string;
}

export interface CliNlQuoteReport {
  readonly text: string;
  readonly mode: "offline-fixture" | "live-quote";
  readonly verificationTier: SwapVerificationTier;
  readonly parse: NlSwapParseResult;
  readonly quotePreview: LiveQuotePreviewDto | null;
  readonly stewardApprovalRequired: true;
  readonly mainnetSendEnabled: false;
}

export async function runNlQuote(
  options: {
    readonly rootDir: string;
    readonly text: string;
    readonly mode?: "offline-fixture" | "live-quote";
  },
  deps: QuoteCommandDeps = {},
): Promise<CliNlQuoteReport> {
  const mode = options.mode ?? "offline-fixture";
  const verificationTier: SwapVerificationTier =
    mode === "live-quote" ? "general-jupiter-sim" : "strict-whirlpool-route-v2";
  const nowIso = deps.nowIso ?? (() => new Date().toISOString());
  const parse = (deps.parseIntent ?? parseCliNlSwapIntent)(options.text);
  let quotePreview: LiveQuotePreviewDto | null = null;
  if (parse.status === "ready") {
    if (deps.quotePreviewer) {
      quotePreview = await deps.quotePreviewer(parse.intent);
    } else if (mode === "live-quote") {
      const client =
        deps.liveJupiter ??
        new LiveJupiterClient({
          baseUrl: deps.jupiterApiBase,
          fetchImpl: deps.fetchFn,
          nowIso,
        });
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
    stewardApprovalRequired: true,
    mainnetSendEnabled: false,
  };
}

export const quoteCommand = defineCommand({
  name: "quote",
  summary: "Parse a natural-language Solana swap request and compute a read-only Steward quote preview",
  usage: 'pnpm cli quote "<nl-text>" [--mode offline-fixture|live-quote] [--json]',
  flags: {
    mode: { kind: "string", description: "Quote mode: offline-fixture (default) or live-quote" },
  },
  run: async ({ flags, positionals }, ctx) => {
    const text = positionals.join(" ").trim();
    if (!text) {
      return { ok: false, message: 'Provide a swap request string, e.g. pnpm cli quote "swap 0.1 SOL to USDC".', exitCode: 2 };
    }
    const mode: "offline-fixture" | "live-quote" | undefined =
      flags.mode === "offline-fixture" || flags.mode === "live-quote" ? flags.mode : undefined;
    if (flags.mode !== undefined && mode === undefined) {
      return { ok: false, message: '--mode must be "offline-fixture" or "live-quote".', exitCode: 2 };
    }
    const report = await runNlQuote(
      {
        rootDir: ctx.rootDir,
        text,
        mode,
      },
      {
        jupiterApiBase: ctx.env.OPEN_SCOUTER_JUPITER_API_BASE,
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
    const summary = report.quotePreview
      ? `Quote ready (${report.mode}, ${report.verificationTier}): ${report.parse.intent.inputDisplay} -> quoted ${report.quotePreview.quotedOutputAtomic}, min ${report.quotePreview.minimumOutputAtomic} (${report.parse.intent.slippageBps} bps, mainnetSendEnabled=false).`
      : `Intent qualified (${report.mode}, ${report.verificationTier}): ${report.parse.intent.inputDisplay} (${report.parse.intent.slippageBps} bps, Steward approval required).`;
    return { ok: true, data: report, lines: [summary] };
  },
});
