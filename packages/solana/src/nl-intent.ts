import {
  USDC_MINT,
  WRAPPED_SOL_MINT,
  isWalletAddress,
  type NlSwapDirection,
  type NlSwapIntent,
  type NlSwapParseResult,
} from "@open-scouter/core";
import {
  defaultMainnetSendEnabled,
  maxNlSlippageBps,
  minNlSlippageBps,
  qualifyNlSwapIntent,
} from "../gen/solana.ts";

export interface KnownTokenInfo {
  readonly symbol: string;
  readonly mint: string;
  readonly decimals: number;
}

export interface ResolvedTokenInfo {
  readonly symbol: string;
  readonly mint: string;
  readonly decimals: number | null;
}

export const USDT_MINT = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB" as const;
export const BONK_MINT = "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263" as const;
export const JUP_MINT = "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN" as const;
export const RAY_MINT = "4k3Dyjzvzp8eMZWUXbBCjEvwSkkk59S5iCNLY3QrkX6R" as const;
export const ORCA_MINT = "orcaEKTdK7LKz57vaAYr9QeNsVEPfiu6QeMU1kektZE" as const;
export const WIF_MINT = "EKpQGSJtjMFqKZ9KQanSqYXRcF8fBopzLHYxdM65zcjm" as const;
export const JITOSOL_MINT = "J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn" as const;
export const MSOL_MINT = "mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So" as const;
export const BSOL_MINT = "bSo13r4TkiE4KumL71LsHTPpL2euBYLFx6h9HP3piy1" as const;
export const PYTH_MINT = "HZ1JovNiVvGrGNiiYvEozEVgZ58xaU3RKwX8eACQBCt3" as const;

export const KNOWN_TOKEN_REGISTRY: Readonly<Record<string, KnownTokenInfo>> = {
  SOL: { symbol: "SOL", mint: WRAPPED_SOL_MINT, decimals: 9 },
  WSOL: { symbol: "SOL", mint: WRAPPED_SOL_MINT, decimals: 9 },
  USDC: { symbol: "USDC", mint: USDC_MINT, decimals: 6 },
  USDT: { symbol: "USDT", mint: USDT_MINT, decimals: 6 },
  BONK: { symbol: "BONK", mint: BONK_MINT, decimals: 5 },
  JUP: { symbol: "JUP", mint: JUP_MINT, decimals: 6 },
  RAY: { symbol: "RAY", mint: RAY_MINT, decimals: 6 },
  ORCA: { symbol: "ORCA", mint: ORCA_MINT, decimals: 6 },
  WIF: { symbol: "WIF", mint: WIF_MINT, decimals: 6 },
  JITOSOL: { symbol: "JitoSOL", mint: JITOSOL_MINT, decimals: 9 },
  MSOL: { symbol: "mSOL", mint: MSOL_MINT, decimals: 9 },
  BSOL: { symbol: "bSOL", mint: BSOL_MINT, decimals: 9 },
  PYTH: { symbol: "PYTH", mint: PYTH_MINT, decimals: 6 },
};

const MINT_TO_TOKEN: Readonly<Record<string, KnownTokenInfo>> = {
  [WRAPPED_SOL_MINT]: KNOWN_TOKEN_REGISTRY.SOL,
  [USDC_MINT]: KNOWN_TOKEN_REGISTRY.USDC,
  [USDT_MINT]: KNOWN_TOKEN_REGISTRY.USDT,
  [BONK_MINT]: KNOWN_TOKEN_REGISTRY.BONK,
  [JUP_MINT]: KNOWN_TOKEN_REGISTRY.JUP,
  [RAY_MINT]: KNOWN_TOKEN_REGISTRY.RAY,
  [ORCA_MINT]: KNOWN_TOKEN_REGISTRY.ORCA,
  [WIF_MINT]: KNOWN_TOKEN_REGISTRY.WIF,
  [JITOSOL_MINT]: KNOWN_TOKEN_REGISTRY.JITOSOL,
  [MSOL_MINT]: KNOWN_TOKEN_REGISTRY.MSOL,
  [BSOL_MINT]: KNOWN_TOKEN_REGISTRY.BSOL,
  [PYTH_MINT]: KNOWN_TOKEN_REGISTRY.PYTH,
};

const DEFAULT_SLIPPAGE_BPS = 50;
const AMOUNT_RE = /^-?(?:\d+(?:\.\d*)?|\.\d+)$/;

export interface ParseNlSwapOptions {
  readonly mainnetSendEnabled?: boolean;
  readonly tokenDecimals?: Readonly<Record<string, number>>;
}

function isValidMintDecimals(value: unknown): value is number {
  return typeof value === "number" && Number.isInteger(value) && value >= 0 && value <= 18;
}

export function resolveTokenMint(
  raw: string,
  tokenDecimals?: Readonly<Record<string, number>>,
): ResolvedTokenInfo | null {
  const cleaned = raw.trim().replace(/^[$@]+/, "");
  if (cleaned.length === 0) return null;
  const upper = cleaned.toUpperCase();
  const bySymbol = KNOWN_TOKEN_REGISTRY[upper];
  if (bySymbol) return bySymbol;
  const byKnownMint = MINT_TO_TOKEN[cleaned];
  if (byKnownMint) return byKnownMint;
  if (isWalletAddress(cleaned)) {
    const override = tokenDecimals?.[cleaned];
    return {
      symbol: cleaned.slice(0, 6),
      mint: cleaned,
      decimals: isValidMintDecimals(override) ? override : null,
    };
  }
  return null;
}

export function parseDecimalToAtomic(amountText: string, decimals: number): bigint | null {
  const trimmed = amountText.trim();
  if (!AMOUNT_RE.test(trimmed) || trimmed.startsWith("-")) {
    return null;
  }
  const normalized = trimmed.startsWith(".") ? `0${trimmed}` : trimmed;
  const parts = normalized.split(".");
  if (parts.length > 2) return null;
  const whole = parts[0] || "0";
  const frac = parts[1] || "";
  if (frac.length > decimals) {
    return null;
  }
  const paddedFrac = frac.padEnd(decimals, "0");
  const combined = `${whole}${paddedFrac}`.replace(/^0+(?=\d)/, "");
  try {
    const value = BigInt(combined || "0");
    return value > 0n ? value : null;
  } catch {
    return null;
  }
}

export function formatAtomicAmount(atomic: bigint, decimals: number): string {
  const neg = atomic < 0n;
  const abs = neg ? -atomic : atomic;
  const base = 10n ** BigInt(decimals);
  const whole = abs / base;
  const rem = abs % base;
  if (rem === 0n) {
    return `${neg ? "-" : ""}${whole.toString()}`;
  }
  const frac = rem.toString().padStart(decimals, "0").replace(/0+$/, "");
  return `${neg ? "-" : ""}${whole.toString()}.${frac}`;
}

interface ExtractedSlippage {
  readonly remaining: string;
  readonly slippageBps: number;
  readonly invalidReason: string | null;
}

function extractSlippageClause(input: string): ExtractedSlippage {
  const bpsPattern =
    /(?:\b(?:with|at|max(?:imum)?|slippage|max\s+slippage)\s+)*(-?\d+(?:\.\d+)?)\s*(bps|bp|%)(?=\s|$|[,.!?])/i;
  const match = bpsPattern.exec(input);
  if (!match) {
    return { remaining: input.trim(), slippageBps: DEFAULT_SLIPPAGE_BPS, invalidReason: null };
  }
  const rawNum = Number(match[1]);
  const unit = match[2].toLowerCase();
  const remaining = `${input.slice(0, match.index)} ${input.slice(match.index + match[0].length)}`
    .replace(/\s+/g, " ")
    .trim();
  if (!Number.isFinite(rawNum)) {
    return { remaining, slippageBps: 0, invalidReason: "Slippage must be a valid finite number" };
  }
  const bps = unit === "%" ? Math.round(rawNum * 100) : rawNum;
  if (!Number.isInteger(bps) || bps < minNlSlippageBps || bps > maxNlSlippageBps) {
    return {
      remaining,
      slippageBps: Math.trunc(bps),
      invalidReason: `Slippage must be between ${minNlSlippageBps} and ${maxNlSlippageBps} bps`,
    };
  }
  return { remaining, slippageBps: bps, invalidReason: null };
}

interface ParsedShape {
  readonly kind: "parsed";
  readonly amountText: string;
  readonly fromRaw: string;
  readonly toRaw: string;
}

interface ClarifyShape {
  readonly kind: "clarify";
  readonly question: string;
  readonly missingFields: readonly string[];
}

function extractSwapShape(cleaned: string): ParsedShape | ClarifyShape {
  const withoutCmd = cleaned.replace(/^\/(?:quote|swap)\b\s*/i, "").trim();
  if (withoutCmd.length === 0) {
    return {
      kind: "clarify",
      question: "Specify an amount, input token, and output token (for example: swap 0.1 SOL to USDC).",
      missingFields: ["inputAmount", "inputMint", "outputMint"],
    };
  }
  if (AMOUNT_RE.test(withoutCmd)) {
    return {
      kind: "clarify",
      question: `Which tokens should be swapped for amount ${withoutCmd}? (for example: swap ${withoutCmd} SOL to USDC).`,
      missingFields: ["inputMint", "outputMint"],
    };
  }

  const swapMatch =
    /^(?:(?:swap|quote|convert|trade|exchange)\s+)?(-?(?:\d+(?:\.\d*)?|\.\d+))\s+([A-Za-z0-9$@]+)\s+(?:to|for|into|->)\s+([A-Za-z0-9$@]+)$/i.exec(
      withoutCmd,
    );
  if (swapMatch) {
    return {
      kind: "parsed",
      amountText: swapMatch[1],
      fromRaw: swapMatch[2],
      toRaw: swapMatch[3],
    };
  }

  const buyOfMatch =
    /^buy\s+(-?(?:\d+(?:\.\d*)?|\.\d+))\s+([A-Za-z0-9$@]+)\s+of\s+([A-Za-z0-9$@]+)$/i.exec(
      withoutCmd,
    );
  if (buyOfMatch) {
    return {
      kind: "parsed",
      amountText: buyOfMatch[1],
      fromRaw: buyOfMatch[2],
      toRaw: buyOfMatch[3],
    };
  }

  const sellExplicitMatch =
    /^sell\s+(-?(?:\d+(?:\.\d*)?|\.\d+))\s+([A-Za-z0-9$@]+)\s+(?:to|for|into|->)\s+([A-Za-z0-9$@]+)$/i.exec(
      withoutCmd,
    );
  if (sellExplicitMatch) {
    return {
      kind: "parsed",
      amountText: sellExplicitMatch[1],
      fromRaw: sellExplicitMatch[2],
      toRaw: sellExplicitMatch[3],
    };
  }

  const sellImplicitMatch = /^sell\s+(-?(?:\d+(?:\.\d*)?|\.\d+))\s+([A-Za-z0-9$@]+)$/i.exec(
    withoutCmd,
  );
  if (sellImplicitMatch) {
    const fromToken = resolveTokenMint(sellImplicitMatch[2]);
    if (fromToken) {
      const defaultTarget = fromToken.mint === USDC_MINT ? "SOL" : "USDC";
      return {
        kind: "parsed",
        amountText: sellImplicitMatch[1],
        fromRaw: sellImplicitMatch[2],
        toRaw: defaultTarget,
      };
    }
    return {
      kind: "parsed",
      amountText: sellImplicitMatch[1],
      fromRaw: sellImplicitMatch[2],
      toRaw: "USDC",
    };
  }

  const missingAmount = /^(?:swap|quote|convert|trade|buy|sell)\s+([A-Za-z0-9$@]+)(?:\s+(?:to|for|into|of)\s+([A-Za-z0-9$@]+))?$/i.exec(
    withoutCmd,
  );
  if (missingAmount) {
    return {
      kind: "clarify",
      question: "How much would you like to swap, and in which direction? (for example: swap 0.1 SOL to USDC).",
      missingFields: missingAmount[2] ? ["inputAmount"] : ["inputAmount", "outputMint"],
    };
  }

  const missingOutput = /^(?:swap|quote|convert|trade|buy)\s+(-?(?:\d+(?:\.\d*)?|\.\d+))\s+([A-Za-z0-9$@]+)$/i.exec(
    withoutCmd,
  );
  if (missingOutput) {
    return {
      kind: "clarify",
      question: `What token should ${missingOutput[1]} ${missingOutput[2]} swap with? (for example: swap ${missingOutput[1]} ${missingOutput[2]} to USDC).`,
      missingFields: ["outputMint"],
    };
  }

  return {
    kind: "clarify",
    question: "Could not identify the exact swap amount, input token, and output token. Try: swap 0.1 SOL to USDC max 50 bps.",
    missingFields: ["inputAmount", "inputMint", "outputMint"],
  };
}

export function extractUnknownInputMint(text: string): string | null {
  const normalized = text.trim().replace(/\s+/g, " ");
  const { remaining } = extractSlippageClause(normalized);
  const shape = extractSwapShape(remaining);
  if (shape.kind !== "parsed") return null;
  const resolved = resolveTokenMint(shape.fromRaw);
  if (!resolved || resolved.decimals !== null) return null;
  return resolved.mint;
}

function deriveDirection(fromToken: ResolvedTokenInfo, toToken: ResolvedTokenInfo): NlSwapDirection {
  if (fromToken.mint === WRAPPED_SOL_MINT && toToken.mint === USDC_MINT) {
    return "sol-to-usdc";
  }
  if (fromToken.mint === USDC_MINT && toToken.mint === WRAPPED_SOL_MINT) {
    return "usdc-to-sol";
  }
  return `${fromToken.symbol.toLowerCase()}-to-${toToken.symbol.toLowerCase()}`;
}

export function parseNlSwapIntent(
  text: string,
  options: ParseNlSwapOptions = {},
): NlSwapParseResult {
  const mainnetSendEnabled = options.mainnetSendEnabled ?? defaultMainnetSendEnabled;
  if (mainnetSendEnabled || /\b(?:broadcast|send)\s+mainnet\b|\bmainnet\s+(?:send|broadcast)\b/i.test(text)) {
    const status = qualifyNlSwapIntent(false, true, 1, DEFAULT_SLIPPAGE_BPS, true);
    if (status === "NlRejected") {
      return {
        status: "rejected",
        reason: "Mainnet broadcast is disabled by default; prepare a reviewed quote first.",
      };
    }
  }

  const normalized = text.trim().replace(/\s+/g, " ");
  const { remaining, slippageBps, invalidReason } = extractSlippageClause(normalized);
  if (invalidReason !== null) {
    const status = qualifyNlSwapIntent(false, true, 1, slippageBps, false);
    if (status === "NlRejected") {
      return { status: "rejected", reason: invalidReason };
    }
  }

  const shape = extractSwapShape(remaining);
  if (shape.kind === "clarify") {
    const status = qualifyNlSwapIntent(true, false, 0, slippageBps, false);
    if (status === "NlClarify") {
      return {
        status: "clarify",
        question: shape.question,
        missingFields: shape.missingFields,
      };
    }
    return { status: "rejected", reason: shape.question };
  }

  const fromToken = resolveTokenMint(shape.fromRaw, options.tokenDecimals);
  if (!fromToken) {
    qualifyNlSwapIntent(false, false, 1, slippageBps, false);
    return { status: "rejected", reason: `Unsupported input token: ${shape.fromRaw}` };
  }
  const toToken = resolveTokenMint(shape.toRaw, options.tokenDecimals);
  if (!toToken) {
    qualifyNlSwapIntent(false, false, 1, slippageBps, false);
    return { status: "rejected", reason: `Unsupported output token: ${shape.toRaw}` };
  }
  if (fromToken.mint === toToken.mint) {
    qualifyNlSwapIntent(false, false, 1, slippageBps, false);
    return { status: "rejected", reason: "Input and output tokens must be different" };
  }
  if (fromToken.decimals === null) {
    qualifyNlSwapIntent(true, false, 0, slippageBps, false);
    return {
      status: "clarify",
      question: `Unknown decimals for input mint ${fromToken.mint}; use --mode live-quote to resolve onchain mint decimals or pass tokenDecimals explicitly.`,
      missingFields: ["inputMintDecimals"],
    };
  }

  const atomic = parseDecimalToAtomic(shape.amountText, fromToken.decimals);
  if (atomic === null) {
    qualifyNlSwapIntent(false, true, 0, slippageBps, false);
    return {
      status: "rejected",
      reason: `Invalid input amount "${shape.amountText}" for ${fromToken.symbol} (${fromToken.decimals} decimals max)`,
    };
  }

  const boundedForSpec =
    atomic > BigInt(Number.MAX_SAFE_INTEGER) ? Number.MAX_SAFE_INTEGER : Number(atomic);
  const verdict = qualifyNlSwapIntent(false, true, boundedForSpec, slippageBps, false);
  if (verdict !== "NlReady") {
    return {
      status: "rejected",
      reason: "Swap intent did not satisfy qualification bounds",
    };
  }

  const isStrictSolUsdcPair =
    (fromToken.mint === WRAPPED_SOL_MINT && toToken.mint === USDC_MINT) ||
    (fromToken.mint === USDC_MINT && toToken.mint === WRAPPED_SOL_MINT);

  const intent: NlSwapIntent = {
    direction: deriveDirection(fromToken, toToken),
    inputMint: fromToken.mint,
    outputMint: toToken.mint,
    inputAmountAtomic: atomic.toString(),
    inputDisplay: `${formatAtomicAmount(atomic, fromToken.decimals)} ${fromToken.symbol}`,
    slippageBps,
    venue: isStrictSolUsdcPair ? "jupiter-orca-whirlpool" : "jupiter-v2-general",
  };
  return { status: "ready", intent };
}
