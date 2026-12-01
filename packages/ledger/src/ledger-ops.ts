import crypto from "node:crypto";
import {
  parseActionId,
  parseIdempotencyKey,
  parsePlanId,
  type ActionId,
  type ChatChannel,
  type IdempotencyKey,
  type PlanId,
  type SwapIntentDto,
  type WalletAddress,
} from "@open-scouter/core";
import { sha256Hex, type LocalChain } from "@open-scouter/solana";

export interface ChainJournalAdapter {
  readonly lookupTables: ReadonlyMap<string, readonly string[]>;
  readonly finalizedHeight: () => number;
  readonly getTransactionOutcome: (signature: string) => "success" | "failed" | null;
  readonly getReceiptMetadata: (signature: string) => string | null;
  readonly isJournalUnavailable: () => boolean;
}

export type ChatCommandSelection =
  | { readonly kind: "quote"; readonly nlText: string | null }
  | { readonly kind: "status"; readonly actionId: string }
  | { readonly kind: "help" };

export function chainJournalFromLocalChain(chain: LocalChain): ChainJournalAdapter {
  return {
    lookupTables: chain.lookupTables,
    finalizedHeight: () => chain.finalizedHeight(),
    getTransactionOutcome: (sig) => chain.getJournalTransaction(sig)?.outcome ?? null,
    getReceiptMetadata: (sig) => chain.getJournalTransaction(sig)?.receiptJson ?? null,
    isJournalUnavailable: () => chain.journalUnavailable,
  };
}

export function randomPlanId(): PlanId {
  const hex = crypto.randomBytes(16).toString("hex");
  const parsed = parsePlanId(hex);
  if (!parsed) {
    throw new Error("Failed to generate plan id");
  }
  return parsed;
}

export function randomActionId(): ActionId {
  const hex = crypto.randomBytes(16).toString("hex");
  const parsed = parseActionId(hex);
  if (!parsed) {
    throw new Error("Failed to generate action id");
  }
  return parsed;
}

export function randomRequestId(): string {
  return crypto.randomBytes(16).toString("hex");
}

export function timingSafeStringEqual(a: string, b: string): boolean {
  const ab = Buffer.from(a, "utf8");
  const bb = Buffer.from(b, "utf8");
  if (ab.length !== bb.length) return false;
  return crypto.timingSafeEqual(ab, bb);
}

export function encodeBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64");
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function chatScopeKey(
  wallet: WalletAddress,
  channel: ChatChannel,
  conversation: string,
  eventId: string,
): IdempotencyKey {
  const payload = JSON.stringify([wallet, channel, conversation, eventId]);
  const key = `chat:${sha256Hex(payload)}`;
  const parsed = parseIdempotencyKey(key);
  if (!parsed) {
    throw new Error("Failed to construct chat idempotency key");
  }
  return parsed;
}

export function parseChatCommand(prompt: string): ChatCommandSelection {
  const trimmed = prompt.trim();
  const lowered = trimmed.toLowerCase();
  if (lowered === "/quote") {
    return { kind: "quote", nlText: null };
  }
  if (lowered.startsWith("/quote ")) {
    const rest = trimmed.slice("/quote ".length).trim();
    return { kind: "quote", nlText: rest.length > 0 ? rest : null };
  }
  if (lowered.startsWith("/status ")) {
    const rest = trimmed.slice("/status ".length).trim();
    if (rest.length > 0) {
      return { kind: "status", actionId: rest };
    }
  }
  return { kind: "help" };
}

export function isExactFixtureIntent(
  intent: SwapIntentDto,
  expected: SwapIntentDto,
): boolean {
  return (
    Number.isInteger(intent.slippage_bps) &&
    intent.input_asset === expected.input_asset &&
    intent.output_asset === expected.output_asset &&
    intent.input_amount === expected.input_amount &&
    intent.slippage_bps === expected.slippage_bps
  );
}

export function epochNowSeconds(): number {
  return Math.floor(Date.now() / 1000);
}
