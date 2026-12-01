import {
  SolanaPolicyError,
  TOKEN_PROGRAM,
  type WalletAddress,
} from "@open-scouter/core";
import { isMainnetSendEnabled, type FetchLike } from "./live-jupiter.ts";

export const DEFAULT_SOLANA_RPC_URL = "https://api.mainnet-beta.solana.com";
const DEFAULT_TIMEOUT_MS = 8_000;

export interface LiveSolanaRpcOptions {
  readonly rpcUrl?: string;
  readonly timeoutMs?: number;
  readonly fetchImpl?: FetchLike;
  readonly allowMainnetSend?: boolean;
  readonly env?: Readonly<Record<string, string | undefined>>;
}

export interface RpcLatestBlockhash {
  readonly blockhash: string;
  readonly lastValidBlockHeight: number;
}

export interface RpcSignatureStatus {
  readonly slot: number;
  readonly confirmations: number | null;
  readonly err: unknown;
  readonly confirmationStatus: string | null;
}

export interface RpcSimulationResult {
  readonly err: unknown;
  readonly logs: readonly string[];
  readonly unitsConsumed: number | null;
}

export interface RpcSplTokenBalance {
  readonly mint: string;
  readonly amountAtomic: string;
  readonly decimals: number;
  readonly uiAmount: string;
}

interface JsonRpcResponse {
  readonly result?: unknown;
  readonly error?: { readonly code?: number; readonly message?: string };
}

export class LiveSolanaRpcClient {
  readonly rpcUrl: string;
  readonly mainnetSendEnabled: boolean;
  private readonly timeoutMs: number;
  private readonly fetchImpl: FetchLike;
  private requestCounter = 0;

  constructor(options: LiveSolanaRpcOptions = {}) {
    this.rpcUrl = options.rpcUrl ?? DEFAULT_SOLANA_RPC_URL;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
    this.fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
    this.mainnetSendEnabled =
      options.allowMainnetSend !== undefined
        ? options.allowMainnetSend
        : isMainnetSendEnabled(options.env ?? {});
  }

  private async rpcCall<T>(method: string, params: readonly unknown[]): Promise<T> {
    this.requestCounter += 1;
    try {
      const response = await this.fetchImpl(this.rpcUrl, {
        method: "POST",
        headers: { "Content-Type": "application/json", Accept: "application/json" },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id: this.requestCounter,
          method,
          params,
        }),
        signal: AbortSignal.timeout(this.timeoutMs),
      });
      if (!response.ok) {
        throw new SolanaPolicyError({
          code: "invalid_transaction",
          message: `Solana RPC ${method} returned HTTP ${response.status}`,
        });
      }
      const parsed = (await response.json()) as JsonRpcResponse;
      if (parsed.error) {
        throw new SolanaPolicyError({
          code: "invalid_transaction",
          message: `Solana RPC ${method} error: ${parsed.error.message ?? "unknown"}`,
        });
      }
      return parsed.result as T;
    } catch (error) {
      if (error instanceof SolanaPolicyError) throw error;
      throw new SolanaPolicyError({
        code: "invalid_transaction",
        message: `Solana RPC ${method} failed: ${error instanceof Error ? error.message : String(error)}`,
      });
    }
  }

  async getLatestBlockhash(): Promise<RpcLatestBlockhash> {
    const raw = await this.rpcCall<{
      value?: { blockhash?: string; lastValidBlockHeight?: number };
    }>("getLatestBlockhash", [{ commitment: "finalized" }]);
    if (!raw?.value?.blockhash || typeof raw.value.lastValidBlockHeight !== "number") {
      throw new SolanaPolicyError({
        code: "invalid_transaction",
        message: "Malformed getLatestBlockhash RPC response",
      });
    }
    return {
      blockhash: raw.value.blockhash,
      lastValidBlockHeight: raw.value.lastValidBlockHeight,
    };
  }

  async getBlockHeight(): Promise<number> {
    const height = await this.rpcCall<number>("getBlockHeight", [{ commitment: "finalized" }]);
    if (typeof height !== "number") {
      throw new SolanaPolicyError({
        code: "invalid_transaction",
        message: "Malformed getBlockHeight RPC response",
      });
    }
    return height;
  }

  async getSignatureStatuses(
    signatures: readonly string[],
  ): Promise<readonly (RpcSignatureStatus | null)[]> {
    const raw = await this.rpcCall<{ value?: (RpcSignatureStatus | null)[] }>(
      "getSignatureStatuses",
      [signatures, { searchTransactionHistory: true }],
    );
    if (!Array.isArray(raw?.value)) {
      throw new SolanaPolicyError({
        code: "invalid_transaction",
        message: "Malformed getSignatureStatuses RPC response",
      });
    }
    return raw.value;
  }

  async getTransaction(signature: string): Promise<Record<string, unknown> | null> {
    const raw = await this.rpcCall<Record<string, unknown> | null>("getTransaction", [
      signature,
      { encoding: "jsonParsed", commitment: "finalized", maxSupportedTransactionVersion: 0 },
    ]);
    return raw ?? null;
  }

  async simulateTransaction(wireBase64: string): Promise<RpcSimulationResult> {
    const raw = await this.rpcCall<{
      value?: { err?: unknown; logs?: string[] | null; unitsConsumed?: number | null };
    }>("simulateTransaction", [
      wireBase64,
      { encoding: "base64", sigVerify: false, commitment: "processed" },
    ]);
    if (!raw?.value) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: "Malformed simulateTransaction RPC response",
      });
    }
    return {
      err: raw.value.err ?? null,
      logs: Array.isArray(raw.value.logs) ? raw.value.logs : [],
      unitsConsumed: typeof raw.value.unitsConsumed === "number" ? raw.value.unitsConsumed : null,
    };
  }

  async getBalance(wallet: WalletAddress): Promise<bigint> {
    const raw = await this.rpcCall<{ value?: number }>("getBalance", [
      wallet,
      { commitment: "finalized" },
    ]);
    if (typeof raw?.value !== "number" || !Number.isInteger(raw.value) || raw.value < 0) {
      throw new SolanaPolicyError({
        code: "invalid_transaction",
        message: "Malformed getBalance RPC response",
      });
    }
    return BigInt(raw.value);
  }

  async getTokenAccountsByOwner(
    wallet: WalletAddress,
    programId: string = TOKEN_PROGRAM,
  ): Promise<readonly RpcSplTokenBalance[]> {
    const raw = await this.rpcCall<{
      value?: Array<{
        account?: {
          data?: {
            parsed?: {
              info?: {
                mint?: string;
                tokenAmount?: {
                  amount?: string;
                  decimals?: number;
                  uiAmountString?: string;
                };
              };
            };
          };
        };
      }>;
    }>("getTokenAccountsByOwner", [
      wallet,
      { programId },
      { encoding: "jsonParsed", commitment: "finalized" },
    ]);
    if (!Array.isArray(raw?.value)) {
      return [];
    }
    const balances: RpcSplTokenBalance[] = [];
    for (const item of raw.value) {
      const info = item.account?.data?.parsed?.info;
      const tokenAmt = info?.tokenAmount;
      if (
        typeof info?.mint === "string" &&
        typeof tokenAmt?.amount === "string" &&
        typeof tokenAmt?.decimals === "number"
      ) {
        balances.push({
          mint: info.mint,
          amountAtomic: tokenAmt.amount,
          decimals: tokenAmt.decimals,
          uiAmount: tokenAmt.uiAmountString ?? tokenAmt.amount,
        });
      }
    }
    return balances;
  }

  async sendTransaction(wireBase64: string): Promise<string> {
    if (!this.mainnetSendEnabled) {
      throw new SolanaPolicyError({
        code: "invalid_transaction",
        message:
          "Mainnet transaction broadcast is disabled by default (OPEN_SCOUTER_ALLOW_MAINNET_SEND=false)",
      });
    }
    const sig = await this.rpcCall<string>("sendTransaction", [
      wireBase64,
      { encoding: "base64", skipPreflight: false, preflightCommitment: "confirmed" },
    ]);
    if (typeof sig !== "string" || sig.length === 0) {
      throw new SolanaPolicyError({
        code: "invalid_transaction",
        message: "Malformed sendTransaction RPC response",
      });
    }
    return sig;
  }
}
