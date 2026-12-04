import {
  SolanaPolicyError,
  TOKEN_2022_PROGRAM,
  TOKEN_PROGRAM,
  isWalletAddress,
  type WalletAddress,
} from "@open-scouter/core";
import {
  assertSafeEndpointUrl,
  isMainnetSendEnabled,
  sanitizeEndpointError,
  type FetchLike,
} from "./live-jupiter.ts";

export const DEFAULT_SOLANA_RPC_URL = "https://api.mainnet-beta.solana.com";
const DEFAULT_TIMEOUT_MS = 10_000;
const MAX_MULTIPLE_ACCOUNTS_BATCH = 100;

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

export interface RpcAccountInfo {
  readonly pubkey: string;
  readonly lamports: bigint;
  readonly owner: string;
  readonly executable: boolean;
  readonly dataBase64: string;
}

export interface RpcSimulationWithAccountsResult extends RpcSimulationResult {
  readonly accounts: Readonly<Record<string, RpcAccountInfo | null>>;
}

export interface RpcSplTokenBalance {
  readonly mint: string;
  readonly amountAtomic: string;
  readonly decimals: number;
  readonly uiAmount: string;
}

interface RawBase64AccountValue {
  readonly lamports?: number;
  readonly owner?: string;
  readonly executable?: boolean;
  readonly data?: readonly [string, string] | string;
}

interface JsonRpcResponse {
  readonly result?: unknown;
  readonly error?: { readonly code?: number; readonly message?: string };
}

function parseRawBase64Account(
  pubkey: string,
  value: RawBase64AccountValue | null | undefined,
): RpcAccountInfo | null {
  if (!value) return null;
  if (
    typeof value.lamports !== "number" ||
    !Number.isInteger(value.lamports) ||
    value.lamports < 0 ||
    typeof value.owner !== "string" ||
    value.owner.length === 0
  ) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: `Malformed Solana RPC account snapshot for ${pubkey}`,
    });
  }
  const dataBase64 = Array.isArray(value.data)
    ? typeof value.data[0] === "string"
      ? value.data[0]
      : ""
    : typeof value.data === "string"
      ? value.data
      : "";
  return {
    pubkey,
    lamports: BigInt(value.lamports),
    owner: value.owner,
    executable: Boolean(value.executable),
    dataBase64,
  };
}

export class LiveSolanaRpcClient {
  readonly rpcUrl: string;
  readonly mainnetSendEnabled: boolean;
  private readonly timeoutMs: number;
  private readonly fetchImpl: FetchLike;
  private requestCounter = 0;

  constructor(options: LiveSolanaRpcOptions = {}) {
    this.rpcUrl = assertSafeEndpointUrl(options.rpcUrl ?? DEFAULT_SOLANA_RPC_URL, "Solana RPC");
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
        const safeErr = sanitizeEndpointError(parsed.error.message ?? "unknown", this.rpcUrl);
        throw new SolanaPolicyError({
          code: "invalid_transaction",
          message: `Solana RPC ${method} error: ${safeErr}`,
        });
      }
      return parsed.result as T;
    } catch (error) {
      if (error instanceof SolanaPolicyError) throw error;
      const safeMsg = sanitizeEndpointError(
        error instanceof Error ? error.message : String(error),
        this.rpcUrl,
      );
      throw new SolanaPolicyError({
        code: "invalid_transaction",
        message: `Solana RPC ${method} failed: ${safeMsg}`,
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

  async getMintDecimals(mint: string): Promise<number> {
    if (!isWalletAddress(mint)) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: `Invalid Solana mint address: ${mint}`,
      });
    }
    const raw = await this.rpcCall<{
      value?: {
        owner?: string;
        data?: {
          parsed?: {
            type?: string;
            info?: {
              decimals?: number;
            };
          };
        };
      } | null;
    }>("getAccountInfo", [mint, { encoding: "jsonParsed", commitment: "confirmed" }]);
    const value = raw?.value;
    if (!value) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: `Solana mint account not found: ${mint}`,
      });
    }
    if (value.owner !== TOKEN_PROGRAM && value.owner !== TOKEN_2022_PROGRAM) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: `Account ${mint} is owned by ${value.owner ?? "unknown"}, not SPL Token or Token-2022`,
      });
    }
    const parsed = value.data?.parsed;
    const decimals = parsed?.info?.decimals;
    if (
      parsed?.type !== "mint" ||
      typeof decimals !== "number" ||
      !Number.isInteger(decimals) ||
      decimals < 0 ||
      decimals > 18
    ) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: `Account ${mint} is not a valid SPL mint with readable decimals`,
      });
    }
    return decimals;
  }

  async getMultipleAccounts(
    addresses: readonly string[],
  ): Promise<Readonly<Record<string, RpcAccountInfo | null>>> {
    const result: Record<string, RpcAccountInfo | null> = {};
    if (addresses.length === 0) return result;
    for (let offset = 0; offset < addresses.length; offset += MAX_MULTIPLE_ACCOUNTS_BATCH) {
      const batch = addresses.slice(offset, offset + MAX_MULTIPLE_ACCOUNTS_BATCH);
      const raw = await this.rpcCall<{ value?: readonly (RawBase64AccountValue | null)[] }>(
        "getMultipleAccounts",
        [batch, { encoding: "base64", commitment: "confirmed" }],
      );
      const values = raw?.value;
      if (!values || !Array.isArray(values) || values.length !== batch.length) {
        throw new SolanaPolicyError({
          code: "simulation_failed",
          message: "Malformed getMultipleAccounts RPC response",
        });
      }
      const typedValues: readonly (RawBase64AccountValue | null)[] = values;
      for (let i = 0; i < batch.length; i += 1) {
        const pubkey = batch[i];
        result[pubkey] = parseRawBase64Account(pubkey, typedValues[i]);
      }
    }
    return result;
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
      { encoding: "base64", sigVerify: false, commitment: "confirmed" },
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

  async simulateTransactionWithAccounts(
    wireBase64: string,
    accountAddresses: readonly string[],
  ): Promise<RpcSimulationWithAccountsResult> {
    const raw = await this.rpcCall<{
      value?: {
        err?: unknown;
        logs?: string[] | null;
        unitsConsumed?: number | null;
        accounts?: readonly (RawBase64AccountValue | null)[] | null;
      };
    }>("simulateTransaction", [
      wireBase64,
      {
        encoding: "base64",
        sigVerify: false,
        replaceRecentBlockhash: true,
        commitment: "confirmed",
        accounts: {
          encoding: "base64",
          addresses: [...accountAddresses],
        },
      },
    ]);
    if (!raw?.value) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: "Malformed simulateTransaction RPC response",
      });
    }
    const accounts: Record<string, RpcAccountInfo | null> = {};
    const rawAccounts = raw.value.accounts;
    if (rawAccounts && Array.isArray(rawAccounts)) {
      const typedAccounts: readonly (RawBase64AccountValue | null)[] = rawAccounts;
      if (typedAccounts.length !== accountAddresses.length) {
        throw new SolanaPolicyError({
          code: "simulation_failed",
          message: "Simulated accounts length mismatch in simulateTransaction RPC response",
        });
      }
      for (let i = 0; i < accountAddresses.length; i += 1) {
        const pubkey = accountAddresses[i];
        accounts[pubkey] = parseRawBase64Account(pubkey, typedAccounts[i]);
      }
    } else if ((raw.value.err ?? null) === null && accountAddresses.length > 0) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: "simulateTransaction did not return post-simulation account states",
      });
    }
    return {
      err: raw.value.err ?? null,
      logs: Array.isArray(raw.value.logs) ? raw.value.logs : [],
      unitsConsumed: typeof raw.value.unitsConsumed === "number" ? raw.value.unitsConsumed : null,
      accounts,
    };
  }

  async getBalance(wallet: WalletAddress): Promise<bigint> {
    const raw = await this.rpcCall<{ value?: number }>("getBalance", [
      wallet,
      { commitment: "confirmed" },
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
      { encoding: "jsonParsed", commitment: "confirmed" },
    ]);
    if (!Array.isArray(raw?.value)) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: "Malformed getTokenAccountsByOwner RPC response",
      });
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

  async getAllTokenAccountsByOwner(wallet: WalletAddress): Promise<readonly RpcAccountInfo[]> {
    const [splAccounts, token2022Accounts] = await Promise.all([
      this.getRawTokenAccountsByProgram(wallet, TOKEN_PROGRAM),
      this.getRawTokenAccountsByProgram(wallet, TOKEN_2022_PROGRAM),
    ]);
    return [...splAccounts, ...token2022Accounts];
  }

  private async getRawTokenAccountsByProgram(
    wallet: WalletAddress,
    programId: string,
  ): Promise<readonly RpcAccountInfo[]> {
    const raw = await this.rpcCall<{
      value?: Array<{
        pubkey?: string;
        account?: RawBase64AccountValue;
      }>;
    }>("getTokenAccountsByOwner", [
      wallet,
      { programId },
      { encoding: "base64", commitment: "confirmed" },
    ]);
    if (!Array.isArray(raw?.value)) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: "Malformed getTokenAccountsByOwner raw RPC response",
      });
    }
    const accounts: RpcAccountInfo[] = [];
    for (const item of raw.value) {
      if (typeof item.pubkey !== "string" || !item.account) continue;
      const parsed = parseRawBase64Account(item.pubkey, item.account);
      if (parsed) {
        accounts.push(parsed);
      }
    }
    return accounts;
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
