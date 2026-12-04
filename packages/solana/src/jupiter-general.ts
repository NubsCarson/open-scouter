import crypto from "node:crypto";
import {
  ADDRESS_LOOKUP_TABLE_PROGRAM,
  ATA_PROGRAM,
  COMPUTE_BUDGET_PROGRAM,
  FULL_BPS,
  GOVERNED_SOLANA_SIGNING_GRANT_BRAND,
  JUPITER_PROGRAM,
  MEMO_PROGRAM,
  STEWARD_DEFAULT_TENANT_ID,
  SYSTEM_PROGRAM,
  SolanaPolicyError,
  TOKEN_2022_PROGRAM,
  TOKEN_PROGRAM,
  WRAPPED_SOL_MINT,
  asAgentId,
  asTenantId,
  isWalletAddress,
  parseWalletAddress,
  type AgentId,
  type GovernedSolanaSigningGrant,
  type LiveQuotePreviewDto,
  type MessageDigest,
  type TenantId,
  type WalletAddress,
} from "@open-scouter/core";
import {
  address,
  appendTransactionMessageInstructions,
  blockhash,
  compileTransactionMessage,
  compressTransactionMessageUsingAddressLookupTables,
  createTransactionMessage,
  getAddressDecoder,
  getAddressEncoder,
  getBase58Decoder,
  getCompiledTransactionMessageEncoder,
  getTransactionEncoder,
  setTransactionMessageFeePayer,
  setTransactionMessageLifetimeUsingBlockhash,
  type Address,
  type AddressesByLookupTableAddress,
  type Instruction,
} from "@solana/kit";
import { findAssociatedTokenPda } from "@solana-program/token";
import {
  accountRole,
  decodeAddressLookupTable,
  decodeBase64Strict,
  decodeCanonicalMessage,
  makeTransactionWithSignature,
  minimumOutputBigInt,
  normalizedSolanaMessageDigest,
  resolveMessageAccounts,
  sha256Hex,
  type FixtureBuild,
  type FixtureInstruction,
} from "./jupiter.ts";
import type {
  RpcAccountInfo,
  RpcLatestBlockhash,
  RpcSimulationWithAccountsResult,
} from "./live-rpc.ts";

export const DEFAULT_MAX_SWAP_FEE_LAMPORTS = 5_000_000n;
export const DEFAULT_MAX_RENT_LOCKED_LAMPORTS = 5_000_000n;

const BASE_SOLANA_FEE_LAMPORTS = 5_000n;
const DEFAULT_CU_PER_INSTRUCTION = 200_000;
const MAX_COMPUTE_UNITS = 1_400_000;
const MAX_SIMULATION_WATCHED_ACCOUNTS = 128;

export const GENERAL_OUTER_PROGRAM_ALLOWLIST: ReadonlySet<string> = new Set<string>([
  JUPITER_PROGRAM,
  SYSTEM_PROGRAM,
  TOKEN_PROGRAM,
  TOKEN_2022_PROGRAM,
  ATA_PROGRAM,
  COMPUTE_BUDGET_PROGRAM,
  MEMO_PROGRAM,
]);

export type JupiterGeneralRouteKind =
  | "route_v2"
  | "shared_accounts_route_v2"
  | "route"
  | "shared_accounts_route"
  | "exact_out_route_v2"
  | "shared_accounts_exact_out_route_v2"
  | "exact_out_route"
  | "shared_accounts_exact_out_route";

const EXACT_IN_ROUTE_KINDS: ReadonlySet<JupiterGeneralRouteKind> = new Set<JupiterGeneralRouteKind>([
  "route_v2",
  "shared_accounts_route_v2",
  "route",
  "shared_accounts_route",
]);

function anchorDiscriminator(name: string): Uint8Array {
  const digest = crypto.createHash("sha256").update(`global:${name}`).digest();
  return new Uint8Array(digest.subarray(0, 8));
}

export const JUPITER_ROUTE_DISCRIMINATORS: Readonly<Record<JupiterGeneralRouteKind, Uint8Array>> = {
  route_v2: anchorDiscriminator("route_v2"),
  shared_accounts_route_v2: anchorDiscriminator("shared_accounts_route_v2"),
  route: anchorDiscriminator("route"),
  shared_accounts_route: anchorDiscriminator("shared_accounts_route"),
  exact_out_route_v2: anchorDiscriminator("exact_out_route_v2"),
  shared_accounts_exact_out_route_v2: anchorDiscriminator("shared_accounts_exact_out_route_v2"),
  exact_out_route: anchorDiscriminator("exact_out_route"),
  shared_accounts_exact_out_route: anchorDiscriminator("shared_accounts_exact_out_route"),
};

const ROUTE_DISCRIMINATOR_ENTRIES = Object.entries(JUPITER_ROUTE_DISCRIMINATORS) as ReadonlyArray<
  readonly [JupiterGeneralRouteKind, Uint8Array]
>;

export type SplTokenAccountLifecycleState = "uninitialized" | "initialized" | "frozen";

export interface DecodedSplTokenAccount {
  readonly mint: string;
  readonly owner: string;
  readonly amount: bigint;
  readonly delegate: string | null;
  readonly state: SplTokenAccountLifecycleState;
  readonly delegatedAmount: bigint;
  readonly closeAuthority: string | null;
}

export interface EncodeSplTokenAccountOptions {
  readonly isNativeRentLamports?: bigint;
  readonly delegate?: string | null;
  readonly delegatedAmount?: bigint;
  readonly state?: SplTokenAccountLifecycleState;
  readonly closeAuthority?: string | null;
}

export interface SimulationTokenBalance {
  readonly mint: string;
  readonly owner: string;
  readonly amount: bigint | string;
  readonly tokenProgram?: string;
  readonly delegate?: string | null;
  readonly state?: SplTokenAccountLifecycleState;
  readonly delegatedAmount?: bigint | string;
  readonly closeAuthority?: string | null;
}

export interface SimulationAccountState {
  readonly pubkey: string;
  readonly lamports: bigint | number | string;
  readonly owner: string;
  readonly data?: Uint8Array | string | readonly [string, string];
  readonly tokenBalance?: SimulationTokenBalance;
}

export type SimulationAccountEntry = Omit<SimulationAccountState, "pubkey"> & {
  readonly pubkey?: string;
};

export type SimulationAccountInput =
  | readonly SimulationAccountState[]
  | Readonly<Record<string, SimulationAccountEntry | null | undefined>>;

export interface GeneralSwapMessageInspectionParams {
  readonly messageBytes: Uint8Array;
  readonly lookupTables?: ReadonlyMap<string, readonly string[]>;
  readonly expectedOwner?: WalletAddress;
}

export interface GeneralSwapMessageInspection {
  readonly signer: WalletAddress;
  readonly outerProgramIds: readonly string[];
  readonly routeKinds: readonly JupiterGeneralRouteKind[];
  readonly resolvedAccountCount: number;
  readonly estimatedFeeLamports: bigint;
  readonly executionPayloadDigest: MessageDigest;
  readonly messageDigest: MessageDigest;
}

export interface GeneralSwapExpectedDeltas {
  readonly owner: WalletAddress;
  readonly inputMint: string;
  readonly outputMint: string;
  readonly maxInputAmountAtomic: bigint | string;
  readonly quotedOutputAtomic: bigint | string;
  readonly slippageBps: number;
  readonly maxFeeLamports?: bigint | string;
  readonly maxRentLockedLamports?: bigint | string;
  readonly feeLamports?: bigint | string;
}

export interface GeneralSwapSimulationProof {
  readonly owner: WalletAddress;
  readonly inputMint: string;
  readonly outputMint: string;
  readonly inputSpentAtomic: bigint;
  readonly outputReceivedAtomic: bigint;
  readonly minimumOutputAtomic: bigint;
  readonly quotedOutputAtomic: bigint;
  readonly slippageBps: number;
  readonly nativeSolDeltaLamports: bigint;
  readonly rentLockedDeltaLamports: bigint;
  readonly effectiveFeeLamports: bigint;
  readonly tokenDeltasByMint: Readonly<Record<string, bigint>>;
  readonly verificationTier: "general-jupiter-sim";
}

export interface DecodedGeneralBuildQuote {
  readonly inputAmount: bigint;
  readonly quotedOutput: bigint;
  readonly slippageBps: number;
  readonly minimumOutput: bigint;
  readonly routeKind: JupiterGeneralRouteKind;
  readonly routeLabels: readonly string[];
}

export interface GeneralGovernedSolanaSigningGrant extends GovernedSolanaSigningGrant {
  readonly verificationTier: "general-jupiter-sim";
}

export interface MintGeneralGrantParams {
  readonly messageBytes: Uint8Array;
  readonly lookupTables?: ReadonlyMap<string, readonly string[]>;
  readonly preAccounts: SimulationAccountInput;
  readonly postAccounts: SimulationAccountInput;
  readonly expected: GeneralSwapExpectedDeltas;
  readonly tenantId?: TenantId;
  readonly agentId?: AgentId;
  readonly chainId?: string;
}

interface ParsedSimulationAccount {
  readonly pubkey: string;
  readonly lamports: bigint;
  readonly owner: string;
  readonly token: (DecodedSplTokenAccount & { readonly tokenProgram: string }) | null;
}

function bytesPrefixEqual(data: Uint8Array, prefix: Uint8Array): boolean {
  if (data.length < prefix.length) return false;
  for (let i = 0; i < prefix.length; i += 1) {
    if (data[i] !== prefix[i]) return false;
  }
  return true;
}

export function classifyGeneralJupiterRoute(data: Uint8Array): JupiterGeneralRouteKind | null {
  if (data.length < 8) return null;
  for (const [kind, disc] of ROUTE_DISCRIMINATOR_ENTRIES) {
    if (bytesPrefixEqual(data, disc)) {
      return kind;
    }
  }
  return null;
}

export function decodeSplTokenAccountState(data: Uint8Array): DecodedSplTokenAccount {
  if (data.length < 165) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: "Truncated SPL token account data in simulation snapshot",
    });
  }
  const decoder = getAddressDecoder();
  const mint = decoder.decode(data.subarray(0, 32));
  const owner = decoder.decode(data.subarray(32, 64));
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const amount = view.getBigUint64(64, true);
  const delegateOption = view.getUint32(72, true);
  if (delegateOption !== 0 && delegateOption !== 1) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: "Invalid SPL token delegate COption tag in simulation snapshot",
    });
  }
  const delegate = delegateOption === 1 ? decoder.decode(data.subarray(76, 108)) : null;
  const stateByte = data[108];
  const state: SplTokenAccountLifecycleState =
    stateByte === 0
      ? "uninitialized"
      : stateByte === 1
        ? "initialized"
        : stateByte === 2
          ? "frozen"
          : (() => {
              throw new SolanaPolicyError({
                code: "simulation_failed",
                message: "Invalid SPL token account state byte in simulation snapshot",
              });
            })();
  const delegatedAmount = view.getBigUint64(121, true);
  const closeAuthorityOption = view.getUint32(129, true);
  if (closeAuthorityOption !== 0 && closeAuthorityOption !== 1) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: "Invalid SPL token closeAuthority COption tag in simulation snapshot",
    });
  }
  const closeAuthority =
    closeAuthorityOption === 1 ? decoder.decode(data.subarray(133, 165)) : null;
  return { mint, owner, amount, delegate, state, delegatedAmount, closeAuthority };
}

export function encodeSplTokenAccountData(
  mint: string,
  owner: string,
  amount: bigint,
  byteLength = 165,
  options: EncodeSplTokenAccountOptions = {},
): Uint8Array {
  if (byteLength < 165 || amount < 0n) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: "Invalid SPL token account parameters",
    });
  }
  const encoder = getAddressEncoder();
  const buf = new Uint8Array(byteLength);
  buf.set(encoder.encode(address(mint)), 0);
  buf.set(encoder.encode(address(owner)), 32);
  const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
  view.setBigUint64(64, amount, true);
  if (options.delegate) {
    view.setUint32(72, 1, true);
    buf.set(encoder.encode(address(options.delegate)), 76);
  }
  const state = options.state ?? "initialized";
  buf[108] = state === "uninitialized" ? 0 : state === "frozen" ? 2 : 1;
  if (options.isNativeRentLamports !== undefined) {
    view.setUint32(109, 1, true);
    view.setBigUint64(113, options.isNativeRentLamports, true);
  }
  if (options.delegatedAmount !== undefined) {
    view.setBigUint64(121, options.delegatedAmount, true);
  }
  if (options.closeAuthority) {
    view.setUint32(129, 1, true);
    buf.set(encoder.encode(address(options.closeAuthority)), 133);
  }
  return buf;
}

function parseNonNegativeBigInt(value: bigint | number | string, label: string): bigint {
  if (typeof value === "bigint") {
    if (value < 0n) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: `${label} must be non-negative`,
      });
    }
    return value;
  }
  if (typeof value === "number") {
    if (!Number.isSafeInteger(value) || value < 0) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: `${label} must be a non-negative safe integer`,
      });
    }
    return BigInt(value);
  }
  if (typeof value === "string" && /^[0-9]+$/.test(value)) {
    return BigInt(value);
  }
  throw new SolanaPolicyError({
    code: "simulation_failed",
    message: `Invalid ${label} integer value`,
  });
}

interface ComputeBudgetTracker {
  computeUnitLimit: number | null;
  computeUnitPriceMicroLamports: bigint;
}

function validateOuterCompanionInstruction(
  program: string,
  ixAccounts: readonly string[],
  ixData: Uint8Array,
  signer: WalletAddress,
  budget: ComputeBudgetTracker,
): void {
  if (program === COMPUTE_BUDGET_PROGRAM) {
    if (ixData.length === 5 && (ixData[0] === 0 || ixData[0] === 4)) {
      return;
    }
    if (ixData.length === 5 && ixData[0] === 2) {
      const view = new DataView(ixData.buffer, ixData.byteOffset, ixData.byteLength);
      budget.computeUnitLimit = view.getUint32(1, true);
      return;
    }
    if (ixData.length === 9 && ixData[0] === 3) {
      const view = new DataView(ixData.buffer, ixData.byteOffset, ixData.byteLength);
      budget.computeUnitPriceMicroLamports = view.getBigUint64(1, true);
      return;
    }
    throw new SolanaPolicyError({
      code: "invalid_route",
      message: "Unsupported ComputeBudget instruction in general swap message",
    });
  }

  if (program === ATA_PROGRAM) {
    const validCreate =
      ixData.length === 0 || (ixData.length === 1 && (ixData[0] === 0 || ixData[0] === 1));
    if (!validCreate || ixAccounts.length < 4 || ixAccounts[0] !== signer || ixAccounts[2] !== signer) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: "Unsupported ATA instruction in general swap message",
      });
    }
    return;
  }

  if (program === SYSTEM_PROGRAM) {
    if (ixData.length !== 12 || ixAccounts.length !== 2 || ixAccounts[0] !== signer) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: "Unsupported System instruction in general swap message",
      });
    }
    const view = new DataView(ixData.buffer, ixData.byteOffset, ixData.byteLength);
    if (view.getUint32(0, true) !== 2) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: "Only System Transfer from owner signer is allowed in general swap message",
      });
    }
    return;
  }

  if (program === TOKEN_PROGRAM || program === TOKEN_2022_PROGRAM) {
    if (ixData.length === 1 && ixData[0] === 0x11 && ixAccounts.length >= 1) {
      return;
    }
    if (
      ixData.length === 1 &&
      ixData[0] === 0x09 &&
      ixAccounts.length >= 3 &&
      ixAccounts[1] === signer &&
      ixAccounts[2] === signer
    ) {
      return;
    }
    if (ixData.length === 33 && ixData[0] === 0x12 && ixAccounts.length >= 2) {
      const ownerInData = getAddressDecoder().decode(ixData.subarray(1, 33));
      if (String(ownerInData) === String(signer)) {
        return;
      }
    }
    throw new SolanaPolicyError({
      code: "invalid_route",
      message: "Unsupported SPL Token instruction in general swap message",
    });
  }
}

export function inspectGeneralSwapMessage(
  params: GeneralSwapMessageInspectionParams,
): GeneralSwapMessageInspection {
  let compiled: ReturnType<typeof decodeCanonicalMessage>;
  try {
    compiled = decodeCanonicalMessage(params.messageBytes);
  } catch (error) {
    throw new SolanaPolicyError({
      code: "invalid_transaction",
      message: error instanceof Error ? error.message : String(error),
    });
  }
  if (
    compiled.version !== 0 ||
    compiled.header.numSignerAccounts !== 1 ||
    compiled.header.numReadonlySignerAccounts !== 0 ||
    compiled.staticAccounts.length === 0
  ) {
    throw new SolanaPolicyError({
      code: "invalid_transaction",
      message: "General Jupiter swap requires a v0 message with one sole writable signer and fee payer",
    });
  }
  const signer = parseWalletAddress(compiled.staticAccounts[0]);
  if (!signer) {
    throw new SolanaPolicyError({
      code: "invalid_transaction",
      message: "Invalid fee payer / signer address in general swap message",
    });
  }
  if (params.expectedOwner !== undefined && signer !== params.expectedOwner) {
    throw new SolanaPolicyError({
      code: "invalid_transaction",
      message: "Transaction signer and fee payer does not match owner Steward wallet",
    });
  }

  const lookupTables = params.lookupTables ?? new Map<string, readonly string[]>();
  const allAccounts = resolveMessageAccounts(
    compiled,
    lookupTables,
    (message) => new SolanaPolicyError({ code: "invalid_route", message }),
  );
  if (compiled.instructions.length === 0) {
    throw new SolanaPolicyError({
      code: "invalid_route",
      message: "General swap message contains no instructions",
    });
  }

  const outerProgramIds: string[] = [];
  const routeKinds: JupiterGeneralRouteKind[] = [];
  const budget: ComputeBudgetTracker = {
    computeUnitLimit: null,
    computeUnitPriceMicroLamports: 0n,
  };

  for (const ix of compiled.instructions) {
    const program = allAccounts[ix.programAddressIndex];
    if (!program || !GENERAL_OUTER_PROGRAM_ALLOWLIST.has(program)) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: `Top-level program ${program ?? "unknown"} is outside the general Jupiter outer program allowlist`,
      });
    }
    outerProgramIds.push(program);
    const ixAccounts: string[] = [];
    for (const index of ix.accountIndices ?? []) {
      if (index < 0 || index >= allAccounts.length || !allAccounts[index]) {
        throw new SolanaPolicyError({
          code: "invalid_route",
          message: "Instruction account index out of bounds in general swap message",
        });
      }
      ixAccounts.push(allAccounts[index]);
    }
    const ixData = ix.data ? new Uint8Array(ix.data) : new Uint8Array(0);
    if (program === JUPITER_PROGRAM) {
      const routeKind = classifyGeneralJupiterRoute(ixData);
      if (routeKind === null) {
        throw new SolanaPolicyError({
          code: "invalid_route",
          message: "Unrecognized Jupiter instruction discriminator in general swap message",
        });
      }
      routeKinds.push(routeKind);
      continue;
    }
    validateOuterCompanionInstruction(program, ixAccounts, ixData, signer, budget);
  }

  if (routeKinds.length === 0) {
    throw new SolanaPolicyError({
      code: "invalid_route",
      message: "General swap message does not invoke a recognized Jupiter swap instruction",
    });
  }

  const nonBudgetIxCount = outerProgramIds.filter((id) => id !== COMPUTE_BUDGET_PROGRAM).length;
  const effectiveCuLimit =
    budget.computeUnitLimit ?? Math.min(MAX_COMPUTE_UNITS, Math.max(1, nonBudgetIxCount) * DEFAULT_CU_PER_INSTRUCTION);
  const priorityFeeLamports =
    (BigInt(effectiveCuLimit) * budget.computeUnitPriceMicroLamports + 999_999n) / 1_000_000n;
  const estimatedFeeLamports = BASE_SOLANA_FEE_LAMPORTS + priorityFeeLamports;

  const executionPayloadDigest = sha256Hex(params.messageBytes);
  const messageDigest = normalizedSolanaMessageDigest(params.messageBytes);

  return {
    signer,
    outerProgramIds,
    routeKinds,
    resolvedAccountCount: allAccounts.length,
    estimatedFeeLamports,
    executionPayloadDigest,
    messageDigest,
  };
}

function decodeRawAccountData(
  raw: Uint8Array | string | readonly [string, string] | undefined,
): Uint8Array | null {
  if (raw === undefined) return null;
  if (raw instanceof Uint8Array) return raw;
  if (typeof raw === "string") {
    return decodeBase64Strict(raw);
  }
  if (Array.isArray(raw) && raw.length >= 1 && typeof raw[0] === "string") {
    return decodeBase64Strict(raw[0]);
  }
  throw new SolanaPolicyError({
    code: "simulation_failed",
    message: "Malformed account data in simulation snapshot",
  });
}

function parseSimulationAccount(
  pubkey: string,
  entry: SimulationAccountEntry,
): ParsedSimulationAccount {
  if (!isWalletAddress(pubkey)) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: `Invalid account address ${pubkey} in simulation snapshot`,
    });
  }
  const lamports = parseNonNegativeBigInt(entry.lamports, "account lamports");
  const isTokenProgram = entry.owner === TOKEN_PROGRAM || entry.owner === TOKEN_2022_PROGRAM;
  if (!isTokenProgram) {
    return { pubkey, lamports, owner: entry.owner, token: null };
  }

  const rawBytes = decodeRawAccountData(entry.data);
  const decodedFromData = rawBytes !== null ? decodeSplTokenAccountState(rawBytes) : null;
  const fromStruct: DecodedSplTokenAccount | null = entry.tokenBalance
    ? {
        mint: entry.tokenBalance.mint,
        owner: entry.tokenBalance.owner,
        amount: parseNonNegativeBigInt(entry.tokenBalance.amount, "token balance"),
        delegate: entry.tokenBalance.delegate ?? null,
        state: entry.tokenBalance.state ?? "initialized",
        delegatedAmount:
          entry.tokenBalance.delegatedAmount !== undefined
            ? parseNonNegativeBigInt(entry.tokenBalance.delegatedAmount, "delegatedAmount")
            : 0n,
        closeAuthority: entry.tokenBalance.closeAuthority ?? null,
      }
    : null;

  if (decodedFromData && fromStruct) {
    if (
      decodedFromData.mint !== fromStruct.mint ||
      decodedFromData.owner !== fromStruct.owner ||
      decodedFromData.amount !== fromStruct.amount ||
      decodedFromData.delegate !== fromStruct.delegate ||
      decodedFromData.state !== fromStruct.state ||
      decodedFromData.delegatedAmount !== fromStruct.delegatedAmount ||
      decodedFromData.closeAuthority !== fromStruct.closeAuthority
    ) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: `Token account ${pubkey} structured balance disagrees with raw account bytes`,
      });
    }
  }
  const resolved = decodedFromData ?? fromStruct;
  if (!resolved) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: `Token account ${pubkey} is missing decodable SPL balance data`,
    });
  }
  if (!isWalletAddress(resolved.mint) || !isWalletAddress(resolved.owner)) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: `Token account ${pubkey} has invalid mint or owner address`,
    });
  }
  if (resolved.mint === WRAPPED_SOL_MINT && lamports < resolved.amount) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: `Wrapped SOL account ${pubkey} lamports are smaller than its token balance`,
    });
  }
  return {
    pubkey,
    lamports,
    owner: entry.owner,
    token: {
      ...resolved,
      tokenProgram: entry.owner,
    },
  };
}

function isAccountStateArray(
  input: SimulationAccountInput,
): input is readonly SimulationAccountState[] {
  return Array.isArray(input);
}

function normalizeAccountSnapshot(
  input: SimulationAccountInput,
): Map<string, ParsedSimulationAccount> {
  const map = new Map<string, ParsedSimulationAccount>();
  if (isAccountStateArray(input)) {
    for (const entry of input) {
      if (map.has(entry.pubkey)) {
        throw new SolanaPolicyError({
          code: "simulation_failed",
          message: `Duplicate account ${entry.pubkey} in simulation snapshot`,
        });
      }
      map.set(entry.pubkey, parseSimulationAccount(entry.pubkey, entry));
    }
    return map;
  }
  for (const [pubkey, entry] of Object.entries(input)) {
    if (entry === null || entry === undefined) continue;
    if (entry.pubkey !== undefined && entry.pubkey !== pubkey) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: `Mismatched account key ${pubkey} in simulation snapshot`,
      });
    }
    map.set(pubkey, parseSimulationAccount(pubkey, entry));
  }
  return map;
}

function tokenAccountRentLamports(acct: ParsedSimulationAccount): bigint {
  if (!acct.token) return 0n;
  if (acct.token.mint === WRAPPED_SOL_MINT) {
    return acct.lamports - acct.token.amount;
  }
  return acct.lamports;
}

function assertTokenAuthoritiesSafe(
  pubkey: string,
  owner: WalletAddress,
  preTok: DecodedSplTokenAccount | null,
  postTok: DecodedSplTokenAccount,
): void {
  if (postTok.state === "frozen" && preTok?.state !== "frozen") {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: `Owner token account ${pubkey} was frozen during swap simulation`,
    });
  }
  if (postTok.state === "uninitialized") {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: `Owner token account ${pubkey} became uninitialized during swap simulation`,
    });
  }
  const preDelegate = preTok?.delegate ?? null;
  if (postTok.delegate !== null && postTok.delegate !== preDelegate) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: `Owner token account ${pubkey} delegate was mutated during swap simulation`,
    });
  }
  const preDelegated = preTok?.delegatedAmount ?? 0n;
  if (postTok.delegatedAmount > preDelegated) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: `Owner token account ${pubkey} delegatedAmount increased during swap simulation`,
    });
  }
  const preCloseAuth = preTok?.closeAuthority ?? null;
  if (
    postTok.closeAuthority !== null &&
    postTok.closeAuthority !== owner &&
    postTok.closeAuthority !== preCloseAuth
  ) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: `Owner token account ${pubkey} closeAuthority was assigned to a non-owner during swap simulation`,
    });
  }
}

interface VerifiedBalanceOutcome {
  readonly inputSpentAtomic: bigint;
  readonly outputReceivedAtomic: bigint;
  readonly effectiveFeeLamports: bigint;
}

function verifyPairAccounting(params: {
  readonly inputMint: string;
  readonly outputMint: string;
  readonly maxInputAmountAtomic: bigint;
  readonly minimumOutputAtomic: bigint;
  readonly maxFeeLamports: bigint;
  readonly declaredFee: bigint | undefined;
  readonly netSolEconomicDelta: bigint;
  readonly tokenDeltasByMint: ReadonlyMap<string, bigint>;
}): VerifiedBalanceOutcome {
  const {
    inputMint,
    outputMint,
    maxInputAmountAtomic,
    minimumOutputAtomic,
    maxFeeLamports,
    declaredFee,
    netSolEconomicDelta,
    tokenDeltasByMint,
  } = params;

  if (declaredFee !== undefined && declaredFee > maxFeeLamports) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: `Simulated SOL fee ${declaredFee.toString()} exceeds maximum allowed fee ${maxFeeLamports.toString()}`,
    });
  }

  if (inputMint === WRAPPED_SOL_MINT) {
    const outputReceivedAtomic = tokenDeltasByMint.get(outputMint) ?? 0n;
    if (outputReceivedAtomic < minimumOutputAtomic) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: `Simulated output ${outputReceivedAtomic.toString()} is below ceiling minimum ${minimumOutputAtomic.toString()}`,
      });
    }
    const totalSolSpent = -netSolEconomicDelta;
    if (totalSolSpent <= 0n) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: "Simulated SOL input spend must be positive",
      });
    }
    if (declaredFee !== undefined) {
      const inputSpentAtomic = totalSolSpent - declaredFee;
      if (inputSpentAtomic <= 0n) {
        throw new SolanaPolicyError({
          code: "simulation_failed",
          message: "Simulated SOL input spend must be positive",
        });
      }
      if (inputSpentAtomic > maxInputAmountAtomic) {
        throw new SolanaPolicyError({
          code: "simulation_failed",
          message: `Simulated SOL input spend ${inputSpentAtomic.toString()} exceeds maximum ${maxInputAmountAtomic.toString()}`,
        });
      }
      return { inputSpentAtomic, outputReceivedAtomic, effectiveFeeLamports: declaredFee };
    }
    if (totalSolSpent > maxInputAmountAtomic + maxFeeLamports) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: `Simulated SOL outflow ${totalSolSpent.toString()} exceeds input plus max fee ${(maxInputAmountAtomic + maxFeeLamports).toString()}`,
      });
    }
    const inputSpentAtomic =
      totalSolSpent > maxInputAmountAtomic ? maxInputAmountAtomic : totalSolSpent;
    const effectiveFeeLamports =
      totalSolSpent > maxInputAmountAtomic ? totalSolSpent - maxInputAmountAtomic : 0n;
    return { inputSpentAtomic, outputReceivedAtomic, effectiveFeeLamports };
  }

  if (outputMint === WRAPPED_SOL_MINT) {
    const inputSpentAtomic = -(tokenDeltasByMint.get(inputMint) ?? 0n);
    if (inputSpentAtomic <= 0n) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: "Simulated input token spend must be positive",
      });
    }
    if (inputSpentAtomic > maxInputAmountAtomic) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: `Simulated input token spend ${inputSpentAtomic.toString()} exceeds maximum ${maxInputAmountAtomic.toString()}`,
      });
    }
    const effectiveFeeLamports = declaredFee ?? 0n;
    const outputReceivedAtomic = netSolEconomicDelta + effectiveFeeLamports;
    if (outputReceivedAtomic < minimumOutputAtomic) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: `Simulated SOL output ${outputReceivedAtomic.toString()} is below ceiling minimum ${minimumOutputAtomic.toString()}`,
      });
    }
    return { inputSpentAtomic, outputReceivedAtomic, effectiveFeeLamports };
  }

  const inputSpentAtomic = -(tokenDeltasByMint.get(inputMint) ?? 0n);
  if (inputSpentAtomic <= 0n) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: "Simulated input token spend must be positive",
    });
  }
  if (inputSpentAtomic > maxInputAmountAtomic) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: `Simulated input token spend ${inputSpentAtomic.toString()} exceeds maximum ${maxInputAmountAtomic.toString()}`,
    });
  }
  const outputReceivedAtomic = tokenDeltasByMint.get(outputMint) ?? 0n;
  if (outputReceivedAtomic < minimumOutputAtomic) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: `Simulated output ${outputReceivedAtomic.toString()} is below ceiling minimum ${minimumOutputAtomic.toString()}`,
    });
  }
  const effectiveFeeLamports = netSolEconomicDelta < 0n ? -netSolEconomicDelta : 0n;
  if (effectiveFeeLamports > maxFeeLamports) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: `Simulated SOL fee ${effectiveFeeLamports.toString()} exceeds maximum allowed fee ${maxFeeLamports.toString()}`,
    });
  }
  if (declaredFee !== undefined && effectiveFeeLamports > declaredFee) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: `Simulated SOL outflow ${effectiveFeeLamports.toString()} exceeds declared fee ${declaredFee.toString()}`,
    });
  }
  return { inputSpentAtomic, outputReceivedAtomic, effectiveFeeLamports };
}

export function verifyGeneralSwapSimulationDeltas(
  preAccounts: SimulationAccountInput,
  postAccounts: SimulationAccountInput,
  expected: GeneralSwapExpectedDeltas,
): GeneralSwapSimulationProof {
  if (!isWalletAddress(expected.owner)) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: "Invalid owner wallet address in simulation expectation",
    });
  }
  if (!isWalletAddress(expected.inputMint) || !isWalletAddress(expected.outputMint)) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: "Invalid input or output mint in simulation expectation",
    });
  }
  if (expected.inputMint === expected.outputMint) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: "Input and output mints must be distinct",
    });
  }
  const maxInputAmountAtomic = parseNonNegativeBigInt(
    expected.maxInputAmountAtomic,
    "maxInputAmountAtomic",
  );
  const quotedOutputAtomic = parseNonNegativeBigInt(
    expected.quotedOutputAtomic,
    "quotedOutputAtomic",
  );
  if (maxInputAmountAtomic <= 0n || quotedOutputAtomic <= 0n) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: "Swap input and quoted output amounts must be positive",
    });
  }
  if (
    !Number.isInteger(expected.slippageBps) ||
    expected.slippageBps < 0 ||
    expected.slippageBps >= FULL_BPS
  ) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: "Slippage bps must be an integer between 0 and 9999",
    });
  }
  const maxFeeLamports =
    expected.maxFeeLamports !== undefined
      ? parseNonNegativeBigInt(expected.maxFeeLamports, "maxFeeLamports")
      : DEFAULT_MAX_SWAP_FEE_LAMPORTS;
  const maxRentLockedLamports =
    expected.maxRentLockedLamports !== undefined
      ? parseNonNegativeBigInt(expected.maxRentLockedLamports, "maxRentLockedLamports")
      : DEFAULT_MAX_RENT_LOCKED_LAMPORTS;
  const declaredFee =
    expected.feeLamports !== undefined
      ? parseNonNegativeBigInt(expected.feeLamports, "feeLamports")
      : undefined;

  const minimumOutputAtomic = minimumOutputBigInt(quotedOutputAtomic, expected.slippageBps);

  const preMap = normalizeAccountSnapshot(preAccounts);
  const postMap = normalizeAccountSnapshot(postAccounts);

  const preOwnerSol = preMap.get(expected.owner);
  const postOwnerSol = postMap.get(expected.owner);
  if (!preOwnerSol || !postOwnerSol) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: "Owner native SOL account missing from pre or post simulation snapshot",
    });
  }
  if (preOwnerSol.owner !== SYSTEM_PROGRAM || postOwnerSol.owner !== SYSTEM_PROGRAM) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: "Owner wallet account program ownership was mutated during swap simulation",
    });
  }
  const nativeSolDeltaLamports = postOwnerSol.lamports - preOwnerSol.lamports;

  const ownerTokenKeys = new Set<string>();
  for (const [pubkey, acct] of preMap.entries()) {
    if (acct.token?.owner === expected.owner) {
      ownerTokenKeys.add(pubkey);
    }
  }
  for (const [pubkey, acct] of postMap.entries()) {
    if (acct.token?.owner === expected.owner) {
      ownerTokenKeys.add(pubkey);
    }
  }

  const tokenDeltas = new Map<string, bigint>();
  let preOwnedTokenRent = 0n;
  let postOwnedTokenRent = 0n;

  for (const pubkey of ownerTokenKeys) {
    const preAcct = preMap.get(pubkey);
    const postAcct = postMap.get(pubkey);
    const preTok = preAcct?.token?.owner === expected.owner ? preAcct.token : null;
    const postTok = postAcct?.token?.owner === expected.owner ? postAcct.token : null;

    if (preTok && postAcct && !postTok) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: `Owner token account ${pubkey} ownership was mutated during swap simulation`,
      });
    }
    if (preTok && postTok && preTok.mint !== postTok.mint) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: `Owner token account ${pubkey} mint was mutated during swap simulation`,
      });
    }
    if (postTok) {
      assertTokenAuthoritiesSafe(pubkey, expected.owner, preTok, postTok);
    }

    const mint = (preTok ?? postTok)?.mint;
    if (!mint) continue;
    const isUnrelatedMint =
      mint !== expected.inputMint && mint !== expected.outputMint && mint !== WRAPPED_SOL_MINT;
    if (preTok && !postTok && isUnrelatedMint) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: `Unexpected closure of unrelated owner token account ${pubkey} (${mint})`,
      });
    }
    const preAmt = preTok ? preTok.amount : 0n;
    const postAmt = postTok ? postTok.amount : 0n;
    const accountDelta = postAmt - preAmt;

    const preRent = preTok && preAcct ? tokenAccountRentLamports(preAcct) : 0n;
    const postRent = postTok && postAcct ? tokenAccountRentLamports(postAcct) : 0n;
    preOwnedTokenRent += preRent;
    postOwnedTokenRent += postRent;

    if (mint !== expected.inputMint && mint !== expected.outputMint && accountDelta < 0n) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: `Unexpected outflow of ${(-accountDelta).toString()} atoms from unrelated owner token account ${pubkey} (${mint})`,
      });
    }
    if (!preTok && postTok && isUnrelatedMint && postRent > 0n) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: `Unexpected rent paid to create unrelated owner token account ${pubkey} (${mint})`,
      });
    }

    tokenDeltas.set(mint, (tokenDeltas.get(mint) ?? 0n) + accountDelta);
  }

  for (const [mint, delta] of tokenDeltas.entries()) {
    if (mint !== expected.inputMint && mint !== expected.outputMint && delta < 0n) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: `Unexpected net outflow of ${(-delta).toString()} atoms for unrelated token mint ${mint}`,
      });
    }
  }

  const rentLockedDeltaLamports = postOwnedTokenRent - preOwnedTokenRent;
  if (rentLockedDeltaLamports > maxRentLockedLamports) {
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: `Simulated rent locked (${rentLockedDeltaLamports.toString()} lamports) exceeds limit ${maxRentLockedLamports.toString()}`,
    });
  }

  const wsolTokenDelta = tokenDeltas.get(WRAPPED_SOL_MINT) ?? 0n;
  const netSolEconomicDelta = nativeSolDeltaLamports + wsolTokenDelta + rentLockedDeltaLamports;

  const outcome = verifyPairAccounting({
    inputMint: expected.inputMint,
    outputMint: expected.outputMint,
    maxInputAmountAtomic,
    minimumOutputAtomic,
    maxFeeLamports,
    declaredFee,
    netSolEconomicDelta,
    tokenDeltasByMint: tokenDeltas,
  });

  const tokenDeltasRecord: Record<string, bigint> = {};
  for (const [mint, delta] of tokenDeltas.entries()) {
    tokenDeltasRecord[mint] = delta;
  }

  return {
    owner: expected.owner,
    inputMint: expected.inputMint,
    outputMint: expected.outputMint,
    inputSpentAtomic: outcome.inputSpentAtomic,
    outputReceivedAtomic: outcome.outputReceivedAtomic,
    minimumOutputAtomic,
    quotedOutputAtomic,
    slippageBps: expected.slippageBps,
    nativeSolDeltaLamports,
    rentLockedDeltaLamports,
    effectiveFeeLamports: outcome.effectiveFeeLamports,
    tokenDeltasByMint: tokenDeltasRecord,
    verificationTier: "general-jupiter-sim",
  };
}

export function verifyGeneralBuildQuote(
  build: FixtureBuild,
  inputMint: string,
  outputMint: string,
  amount: bigint,
  slippageBps: number,
  expectedTaker?: string,
): DecodedGeneralBuildQuote {
  if (!isWalletAddress(inputMint) || !isWalletAddress(outputMint) || inputMint === outputMint) {
    throw new SolanaPolicyError({
      code: "invalid_route",
      message: "Expected distinct valid Solana mint addresses for general Jupiter swap",
    });
  }
  if (amount <= 0n || !Number.isInteger(slippageBps) || slippageBps < 0 || slippageBps >= FULL_BPS) {
    throw new SolanaPolicyError({
      code: "invalid_route",
      message: "Unsupported general Jupiter swap amount or slippage",
    });
  }
  if (expectedTaker !== undefined && build.taker !== expectedTaker) {
    throw new SolanaPolicyError({
      code: "invalid_route",
      message: "General Jupiter build taker does not match expected wallet",
    });
  }
  if (build.tipInstruction || (build.otherInstructions && build.otherInstructions.length > 0)) {
    throw new SolanaPolicyError({
      code: "invalid_route",
      message: "Jupiter v2 build contains unsupported extra or tip instructions",
    });
  }
  const swap = build.swapInstruction;
  if (!swap || swap.programId !== JUPITER_PROGRAM || build.swapMode !== "ExactIn") {
    throw new SolanaPolicyError({
      code: "invalid_route",
      message: "Unexpected Jupiter program or swap mode in general build",
    });
  }
  const ixBytes = decodeBase64Strict(swap.data);
  const routeKind = classifyGeneralJupiterRoute(ixBytes);
  if (routeKind === null || !EXACT_IN_ROUTE_KINDS.has(routeKind)) {
    throw new SolanaPolicyError({
      code: "invalid_route",
      message: "Unrecognized or non-ExactIn Jupiter route discriminator in general build",
    });
  }
  if (
    build.inputMint !== inputMint ||
    build.outputMint !== outputMint ||
    build.inAmount !== amount.toString() ||
    build.slippageBps !== slippageBps
  ) {
    throw new SolanaPolicyError({
      code: "invalid_route",
      message: "General Jupiter build metadata does not match requested ExactIn swap",
    });
  }
  const quotedOutput = parseNonNegativeBigInt(build.outAmount, "outAmount");
  const threshold = parseNonNegativeBigInt(build.otherAmountThreshold, "otherAmountThreshold");
  const minimumOutput = minimumOutputBigInt(quotedOutput, slippageBps);
  if (threshold < minimumOutput) {
    throw new SolanaPolicyError({
      code: "invalid_route",
      message: "General Jupiter build threshold understates ceiling minimum output",
    });
  }
  const routePlanEntries: readonly (typeof build.routePlan)[number][] = Array.isArray(build.routePlan)
    ? build.routePlan
    : [];
  const routeLabels = routePlanEntries
    .map((entry) => entry?.swapInfo?.label)
    .filter((label): label is string => typeof label === "string" && label.length > 0);
  return {
    inputAmount: amount,
    quotedOutput,
    slippageBps,
    minimumOutput,
    routeKind,
    routeLabels,
  };
}

function freezeGeneralSigningGrant(
  inspection: GeneralSwapMessageInspection,
  proof: GeneralSwapSimulationProof,
  meta: {
    readonly tenantId?: TenantId;
    readonly agentId?: AgentId;
    readonly chainId?: string;
  },
): GeneralGovernedSolanaSigningGrant {
  return Object.freeze({
    [GOVERNED_SOLANA_SIGNING_GRANT_BRAND]: true as const,
    tenantId: meta.tenantId ?? asTenantId(STEWARD_DEFAULT_TENANT_ID),
    agentId: meta.agentId ?? asAgentId(inspection.signer),
    chainId: meta.chainId ?? "solana:mainnet-sim",
    broadcast: false as const,
    executionPayloadDigest: inspection.executionPayloadDigest,
    messageDigest: inspection.messageDigest,
    signer: inspection.signer,
    decodedInputMint: proof.inputMint,
    decodedOutputMint: proof.outputMint,
    decodedInputAmount: proof.inputSpentAtomic.toString(),
    decodedMinimumOutput: proof.minimumOutputAtomic.toString(),
    decodedSlippageBps: proof.slippageBps,
    verificationTier: "general-jupiter-sim" as const,
  });
}

export function mintGeneralGovernedSolanaSigningGrant(
  params: MintGeneralGrantParams,
): GeneralGovernedSolanaSigningGrant {
  const inspection = inspectGeneralSwapMessage({
    messageBytes: params.messageBytes,
    lookupTables: params.lookupTables,
    expectedOwner: params.expected.owner,
  });
  const proof = verifyGeneralSwapSimulationDeltas(
    params.preAccounts,
    params.postAccounts,
    params.expected,
  );
  return freezeGeneralSigningGrant(inspection, proof, params);
}

export interface CompiledGeneralV0Transaction {
  readonly messageBytes: Uint8Array;
  readonly unsignedWireBytes: Uint8Array;
  readonly unsignedWireBase64: string;
  readonly lookupTables: ReadonlyMap<string, readonly string[]>;
  readonly resolvedAccounts: readonly string[];
  readonly recentBlockhash: string;
}

export interface GeneralJupiterBuildClient {
  getGeneralBuild(params: {
    readonly inputMint: string;
    readonly outputMint: string;
    readonly amountAtomic: string;
    readonly slippageBps: number;
    readonly taker: string;
  }): Promise<{
    readonly build: FixtureBuild;
    readonly decoded: DecodedGeneralBuildQuote;
    readonly preview: LiveQuotePreviewDto;
    readonly verificationTier: "general-jupiter-sim";
  }>;
}

export interface GeneralSolanaSimulationRpcClient {
  getLatestBlockhash(): Promise<RpcLatestBlockhash>;
  getBalance(wallet: WalletAddress): Promise<bigint>;
  getMultipleAccounts(
    addresses: readonly string[],
  ): Promise<Readonly<Record<string, RpcAccountInfo | null>>>;
  getAllTokenAccountsByOwner(wallet: WalletAddress): Promise<readonly RpcAccountInfo[]>;
  simulateTransactionWithAccounts(
    wireBase64: string,
    accountAddresses: readonly string[],
  ): Promise<RpcSimulationWithAccountsResult>;
}

export interface VerifyLiveGeneralJupiterSwapParams {
  readonly jupiter: GeneralJupiterBuildClient;
  readonly rpc: GeneralSolanaSimulationRpcClient;
  readonly taker: WalletAddress;
  readonly inputMint: string;
  readonly outputMint: string;
  readonly amountAtomic: string;
  readonly slippageBps: number;
  readonly maxFeeLamports?: bigint;
  readonly maxRentLockedLamports?: bigint;
  readonly tenantId?: TenantId;
  readonly agentId?: AgentId;
  readonly chainId?: string;
}

export interface LiveGeneralSwapVerificationResult {
  readonly buildResult: {
    readonly build: FixtureBuild;
    readonly decoded: DecodedGeneralBuildQuote;
    readonly preview: LiveQuotePreviewDto;
    readonly verificationTier: "general-jupiter-sim";
  };
  readonly compiled: CompiledGeneralV0Transaction;
  readonly inspection: GeneralSwapMessageInspection;
  readonly simulationProof: GeneralSwapSimulationProof;
  readonly grant: GeneralGovernedSolanaSigningGrant;
  readonly unitsConsumed: number | null;
  readonly logs: readonly string[];
  readonly watchedAccountsCount: number;
  readonly mainnetSendEnabled: false;
}

function toKitInstruction(raw: FixtureInstruction): Instruction {
  if (!isWalletAddress(raw.programId)) {
    throw new SolanaPolicyError({
      code: "invalid_route",
      message: `Invalid program address in Jupiter build instruction: ${raw.programId}`,
    });
  }
  return {
    programAddress: address(raw.programId),
    accounts: raw.accounts.map((meta) => {
      if (!isWalletAddress(meta.pubkey)) {
        throw new SolanaPolicyError({
          code: "invalid_route",
          message: `Invalid account address in Jupiter build instruction: ${meta.pubkey}`,
        });
      }
      return {
        address: address(meta.pubkey),
        role: accountRole(meta.isSigner, meta.isWritable),
      };
    }),
    data: decodeBase64Strict(raw.data),
  };
}

export function decodeBuildBlockhash(build: FixtureBuild): string | null {
  const raw = build.blockhashWithMetadata?.blockhash;
  if (typeof raw === "string" && isWalletAddress(raw)) {
    return raw;
  }
  if (Array.isArray(raw) && raw.length === 32) {
    const bytes = new Uint8Array(32);
    for (let i = 0; i < 32; i += 1) {
      const value: unknown = raw[i];
      if (typeof value !== "number" || !Number.isInteger(value) || value < 0 || value > 255) {
        return null;
      }
      bytes[i] = value;
    }
    const decoded = getBase58Decoder().decode(bytes);
    return isWalletAddress(decoded) ? decoded : null;
  }
  return null;
}

export function buildUnsignedV0TransactionWire(
  messageBytes: Uint8Array,
  payer: WalletAddress,
): Uint8Array {
  if (!isWalletAddress(payer)) {
    throw new SolanaPolicyError({
      code: "invalid_transaction",
      message: "Invalid fee payer address for unsigned v0 wire transaction",
    });
  }
  const unsignedTx = makeTransactionWithSignature(messageBytes, address(payer), new Uint8Array(64));
  return new Uint8Array(getTransactionEncoder().encode(unsignedTx));
}

export function compileJupiterBuildToV0Message(
  build: FixtureBuild,
  payer: WalletAddress,
  recentBlockhash: string,
  verifiedLookupTables?: ReadonlyMap<string, readonly string[]>,
): CompiledGeneralV0Transaction {
  if (!isWalletAddress(payer)) {
    throw new SolanaPolicyError({
      code: "invalid_transaction",
      message: "Invalid payer wallet address",
    });
  }
  if (!isWalletAddress(recentBlockhash)) {
    throw new SolanaPolicyError({
      code: "invalid_transaction",
      message: "Invalid recent blockhash for v0 transaction compilation",
    });
  }
  if (build.tipInstruction || (build.otherInstructions && build.otherInstructions.length > 0)) {
    throw new SolanaPolicyError({
      code: "invalid_route",
      message: "Jupiter v2 build contains unsupported extra or tip instructions",
    });
  }

  const rawInstructions: FixtureInstruction[] = [
    ...(build.computeBudgetInstructions ?? []),
    ...(build.setupInstructions ?? []),
    build.swapInstruction,
    ...(build.cleanupInstruction ? [build.cleanupInstruction] : []),
  ];
  const instructions = rawInstructions.map(toKitInstruction);

  const lookupTables = new Map<string, readonly string[]>();
  const lookupTableAddresses: Record<Address, Address[]> = {};
  const rawLutEntries: readonly (readonly [string, readonly string[]])[] = verifiedLookupTables
    ? Array.from(verifiedLookupTables.entries())
    : Object.entries(build.addressesByLookupTableAddress ?? {});
  for (const [tableAddr, entries] of rawLutEntries) {
    if (!isWalletAddress(tableAddr)) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: `Invalid lookup table address ${tableAddr} in Jupiter build`,
      });
    }
    const addrList: Address[] = [];
    for (const entry of entries) {
      if (!isWalletAddress(entry)) {
        throw new SolanaPolicyError({
          code: "invalid_route",
          message: `Invalid lookup table entry ${entry} in Jupiter build`,
        });
      }
      addrList.push(address(entry));
    }
    lookupTables.set(tableAddr, [...entries]);
    lookupTableAddresses[address(tableAddr)] = addrList;
  }

  const baseMessage = setTransactionMessageLifetimeUsingBlockhash(
    {
      blockhash: blockhash(recentBlockhash),
      lastValidBlockHeight: BigInt(build.blockhashWithMetadata?.lastValidBlockHeight ?? 0),
    },
    setTransactionMessageFeePayer(
      address(payer),
      appendTransactionMessageInstructions(instructions, createTransactionMessage({ version: 0 })),
    ),
  );
  const compressed = compressTransactionMessageUsingAddressLookupTables(
    baseMessage,
    lookupTableAddresses as AddressesByLookupTableAddress,
  );
  const compiled = compileTransactionMessage(compressed);
  const messageBytes = new Uint8Array(getCompiledTransactionMessageEncoder().encode(compiled));
  const unsignedWireBytes = buildUnsignedV0TransactionWire(messageBytes, payer);
  const unsignedWireBase64 = Buffer.from(unsignedWireBytes).toString("base64");
  const resolvedAccounts = resolveMessageAccounts(
    compiled,
    lookupTables,
    (message) => new SolanaPolicyError({ code: "invalid_route", message }),
  );

  return {
    messageBytes,
    unsignedWireBytes,
    unsignedWireBase64,
    lookupTables,
    resolvedAccounts,
    recentBlockhash,
  };
}

async function loadRpcVerifiedLookupTables(
  build: FixtureBuild,
  rpc: GeneralSolanaSimulationRpcClient,
): Promise<ReadonlyMap<string, readonly string[]>> {
  const claimed = build.addressesByLookupTableAddress ?? {};
  const altAddresses = Object.keys(claimed);
  const verified = new Map<string, readonly string[]>();
  if (altAddresses.length === 0) {
    return verified;
  }
  for (const altAddr of altAddresses) {
    if (!isWalletAddress(altAddr)) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: `Invalid lookup table address ${altAddr} in Jupiter build`,
      });
    }
  }
  const fetched = await rpc.getMultipleAccounts(altAddresses);
  for (const altAddr of altAddresses) {
    const info = Object.hasOwn(fetched, altAddr) ? fetched[altAddr] : null;
    if (!info || info.owner !== ADDRESS_LOOKUP_TABLE_PROGRAM) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: `On-chain address lookup table ${altAddr} missing or not owned by AddressLookupTable program`,
      });
    }
    let decoded: readonly Address[];
    try {
      decoded = decodeAddressLookupTable(decodeBase64Strict(info.dataBase64));
    } catch (error) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: `Failed to decode on-chain address lookup table ${altAddr}: ${error instanceof Error ? error.message : String(error)}`,
      });
    }
    const onchainList = decoded.map((addr) => String(addr));
    const claimedList = claimed[altAddr] ?? [];
    if (claimedList.length > onchainList.length) {
      throw new SolanaPolicyError({
        code: "invalid_route",
        message: `Jupiter build lookup table ${altAddr} claims more entries than on-chain state`,
      });
    }
    for (let i = 0; i < claimedList.length; i += 1) {
      if (claimedList[i] !== onchainList[i]) {
        throw new SolanaPolicyError({
          code: "invalid_route",
          message: `Jupiter build lookup table ${altAddr} entry ${i} disagrees with on-chain RPC state`,
        });
      }
    }
    verified.set(altAddr, onchainList);
  }
  return verified;
}

async function deriveAtaForProgram(
  wallet: string,
  mint: string,
  tokenProgram: string,
): Promise<string> {
  const [pda] = await findAssociatedTokenPda({
    owner: address(wallet),
    tokenProgram: address(tokenProgram),
    mint: address(mint),
  });
  return String(pda);
}

function collectSetupCreatedAtas(build: FixtureBuild): readonly string[] {
  const targets: string[] = [];
  for (const ix of build.setupInstructions ?? []) {
    if (ix.programId === ATA_PROGRAM && ix.accounts.length >= 2) {
      const candidate = ix.accounts[1]?.pubkey;
      if (candidate && isWalletAddress(candidate)) {
        targets.push(candidate);
      }
    }
  }
  return targets;
}

function selectWatchedSimulationAddresses(params: {
  readonly taker: WalletAddress;
  readonly resolvedAccounts: readonly string[];
  readonly ownerTokenAccounts: readonly RpcAccountInfo[];
  readonly candidateAtas: readonly string[];
}): readonly string[] {
  const resolvedSet = new Set(params.resolvedAccounts);
  const watched: string[] = [];
  const seen = new Set<string>();
  const addRequired = (pubkey: string, label: string): void => {
    if (seen.has(pubkey)) return;
    if (watched.length >= MAX_SIMULATION_WATCHED_ACCOUNTS) {
      throw new SolanaPolicyError({
        code: "simulation_failed",
        message: `Required ${label} ${pubkey} exceeds simulation watched-account cap (${MAX_SIMULATION_WATCHED_ACCOUNTS})`,
      });
    }
    seen.add(pubkey);
    watched.push(pubkey);
  };
  const addOptional = (pubkey: string): void => {
    if (seen.has(pubkey) || watched.length >= MAX_SIMULATION_WATCHED_ACCOUNTS) return;
    seen.add(pubkey);
    watched.push(pubkey);
  };

  addRequired(params.taker, "owner wallet");
  for (const acct of params.ownerTokenAccounts) {
    if (resolvedSet.has(acct.pubkey)) {
      addRequired(acct.pubkey, "referenced owner token account");
    }
  }
  for (const ata of params.candidateAtas) {
    addRequired(ata, "candidate ATA");
  }
  for (const acct of params.ownerTokenAccounts) {
    addOptional(acct.pubkey);
  }
  return watched;
}

export async function verifyLiveGeneralJupiterSwap(
  params: VerifyLiveGeneralJupiterSwapParams,
): Promise<LiveGeneralSwapVerificationResult> {
  const buildResult = await params.jupiter.getGeneralBuild({
    inputMint: params.inputMint,
    outputMint: params.outputMint,
    amountAtomic: params.amountAtomic,
    slippageBps: params.slippageBps,
    taker: params.taker,
  });

  const blockhashFromBuild = decodeBuildBlockhash(buildResult.build);
  const [recentBlockhash, verifiedLookupTables, ownerPreLamports, ownerTokenAccounts, derivedAtas] =
    await Promise.all([
      blockhashFromBuild
        ? Promise.resolve(blockhashFromBuild)
        : params.rpc.getLatestBlockhash().then((bh) => bh.blockhash),
      loadRpcVerifiedLookupTables(buildResult.build, params.rpc),
      params.rpc.getBalance(params.taker),
      params.rpc.getAllTokenAccountsByOwner(params.taker),
      Promise.all([
        deriveAtaForProgram(params.taker, params.inputMint, TOKEN_PROGRAM),
        deriveAtaForProgram(params.taker, params.inputMint, TOKEN_2022_PROGRAM),
        deriveAtaForProgram(params.taker, params.outputMint, TOKEN_PROGRAM),
        deriveAtaForProgram(params.taker, params.outputMint, TOKEN_2022_PROGRAM),
        deriveAtaForProgram(params.taker, WRAPPED_SOL_MINT, TOKEN_PROGRAM),
        deriveAtaForProgram(params.taker, WRAPPED_SOL_MINT, TOKEN_2022_PROGRAM),
      ]),
    ]);

  const compiled = compileJupiterBuildToV0Message(
    buildResult.build,
    params.taker,
    recentBlockhash,
    verifiedLookupTables,
  );

  const inspection = inspectGeneralSwapMessage({
    messageBytes: compiled.messageBytes,
    lookupTables: verifiedLookupTables,
    expectedOwner: params.taker,
  });

  const candidateAtas = [...derivedAtas, ...collectSetupCreatedAtas(buildResult.build)];
  const watchedAddresses = selectWatchedSimulationAddresses({
    taker: params.taker,
    resolvedAccounts: compiled.resolvedAccounts,
    ownerTokenAccounts,
    candidateAtas,
  });

  const sim = await params.rpc.simulateTransactionWithAccounts(
    compiled.unsignedWireBase64,
    watchedAddresses,
  );
  if (sim.err !== null) {
    const tailLogs = sim.logs.slice(-4).join(" | ");
    throw new SolanaPolicyError({
      code: "simulation_failed",
      message: `Solana RPC simulation failed: ${JSON.stringify(sim.err)}${tailLogs ? ` (${tailLogs})` : ""}`,
    });
  }

  const preAccounts: Record<string, SimulationAccountEntry> = {
    [params.taker]: {
      pubkey: params.taker,
      lamports: ownerPreLamports,
      owner: SYSTEM_PROGRAM,
    },
  };
  for (const acct of ownerTokenAccounts) {
    preAccounts[acct.pubkey] = {
      pubkey: acct.pubkey,
      lamports: acct.lamports,
      owner: acct.owner,
      data: acct.dataBase64,
    };
  }

  const watchedSet = new Set(watchedAddresses);
  const postAccounts: Record<string, SimulationAccountEntry> = {};
  for (const [pubkey, preEntry] of Object.entries(preAccounts)) {
    if (!watchedSet.has(pubkey)) {
      postAccounts[pubkey] = preEntry;
    }
  }
  for (const pubkey of watchedAddresses) {
    const postInfo = sim.accounts[pubkey];
    if (!postInfo) continue;
    postAccounts[pubkey] = {
      pubkey,
      lamports: postInfo.lamports,
      owner: postInfo.owner,
      ...(postInfo.dataBase64.length > 0 ? { data: postInfo.dataBase64 } : {}),
    };
  }

  const expected: GeneralSwapExpectedDeltas = {
    owner: params.taker,
    inputMint: params.inputMint,
    outputMint: params.outputMint,
    maxInputAmountAtomic: buildResult.decoded.inputAmount,
    quotedOutputAtomic: buildResult.decoded.quotedOutput,
    slippageBps: buildResult.decoded.slippageBps,
    maxFeeLamports: params.maxFeeLamports,
    maxRentLockedLamports: params.maxRentLockedLamports,
    feeLamports: inspection.estimatedFeeLamports,
  };

  const simulationProof = verifyGeneralSwapSimulationDeltas(preAccounts, postAccounts, expected);
  const grant = freezeGeneralSigningGrant(inspection, simulationProof, params);

  return {
    buildResult,
    compiled,
    inspection,
    simulationProof,
    grant,
    unitsConsumed: sim.unitsConsumed,
    logs: sim.logs,
    watchedAccountsCount: watchedAddresses.length,
    mainnetSendEnabled: false,
  };
}
