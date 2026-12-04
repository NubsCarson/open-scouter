import crypto from "node:crypto";
import {
  ATA_PROGRAM,
  COMPUTE_BUDGET_PROGRAM,
  FULL_BPS,
  GOVERNED_SOLANA_SIGNING_GRANT_BRAND,
  JUPITER_PROGRAM,
  MEMO_PROGRAM,
  ORCA_WHIRLPOOL_PROGRAM,
  STEWARD_DEFAULT_TENANT_ID,
  SYSTEM_PROGRAM,
  TOKEN_PROGRAM,
  USDC_MINT,
  WRAPPED_SOL_MINT,
  asAgentId,
  asTenantId,
  parseMessageDigest,
  parseWalletAddress,
  type AgentId,
  type DecodedExactInput,
  type DecodedWhirlpoolLeg,
  type GovernedSolanaSigningGrant,
  type MessageDigest,
  type TenantId,
  type WalletAddress,
} from "@open-scouter/core";
import {
  AccountRole,
  address,
  getAddressDecoder,
  getAddressEncoder,
  getBase58Decoder,
  getCompiledTransactionMessageDecoder,
  getCompiledTransactionMessageEncoder,
  getTransactionDecoder,
  getTransactionEncoder,
  type Address,
  type Blockhash,
  type CompiledTransactionMessage,
  type CompiledTransactionMessageWithLifetime,
  type Transaction,
} from "@solana/kit";
import { findAssociatedTokenPda } from "@solana-program/token";
import {
  ROUTE_V2_PREFIX_SIZE,
  WHIRLPOOL_V1_VARIANT,
  WHIRLPOOL_V2_VARIANT,
  computeMinimumOutputCeil,
  hasRouteV2Discriminator,
  verifyQualifiedRouteBytes,
} from "./jupiter-pure.ts";

const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/;
const ZERO_BLOCKHASH = "11111111111111111111111111111111" as Blockhash;
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");
const WHIRLPOOL_DISCRIMINATOR = crypto
  .createHash("sha256")
  .update("account:Whirlpool")
  .digest()
  .subarray(0, 8);

const QUALIFIED_PROGRAMS = new Set<string>([
  COMPUTE_BUDGET_PROGRAM,
  ATA_PROGRAM,
  SYSTEM_PROGRAM,
  TOKEN_PROGRAM,
  JUPITER_PROGRAM,
]);

export interface FixtureAccountMeta {
  readonly pubkey: string;
  readonly isSigner: boolean;
  readonly isWritable: boolean;
}

export interface FixtureInstruction {
  readonly programId: string;
  readonly accounts: readonly FixtureAccountMeta[];
  readonly data: string;
}

export interface FixtureRoutePlanEntry {
  readonly bps: number;
  readonly swapInfo: {
    readonly ammKey: string;
    readonly label: string;
    readonly inputMint: string;
    readonly outputMint: string;
    readonly inAmount: string;
    readonly outAmount: string;
  };
}

export interface FixtureBlockhashWithMetadata {
  readonly blockhash: readonly number[] | string;
  readonly lastValidBlockHeight?: number;
}

export interface FixtureBuild {
  readonly taker: string;
  readonly inputMint: string;
  readonly outputMint: string;
  readonly inAmount: string;
  readonly outAmount: string;
  readonly otherAmountThreshold: string;
  readonly swapMode: string;
  readonly slippageBps: number;
  readonly routePlan: readonly FixtureRoutePlanEntry[];
  readonly computeBudgetInstructions?: readonly FixtureInstruction[];
  readonly setupInstructions?: readonly FixtureInstruction[];
  readonly swapInstruction: FixtureInstruction;
  readonly cleanupInstruction?: FixtureInstruction | null;
  readonly tipInstruction?: unknown;
  readonly otherInstructions?: readonly unknown[];
  readonly addressesByLookupTableAddress: Readonly<Record<string, readonly string[]>>;
  readonly blockhashWithMetadata?: FixtureBlockhashWithMetadata;
}

export interface SnapshotAccountEntry {
  readonly lamports: number;
  readonly owner: string;
  readonly executable: boolean;
  readonly rentEpoch: number;
  readonly data: readonly [string, string];
}

export type CompiledMessageWithLifetime = CompiledTransactionMessage &
  CompiledTransactionMessageWithLifetime;

export interface DecodedSignedTransaction {
  readonly transaction: Transaction;
  readonly rawBytes: Uint8Array;
  readonly messageBytes: Uint8Array;
  readonly compiledMessage: CompiledMessageWithLifetime;
  readonly signer: WalletAddress;
  readonly signatureBase58: string;
  readonly signatureBytes: Uint8Array;
  readonly recentBlockhash: string;
}

export function decodeBase64Strict(encoded: string): Uint8Array {
  if (typeof encoded !== "string" || encoded.length % 4 !== 0 || !STRICT_BASE64_RE.test(encoded)) {
    throw new Error("Invalid base64 encoding");
  }
  const buf = Buffer.from(encoded, "base64");
  if (buf.toString("base64") !== encoded) {
    throw new Error("Non-canonical base64 encoding");
  }
  return new Uint8Array(buf.buffer, buf.byteOffset, buf.byteLength);
}

export function sha256Hex(data: Uint8Array | string): MessageDigest {
  const hex = crypto.createHash("sha256").update(data).digest("hex");
  const digest = parseMessageDigest(hex);
  if (!digest) {
    throw new Error("Failed to derive SHA-256 digest");
  }
  return digest;
}

const MAX_SAFE_QUOTED_FOR_FLOAT64_CEIL = BigInt(
  Math.floor((Number.MAX_SAFE_INTEGER - (FULL_BPS - 1)) / FULL_BPS),
);

export function minimumOutputBigInt(quotedOutput: bigint, slippageBps: number): bigint {
  if (quotedOutput <= 0n || !Number.isInteger(slippageBps) || slippageBps < 0 || slippageBps >= FULL_BPS) {
    throw new Error("Unsupported Jupiter amount or slippage");
  }
  const full = BigInt(FULL_BPS);
  const numerator = quotedOutput * (full - BigInt(slippageBps));
  const result = (numerator + full - 1n) / full;
  if (quotedOutput <= MAX_SAFE_QUOTED_FOR_FLOAT64_CEIL) {
    const verified = computeMinimumOutputCeil(Number(quotedOutput), slippageBps);
    if (BigInt(verified) !== result) {
      throw new Error("Minimum output calculation mismatch");
    }
  }
  return result;
}

export function decodeExactInput(data: Uint8Array): DecodedExactInput {
  const bytes = Array.from(data);
  if (!hasRouteV2Discriminator(bytes)) {
    throw new Error("Unqualified Jupiter instruction discriminator");
  }
  if (data.length < ROUTE_V2_PREFIX_SIZE) {
    throw new Error("Truncated Jupiter header");
  }
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const inputAmount = view.getBigUint64(8, true);
  const quotedOutput = view.getBigUint64(16, true);
  const slippageBps = view.getUint16(24, true);
  const platformFeeBps = view.getUint16(26, true);
  const positiveSlippageBps = view.getUint16(28, true);
  const count = view.getUint32(30, true);
  if (
    inputAmount === 0n ||
    quotedOutput === 0n ||
    slippageBps >= FULL_BPS ||
    platformFeeBps !== 0 ||
    positiveSlippageBps !== 0
  ) {
    throw new Error("Unsupported Jupiter amount, slippage or fee");
  }
  if (count < 1 || count > 2) {
    throw new Error("Expected one or two Whirlpool legs");
  }
  let cursor = ROUTE_V2_PREFIX_SIZE;
  const legs: DecodedWhirlpoolLeg[] = [];
  for (let i = 0; i < count; i++) {
    if (data.length < cursor + 2) {
      throw new Error("Truncated Whirlpool variant");
    }
    const variant = data[cursor];
    const direction = data[cursor + 1];
    if (
      (variant !== WHIRLPOOL_V1_VARIANT && variant !== WHIRLPOOL_V2_VARIANT) ||
      (direction !== 0 && direction !== 1)
    ) {
      throw new Error("Unqualified Whirlpool variant or direction");
    }
    cursor += 2;
    if (variant === WHIRLPOOL_V2_VARIANT) {
      if (data.length < cursor + 1 || data[cursor] !== 0) {
        throw new Error("Whirlpool optional remaining accounts are unsupported");
      }
      cursor += 1;
    }
    if (data.length < cursor + 4) {
      throw new Error("Truncated Whirlpool route fields");
    }
    const bps = view.getUint16(cursor, true);
    const inputIndex = data[cursor + 2];
    const outputIndex = data[cursor + 3];
    if (bps === 0 || inputIndex === outputIndex) {
      throw new Error("Invalid Whirlpool route leg");
    }
    legs.push({
      variant,
      aToB: direction === 1,
      bps,
      inputIndex,
      outputIndex,
    });
    cursor += 4;
  }
  if (cursor !== data.length) {
    throw new Error("Unexpected trailing Jupiter instruction bytes");
  }
  const totalBps = legs.reduce((acc, leg) => acc + leg.bps, 0);
  const distinctPairs = new Set(legs.map((leg) => `${leg.inputIndex}:${leg.outputIndex}`));
  if (totalBps !== FULL_BPS || distinctPairs.size !== 1) {
    throw new Error("Expected a direct route or a parallel direct split");
  }
  if (
    inputAmount <= BigInt(Number.MAX_SAFE_INTEGER) &&
    quotedOutput <= BigInt(Number.MAX_SAFE_INTEGER) &&
    !verifyQualifiedRouteBytes(bytes, Number(inputAmount), Number(quotedOutput), true, false)
  ) {
    throw new Error("Route failed verified qualification predicate");
  }
  const minimumOutput = minimumOutputBigInt(quotedOutput, slippageBps);
  return {
    inputAmount,
    quotedOutput,
    slippageBps,
    minimumOutput,
    legs,
  };
}

export function verifyBuildQuote(
  build: FixtureBuild,
  inputMint: string,
  outputMint: string,
  amount: bigint,
  slippageBps: number,
): DecodedExactInput {
  const validPair =
    (inputMint === WRAPPED_SOL_MINT && outputMint === USDC_MINT) ||
    (inputMint === USDC_MINT && outputMint === WRAPPED_SOL_MINT);
  if (!validPair) {
    throw new Error("Only native SOL and canonical USDC are supported");
  }
  const swap = build.swapInstruction;
  if (!swap || swap.programId !== JUPITER_PROGRAM || build.swapMode !== "ExactIn") {
    throw new Error("Unexpected Jupiter program or mode");
  }
  const encoded = swap.data;
  if (typeof encoded !== "string" || encoded.length > 128) {
    throw new Error("Jupiter payload exceeds the qualified layout");
  }
  const data = decodeBase64Strict(encoded);
  const decoded = decodeExactInput(data);
  if (
    build.inputMint !== inputMint ||
    build.outputMint !== outputMint ||
    decoded.inputAmount !== amount ||
    decoded.slippageBps !== slippageBps
  ) {
    throw new Error("Jupiter instruction does not match the requested swap");
  }
  if (
    build.inAmount !== decoded.inputAmount.toString() ||
    build.outAmount !== decoded.quotedOutput.toString() ||
    build.slippageBps !== decoded.slippageBps ||
    build.otherAmountThreshold !== decoded.minimumOutput.toString()
  ) {
    throw new Error("Jupiter quote differs from the encoded instruction");
  }
  return decoded;
}

export async function deriveAta(wallet: string, mint: string): Promise<Address> {
  const [pda] = await findAssociatedTokenPda({
    owner: address(wallet),
    tokenProgram: address(TOKEN_PROGRAM),
    mint: address(mint),
  });
  return pda;
}

export function decodeTokenAccountAmount(data: Uint8Array): bigint {
  if (data.length < 72) {
    throw new Error("Truncated SPL token account");
  }
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  return view.getBigUint64(64, true);
}

export function decodeAddressLookupTable(data: Uint8Array): readonly Address[] {
  if (data.length < 56 || (data.length - 56) % 32 !== 0) {
    throw new Error("Invalid AddressLookupTable account size");
  }
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  if (view.getUint32(0, true) !== 1) {
    throw new Error("Unexpected AddressLookupTable discriminator");
  }
  const decoder = getAddressDecoder();
  const addresses: Address[] = [];
  for (let offset = 56; offset < data.length; offset += 32) {
    addresses.push(decoder.decode(data.subarray(offset, offset + 32)));
  }
  return addresses;
}

export function bytesEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export function accountRole(isSigner: boolean, isWritable: boolean): AccountRole {
  if (isSigner && isWritable) return AccountRole.WRITABLE_SIGNER;
  if (isSigner) return AccountRole.READONLY_SIGNER;
  if (isWritable) return AccountRole.WRITABLE;
  return AccountRole.READONLY;
}

function arrayEqual(a: readonly number[], b: readonly number[]): boolean {
  if (a.length !== b.length) return false;
  for (let i = 0; i < a.length; i++) {
    if (a[i] !== b[i]) return false;
  }
  return true;
}

export async function verifyWhirlpools(
  build: FixtureBuild,
  accounts: Readonly<Record<string, SnapshotAccountEntry | null | undefined>>,
  legs: readonly DecodedWhirlpoolLeg[],
): Promise<void> {
  const swap = build.swapInstruction.accounts;
  const keys = swap.map((meta) => meta.pubkey);
  if (keys.length < 10) {
    throw new Error("Truncated Jupiter fixed accounts");
  }
  const [owner, source, target, inputMint, outputMint, firstProgram, secondProgram] = keys;
  const expectedSource = await deriveAta(owner, inputMint);
  const expectedTarget = await deriveAta(owner, outputMint);
  if (
    owner !== build.taker ||
    inputMint !== build.inputMint ||
    outputMint !== build.outputMint ||
    firstProgram !== TOKEN_PROGRAM ||
    secondProgram !== TOKEN_PROGRAM ||
    source !== expectedSource ||
    target !== expectedTarget
  ) {
    throw new Error("Jupiter fixed accounts do not bind the reviewed wallet and mints");
  }
  if (keys[7] !== JUPITER_PROGRAM || keys[9] !== JUPITER_PROGRAM) {
    throw new Error("Unexpected Jupiter destination override");
  }
  if (!swap[0].isSigner || swap.slice(1).some((meta) => meta.isSigner)) {
    throw new Error("Unexpected Jupiter signer");
  }
  const fixedWritable = swap
    .slice(0, 10)
    .flatMap((meta, idx) => (meta.isWritable ? [idx] : []));
  if (!arrayEqual(fixedWritable, [1, 2])) {
    throw new Error("Unexpected writable Jupiter fixed account");
  }
  if (legs.length !== build.routePlan.length) {
    throw new Error("Route metadata disagrees with decoded leg count");
  }
  const addressDecoder = getAddressDecoder();
  const addressEncoder = getAddressEncoder();
  let offset = 10;
  for (let i = 0; i < legs.length; i++) {
    const leg = legs[i];
    const reported = build.routePlan[i];
    const length = leg.variant === WHIRLPOOL_V1_VARIANT ? 12 : 16;
    const group = keys.slice(offset, offset + length);
    if (group.length !== length || group[0] !== ORCA_WHIRLPOOL_PROGRAM) {
      throw new Error("Unexpected Whirlpool CPI account group");
    }
    const writable = swap
      .slice(offset, offset + length)
      .flatMap((meta, idx) => (meta.isWritable ? [idx] : []));
    const expectedWritable =
      leg.variant === WHIRLPOOL_V1_VARIANT
        ? [3, 4, 5, 6, 7, 8, 9, 10]
        : [5, 8, 9, 10, 11, 12, 13, 14, 15];
    if (!arrayEqual(writable, expectedWritable)) {
      throw new Error("Unexpected writable Whirlpool account");
    }
    let authority: string;
    let pool: string;
    let ownerA: string;
    let vaultA: string;
    let ownerB: string;
    let vaultB: string;
    let mintA: string | undefined;
    let mintB: string | undefined;
    if (leg.variant === WHIRLPOOL_V1_VARIANT) {
      const tokenProgram = group[1];
      if (tokenProgram !== TOKEN_PROGRAM) {
        throw new Error("Unexpected Whirlpool token program");
      }
      authority = group[2];
      pool = group[3];
      ownerA = group[4];
      vaultA = group[5];
      ownerB = group[6];
      vaultB = group[7];
    } else {
      const tokenA = group[1];
      const tokenB = group[2];
      const memo = group[3];
      if (tokenA !== TOKEN_PROGRAM || tokenB !== TOKEN_PROGRAM || memo !== MEMO_PROGRAM) {
        throw new Error("Unsupported Whirlpool v2 token programs");
      }
      authority = group[4];
      pool = group[5];
      mintA = group[6];
      mintB = group[7];
      ownerA = group[8];
      vaultA = group[9];
      ownerB = group[10];
      vaultB = group[11];
    }
    const state = Object.hasOwn(accounts, pool) ? accounts[pool] : undefined;
    if (!state || state.owner !== ORCA_WHIRLPOOL_PROGRAM) {
      throw new Error("Whirlpool state missing or owned by another program");
    }
    const poolBytes = decodeBase64Strict(state.data[0]);
    if (poolBytes.length < 245 || !bytesEqual(poolBytes.subarray(0, 8), WHIRLPOOL_DISCRIMINATOR)) {
      throw new Error("Unrecognized Whirlpool account layout");
    }
    const actualMintA = addressDecoder.decode(poolBytes.subarray(101, 133));
    const actualVaultA = addressDecoder.decode(poolBytes.subarray(133, 165));
    const actualMintB = addressDecoder.decode(poolBytes.subarray(181, 213));
    const actualVaultB = addressDecoder.decode(poolBytes.subarray(213, 245));
    if (leg.variant === WHIRLPOOL_V2_VARIANT && (mintA !== actualMintA || mintB !== actualMintB)) {
      throw new Error("Whirlpool mint accounts differ from pool state");
    }
    const [expectedMintA, expectedOwnerA, expectedMintB, expectedOwnerB] = leg.aToB
      ? [inputMint, source, outputMint, target]
      : [outputMint, target, inputMint, source];
    if (
      actualMintA !== expectedMintA ||
      ownerA !== expectedOwnerA ||
      actualMintB !== expectedMintB ||
      ownerB !== expectedOwnerB ||
      authority !== owner ||
      vaultA !== actualVaultA ||
      vaultB !== actualVaultB
    ) {
      throw new Error("Whirlpool pool, vault, or user account mismatch");
    }
    for (const [vaultKey, mintKey] of [
      [vaultA, actualMintA],
      [vaultB, actualMintB],
    ] as const) {
      const vaultAcc = Object.hasOwn(accounts, vaultKey) ? accounts[vaultKey] : undefined;
      if (!vaultAcc || vaultAcc.owner !== TOKEN_PROGRAM) {
        throw new Error("Whirlpool vault has unexpected owner");
      }
      const tokenData = decodeBase64Strict(vaultAcc.data[0]);
      const expectedPrefix = new Uint8Array(64);
      expectedPrefix.set(addressEncoder.encode(address(mintKey)), 0);
      expectedPrefix.set(addressEncoder.encode(address(pool)), 32);
      if (tokenData.length < 64 || !bytesEqual(tokenData.subarray(0, 64), expectedPrefix)) {
        throw new Error("Whirlpool vault mint or authority differs from pool");
      }
    }
    if (
      reported.bps !== leg.bps ||
      reported.swapInfo.ammKey !== pool ||
      reported.swapInfo.inputMint !== inputMint ||
      reported.swapInfo.outputMint !== outputMint
    ) {
      throw new Error("Route metadata disagrees with the onchain account path");
    }
    offset += length;
  }
  if (offset !== keys.length) {
    throw new Error("Unexpected Whirlpool remaining accounts");
  }
}

export function decodeCanonicalMessage(messageBytes: Uint8Array): CompiledMessageWithLifetime {
  const decoder = getCompiledTransactionMessageDecoder();
  const encoder = getCompiledTransactionMessageEncoder();
  const compiled = decoder.decode(messageBytes);
  const reencoded = new Uint8Array(encoder.encode(compiled));
  if (!bytesEqual(reencoded, messageBytes)) {
    throw new Error("Non-canonical Solana transaction message bytes");
  }
  return compiled;
}

export function encodeCompiledMessage(compiled: CompiledMessageWithLifetime): Uint8Array {
  return new Uint8Array(getCompiledTransactionMessageEncoder().encode(compiled));
}

export function encodePubkeyAddress(raw32Bytes: Uint8Array): WalletAddress {
  const decoded = getAddressDecoder().decode(raw32Bytes);
  const wallet = parseWalletAddress(decoded);
  if (!wallet) {
    throw new Error("Invalid 32-byte Ed25519 public key");
  }
  return wallet;
}

export function makeTransactionWithSignature(
  messageBytes: Uint8Array,
  signer: Address,
  signatureBytes: Uint8Array,
): Transaction {
  if (signatureBytes.length !== 64) {
    throw new Error("Expected 64-byte Ed25519 signature");
  }
  const wire = new Uint8Array(1 + 64 + messageBytes.length);
  wire[0] = 1;
  wire.set(signatureBytes, 1);
  wire.set(messageBytes, 65);
  const tx = getTransactionDecoder().decode(wire);
  if (!Object.hasOwn(tx.signatures, signer)) {
    throw new Error("Transaction message fee payer does not match expected signer");
  }
  return tx;
}

export function encodeSignedTransactionWire(
  messageBytes: Uint8Array,
  _signer: WalletAddress,
  signatureBytes: Uint8Array,
): Uint8Array {
  if (signatureBytes.length !== 64) {
    throw new Error("Expected 64-byte Ed25519 signature");
  }
  const wire = new Uint8Array(1 + 64 + messageBytes.length);
  wire[0] = 1;
  wire.set(signatureBytes, 1);
  wire.set(messageBytes, 65);
  return wire;
}

export function normalizedSolanaMessageDigest(messageBytes: Uint8Array): MessageDigest {
  const compiled = decodeCanonicalMessage(messageBytes);
  const normalized: CompiledMessageWithLifetime = {
    ...compiled,
    lifetimeToken: ZERO_BLOCKHASH,
  };
  const encoded = new Uint8Array(getCompiledTransactionMessageEncoder().encode(normalized));
  return sha256Hex(encoded);
}

export function normalizedSolanaMessageDigestFromTransaction(signedBytes: Uint8Array): MessageDigest {
  const unpacked = unpackSignedTransaction(signedBytes);
  return normalizedSolanaMessageDigest(unpacked.messageBytes);
}

export function verifyEd25519Signature(
  signerAddress: string,
  message: Uint8Array,
  signatureBytes: Uint8Array,
): boolean {
  if (signatureBytes.length !== 64) return false;
  const pubBytes = new Uint8Array(getAddressEncoder().encode(address(signerAddress)));
  if (pubBytes.length !== 32) return false;
  const spki = Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubBytes)]);
  const publicKey = crypto.createPublicKey({ key: spki, format: "der", type: "spki" });
  return crypto.verify(null, message, publicKey, signatureBytes);
}

export function unpackSignedTransaction(rawBytes: Uint8Array): DecodedSignedTransaction {
  if (rawBytes.length === 0 || rawBytes.length > 1_232) {
    throw new Error("Signed transaction exceeds the Solana wire limit");
  }
  const txDecoder = getTransactionDecoder();
  const txEncoder = getTransactionEncoder();
  let transaction: Transaction;
  try {
    transaction = txDecoder.decode(rawBytes);
  } catch {
    throw new Error("Invalid signed transaction");
  }
  const reencoded = new Uint8Array(txEncoder.encode(transaction));
  if (!bytesEqual(reencoded, rawBytes)) {
    throw new Error("Expected canonical wire bytes and one signature");
  }
  const sigEntries = Object.entries(transaction.signatures);
  if (sigEntries.length !== 1) {
    throw new Error("Expected canonical wire bytes and one signature");
  }
  const [signerKey, sigValue] = sigEntries[0];
  if (!sigValue || sigValue.length !== 64) {
    throw new Error("Invalid signed transaction");
  }
  const messageBytes = new Uint8Array(transaction.messageBytes);
  const compiledMessage = decodeCanonicalMessage(messageBytes);
  if (
    compiledMessage.version !== 0 ||
    compiledMessage.header.numSignerAccounts !== 1 ||
    compiledMessage.staticAccounts.length === 0 ||
    compiledMessage.staticAccounts[0] !== signerKey
  ) {
    throw new Error("Expected a v0 transaction with one sole signer and payer");
  }
  const signer = parseWalletAddress(signerKey);
  if (!signer) {
    throw new Error("Invalid signer public key");
  }
  const signatureBytes = new Uint8Array(sigValue);
  if (!verifyEd25519Signature(signer, messageBytes, signatureBytes)) {
    throw new Error("Invalid signed transaction");
  }
  const signatureBase58 = getBase58Decoder().decode(signatureBytes);
  return {
    transaction,
    rawBytes: new Uint8Array(rawBytes),
    messageBytes,
    compiledMessage,
    signer,
    signatureBase58,
    signatureBytes,
    recentBlockhash: String(compiledMessage.lifetimeToken),
  };
}

export function unpackSignedTransactionBase64(encoded: string): DecodedSignedTransaction {
  if (typeof encoded !== "string" || encoded.length > 1_648) {
    throw new Error("Signed transaction exceeds the Solana wire limit");
  }
  const rawBytes = decodeBase64Strict(encoded);
  return unpackSignedTransaction(rawBytes);
}

export function resolveMessageAccounts(
  compiled: CompiledTransactionMessage,
  lookupTables: ReadonlyMap<string, readonly string[]>,
  onError: (message: string) => Error = (message) => new Error(message),
): readonly string[] {
  const accounts: string[] = [...compiled.staticAccounts];
  if (compiled.version === 0 && compiled.addressTableLookups) {
    const writable: string[] = [];
    const readonlyList: string[] = [];
    for (const lookup of compiled.addressTableLookups) {
      const table = lookupTables.get(lookup.lookupTableAddress);
      if (!table) {
        throw onError(`Unknown address lookup table ${lookup.lookupTableAddress}`);
      }
      for (const idx of lookup.writableIndexes) {
        if (idx < 0 || idx >= table.length) {
          throw onError("Address lookup table writable index out of bounds");
        }
        writable.push(table[idx]);
      }
      for (const idx of lookup.readonlyIndexes) {
        if (idx < 0 || idx >= table.length) {
          throw onError("Address lookup table readonly index out of bounds");
        }
        readonlyList.push(table[idx]);
      }
    }
    accounts.push(...writable, ...readonlyList);
  }
  return accounts;
}

export interface MintGrantParams {
  readonly messageBytes: Uint8Array;
  readonly lookupTables: ReadonlyMap<string, readonly string[]>;
  readonly tenantId?: TenantId;
  readonly agentId?: AgentId;
  readonly chainId?: string;
}

export async function mintGovernedSolanaSigningGrant(
  params: MintGrantParams,
): Promise<GovernedSolanaSigningGrant> {
  const compiled = decodeCanonicalMessage(params.messageBytes);
  if (
    compiled.version !== 0 ||
    compiled.header.numSignerAccounts !== 1 ||
    compiled.header.numReadonlySignerAccounts !== 0 ||
    compiled.staticAccounts.length === 0
  ) {
    throw new Error("Only single-signer v0 messages can mint a governed signing grant");
  }
  const signer = parseWalletAddress(compiled.staticAccounts[0]);
  if (!signer) {
    throw new Error("Invalid fee payer / signer address in transaction message");
  }
  const allAccounts = resolveMessageAccounts(compiled, params.lookupTables);
  const wsolAta = await deriveAta(signer, WRAPPED_SOL_MINT);
  const usdcAta = await deriveAta(signer, USDC_MINT);

  let decodedJupiter: DecodedExactInput | null = null;
  let decodedInputMint = "";
  let decodedOutputMint = "";
  let wsolClosed = false;
  let wrappedTransferAmount: bigint | null = null;

  for (const ix of compiled.instructions) {
    const program = allAccounts[ix.programAddressIndex];
    if (!program || !QUALIFIED_PROGRAMS.has(program)) {
      throw new Error("Transaction message invokes an unqualified program");
    }
    const ixAccounts = (ix.accountIndices ?? []).map((index) => {
      const key = allAccounts[index];
      if (!key) {
        throw new Error("Instruction account index out of bounds");
      }
      return key;
    });
    const ixData = ix.data ? new Uint8Array(ix.data) : new Uint8Array(0);

    if (program === COMPUTE_BUDGET_PROGRAM) {
      const validLimit = ixData.length === 5 && ixData[0] === 2;
      const validPrice = ixData.length === 9 && ixData[0] === 3;
      if (!validLimit && !validPrice) {
        throw new Error("Unsupported ComputeBudget instruction in swap message");
      }
      continue;
    }

    if (program === ATA_PROGRAM) {
      if (
        ixData.length !== 1 ||
        ixData[0] !== 1 ||
        ixAccounts.length !== 6 ||
        ixAccounts[0] !== signer ||
        ixAccounts[1] !== wsolAta ||
        ixAccounts[2] !== signer ||
        ixAccounts[3] !== WRAPPED_SOL_MINT ||
        ixAccounts[4] !== SYSTEM_PROGRAM ||
        ixAccounts[5] !== TOKEN_PROGRAM
      ) {
        throw new Error("Unsupported ATA instruction in swap message");
      }
      continue;
    }

    if (program === SYSTEM_PROGRAM) {
      if (
        ixData.length !== 12 ||
        ixAccounts.length !== 2 ||
        ixAccounts[0] !== signer ||
        ixAccounts[1] !== wsolAta
      ) {
        throw new Error("Unsupported System instruction in swap message");
      }
      const dv = new DataView(ixData.buffer, ixData.byteOffset, ixData.byteLength);
      if (dv.getUint32(0, true) !== 2) {
        throw new Error("Only System Transfer to wrapped SOL ATA is allowed");
      }
      wrappedTransferAmount = dv.getBigUint64(4, true);
      continue;
    }

    if (program === TOKEN_PROGRAM) {
      if (ixData.length === 1 && ixData[0] === 0x11 && ixAccounts.length === 1 && ixAccounts[0] === wsolAta) {
        continue;
      }
      if (
        ixData.length === 1 &&
        ixData[0] === 0x09 &&
        ixAccounts.length === 3 &&
        ixAccounts[0] === wsolAta &&
        ixAccounts[1] === signer &&
        ixAccounts[2] === signer
      ) {
        wsolClosed = true;
        continue;
      }
      throw new Error("Unsupported SPL Token instruction in swap message");
    }

    if (program === JUPITER_PROGRAM) {
      if (decodedJupiter !== null) {
        throw new Error("Multiple Jupiter instructions in a single swap message are unsupported");
      }
      const decoded = decodeExactInput(ixData);
      if (ixAccounts.length < 10) {
        throw new Error("Truncated Jupiter accounts in swap message");
      }
      const [owner, source, target, inputMint, outputMint, firstProg, secondProg] = ixAccounts;
      const validPair =
        (inputMint === WRAPPED_SOL_MINT && outputMint === USDC_MINT) ||
        (inputMint === USDC_MINT && outputMint === WRAPPED_SOL_MINT);
      if (!validPair) {
        throw new Error("Swap message mints are outside the qualified SOL/USDC pair");
      }
      const expectedSource = inputMint === WRAPPED_SOL_MINT ? wsolAta : usdcAta;
      const expectedTarget = outputMint === WRAPPED_SOL_MINT ? wsolAta : usdcAta;
      if (
        owner !== signer ||
        source !== expectedSource ||
        target !== expectedTarget ||
        firstProg !== TOKEN_PROGRAM ||
        secondProg !== TOKEN_PROGRAM ||
        ixAccounts[7] !== JUPITER_PROGRAM ||
        ixAccounts[9] !== JUPITER_PROGRAM
      ) {
        throw new Error("Jupiter fixed accounts do not match signer or derived ATAs");
      }
      let offset = 10;
      for (const leg of decoded.legs) {
        const len = leg.variant === WHIRLPOOL_V1_VARIANT ? 12 : 16;
        const group = ixAccounts.slice(offset, offset + len);
        if (group.length !== len || group[0] !== ORCA_WHIRLPOOL_PROGRAM) {
          throw new Error("Unexpected Whirlpool CPI account group in message");
        }
        const [expectedOwnerA, expectedOwnerB] = leg.aToB ? [source, target] : [target, source];
        if (leg.variant === WHIRLPOOL_V1_VARIANT) {
          if (
            group[1] !== TOKEN_PROGRAM ||
            group[2] !== signer ||
            group[4] !== expectedOwnerA ||
            group[6] !== expectedOwnerB
          ) {
            throw new Error("Whirlpool v1 CPI accounts do not match signer ATAs");
          }
        } else {
          if (
            group[1] !== TOKEN_PROGRAM ||
            group[2] !== TOKEN_PROGRAM ||
            group[3] !== MEMO_PROGRAM ||
            group[4] !== signer ||
            group[8] !== expectedOwnerA ||
            group[10] !== expectedOwnerB
          ) {
            throw new Error("Whirlpool v2 CPI accounts do not match signer ATAs");
          }
        }
        offset += len;
      }
      if (offset !== ixAccounts.length) {
        throw new Error("Unexpected trailing Jupiter accounts in swap message");
      }
      decodedJupiter = decoded;
      decodedInputMint = inputMint;
      decodedOutputMint = outputMint;
    }
  }

  if (decodedJupiter === null) {
    throw new Error("Transaction message does not contain a qualified Jupiter route_v2 swap");
  }
  if (!wsolClosed) {
    throw new Error("Transaction message must close the temporary wrapped SOL account");
  }
  if (decodedInputMint === WRAPPED_SOL_MINT) {
    if (wrappedTransferAmount !== decodedJupiter.inputAmount) {
      throw new Error("Wrapped SOL transfer amount differs from decoded Jupiter exact input");
    }
  } else if (wrappedTransferAmount !== null) {
    throw new Error("Unexpected SOL transfer in USDC-to-SOL swap message");
  }

  const executionPayloadDigest = sha256Hex(params.messageBytes);
  const messageDigest = normalizedSolanaMessageDigest(params.messageBytes);

  return Object.freeze({
    [GOVERNED_SOLANA_SIGNING_GRANT_BRAND]: true as const,
    tenantId: params.tenantId ?? asTenantId(STEWARD_DEFAULT_TENANT_ID),
    agentId: params.agentId ?? asAgentId(signer),
    chainId: params.chainId ?? "solana:offline-fixture",
    broadcast: false as const,
    executionPayloadDigest,
    messageDigest,
    signer,
    decodedInputMint,
    decodedOutputMint,
    decodedInputAmount: decodedJupiter.inputAmount.toString(),
    decodedMinimumOutput: decodedJupiter.minimumOutput.toString(),
    decodedSlippageBps: decodedJupiter.slippageBps,
    verificationTier: "strict-whirlpool-route-v2" as const,
  });
}
