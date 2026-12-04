import { createHash, timingSafeEqual } from "node:crypto"
import {
  FULL_BPS,
  GOVERNED_SOLANA_SIGNING_GRANT_BRAND,
  decodeBase58,
  encodeBase58,
  isMessageDigest,
  isWalletAddress,
  parseMessageDigest,
  parseWalletAddress,
  type AgentId,
  type GovernedSolanaSigningGrant,
  type MessageDigest,
  type TenantId,
  type WalletAddress,
} from "@open-scouter/core"

const MIN_V0_MESSAGE_BYTES = 69
const MAX_V0_MESSAGE_BYTES = 1167
const HEX_64_RE = /^[0-9a-fA-F]{64}$/
const POSITIVE_UINT_RE = /^[1-9][0-9]*$/
const NON_NEGATIVE_UINT_RE = /^[0-9]+$/

export function requireWalletAddress(value: string): WalletAddress {
  const parsed = parseWalletAddress(value)
  if (parsed === undefined) {
    throw new Error("Expected a valid 32-byte base58 Solana wallet address")
  }
  return parsed
}

export function requireMessageDigest(value: string): MessageDigest {
  const parsed = parseMessageDigest(value)
  if (parsed === undefined) {
    throw new Error("Expected a valid 64-character hex message digest")
  }
  return parsed
}

export function pubkeyHexToBase58(pubkeyHex: string): WalletAddress {
  if (!HEX_64_RE.test(pubkeyHex)) {
    throw new Error("Expected a 32-byte hex public key")
  }
  const bytes = new Uint8Array(32)
  for (let i = 0; i < 32; i++) {
    bytes[i] = Number.parseInt(pubkeyHex.slice(i * 2, i * 2 + 2), 16)
  }
  return requireWalletAddress(encodeBase58(bytes))
}

export function pubkeyBase58ToHex(address: string): string {
  const bytes = decodeBase58(address)
  if (bytes.length !== 32) {
    throw new Error("Expected a 32-byte Solana public key")
  }
  let hex = ""
  for (let i = 0; i < bytes.length; i++) {
    hex += bytes[i].toString(16).padStart(2, "0")
  }
  return hex
}

function readCanonicalCompactU16(
  bytes: Uint8Array,
  offset: number,
): { readonly value: number; readonly nextOffset: number } {
  if (offset >= bytes.length) {
    throw new Error("Truncated compact-u16 in Solana message")
  }
  const b0 = bytes[offset]
  if ((b0 & 0x80) === 0) {
    return { value: b0, nextOffset: offset + 1 }
  }
  if (offset + 1 >= bytes.length) {
    throw new Error("Truncated compact-u16 in Solana message")
  }
  const b1 = bytes[offset + 1]
  if ((b1 & 0x80) === 0) {
    if (b1 === 0) {
      throw new Error("Non-canonical compact-u16 encoding in Solana message")
    }
    return { value: (b0 & 0x7f) | (b1 << 7), nextOffset: offset + 2 }
  }
  if (offset + 2 >= bytes.length) {
    throw new Error("Truncated compact-u16 in Solana message")
  }
  const b2 = bytes[offset + 2]
  if ((b2 & 0x80) !== 0 || b2 === 0 || b2 > 0x03) {
    throw new Error("Invalid compact-u16 encoding in Solana message")
  }
  return {
    value: (b0 & 0x7f) | ((b1 & 0x7f) << 7) | (b2 << 14),
    nextOffset: offset + 3,
  }
}

function constantTimeHexEqual(a: string, b: string): boolean {
  const left = Buffer.from(a.toLowerCase(), "utf8")
  const right = Buffer.from(b.toLowerCase(), "utf8")
  return left.length === right.length && timingSafeEqual(left, right)
}

export function sha256BytesHex(bytes: Uint8Array): MessageDigest {
  return requireMessageDigest(createHash("sha256").update(bytes).digest("hex"))
}

export function verifySolanaV0SoleSignerMessage(
  messageBytes: Uint8Array,
  expectedSignerHex: string,
): void {
  if (!HEX_64_RE.test(expectedSignerHex)) {
    throw new Error("Expected a 32-byte hex public key")
  }
  if (
    messageBytes.length < MIN_V0_MESSAGE_BYTES ||
    messageBytes.length > MAX_V0_MESSAGE_BYTES ||
    messageBytes[0] !== 128 ||
    messageBytes[1] !== 1 ||
    messageBytes[2] !== 0
  ) {
    throw new Error("Expected a v0 message with the managed wallet as sole signer and payer")
  }
  const { value: keyCount, nextOffset } = readCanonicalCompactU16(messageBytes, 4)
  if (keyCount < 1 || keyCount >= 128 || messageBytes[3] > keyCount - 1) {
    throw new Error("Expected a v0 message with the managed wallet as sole signer and payer")
  }
  const blockhashEnd = nextOffset + keyCount * 32 + 32
  if (blockhashEnd > messageBytes.length) {
    throw new Error("Expected a v0 message with the managed wallet as sole signer and payer")
  }
  const actualHex = Buffer.from(messageBytes.subarray(nextOffset, nextOffset + 32)).toString("hex")
  if (!constantTimeHexEqual(actualHex, expectedSignerHex)) {
    throw new Error("Expected a v0 message with the managed wallet as sole signer and payer")
  }
}

export function extractStaticV0ProgramIds(messageBytes: Uint8Array): readonly string[] {
  if (
    messageBytes.length < MIN_V0_MESSAGE_BYTES ||
    messageBytes.length > MAX_V0_MESSAGE_BYTES ||
    messageBytes[0] !== 128
  ) {
    throw new Error("Expected a Solana v0 transaction message")
  }
  const numRequiredSignatures = messageBytes[1]
  const numReadonlyUnsigned = messageBytes[3]
  const { value: keyCount, nextOffset: keysStart } = readCanonicalCompactU16(messageBytes, 4)
  if (
    keyCount < 1 ||
    numRequiredSignatures > keyCount ||
    numReadonlyUnsigned > keyCount - numRequiredSignatures
  ) {
    throw new Error("Invalid Solana v0 message header")
  }
  const blockhashEnd = keysStart + keyCount * 32 + 32
  if (blockhashEnd >= messageBytes.length) {
    throw new Error("Truncated Solana v0 message before instructions")
  }
  const { value: instructionCount, nextOffset: ixStart } = readCanonicalCompactU16(
    messageBytes,
    blockhashEnd,
  )
  let pos = ixStart
  const seen = new Set<string>()
  const programIds: string[] = []
  for (let i = 0; i < instructionCount; i++) {
    if (pos >= messageBytes.length) {
      throw new Error("Truncated Solana v0 instruction")
    }
    const programIdIndex = messageBytes[pos++]
    if (programIdIndex >= keyCount) {
      throw new Error("Instruction program index exceeds static account keys")
    }
    const keyStart = keysStart + programIdIndex * 32
    const programId = encodeBase58(messageBytes.subarray(keyStart, keyStart + 32))
    if (!seen.has(programId)) {
      seen.add(programId)
      programIds.push(programId)
    }
    const { value: accountCount, nextOffset: accountsStart } = readCanonicalCompactU16(
      messageBytes,
      pos,
    )
    pos = accountsStart + accountCount
    if (pos > messageBytes.length) {
      throw new Error("Truncated Solana v0 instruction accounts")
    }
    const { value: dataLength, nextOffset: dataStart } = readCanonicalCompactU16(
      messageBytes,
      pos,
    )
    pos = dataStart + dataLength
    if (pos > messageBytes.length) {
      throw new Error("Truncated Solana v0 instruction data")
    }
  }
  return programIds
}

export function normalizedSolanaMessageDigest(messageBytes: Uint8Array): MessageDigest {
  if (messageBytes.length < 4) {
    throw new Error("Solana message is too short")
  }
  const isV0 = (messageBytes[0] & 0x80) !== 0
  const headerOffset = isV0 ? 1 : 0
  if (isV0 && (messageBytes[0] & 0x7f) !== 0) {
    throw new Error("Unsupported Solana transaction message version")
  }
  const keysOffset = headerOffset + 3
  const { value: keyCount, nextOffset } = readCanonicalCompactU16(messageBytes, keysOffset)
  if (keyCount < 1) {
    throw new Error("Solana message must contain at least one account key")
  }
  const blockhashStart = nextOffset + keyCount * 32
  const blockhashEnd = blockhashStart + 32
  if (blockhashEnd > messageBytes.length) {
    throw new Error("Solana message is truncated before recent blockhash")
  }
  const normalized = Uint8Array.from(messageBytes)
  normalized.fill(0, blockhashStart, blockhashEnd)
  return requireMessageDigest(createHash("sha256").update(normalized).digest("hex"))
}

export interface MintGovernedGrantInput {
  readonly tenantId: TenantId
  readonly agentId: AgentId
  readonly chainId: string
  readonly messageBytes: Uint8Array
  readonly signer: WalletAddress
  readonly decodedInputMint: string
  readonly decodedOutputMint: string
  readonly decodedInputAmount: string
  readonly decodedMinimumOutput: string
  readonly decodedSlippageBps: number
}

export function mintGovernedSolanaSigningGrant(
  input: MintGovernedGrantInput,
): GovernedSolanaSigningGrant {
  const signerHex = pubkeyBase58ToHex(input.signer)
  verifySolanaV0SoleSignerMessage(input.messageBytes, signerHex)
  const executionPayloadDigest = sha256BytesHex(input.messageBytes)
  const messageDigest = normalizedSolanaMessageDigest(input.messageBytes)
  const grant: GovernedSolanaSigningGrant = Object.freeze({
    [GOVERNED_SOLANA_SIGNING_GRANT_BRAND]: true as const,
    tenantId: input.tenantId,
    agentId: input.agentId,
    chainId: input.chainId,
    broadcast: false as const,
    executionPayloadDigest,
    messageDigest,
    signer: input.signer,
    decodedInputMint: input.decodedInputMint,
    decodedOutputMint: input.decodedOutputMint,
    decodedInputAmount: input.decodedInputAmount,
    decodedMinimumOutput: input.decodedMinimumOutput,
    decodedSlippageBps: input.decodedSlippageBps,
  })
  if (!isGovernedSolanaSigningGrant(grant)) {
    throw new Error("Invalid governed Solana signing grant fields")
  }
  return grant
}

export function isGovernedSolanaSigningGrant(
  value: unknown,
): value is GovernedSolanaSigningGrant {
  if (value === null || typeof value !== "object") return false
  const record = value as Record<PropertyKey, unknown>
  if (record[GOVERNED_SOLANA_SIGNING_GRANT_BRAND] !== true || record.broadcast !== false) {
    return false
  }
  return (
    typeof record.tenantId === "string" &&
    record.tenantId.length > 0 &&
    typeof record.agentId === "string" &&
    record.agentId.length > 0 &&
    typeof record.chainId === "string" &&
    record.chainId.length > 0 &&
    isWalletAddress(record.signer) &&
    isMessageDigest(record.executionPayloadDigest) &&
    isMessageDigest(record.messageDigest) &&
    typeof record.decodedInputMint === "string" &&
    record.decodedInputMint.length > 0 &&
    typeof record.decodedOutputMint === "string" &&
    record.decodedOutputMint.length > 0 &&
    typeof record.decodedInputAmount === "string" &&
    POSITIVE_UINT_RE.test(record.decodedInputAmount) &&
    typeof record.decodedMinimumOutput === "string" &&
    NON_NEGATIVE_UINT_RE.test(record.decodedMinimumOutput) &&
    typeof record.decodedSlippageBps === "number" &&
    Number.isSafeInteger(record.decodedSlippageBps) &&
    record.decodedSlippageBps >= 0 &&
    record.decodedSlippageBps < FULL_BPS
  )
}

export function verifyGrantMatchesMessage(
  grant: GovernedSolanaSigningGrant,
  messageBytes: Uint8Array,
  expectedSigner: WalletAddress,
): void {
  if (!isGovernedSolanaSigningGrant(grant)) {
    throw new Error("Invalid governed Solana signing grant")
  }
  if (grant.signer !== expectedSigner) {
    throw new Error("Governed signing grant signer does not match managed wallet")
  }
  const signerHex = pubkeyBase58ToHex(expectedSigner)
  verifySolanaV0SoleSignerMessage(messageBytes, signerHex)
  const executionDigest = sha256BytesHex(messageBytes)
  if (!constantTimeHexEqual(grant.executionPayloadDigest, executionDigest)) {
    throw new Error("Message execution digest does not match governed signing grant")
  }
  const normalizedDigest = normalizedSolanaMessageDigest(messageBytes)
  if (!constantTimeHexEqual(grant.messageDigest, normalizedDigest)) {
    throw new Error("Normalized message digest does not match governed signing grant")
  }
}
