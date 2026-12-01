import { createHash } from "node:crypto"
import {
  GOVERNED_SOLANA_SIGNING_GRANT_BRAND,
  type AgentId,
  type GovernedSolanaSigningGrant,
  type MessageDigest,
  type TenantId,
  type WalletAddress,
} from "@open-scouter/core"
import { pubkeyBase58ToHex } from "./base58.ts"

const MIN_V0_MESSAGE_BYTES = 37
const MAX_V0_MESSAGE_BYTES = 1167

function readCompactU16(bytes: Uint8Array, offset: number): { readonly value: number; readonly nextOffset: number } {
  let value = 0
  let shift = 0
  let pos = offset
  for (let i = 0; i < 3; i++) {
    if (pos >= bytes.length) {
      throw new Error("Truncated compact-u16 in Solana message")
    }
    const byte = bytes[pos++]
    value |= (byte & 0x7f) << shift
    if ((byte & 0x80) === 0) {
      return { value, nextOffset: pos }
    }
    shift += 7
  }
  throw new Error("Invalid compact-u16 encoding in Solana message")
}

export function sha256BytesHex(bytes: Uint8Array): MessageDigest {
  return createHash("sha256").update(bytes).digest("hex") as MessageDigest
}

export function verifySolanaV0SoleSignerMessage(
  messageBytes: Uint8Array,
  expectedSignerHex: string,
): void {
  if (
    messageBytes.length < MIN_V0_MESSAGE_BYTES ||
    messageBytes.length > MAX_V0_MESSAGE_BYTES ||
    messageBytes[0] !== 128 ||
    messageBytes[1] !== 1 ||
    messageBytes[2] !== 0 ||
    messageBytes[4] >= 128 ||
    messageBytes[4] < 1
  ) {
    throw new Error("Expected a v0 message with the managed wallet as sole signer and payer")
  }
  const actualHex = Buffer.from(messageBytes.subarray(5, 37)).toString("hex")
  if (actualHex !== expectedSignerHex.toLowerCase()) {
    throw new Error("Expected a v0 message with the managed wallet as sole signer and payer")
  }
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
  const { value: keyCount, nextOffset } = readCompactU16(messageBytes, keysOffset)
  const blockhashStart = nextOffset + keyCount * 32
  const blockhashEnd = blockhashStart + 32
  if (blockhashEnd > messageBytes.length) {
    throw new Error("Solana message is truncated before recent blockhash")
  }
  const normalized = Uint8Array.from(messageBytes)
  normalized.fill(0, blockhashStart, blockhashEnd)
  return createHash("sha256").update(normalized).digest("hex") as MessageDigest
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
  return Object.freeze({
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
}

export function isGovernedSolanaSigningGrant(
  value: unknown,
): value is GovernedSolanaSigningGrant {
  if (value === null || typeof value !== "object") return false
  const record = value as Record<PropertyKey, unknown>
  return record[GOVERNED_SOLANA_SIGNING_GRANT_BRAND] === true && record.broadcast === false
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
  if (grant.executionPayloadDigest !== executionDigest) {
    throw new Error("Message execution digest does not match governed signing grant")
  }
  const normalizedDigest = normalizedSolanaMessageDigest(messageBytes)
  if (grant.messageDigest !== normalizedDigest) {
    throw new Error("Normalized message digest does not match governed signing grant")
  }
}
