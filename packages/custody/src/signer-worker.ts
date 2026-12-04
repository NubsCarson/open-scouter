import {
  createHash,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  sign,
  timingSafeEqual,
} from "node:crypto"
import type { EncryptedKeyPayload } from "@open-scouter/core"
import { defaultCustodyContext, KeyStore } from "./keystore.ts"

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex")
const MIN_V0_MESSAGE_BYTES = 69
const MAX_V0_MESSAGE_BYTES = 1167
const MAX_STDIN_BYTES = 64 * 1024
const STRICT_HEX_64_RE = /^[0-9a-fA-F]{64}$/
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/

interface WorkerRecord {
  readonly pubkey: string
  readonly salt: string
  readonly encrypted: EncryptedKeyPayload
}

interface WorkerRequest {
  readonly operation: unknown
  readonly owner: unknown
  readonly password: unknown
  readonly tenantId: unknown
  readonly sourceTenant: unknown
  readonly record: unknown
  readonly message: unknown
  readonly expectedExecutionDigest: unknown
  readonly expectedMessageDigest: unknown
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

function constantTimeHexEqual(a: string, b: string): boolean {
  const left = Buffer.from(a.toLowerCase(), "utf8")
  const right = Buffer.from(b.toLowerCase(), "utf8")
  return left.length === right.length && timingSafeEqual(left, right)
}

function readCanonicalCompactU16(
  bytes: Uint8Array,
  offset: number,
): { readonly value: number; readonly nextOffset: number } {
  if (offset >= bytes.length) throw new Error("Truncated compact-u16 in Solana message")
  const b0 = bytes[offset]
  if ((b0 & 0x80) === 0) return { value: b0, nextOffset: offset + 1 }
  if (offset + 1 >= bytes.length) throw new Error("Truncated compact-u16 in Solana message")
  const b1 = bytes[offset + 1]
  if ((b1 & 0x80) === 0) {
    if (b1 === 0) throw new Error("Non-canonical compact-u16 encoding in Solana message")
    return { value: (b0 & 0x7f) | (b1 << 7), nextOffset: offset + 2 }
  }
  if (offset + 2 >= bytes.length) throw new Error("Truncated compact-u16 in Solana message")
  const b2 = bytes[offset + 2]
  if ((b2 & 0x80) !== 0 || b2 === 0 || b2 > 0x03) {
    throw new Error("Invalid compact-u16 encoding in Solana message")
  }
  return {
    value: (b0 & 0x7f) | ((b1 & 0x7f) << 7) | (b2 << 14),
    nextOffset: offset + 3,
  }
}

function normalizedDigestHex(bytes: Uint8Array): string {
  const isV0 = (bytes[0] & 0x80) !== 0
  const headerOffset = isV0 ? 1 : 0
  if (isV0 && (bytes[0] & 0x7f) !== 0) {
    throw new Error("Unsupported Solana transaction message version")
  }
  const { value: keyCount, nextOffset } = readCanonicalCompactU16(bytes, headerOffset + 3)
  if (keyCount < 1) throw new Error("Solana message has no static keys")
  const blockhashStart = nextOffset + keyCount * 32
  const blockhashEnd = blockhashStart + 32
  if (blockhashEnd > bytes.length) throw new Error("Truncated Solana v0 message")
  const normalized = Uint8Array.from(bytes)
  normalized.fill(0, blockhashStart, blockhashEnd)
  return createHash("sha256").update(normalized).digest("hex")
}

function parseEncryptedPayload(raw: unknown): EncryptedKeyPayload {
  if (!isPlainRecord(raw)) {
    throw new Error("Malformed encrypted payload")
  }
  if (
    typeof raw.ciphertext !== "string" ||
    typeof raw.iv !== "string" ||
    typeof raw.tag !== "string" ||
    typeof raw.salt !== "string"
  ) {
    throw new Error("Malformed encrypted payload")
  }
  return {
    ciphertext: raw.ciphertext,
    iv: raw.iv,
    tag: raw.tag,
    salt: raw.salt,
  }
}

function parseRecord(raw: unknown): WorkerRecord {
  if (!isPlainRecord(raw)) {
    throw new Error("Missing custody record")
  }
  if (
    typeof raw.pubkey !== "string" ||
    !STRICT_HEX_64_RE.test(raw.pubkey) ||
    typeof raw.salt !== "string"
  ) {
    throw new Error("Malformed custody record")
  }
  return {
    pubkey: raw.pubkey.toLowerCase(),
    salt: raw.salt,
    encrypted: parseEncryptedPayload(raw.encrypted),
  }
}

function parseWorkerRequest(raw: unknown): WorkerRequest {
  if (!isPlainRecord(raw)) {
    throw new Error("Malformed worker request")
  }
  return {
    operation: raw.operation,
    owner: raw.owner,
    password: raw.password,
    tenantId: raw.tenantId,
    sourceTenant: raw.sourceTenant,
    record: raw.record,
    message: raw.message,
    expectedExecutionDigest: raw.expectedExecutionDigest,
    expectedMessageDigest: raw.expectedMessageDigest,
  }
}

async function readStdinText(): Promise<string> {
  const chunks: Buffer[] = []
  let total = 0
  for await (const chunk of process.stdin) {
    const buf = typeof chunk === "string" ? Buffer.from(chunk, "utf8") : Buffer.from(chunk as Uint8Array)
    total += buf.length
    if (total > MAX_STDIN_BYTES) {
      throw new Error("Worker input exceeds maximum allowed size")
    }
    chunks.push(buf)
  }
  return Buffer.concat(chunks).toString("utf8")
}

function decodeStrictSeedHex(decrypted: string): Buffer {
  if (!STRICT_HEX_64_RE.test(decrypted)) {
    throw new Error("Decrypted Ed25519 seed has invalid encoding")
  }
  return Buffer.from(decrypted, "hex")
}

function decodeStrictBase64(input: string): Buffer {
  if (input.length === 0 || input.length % 4 !== 0 || !STRICT_BASE64_RE.test(input)) {
    throw new Error("Invalid base64 Solana message encoding")
  }
  return Buffer.from(input, "base64")
}

function verifySoleSignerV0Bytes(bytes: Buffer, pubkey: string): void {
  if (
    bytes.length < MIN_V0_MESSAGE_BYTES ||
    bytes.length > MAX_V0_MESSAGE_BYTES ||
    bytes[0] !== 128 ||
    bytes[1] !== 1 ||
    bytes[2] !== 0
  ) {
    throw new Error("Expected a v0 message with the managed wallet as sole signer and payer")
  }
  const { value: keyCount, nextOffset } = readCanonicalCompactU16(bytes, 4)
  if (keyCount < 1 || keyCount >= 128 || bytes[3] > keyCount - 1) {
    throw new Error("Expected a v0 message with the managed wallet as sole signer and payer")
  }
  if (nextOffset + keyCount * 32 + 32 > bytes.length) {
    throw new Error("Expected a v0 message with the managed wallet as sole signer and payer")
  }
  const actualPubkey = bytes.subarray(nextOffset, nextOffset + 32).toString("hex")
  if (!constantTimeHexEqual(actualPubkey, pubkey)) {
    throw new Error("Expected a v0 message with the managed wallet as sole signer and payer")
  }
}

async function runWorker(): Promise<void> {
  const rawInput = await readStdinText()
  const payload = parseWorkerRequest(JSON.parse(rawInput))
  const {
    operation,
    owner,
    password,
    tenantId,
    sourceTenant,
    record,
    message,
    expectedExecutionDigest,
    expectedMessageDigest,
  } = payload

  if (typeof password !== "string" || password.length < 24 || typeof owner !== "string" || owner.length === 0) {
    throw new Error("Invalid local custody configuration")
  }
  const destinationTenant =
    typeof tenantId === "string" && tenantId.trim().length > 0
      ? tenantId.trim()
      : "open-scouter-offline"
  const context = defaultCustodyContext(owner, destinationTenant)

  const parsedRecord = operation === "create" ? undefined : parseRecord(record)
  const salt = parsedRecord ? parsedRecord.salt : randomBytes(32).toString("hex")
  const vault = new KeyStore(password, salt, "signing-vault", {
    nodeEnvironment: "production",
    allowLegacyDecryptFallback: false,
  })
  let seed: Buffer | null = null

  try {
    let readContext = context
    if (operation === "migrate" || operation === "rewrap") {
      if (typeof sourceTenant !== "string" || !sourceTenant.trim()) {
        throw new Error("An explicit source tenant is required for migration")
      }
      readContext = defaultCustodyContext(owner, sourceTenant.trim())
    }

    seed =
      operation === "create"
        ? randomBytes(32)
        : decodeStrictSeedHex(vault.decrypt(parsedRecord!.encrypted, readContext))

    if (seed.length !== 32) {
      throw new Error("Decrypted Ed25519 seed has invalid length")
    }
    const derKey = Buffer.concat([ED25519_PKCS8_PREFIX, seed])
    const key = createPrivateKey({ key: derKey, format: "der", type: "pkcs8" })
    derKey.fill(0)
    const pubkey = createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32).toString("hex")

    if (operation === "migrate" || operation === "rewrap" || operation === "verify") {
      if (!constantTimeHexEqual(pubkey, parsedRecord!.pubkey)) {
        throw new Error("Encrypted key does not match its recorded public key")
      }
      const response =
        operation === "verify"
          ? { pubkey }
          : { pubkey, salt, encrypted: vault.encrypt(seed.toString("hex"), context) }
      process.stdout.write(`${JSON.stringify(response)}\n`)
      return
    }
    if (operation === "create") {
      const response = { pubkey, salt, encrypted: vault.encrypt(seed.toString("hex"), context) }
      process.stdout.write(`${JSON.stringify(response)}\n`)
      return
    }
    if (operation === "sign" && constantTimeHexEqual(pubkey, parsedRecord!.pubkey) && typeof message === "string") {
      if (
        typeof expectedExecutionDigest !== "string" ||
        !STRICT_HEX_64_RE.test(expectedExecutionDigest) ||
        typeof expectedMessageDigest !== "string" ||
        !STRICT_HEX_64_RE.test(expectedMessageDigest)
      ) {
        throw new Error("Governed signing requires execution and normalized message digests")
      }
      const bytes = decodeStrictBase64(message)
      verifySoleSignerV0Bytes(bytes, pubkey)
      const actualExecutionDigest = createHash("sha256").update(bytes).digest("hex")
      if (!constantTimeHexEqual(actualExecutionDigest, expectedExecutionDigest)) {
        throw new Error("Message execution digest does not match signing grant")
      }
      const actualNormalizedDigest = normalizedDigestHex(bytes)
      if (!constantTimeHexEqual(actualNormalizedDigest, expectedMessageDigest)) {
        throw new Error("Normalized message digest does not match signing grant")
      }
      const signature = sign(null, bytes, key)
      const signedTransaction = Buffer.concat([Buffer.from([1]), signature, bytes]).toString("base64")
      process.stdout.write(
        `${JSON.stringify({ signed_transaction: signedTransaction, signature_hex: signature.toString("hex") })}\n`,
      )
      return
    }
    throw new Error("Unsupported local custody operation")
  } finally {
    if (seed) seed.fill(0)
    vault.destroy()
  }
}

runWorker().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : "Local custody operation failed"
  process.stderr.write(`${message}\n`)
  process.exitCode = 1
})
