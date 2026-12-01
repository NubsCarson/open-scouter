import { createHash, createPrivateKey, createPublicKey, randomBytes, sign } from "node:crypto"
import type { EncryptedKeyPayload } from "@open-scouter/core"
import { defaultCustodyContext, KeyStore } from "./keystore.ts"

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex")
const MIN_V0_MESSAGE_BYTES = 37
const MAX_V0_MESSAGE_BYTES = 1167

interface WorkerRecord {
  readonly pubkey: string
  readonly salt: string
  readonly encrypted: EncryptedKeyPayload
}

interface WorkerRequest {
  readonly operation?: unknown
  readonly owner?: unknown
  readonly password?: unknown
  readonly tenantId?: unknown
  readonly sourceTenant?: unknown
  readonly record?: unknown
  readonly message?: unknown
  readonly expectedExecutionDigest?: unknown
  readonly expectedMessageDigest?: unknown
}

function readCompactU16(bytes: Uint8Array, offset: number): { readonly value: number; readonly nextOffset: number } {
  let value = 0
  let shift = 0
  let pos = offset
  for (let i = 0; i < 3; i++) {
    if (pos >= bytes.length) throw new Error("Truncated compact-u16 in Solana message")
    const byte = bytes[pos++]
    value |= (byte & 0x7f) << shift
    if ((byte & 0x80) === 0) return { value, nextOffset: pos }
    shift += 7
  }
  throw new Error("Invalid compact-u16 encoding in Solana message")
}

function normalizedDigestHex(bytes: Uint8Array): string {
  const isV0 = (bytes[0] & 0x80) !== 0
  const headerOffset = isV0 ? 1 : 0
  const { value: keyCount, nextOffset } = readCompactU16(bytes, headerOffset + 3)
  const blockhashStart = nextOffset + keyCount * 32
  const blockhashEnd = blockhashStart + 32
  if (blockhashEnd > bytes.length) throw new Error("Truncated Solana v0 message")
  const normalized = Uint8Array.from(bytes)
  normalized.fill(0, blockhashStart, blockhashEnd)
  return createHash("sha256").update(normalized).digest("hex")
}

function parseRecord(raw: unknown): WorkerRecord {
  if (raw === null || typeof raw !== "object" || Array.isArray(raw)) {
    throw new Error("Missing custody record")
  }
  const obj = raw as Record<string, unknown>
  if (
    typeof obj.pubkey !== "string" ||
    typeof obj.salt !== "string" ||
    obj.encrypted === null ||
    typeof obj.encrypted !== "object" ||
    Array.isArray(obj.encrypted)
  ) {
    throw new Error("Malformed custody record")
  }
  return {
    pubkey: obj.pubkey,
    salt: obj.salt,
    encrypted: obj.encrypted as EncryptedKeyPayload,
  }
}

async function readStdinText(): Promise<string> {
  const chunks: Buffer[] = []
  for await (const chunk of process.stdin) {
    chunks.push(typeof chunk === "string" ? Buffer.from(chunk, "utf8") : (chunk as Buffer))
  }
  return Buffer.concat(chunks).toString("utf8")
}

async function runWorker(): Promise<void> {
  const rawInput = await readStdinText()
  const payload = JSON.parse(rawInput) as WorkerRequest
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

  if (operation === "migrate" || operation === "rewrap") {
    if (typeof sourceTenant !== "string" || !sourceTenant.trim()) {
      vault.destroy()
      throw new Error("An explicit source tenant is required for migration")
    }
  }
  const readContext =
    operation === "migrate" || operation === "rewrap"
      ? defaultCustodyContext(owner, (sourceTenant as string).trim())
      : context

  const seed =
    operation === "create"
      ? randomBytes(32)
      : Buffer.from(vault.decrypt(parsedRecord!.encrypted, readContext), "hex")

  try {
    if (seed.length !== 32) {
      throw new Error("Decrypted Ed25519 seed has invalid length")
    }
    const derKey = Buffer.concat([ED25519_PKCS8_PREFIX, seed])
    const key = createPrivateKey({ key: derKey, format: "der", type: "pkcs8" })
    derKey.fill(0)
    const pubkey = createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32).toString("hex")

    if (operation === "migrate" || operation === "rewrap" || operation === "verify") {
      if (pubkey !== parsedRecord!.pubkey) {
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
    if (operation === "sign" && pubkey === parsedRecord!.pubkey && typeof message === "string") {
      const bytes = Buffer.from(message, "base64")
      if (
        bytes.length < MIN_V0_MESSAGE_BYTES ||
        bytes.length > MAX_V0_MESSAGE_BYTES ||
        bytes[0] !== 128 ||
        bytes[1] !== 1 ||
        bytes[2] !== 0 ||
        bytes[4] >= 128 ||
        bytes[4] < 1 ||
        bytes.subarray(5, 37).toString("hex") !== pubkey
      ) {
        throw new Error("Expected a v0 message with the managed wallet as sole signer and payer")
      }
      if (typeof expectedExecutionDigest === "string") {
        const actualExecutionDigest = createHash("sha256").update(bytes).digest("hex")
        if (actualExecutionDigest !== expectedExecutionDigest) {
          throw new Error("Message execution digest does not match signing grant")
        }
      }
      if (typeof expectedMessageDigest === "string") {
        const actualNormalizedDigest = normalizedDigestHex(bytes)
        if (actualNormalizedDigest !== expectedMessageDigest) {
          throw new Error("Normalized message digest does not match signing grant")
        }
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
    seed.fill(0)
    vault.destroy()
  }
}

runWorker().catch((error: unknown) => {
  const message = error instanceof Error ? error.message : "Local custody operation failed"
  process.stderr.write(`${message}\n`)
  process.exitCode = 1
})
