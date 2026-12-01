import { createCipheriv, createDecipheriv, randomBytes, scryptSync } from "node:crypto"
import type { EncryptedKeyPayload, StewardKeyDomain } from "@open-scouter/core"
import { decodeKdfSalt } from "./kdf-salt.ts"

export interface KeystoreContext {
  readonly tenantId?: string
  readonly agentId?: string
  readonly chainFamily?: string
  readonly name?: string
  readonly venue?: string
  readonly version?: string
}

export interface KeyStoreRuntimeOptions {
  readonly nodeEnvironment?: string
  readonly allowLegacyDecryptFallback?: boolean
}

const STRICT_HEX_EVEN_RE = /^(?:[0-9a-fA-F]{2})+$/

function decodeStrictHex(value: string, label: string, expectedBytes?: number): Buffer {
  if (typeof value !== "string" || !STRICT_HEX_EVEN_RE.test(value)) {
    throw new Error(`Invalid hexadecimal encoding for ${label}`)
  }
  const buf = Buffer.from(value, "hex")
  if (expectedBytes !== undefined && buf.length !== expectedBytes) {
    throw new Error(`Unexpected byte length for ${label}`)
  }
  return buf
}

export function aadForContext(context?: KeystoreContext): Buffer | null {
  if (!context) return null
  const normalized = {
    agentId: context.agentId ?? "",
    chainFamily: context.chainFamily ?? "",
    name: context.name ?? "",
    tenantId: context.tenantId ?? "",
    venue: context.venue ?? "",
    version: context.version ?? "",
  }
  return Buffer.from(`steward-keystore-v2:${JSON.stringify(normalized)}`, "utf8")
}

export function defaultCustodyContext(
  owner: string,
  tenantId = "open-scouter-offline",
  name = "offline-fixture",
): KeystoreContext {
  return {
    tenantId,
    agentId: owner,
    chainFamily: "solana",
    name,
  }
}

export class KeyStore {
  private readonly masterKey: Buffer
  private readonly nodeEnvironment: string
  private readonly allowLegacyDecryptFallback: boolean

  constructor(
    masterPassword: string,
    masterSalt?: string,
    domain?: StewardKeyDomain,
    options?: KeyStoreRuntimeOptions,
  ) {
    if (typeof masterPassword !== "string" || masterPassword.length === 0) {
      throw new Error("Master password is required")
    }
    this.nodeEnvironment = options?.nodeEnvironment ?? process.env.NODE_ENV ?? "production"
    this.allowLegacyDecryptFallback = options?.allowLegacyDecryptFallback ?? false

    const envSalt = masterSalt ?? process.env.STEWARD_KDF_SALT
    let salt: Buffer
    if (envSalt !== undefined && envSalt !== "") {
      salt = decodeKdfSalt(envSalt)
    } else {
      if (this.nodeEnvironment === "production") {
        throw new Error("STEWARD_KDF_SALT is required in production.")
      }
      salt = Buffer.from("steward-vault-v1")
    }

    const domainSalt = domain
      ? Buffer.from(`steward-kdf:${domain}:${salt.toString("hex")}`)
      : salt
    this.masterKey = scryptSync(masterPassword, domainSalt, 32)
  }

  encrypt(privateKey: string, context?: KeystoreContext): EncryptedKeyPayload {
    const iv = randomBytes(16)
    const salt = randomBytes(16)
    const derivedKey = scryptSync(this.masterKey, salt, 32)
    try {
      const cipher = createCipheriv("aes-256-gcm", derivedKey, iv)
      const aad = aadForContext(context)
      if (aad) cipher.setAAD(aad)
      let ciphertext = cipher.update(privateKey, "utf8", "hex")
      ciphertext += cipher.final("hex")
      const tag = cipher.getAuthTag()
      return {
        ciphertext,
        iv: iv.toString("hex"),
        tag: tag.toString("hex"),
        salt: salt.toString("hex"),
      }
    } finally {
      derivedKey.fill(0)
    }
  }

  decrypt(encrypted: EncryptedKeyPayload, context?: KeystoreContext): string {
    if (context) {
      try {
        return this.decryptWithContext(encrypted, context)
      } catch (error) {
        if (!this.canUseLegacyDecryptFallback()) throw error
      }
    }
    return this.decryptWithContext(encrypted)
  }

  destroy(): void {
    this.masterKey.fill(0)
  }

  private canUseLegacyDecryptFallback(): boolean {
    if (this.nodeEnvironment === "production") return false
    return this.allowLegacyDecryptFallback === true
  }

  private decryptWithContext(encrypted: EncryptedKeyPayload, context?: KeystoreContext): string {
    const iv = decodeStrictHex(encrypted.iv, "iv", 16)
    const salt = decodeStrictHex(encrypted.salt, "salt")
    if (salt.length < 16) {
      throw new Error("Encrypted payload salt must be at least 16 bytes")
    }
    const tag = decodeStrictHex(encrypted.tag, "tag", 16)
    if (typeof encrypted.ciphertext !== "string" || !STRICT_HEX_EVEN_RE.test(encrypted.ciphertext)) {
      throw new Error("Invalid hexadecimal encoding for ciphertext")
    }
    const derivedKey = scryptSync(this.masterKey, salt, 32)
    try {
      const decipher = createDecipheriv("aes-256-gcm", derivedKey, iv)
      const aad = aadForContext(context)
      if (aad) decipher.setAAD(aad)
      decipher.setAuthTag(tag)
      let plaintext = decipher.update(encrypted.ciphertext, "hex", "utf8")
      plaintext += decipher.final("utf8")
      return plaintext
    } finally {
      derivedKey.fill(0)
    }
  }
}
