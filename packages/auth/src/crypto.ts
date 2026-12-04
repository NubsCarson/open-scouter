import {
  createHash,
  createHmac,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  randomInt,
  sign,
  timingSafeEqual,
  verify,
} from "node:crypto"
import {
  chmodSync,
  existsSync,
  lstatSync,
  mkdirSync,
  readFileSync,
  writeFileSync,
} from "node:fs"
import { chmod, lstat, mkdir, readFile, writeFile } from "node:fs/promises"
import { join } from "node:path"
import {
  decodeBase58,
  encodeBase58,
  isWalletAddress,
  parseWalletAddress,
  type WalletAddress,
} from "@open-scouter/core"

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex")
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex")
const OPAQUE_SECRET_RE = /^[A-Za-z0-9_-]{43}$/
const STRICT_BASE64_RE = /^(?:[A-Za-z0-9+/]{4})*(?:[A-Za-z0-9+/]{2}==|[A-Za-z0-9+/]{3}=)?$/
const NAMESPACE_RE = /^[a-z0-9-]{1,80}$/

export interface SessionAssertionClaims {
  readonly userId: string
  readonly organizationId: string
  readonly telegramId: string
  readonly jti: string
  readonly iat: number
  readonly exp: number
}

export interface SessionSigner {
  createSession(
    userId: string,
    organizationId: string,
    meta: { readonly telegramId: string },
  ): Promise<{ readonly token: string }> | { readonly token: string }
  validateSession(
    assertion: string,
  ): Promise<SessionAssertionClaims | null> | (SessionAssertionClaims | null)
}

export function isValidSolanaPubkey(value: unknown): value is WalletAddress {
  return isWalletAddress(value)
}

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex")
}

export function generateOpaqueSecret(): string {
  return randomBytes(32).toString("base64url")
}

export function isValidOpaqueSecret(value: unknown): value is string {
  return typeof value === "string" && OPAQUE_SECRET_RE.test(value)
}

export function generateConfirmationCode(): string {
  return String(randomInt(100_000, 1_000_000))
}

export function generatePairingToken(): string {
  return randomBytes(18).toString("base64url")
}

export function generateChallengeNonce(): string {
  return randomBytes(24).toString("base64url")
}

export function generateWalletSessionToken(): string {
  return `ob2_${randomBytes(32).toString("base64url")}`
}

export function validateBrowserIdentityNamespace(namespace: string): string {
  if (typeof namespace !== "string" || !NAMESPACE_RE.test(namespace)) {
    throw new Error("Invalid browser identity namespace")
  }
  return namespace
}

export function formatWalletChallengeMessage(params: {
  readonly origin: string
  readonly wallet: WalletAddress
  readonly nonce: string
  readonly expiresAtSeconds: number
  readonly namespace?: string
}): string {
  const base =
    `Open Scouter local wallet sign-in\n` +
    `Origin: ${params.origin}\n` +
    `Wallet: ${params.wallet}\n` +
    `Nonce: ${params.nonce}\n` +
    `Expires: ${params.expiresAtSeconds}`
  if (params.namespace !== undefined) {
    validateBrowserIdentityNamespace(params.namespace)
    return `${base}\nNamespace: ${params.namespace}`
  }
  return base
}

export function verifySolanaEd25519Signature(
  walletBase58: string,
  message: string,
  signatureBase64: string,
): boolean {
  if (
    typeof walletBase58 !== "string" ||
    typeof message !== "string" ||
    typeof signatureBase64 !== "string" ||
    signatureBase64.length === 0 ||
    !STRICT_BASE64_RE.test(signatureBase64)
  ) {
    return false
  }
  try {
    const pubBytes = decodeBase58(walletBase58)
    if (pubBytes.length !== 32) return false
    const sigBytes = Buffer.from(signatureBase64, "base64")
    if (sigBytes.length !== 64) return false
    const pubKey = createPublicKey({
      key: Buffer.concat([ED25519_SPKI_PREFIX, Buffer.from(pubBytes)]),
      format: "der",
      type: "spki",
    })
    return verify(null, Buffer.from(message, "utf8"), pubKey, sigBytes)
  } catch {
    return false
  }
}

export function createSyntheticEd25519Identity(): {
  readonly wallet: WalletAddress
  readonly signMessage: (message: string) => string
} {
  const seed = randomBytes(32)
  const derKey = Buffer.concat([ED25519_PKCS8_PREFIX, seed])
  try {
    const privateKey = createPrivateKey({
      key: derKey,
      format: "der",
      type: "pkcs8",
    })
    const pubBytes = createPublicKey(privateKey).export({ format: "der", type: "spki" }).subarray(-32)
    const wallet = parseWalletAddress(encodeBase58(pubBytes))
    if (wallet === undefined) {
      throw new Error("Generated invalid synthetic Ed25519 public key")
    }
    return {
      wallet,
      signMessage(message: string): string {
        return sign(null, Buffer.from(message, "utf8"), privateKey).toString("base64")
      },
    }
  } finally {
    derKey.fill(0)
    seed.fill(0)
  }
}

async function assertPrivateDirAsync(dirPath: string): Promise<void> {
  await mkdir(dirPath, { recursive: true, mode: 0o700 })
  const stat = await lstat(dirPath)
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error("State directory must be a non-symlink directory")
  }
  await chmod(dirPath, 0o700)
}

function assertPrivateDirSync(dirPath: string): void {
  if (!existsSync(dirPath)) {
    mkdirSync(dirPath, { recursive: true, mode: 0o700 })
  }
  const stat = lstatSync(dirPath)
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error("State directory must be a non-symlink directory")
  }
  chmodSync(dirPath, 0o700)
}

async function readPrivateKeyFileAsync(keyPath: string): Promise<string> {
  const stat = await lstat(keyPath)
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error("Local session key path must be a regular non-symlink file")
  }
  await chmod(keyPath, 0o600)
  const existing = (await readFile(keyPath, "utf8")).trim()
  if (!isValidOpaqueSecret(existing)) {
    throw new Error("Invalid local session key")
  }
  return existing
}

function readPrivateKeyFileSync(keyPath: string): string {
  const stat = lstatSync(keyPath)
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error("Local session key path must be a regular non-symlink file")
  }
  chmodSync(keyPath, 0o600)
  const existing = readFileSync(keyPath, "utf8").trim()
  if (!isValidOpaqueSecret(existing)) {
    throw new Error("Invalid local session key")
  }
  return existing
}

function errnoCode(error: unknown): string | undefined {
  if (error !== null && typeof error === "object" && "code" in error) {
    const code = (error as { readonly code?: unknown }).code
    return typeof code === "string" ? code : undefined
  }
  return undefined
}

export async function localSessionKey(stateDir: string): Promise<string> {
  await assertPrivateDirAsync(stateDir)
  const keyPath = join(stateDir, "browser-session-key")
  try {
    return await readPrivateKeyFileAsync(keyPath)
  } catch (error) {
    if (errnoCode(error) !== "ENOENT") throw error
  }
  const key = generateOpaqueSecret()
  try {
    await writeFile(keyPath, key, { flag: "wx", mode: 0o600 })
    await chmod(keyPath, 0o600)
    return key
  } catch (error) {
    if (errnoCode(error) === "EEXIST") {
      return await readPrivateKeyFileAsync(keyPath)
    }
    throw error
  }
}

export function localSessionKeySync(stateDir: string): string {
  assertPrivateDirSync(stateDir)
  const keyPath = join(stateDir, "browser-session-key")
  if (existsSync(keyPath)) {
    return readPrivateKeyFileSync(keyPath)
  }
  const key = generateOpaqueSecret()
  try {
    writeFileSync(keyPath, key, { flag: "wx", mode: 0o600 })
    chmodSync(keyPath, 0o600)
    return key
  } catch (error) {
    if (errnoCode(error) === "EEXIST") {
      return readPrivateKeyFileSync(keyPath)
    }
    throw error
  }
}

export function createLocalHmacSessionSigner(
  signingKey: string,
  now: () => number = Date.now,
  ttlMs = 3_600_000,
): SessionSigner {
  if (!isValidOpaqueSecret(signingKey)) {
    throw new Error("Invalid local session signing key")
  }
  const headerB64 = Buffer.from(JSON.stringify({ alg: "HS256", typ: "JWT" }), "utf8").toString(
    "base64url",
  )

  return {
    createSession(userId, organizationId, meta) {
      const iatMs = now()
      const claims: SessionAssertionClaims = {
        userId,
        organizationId,
        telegramId: meta.telegramId,
        jti: randomBytes(16).toString("base64url"),
        iat: Math.floor(iatMs / 1000),
        exp: Math.ceil((iatMs + ttlMs) / 1000),
      }
      const payloadB64 = Buffer.from(JSON.stringify(claims), "utf8").toString("base64url")
      const signingInput = `${headerB64}.${payloadB64}`
      const mac = createHmac("sha256", signingKey).update(signingInput).digest("base64url")
      return { token: `${signingInput}.${mac}` }
    },
    validateSession(assertion) {
      if (typeof assertion !== "string") return null
      const parts = assertion.split(".")
      if (parts.length !== 3) return null
      const [h, p, sig] = parts
      if (h !== headerB64 || !p || !sig) return null
      const expectedMac = createHmac("sha256", signingKey)
        .update(`${h}.${p}`)
        .digest("base64url")
      const actualBuf = Buffer.from(sig, "utf8")
      const expectedBuf = Buffer.from(expectedMac, "utf8")
      if (actualBuf.length !== expectedBuf.length || !timingSafeEqual(actualBuf, expectedBuf)) {
        return null
      }
      try {
        const parsed: unknown = JSON.parse(Buffer.from(p, "base64url").toString("utf8"))
        if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) return null
        const obj = parsed as Record<string, unknown>
        if (
          typeof obj.userId !== "string" ||
          typeof obj.organizationId !== "string" ||
          typeof obj.telegramId !== "string" ||
          typeof obj.jti !== "string" ||
          typeof obj.iat !== "number" ||
          typeof obj.exp !== "number"
        ) {
          return null
        }
        if (now() >= obj.exp * 1000) return null
        return {
          userId: obj.userId,
          organizationId: obj.organizationId,
          telegramId: obj.telegramId,
          jti: obj.jti,
          iat: obj.iat,
          exp: obj.exp,
        }
      } catch {
        return null
      }
    },
  }
}
