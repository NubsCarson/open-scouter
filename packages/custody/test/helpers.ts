import {
  createCipheriv,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  scryptSync,
  verify,
} from "node:crypto"
import { mkdtempSync, rmSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { DatabaseSync } from "node:sqlite"
import {
  JUPITER_PROGRAM,
  type EncryptedKeyPayload,
  type StewardWalletRecord,
  type WalletAddress,
} from "@open-scouter/core"
import { encodeBase58, pubkeyBase58ToHex } from "../src/index.vibe"

const ED25519_PKCS8_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex")
const ED25519_SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex")

export function makeSyntheticWalletAddress(): WalletAddress {
  const seed = randomBytes(32)
  const key = createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  })
  const pub = createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32)
  return encodeBase58(pub) as WalletAddress
}

export function buildV0SolanaMessage(params: {
  readonly payer: WalletAddress
  readonly programId?: string
  readonly blockhashByte?: number
  readonly instructionData?: Uint8Array
  readonly numRequiredSignatures?: number
  readonly numReadonlySigned?: number
  readonly prefixByte?: number
}): Uint8Array {
  const payerBytes = Buffer.from(pubkeyBase58ToHex(params.payer), "hex")
  const programKey = Buffer.from(pubkeyBase58ToHex(params.programId ?? JUPITER_PROGRAM), "hex")
  const blockhash = Buffer.alloc(32, params.blockhashByte ?? 0xab)
  const data = params.instructionData ?? new Uint8Array([0xde, 0xad, 0xbe, 0xef])
  return Uint8Array.from(
    Buffer.concat([
      Buffer.from([
        params.prefixByte ?? 0x80,
        params.numRequiredSignatures ?? 1,
        params.numReadonlySigned ?? 0,
        1,
        2,
      ]),
      payerBytes,
      programKey,
      blockhash,
      Buffer.from([1, 1, 1, 0, data.length]),
      Buffer.from(data),
      Buffer.from([0]),
    ]),
  )
}

export function verifySignedV0Transaction(
  signedBase64: string,
  expectedSigner: WalletAddress,
  expectedMessage: Uint8Array,
): boolean {
  const raw = Buffer.from(signedBase64, "base64")
  if (raw.length !== 1 + 64 + expectedMessage.length) return false
  if (raw[0] !== 1) return false
  const signature = raw.subarray(1, 65)
  const message = raw.subarray(65)
  if (Buffer.compare(message, Buffer.from(expectedMessage)) !== 0) return false
  const pubBytes = Buffer.from(pubkeyBase58ToHex(expectedSigner), "hex")
  const pubKey = createPublicKey({
    key: Buffer.concat([ED25519_SPKI_PREFIX, pubBytes]),
    format: "der",
    type: "spki",
  })
  return verify(null, message, pubKey, signature)
}

export function encryptExactNov6Vector(params: {
  readonly password: string
  readonly owner: string
  readonly tenantId?: string
  readonly seedHex?: string
}): { readonly record: StewardWalletRecord; readonly seedHex: string } {
  const seed = params.seedHex ? Buffer.from(params.seedHex, "hex") : randomBytes(32)
  const seedHex = seed.toString("hex")
  const key = createPrivateKey({
    key: Buffer.concat([ED25519_PKCS8_PREFIX, seed]),
    format: "der",
    type: "pkcs8",
  })
  const pubkey = createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32).toString("hex")
  const masterSalt = randomBytes(32).toString("hex")
  const domainSalt = Buffer.from(`steward-kdf:signing-vault:${masterSalt}`)
  const masterKey = scryptSync(params.password, domainSalt, 32)
  const iv = randomBytes(16)
  const recordSalt = randomBytes(16)
  const derivedKey = scryptSync(masterKey, recordSalt, 32)
  const aad = Buffer.from(
    `steward-keystore-v2:${JSON.stringify({
      agentId: params.owner,
      chainFamily: "solana",
      name: "offline-fixture",
      tenantId: params.tenantId ?? "open-scouter-offline",
      venue: "",
      version: "",
    })}`,
    "utf8",
  )
  const cipher = createCipheriv("aes-256-gcm", derivedKey, iv)
  cipher.setAAD(aad)
  let ciphertext = cipher.update(seedHex, "utf8", "hex")
  ciphertext += cipher.final("hex")
  const tag = cipher.getAuthTag()
  const encrypted: EncryptedKeyPayload = {
    ciphertext,
    iv: iv.toString("hex"),
    tag: tag.toString("hex"),
    salt: recordSalt.toString("hex"),
  }
  return {
    record: { pubkey, salt: masterSalt, encrypted },
    seedHex,
  }
}

export function encryptLegacyNoAadPayload(password: string, masterSalt: string, plaintext: string): EncryptedKeyPayload {
  const domainSalt = Buffer.from(`steward-kdf:signing-vault:${masterSalt}`)
  const masterKey = scryptSync(password, domainSalt, 32)
  const iv = randomBytes(16)
  const salt = randomBytes(16)
  const derivedKey = scryptSync(masterKey, salt, 32)
  const cipher = createCipheriv("aes-256-gcm", derivedKey, iv)
  let ciphertext = cipher.update(plaintext, "utf8", "hex")
  ciphertext += cipher.final("hex")
  const tag = cipher.getAuthTag()
  return {
    ciphertext,
    iv: iv.toString("hex"),
    tag: tag.toString("hex"),
    salt: salt.toString("hex"),
  }
}

export function withTempDir<T>(fn: (dir: string) => T): T {
  const dir = mkdtempSync(join(tmpdir(), "open-scouter-custody-"))
  try {
    return fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

export function makeJsonResponse(body: unknown, status: number): Response {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json" },
  })
}

export function toBase64(bytes: Uint8Array): string {
  return Buffer.from(bytes).toString("base64")
}

import * as custodyOracle from "../gen/custody.ts"
import { check as checkConformance, type Found } from "../gen/_conformance.ts"
import { driver as custodyDriver, options as custodyOptions } from "./drivers/custody.ts"

export function overwriteWalletRecordInSqlite(
  dbPath: string,
  owner: string,
  record: StewardWalletRecord,
): void {
  const db = new DatabaseSync(dbPath)
  try {
    db.prepare("UPDATE steward_wallets SET record = ? WHERE owner = ?").run(
      JSON.stringify(record),
      owner,
    )
  } finally {
    db.close()
  }
}

function parsedCustodyEvent<E>(event: E | undefined): E {
  if (event === undefined) throw new Error("expected valid custody spec event")
  return event
}

export async function runCustodyConformanceCheck() {
  const found: Found<Parameters<typeof custodyOracle.step>[1]> = {
    spec: "custody",
    source: "spec/custody/index.md",
    sender: true,
    shape: "scalar",
    outputShape: { list: "scalar" },
    transitions: [
      "provisionVault",
      "updatePolicy",
      "freezeVault",
      "unfreezeVault",
      "authorizeStewardSign",
      "resetDailySpend",
    ],
    events: [
      {
        ...parsedCustodyEvent(
          custodyOracle.parseEvent({
            type: "provisionVault",
            seed: "seed-a",
            password: "secret-passphrase-24-chars",
          }),
        ),
        by: "BrowserOwner",
      },
      {
        ...parsedCustodyEvent(
          custodyOracle.parseEvent({
            type: "provisionVault",
            seed: "seed-b",
            password: "secret-passphrase-24-chars",
          }),
        ),
        by: "ChatAgent",
      },
      {
        type: "updatePolicy",
        perOrderCap: 50,
        dailyCap: 100,
        maxSlippageBps: 25,
        autoApproveThreshold: 25,
        requireBrowserApproval: false,
        by: "BrowserOwner",
      },
      {
        type: "updatePolicy",
        perOrderCap: 50,
        dailyCap: 100,
        maxSlippageBps: 25,
        autoApproveThreshold: 0,
        requireBrowserApproval: true,
        by: "ChatAgent",
      },
      { type: "freezeVault", by: "BrowserOwner" },
      { type: "unfreezeVault", by: "BrowserOwner" },
      {
        type: "authorizeStewardSign",
        planDigest: "digest-1",
        grantDigest: "digest-1",
        amount: 50,
        slippageBps: 25,
        programAllowed: true,
        assetAllowed: true,
        venueAllowed: true,
        by: "BrowserOwner",
      },
      {
        type: "authorizeStewardSign",
        planDigest: "digest-1",
        grantDigest: "digest-2",
        amount: 50,
        slippageBps: 25,
        programAllowed: true,
        assetAllowed: true,
        venueAllowed: true,
        by: "BrowserOwner",
      },
      {
        type: "authorizeStewardSign",
        planDigest: "digest-1",
        grantDigest: "digest-1",
        amount: 50,
        slippageBps: 25,
        programAllowed: true,
        assetAllowed: true,
        venueAllowed: true,
        by: "ChatAgent",
      },
      { type: "resetDailySpend", by: "ChainWorld" },
      { type: "resetDailySpend", by: "BrowserOwner" },
    ],
    journeys: [
      {
        story: "Story: Restrict provisioning, policy writes, freeze, and signing to the authenticated owner",
        rule: "sometimesStewardSigned",
        events: [
          {
            ...parsedCustodyEvent(
              custodyOracle.parseEvent({
                type: "provisionVault",
                seed: "seed-a",
                password: "secret-passphrase-24-chars",
              }),
            ),
            by: "BrowserOwner",
          },
          {
            type: "authorizeStewardSign",
            planDigest: "digest-1",
            grantDigest: "digest-1",
            amount: 50,
            slippageBps: 25,
            programAllowed: true,
            assetAllowed: true,
            venueAllowed: true,
            by: "BrowserOwner",
          },
          { type: "freezeVault", by: "BrowserOwner" },
          { type: "unfreezeVault", by: "BrowserOwner" },
          { type: "resetDailySpend", by: "ChainWorld" },
        ],
      },
    ],
  }
  return await checkConformance(custodyOracle, found, custodyDriver, {
    ...custodyOptions,
    walks: 4,
    steps: 20,
    seed: 42,
  })
}
