import {
  createCipheriv,
  createDecipheriv,
  createPrivateKey,
  createPublicKey,
  randomBytes,
  scryptSync,
} from "node:crypto";
import {
  STEWARD_DEFAULT_DOMAIN,
  STEWARD_DEFAULT_TENANT_ID,
  STEWARD_DEFAULT_WALLET_NAME,
  type EncryptedKeyPayload,
  type StewardWalletRecord,
} from "@open-scouter/core";

const PKCS8_ED25519_PREFIX = Buffer.from("302e020100300506032b657004220420", "hex");
const HEX_EVEN_RE = /^(?:[0-9a-fA-F]{2})+$/;

export interface StewardKeystoreContext {
  readonly tenantId: string;
  readonly agentId: string;
  readonly chainFamily: "solana";
  readonly name: string;
  readonly venue?: string;
  readonly version?: string;
}

export function decodeStrictKdfSalt(saltHex: string): Buffer {
  if (typeof saltHex !== "string" || saltHex.length < 32 || !HEX_EVEN_RE.test(saltHex)) {
    throw new Error("Invalid Steward KDF salt: expected even-length hex with at least 32 characters.");
  }
  const bytes = Buffer.from(saltHex, "hex");
  if (bytes.length < 16) {
    throw new Error("Invalid Steward KDF salt length.");
  }
  return bytes;
}

function buildContextAad(context: StewardKeystoreContext): Buffer {
  const normalized = {
    agentId: context.agentId,
    chainFamily: context.chainFamily,
    name: context.name,
    tenantId: context.tenantId,
    venue: context.venue ?? "",
    version: context.version ?? "",
  };
  return Buffer.from(`steward-keystore-v2:${JSON.stringify(normalized)}`, "utf8");
}

function deriveMasterKey(password: string, masterSaltHex: string): Buffer {
  if (typeof password !== "string" || password.length < 24) {
    throw new Error("OPEN_SCOUTER_STEWARD_PASSWORD must be at least 24 characters.");
  }
  const saltBytes = decodeStrictKdfSalt(masterSaltHex);
  const domainSalt = Buffer.from(`steward-kdf:${STEWARD_DEFAULT_DOMAIN}:${saltBytes.toString("hex")}`, "utf8");
  return scryptSync(password, domainSalt, 32);
}

function encryptSeedHex(masterKey: Buffer, seedHex: string, context: StewardKeystoreContext): EncryptedKeyPayload {
  const iv = randomBytes(16);
  const recordSalt = randomBytes(16);
  const derivedKey = scryptSync(masterKey, recordSalt, 32);
  try {
    const cipher = createCipheriv("aes-256-gcm", derivedKey, iv);
    cipher.setAAD(buildContextAad(context));
    const ciphertext = cipher.update(seedHex, "utf8", "hex") + cipher.final("hex");
    const tag = cipher.getAuthTag();
    return {
      ciphertext,
      iv: iv.toString("hex"),
      tag: tag.toString("hex"),
      salt: recordSalt.toString("hex"),
    };
  } finally {
    derivedKey.fill(0);
  }
}

function decryptSeedHex(masterKey: Buffer, encrypted: EncryptedKeyPayload, context: StewardKeystoreContext): string {
  const iv = Buffer.from(encrypted.iv, "hex");
  const recordSalt = Buffer.from(encrypted.salt, "hex");
  const tag = Buffer.from(encrypted.tag, "hex");
  const derivedKey = scryptSync(masterKey, recordSalt, 32);
  try {
    const decipher = createDecipheriv("aes-256-gcm", derivedKey, iv);
    decipher.setAAD(buildContextAad(context));
    decipher.setAuthTag(tag);
    return decipher.update(encrypted.ciphertext, "hex", "utf8") + decipher.final("utf8");
  } finally {
    derivedKey.fill(0);
  }
}

function pubkeyHexFromSeed(seed: Buffer): string {
  if (seed.length !== 32) {
    throw new Error("Decrypted Steward Ed25519 seed must be 32 bytes.");
  }
  const der = Buffer.concat([PKCS8_ED25519_PREFIX, seed]);
  try {
    const key = createPrivateKey({ key: der, format: "der", type: "pkcs8" });
    return createPublicKey(key).export({ format: "der", type: "spki" }).subarray(-32).toString("hex");
  } finally {
    der.fill(0);
  }
}

function makeContext(owner: string, tenantId: string): StewardKeystoreContext {
  return {
    tenantId,
    agentId: owner,
    chainFamily: "solana",
    name: STEWARD_DEFAULT_WALLET_NAME,
  };
}

export function createStewardWalletRecord(
  owner: string,
  password: string,
  tenantId: string = STEWARD_DEFAULT_TENANT_ID,
): StewardWalletRecord {
  const salt = randomBytes(32).toString("hex");
  const masterKey = deriveMasterKey(password, salt);
  const seed = randomBytes(32);
  try {
    const pubkey = pubkeyHexFromSeed(seed);
    const encrypted = encryptSeedHex(masterKey, seed.toString("hex"), makeContext(owner, tenantId));
    return { pubkey, salt, encrypted };
  } finally {
    seed.fill(0);
    masterKey.fill(0);
  }
}

export function verifyStewardWalletRecord(
  owner: string,
  record: StewardWalletRecord,
  password: string,
  tenantId: string = STEWARD_DEFAULT_TENANT_ID,
): string {
  const masterKey = deriveMasterKey(password, record.salt);
  let seed = Buffer.alloc(0);
  try {
    const seedHex = decryptSeedHex(masterKey, record.encrypted, makeContext(owner, tenantId));
    seed = Buffer.from(seedHex, "hex");
    const derivedPubkey = pubkeyHexFromSeed(seed);
    if (derivedPubkey !== record.pubkey) {
      throw new Error("Encrypted Steward key does not match its recorded public key.");
    }
    return derivedPubkey;
  } finally {
    seed.fill(0);
    masterKey.fill(0);
  }
}

export function rewrapStewardWalletRecord(
  owner: string,
  record: StewardWalletRecord,
  password: string,
  sourceTenant: string,
  targetTenant: string = STEWARD_DEFAULT_TENANT_ID,
): StewardWalletRecord {
  if (!sourceTenant.trim()) {
    throw new Error("An explicit non-empty --source-tenant is required for custody rewrap.");
  }
  const masterKey = deriveMasterKey(password, record.salt);
  let seed = Buffer.alloc(0);
  try {
    const seedHex = decryptSeedHex(masterKey, record.encrypted, makeContext(owner, sourceTenant));
    seed = Buffer.from(seedHex, "hex");
    const derivedPubkey = pubkeyHexFromSeed(seed);
    if (derivedPubkey !== record.pubkey) {
      throw new Error("Encrypted Steward key does not match its recorded public key.");
    }
    const encrypted = encryptSeedHex(masterKey, seedHex, makeContext(owner, targetTenant));
    const rewrapped: StewardWalletRecord = { pubkey: derivedPubkey, salt: record.salt, encrypted };
    const rechecked = verifyStewardWalletRecord(owner, rewrapped, password, targetTenant);
    if (rechecked !== record.pubkey) {
      throw new Error("Custody rewrap verification changed the public key.");
    }
    return rewrapped;
  } finally {
    seed.fill(0);
    masterKey.fill(0);
  }
}
