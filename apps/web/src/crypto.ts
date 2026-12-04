import {
  encodeBase58,
  findKnownSolanaToken,
  parseWalletAddress,
  type MessageDigest,
  type WalletAddress,
} from "@open-scouter/core";

const SHA256_HEX_RE = /^[0-9a-f]{64}$/i;

export { encodeBase58 };

export function bytesToBase64(bytes: Uint8Array): string {
  let binary = "";
  for (const byte of bytes) {
    binary += String.fromCharCode(byte);
  }
  return btoa(binary);
}

export function base64ToBytes(encoded: string): Uint8Array<ArrayBuffer> {
  const binary = atob(encoded);
  const buffer = new ArrayBuffer(binary.length);
  const bytes = new Uint8Array(buffer);
  for (let index = 0; index < binary.length; index += 1) {
    bytes[index] = binary.charCodeAt(index);
  }
  return bytes;
}

export function randomBase64Url32(): string {
  const bytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(bytes);
  return bytesToBase64(bytes).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/, "");
}

export function randomHex(byteCount: number): string {
  const bytes = new Uint8Array(byteCount);
  globalThis.crypto.getRandomValues(bytes);
  return Array.from(bytes, (byte) => byte.toString(16).padStart(2, "0")).join("");
}

export async function sha256Hex(bytes: Uint8Array<ArrayBuffer>): Promise<MessageDigest> {
  const digest = await globalThis.crypto.subtle.digest("SHA-256", bytes);
  return Array.from(new Uint8Array(digest), (byte) => byte.toString(16).padStart(2, "0")).join("") as MessageDigest;
}

export async function verifyBase64MessageDigest(
  messageBytesBase64: string,
  expectedSha256: string,
): Promise<{ readonly matches: boolean; readonly computedSha256: MessageDigest | null }> {
  if (!SHA256_HEX_RE.test(expectedSha256)) {
    return { matches: false, computedSha256: null };
  }
  let decoded: Uint8Array<ArrayBuffer>;
  try {
    decoded = base64ToBytes(messageBytesBase64);
  } catch {
    return { matches: false, computedSha256: null };
  }
  const computedSha256 = await sha256Hex(decoded);
  return {
    matches: computedSha256 === expectedSha256.toLowerCase(),
    computedSha256,
  };
}

export function formatAssetAmount(atoms: string, mint: string): string {
  const negative = atoms.startsWith("-");
  const unsigned = negative ? atoms.slice(1) : atoms;
  const digits = /^\d+$/.test(unsigned) ? unsigned : "0";
  const sign = negative ? "-" : "";
  const token = findKnownSolanaToken(mint);
  if (!token) {
    return `${sign}${digits} atoms (${shortAddress(mint)})`;
  }
  const decimals = token.decimals;
  if (decimals === 0) {
    return `${sign}${digits} ${token.symbol}`;
  }
  const padded = digits.padStart(decimals + 1, "0");
  const whole = padded.slice(0, -decimals);
  const fractional = padded.slice(-decimals).replace(/0+$/, "");
  return `${sign}${whole}${fractional ? `.${fractional}` : ""} ${token.symbol}`;
}

export function formatLamportsInteger(lamports: string): string {
  const negative = lamports.startsWith("-");
  const unsigned = negative ? lamports.slice(1) : lamports;
  const clean = /^\d+$/.test(unsigned) ? unsigned : "0";
  const formatted = BigInt(clean).toLocaleString("en-US");
  return `${negative ? "-" : ""}${formatted} lamports`;
}

export function shortAddress(address: string): string {
  if (address.length <= 14) return address;
  return `${address.slice(0, 6)}...${address.slice(-6)}`;
}

export interface BrowserOwnerIdentity {
  readonly wallet: WalletAddress;
  readonly signChallengeMessage: (message: string) => Promise<string>;
}

export interface BrowserOwnerIdentityOptions {
  readonly allowLocalFallback?: boolean;
}

function isCryptoKeyPair(value: unknown): value is CryptoKeyPair {
  if (typeof value !== "object" || value === null) return false;
  const record = value as Record<string, unknown>;
  return (
    typeof record.publicKey === "object" &&
    record.publicKey !== null &&
    typeof record.privateKey === "object" &&
    record.privateKey !== null
  );
}

async function openIdentityDb(namespace: string): Promise<IDBDatabase | null> {
  if (typeof indexedDB === "undefined") return null;
  return new Promise((resolve) => {
    try {
      const request = indexedDB.open(namespace, 1);
      request.onupgradeneeded = () => {
        if (!request.result.objectStoreNames.contains("keys")) {
          request.result.createObjectStore("keys");
        }
      };
      request.onsuccess = () => resolve(request.result);
      request.onerror = () => resolve(null);
      request.onblocked = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

async function readExistingKeyPair(db: IDBDatabase): Promise<CryptoKeyPair | null> {
  return new Promise((resolve) => {
    try {
      const tx = db.transaction("keys", "readonly");
      const store = tx.objectStore("keys");
      const request = store.get("owner");
      request.onsuccess = () => resolve(isCryptoKeyPair(request.result) ? request.result : null);
      request.onerror = () => resolve(null);
      tx.onabort = () => resolve(null);
    } catch {
      resolve(null);
    }
  });
}

async function storeKeyPairIfAbsent(db: IDBDatabase, candidate: CryptoKeyPair): Promise<CryptoKeyPair> {
  return new Promise((resolve) => {
    try {
      const tx = db.transaction("keys", "readwrite");
      const store = tx.objectStore("keys");
      const request = store.get("owner");
      let chosen: CryptoKeyPair = candidate;
      request.onsuccess = () => {
        if (isCryptoKeyPair(request.result)) {
          chosen = request.result;
        } else {
          store.put(candidate, "owner");
        }
      };
      tx.oncomplete = () => resolve(chosen);
      tx.onabort = () => resolve(candidate);
      tx.onerror = () => resolve(candidate);
    } catch {
      resolve(candidate);
    }
  });
}

async function loadOrStoreEd25519KeyPair(namespace: string): Promise<CryptoKeyPair | null> {
  if (!globalThis.crypto?.subtle) return null;
  const db = await openIdentityDb(namespace);
  try {
    if (db) {
      const existing = await readExistingKeyPair(db);
      if (existing) return existing;
    }
    const candidate = await globalThis.crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]);
    if (!db) return candidate;
    return await storeKeyPairIfAbsent(db, candidate);
  } catch {
    return null;
  } finally {
    db?.close();
  }
}

export async function createBrowserOwnerIdentity(
  namespace: string,
  options: BrowserOwnerIdentityOptions = {},
): Promise<BrowserOwnerIdentity> {
  const keyPair = await loadOrStoreEd25519KeyPair(namespace);
  if (keyPair) {
    const rawPublicKey = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", keyPair.publicKey));
    const encodedWallet = encodeBase58(rawPublicKey);
    const wallet = parseWalletAddress(encodedWallet);
    if (!wallet) {
      throw new Error("Generated Ed25519 public key did not encode to a valid 32-byte Solana address.");
    }
    const encoder = new TextEncoder();
    return {
      wallet,
      signChallengeMessage: async (message: string) => {
        const signature = new Uint8Array(
          await globalThis.crypto.subtle.sign("Ed25519", keyPair.privateKey, encoder.encode(message)),
        );
        return bytesToBase64(signature);
      },
    };
  }
  if (options.allowLocalFallback !== true) {
    throw new Error("Browser WebCrypto Ed25519 is required to authenticate live sessions on loopback.");
  }
  const fallbackBytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(fallbackBytes);
  const wallet = parseWalletAddress(encodeBase58(fallbackBytes));
  if (!wallet) {
    throw new Error("Unable to generate a local browser identity.");
  }
  return {
    wallet,
    signChallengeMessage: async (message: string) => {
      const encoded = new TextEncoder().encode(message);
      const buffer = new ArrayBuffer(encoded.byteLength);
      new Uint8Array(buffer).set(encoded);
      const digest = await sha256Hex(new Uint8Array(buffer));
      return btoa(digest);
    },
  };
}
