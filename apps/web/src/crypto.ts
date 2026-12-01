import { WRAPPED_SOL_MINT, type MessageDigest, type WalletAddress } from "@open-scouter/core";

const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz";

export function encodeBase58(bytes: Uint8Array): string {
  let value = 0n;
  for (const byte of bytes) {
    value = (value << 8n) + BigInt(byte);
  }
  let encoded = "";
  while (value > 0n) {
    encoded = BASE58_ALPHABET[Number(value % 58n)] + encoded;
    value /= 58n;
  }
  for (const byte of bytes) {
    if (byte !== 0) break;
    encoded = `1${encoded}`;
  }
  return encoded || "1";
}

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
): Promise<{ readonly matches: boolean; readonly computedSha256: MessageDigest }> {
  const decoded = base64ToBytes(messageBytesBase64);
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
  const decimals = mint === WRAPPED_SOL_MINT ? 9 : 6;
  const padded = digits.padStart(decimals + 1, "0");
  const whole = padded.slice(0, -decimals);
  const fractional = padded.slice(-decimals).replace(/0+$/, "");
  const sign = negative ? "-" : "";
  const symbol = mint === WRAPPED_SOL_MINT ? "SOL" : "USDC";
  return `${sign}${whole}${fractional ? `.${fractional}` : ""} ${symbol}`;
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
    } catch {
      resolve(null);
    }
  });
}

async function loadOrStoreEd25519KeyPair(namespace: string): Promise<CryptoKeyPair | null> {
  if (!globalThis.crypto?.subtle) return null;
  try {
    const candidate = await globalThis.crypto.subtle.generateKey("Ed25519", false, ["sign", "verify"]);
    const db = await openIdentityDb(namespace);
    if (!db) return candidate;
    try {
      return await new Promise<CryptoKeyPair>((resolve) => {
        const tx = db.transaction("keys", "readwrite");
        const store = tx.objectStore("keys");
        const request = store.get("owner");
        let chosen: CryptoKeyPair = candidate;
        request.onsuccess = () => {
          const existing = request.result as CryptoKeyPair | undefined;
          if (existing?.publicKey && existing?.privateKey) {
            chosen = existing;
          } else {
            store.add(candidate, "owner");
          }
        };
        tx.oncomplete = () => resolve(chosen);
        tx.onabort = () => resolve(candidate);
        tx.onerror = () => resolve(candidate);
      });
    } finally {
      db.close();
    }
  } catch {
    return null;
  }
}

export async function createBrowserOwnerIdentity(namespace: string): Promise<BrowserOwnerIdentity> {
  const keyPair = await loadOrStoreEd25519KeyPair(namespace);
  if (keyPair) {
    const rawPublicKey = new Uint8Array(await globalThis.crypto.subtle.exportKey("raw", keyPair.publicKey));
    const wallet = encodeBase58(rawPublicKey) as WalletAddress;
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
  const fallbackBytes = new Uint8Array(32);
  globalThis.crypto.getRandomValues(fallbackBytes);
  const wallet = encodeBase58(fallbackBytes) as WalletAddress;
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
