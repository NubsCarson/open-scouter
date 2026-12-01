import type { WalletAddress } from "@open-scouter/core"

const ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
const ALPHABET_MAP = new Map<string, number>()
for (let i = 0; i < ALPHABET.length; i++) {
  ALPHABET_MAP.set(ALPHABET[i], i)
}

const HEX_64_RE = /^[0-9a-fA-F]{64}$/

export function encodeBase58(bytes: Uint8Array): string {
  if (bytes.length === 0) return ""
  let zeros = 0
  while (zeros < bytes.length && bytes[zeros] === 0) {
    zeros++
  }
  const digits = [0]
  for (let i = zeros; i < bytes.length; i++) {
    let carry = bytes[i]
    for (let j = 0; j < digits.length; j++) {
      carry += digits[j] << 8
      digits[j] = carry % 58
      carry = Math.floor(carry / 58)
    }
    while (carry > 0) {
      digits.push(carry % 58)
      carry = Math.floor(carry / 58)
    }
  }
  let encoded = "1".repeat(zeros)
  for (let i = digits.length - 1; i >= 0; i--) {
    if (i === digits.length - 1 && digits[i] === 0 && zeros < bytes.length) continue
    encoded += ALPHABET[digits[i]]
  }
  if (encoded.length === zeros && zeros < bytes.length) {
    encoded += "1"
  }
  return encoded
}

export function decodeBase58(input: string): Uint8Array {
  if (typeof input !== "string" || input.length === 0) {
    throw new Error("Expected a non-empty base58 string")
  }
  let zeros = 0
  while (zeros < input.length && input[zeros] === "1") {
    zeros++
  }
  const bytes = [0]
  for (let i = zeros; i < input.length; i++) {
    const val = ALPHABET_MAP.get(input[i])
    if (val === undefined) {
      throw new Error("Invalid base58 character")
    }
    let carry = val
    for (let j = 0; j < bytes.length; j++) {
      carry += bytes[j] * 58
      bytes[j] = carry & 0xff
      carry >>= 8
    }
    while (carry > 0) {
      bytes.push(carry & 0xff)
      carry >>= 8
    }
  }
  const nonZeroBytes: number[] = []
  for (let i = bytes.length - 1; i >= 0; i--) {
    if (nonZeroBytes.length === 0 && bytes[i] === 0) continue
    nonZeroBytes.push(bytes[i])
  }
  const out = new Uint8Array(zeros + nonZeroBytes.length)
  for (let i = 0; i < nonZeroBytes.length; i++) {
    out[zeros + i] = nonZeroBytes[i]
  }
  return out
}

export function pubkeyHexToBase58(pubkeyHex: string): WalletAddress {
  if (!HEX_64_RE.test(pubkeyHex)) {
    throw new Error("Expected a 32-byte hex public key")
  }
  const bytes = new Uint8Array(32)
  for (let i = 0; i < 32; i++) {
    bytes[i] = Number.parseInt(pubkeyHex.slice(i * 2, i * 2 + 2), 16)
  }
  return encodeBase58(bytes) as WalletAddress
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
