const BASE58_ALPHABET = "123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz"
const BASE58_MAP = new Map<string, number>()
for (let i = 0; i < BASE58_ALPHABET.length; i += 1) {
  BASE58_MAP.set(BASE58_ALPHABET[i], i)
}

export function encodeBase58(bytes: Uint8Array): string {
  if (bytes.length === 0) return ""
  let zeros = 0
  while (zeros < bytes.length && bytes[zeros] === 0) {
    zeros += 1
  }
  if (zeros === bytes.length) {
    return "1".repeat(zeros)
  }
  const digits = [0]
  for (let i = zeros; i < bytes.length; i += 1) {
    let carry = bytes[i]
    for (let j = 0; j < digits.length; j += 1) {
      carry += digits[j] << 8
      digits[j] = carry % 58
      carry = Math.floor(carry / 58)
    }
    while (carry > 0) {
      digits.push(carry % 58)
      carry = Math.floor(carry / 58)
    }
  }
  let top = digits.length - 1
  while (top > 0 && digits[top] === 0) {
    top -= 1
  }
  let encoded = "1".repeat(zeros)
  for (let i = top; i >= 0; i -= 1) {
    encoded += BASE58_ALPHABET[digits[i]]
  }
  return encoded
}

export function decodeBase58(input: string): Uint8Array {
  if (typeof input !== "string" || input.length === 0) {
    throw new Error("Expected a non-empty base58 string")
  }
  let zeros = 0
  while (zeros < input.length && input[zeros] === "1") {
    zeros += 1
  }
  if (zeros === input.length) {
    return new Uint8Array(zeros)
  }
  const bytes = [0]
  for (let i = zeros; i < input.length; i += 1) {
    const val = BASE58_MAP.get(input[i])
    if (val === undefined) {
      throw new Error("Invalid base58 character")
    }
    let carry = val
    for (let j = 0; j < bytes.length; j += 1) {
      carry += bytes[j] * 58
      bytes[j] = carry & 0xff
      carry >>= 8
    }
    while (carry > 0) {
      bytes.push(carry & 0xff)
      carry >>= 8
    }
  }
  let top = bytes.length - 1
  while (top > 0 && bytes[top] === 0) {
    top -= 1
  }
  const nonZeroCount = top + 1
  const out = new Uint8Array(zeros + nonZeroCount)
  for (let i = 0; i < nonZeroCount; i += 1) {
    out[zeros + i] = bytes[top - i]
  }
  return out
}
