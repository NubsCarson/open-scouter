const STRICT_HEX_RE = /^[0-9a-fA-F]+$/

export function decodeKdfSalt(raw: string): Buffer {
  if (typeof raw !== "string" || raw.length < 32) {
    throw new Error("STEWARD_KDF_SALT must be at least 32 hex characters (16 bytes).")
  }
  if (raw.length % 2 !== 0 || !STRICT_HEX_RE.test(raw)) {
    throw new Error("STEWARD_KDF_SALT must be valid even-length hexadecimal.")
  }
  const salt = Buffer.from(raw, "hex")
  if (salt.length < 16 || salt.length * 2 !== raw.length) {
    throw new Error("STEWARD_KDF_SALT must decode to at least 16 bytes of randomness.")
  }
  return salt
}
