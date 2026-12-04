// spec/agent/index.md, "Story: Isolate agent secrets, enforce sender authorization, and require receipts for memory writes"
import { createHash } from "node:crypto"

const PAIRING_COMMAND_RE = /^\/link\s+([A-Za-z0-9_-]{24})$/
const TELEGRAM_BOT_TOKEN_RE = /\b[0-9]{4,20}:[A-Za-z0-9_-]{25,}\b/g
const PAIRING_INLINE_RE = /\/link\s+[A-Za-z0-9_-]{24}\b/g
const LOGIN_LINK_RE =
  /https?:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?\/(?:login(?:#[^\s]+|\?[^\s]+)|[^\s]*?(?:login|token|secret)=[^\s&]+)/gi
const BEARER_RE = /\bBearer\s+[A-Za-z0-9._~+/-]{12,}=*/gi
const SAFE_PLAN_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/

export interface SanitizedPairingCommand {
  readonly isPairingCmd: boolean
  readonly sanitizedText: string
  readonly code: string | null
}

export function isLoopbackHttpUrl(rawUrl: string): boolean {
  let parsed: URL
  try {
    parsed = new URL(rawUrl)
  } catch {
    return false
  }
  if (parsed.protocol !== "http:") return false
  if (parsed.username !== "" || parsed.password !== "") return false
  return parsed.hostname === "127.0.0.1" || parsed.hostname === "localhost"
}

export function assertLoopbackHttpUrl(rawUrl: string, label = "Endpoint"): string {
  if (!isLoopbackHttpUrl(rawUrl)) {
    throw new Error(`${label} must use an http://127.0.0.1 or http://localhost loopback origin`)
  }
  const parsed = new URL(rawUrl)
  return parsed.origin
}

export function buildSafeReviewUrl(reviewOrigin: string, planId: string): string {
  const origin = assertLoopbackHttpUrl(reviewOrigin, "Review origin")
  const trimmed = planId.trim()
  if (!SAFE_PLAN_ID_RE.test(trimmed)) {
    throw new Error("Invalid plan identifier for review link")
  }
  return `${origin}/?review=${encodeURIComponent(trimmed)}`
}

export function sanitizePairingCommand(text: string): SanitizedPairingCommand {
  const trimmed = text.trim()
  const match = PAIRING_COMMAND_RE.exec(trimmed)
  if (!match || !match[1]) {
    return {
      isPairingCmd: false,
      sanitizedText: trimmed,
      code: null,
    }
  }
  return {
    isPairingCmd: true,
    sanitizedText: "/start",
    code: match[1],
  }
}

export function containsSensitiveSecret(text: string, extraSecrets?: readonly string[]): boolean {
  if (TELEGRAM_BOT_TOKEN_RE.test(text)) {
    TELEGRAM_BOT_TOKEN_RE.lastIndex = 0
    return true
  }
  TELEGRAM_BOT_TOKEN_RE.lastIndex = 0
  if (PAIRING_INLINE_RE.test(text)) {
    PAIRING_INLINE_RE.lastIndex = 0
    return true
  }
  PAIRING_INLINE_RE.lastIndex = 0
  if (LOGIN_LINK_RE.test(text)) {
    LOGIN_LINK_RE.lastIndex = 0
    return true
  }
  LOGIN_LINK_RE.lastIndex = 0
  if (BEARER_RE.test(text)) {
    BEARER_RE.lastIndex = 0
    return true
  }
  BEARER_RE.lastIndex = 0
  if (extraSecrets) {
    for (const secret of extraSecrets) {
      if (secret.length >= 8 && text.includes(secret)) {
        return true
      }
    }
  }
  return false
}

export function redactSecrets(text: string, extraSecrets?: readonly string[]): string {
  let scrubbed = text
    .replace(TELEGRAM_BOT_TOKEN_RE, "[REDACTED_BOT_TOKEN]")
    .replace(PAIRING_INLINE_RE, "/start")
    .replace(LOGIN_LINK_RE, "[REDACTED_LOGIN_LINK]")
    .replace(BEARER_RE, "Bearer [REDACTED]")
  if (extraSecrets) {
    for (const secret of extraSecrets) {
      if (secret.length >= 8) {
        scrubbed = scrubbed.split(secret).join("[REDACTED]")
      }
    }
  }
  return scrubbed
}

export function truncateWellFormed(text: string, maxLength: number): string {
  if (maxLength <= 0) return ""
  if (text.length <= maxLength) return text
  let end = maxLength
  const lastCodeUnit = text.charCodeAt(end - 1)
  if (lastCodeUnit >= 0xd800 && lastCodeUnit <= 0xdbff) {
    end -= 1
  }
  return text.slice(0, end)
}

export function stringToUuid(input: string): string {
  const bytes = createHash("sha256").update(input, "utf8").digest().subarray(0, 16)
  const copy = Uint8Array.from(bytes)
  copy[6] = ((copy[6] ?? 0) & 0x0f) | 0x50
  copy[8] = ((copy[8] ?? 0) & 0x3f) | 0x80
  const hex = Buffer.from(copy).toString("hex")
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20, 32)}`
}
