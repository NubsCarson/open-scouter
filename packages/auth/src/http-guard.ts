export const ACCOUNT_SECURITY_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "Cache-Control": "no-store",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "Content-Security-Policy":
    "default-src 'none'; script-src 'self'; style-src 'self'; connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
})

export const REVIEW_SECURITY_HEADERS: Readonly<Record<string, string>> = Object.freeze({
  "Cache-Control": "no-store",
  "Referrer-Policy": "no-referrer",
  "X-Content-Type-Options": "nosniff",
  "Content-Security-Policy":
    "default-src 'self'; style-src 'self' 'unsafe-inline'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'",
})

export interface LoopbackGuardInput {
  readonly requestUrl: string
  readonly method: string
  readonly hostHeader: string | null | undefined
  readonly originHeader: string | null | undefined
  readonly expectedOrigin: string
}

export type LoopbackGuardResult =
  | { readonly ok: true; readonly url: URL }
  | { readonly ok: false; readonly status: 400 | 403; readonly error: string }

const MUTATING_METHODS = new Set(["POST", "PUT", "PATCH", "DELETE"])
const CONTENT_LENGTH_RE = /^\d+$/

export function isLoopbackOrigin(origin: string): boolean {
  try {
    const parsed = new URL(origin)
    return parsed.protocol === "http:" && parsed.hostname === "127.0.0.1" && parsed.port.length > 0
  } catch {
    return false
  }
}

export function validateLoopbackRequest(input: LoopbackGuardInput): LoopbackGuardResult {
  if (!isLoopbackOrigin(input.expectedOrigin)) {
    return { ok: false, status: 400, error: "Invalid host" }
  }
  let url: URL
  let expectedUrl: URL
  try {
    url = new URL(input.requestUrl)
    expectedUrl = new URL(input.expectedOrigin)
  } catch {
    return { ok: false, status: 400, error: "Invalid host" }
  }

  if (url.origin !== input.expectedOrigin || input.hostHeader !== expectedUrl.host) {
    return { ok: false, status: 400, error: "Invalid host" }
  }

  const suppliedOrigin = input.originHeader ?? ""
  const method = input.method.toUpperCase()
  if (
    (suppliedOrigin.length > 0 && suppliedOrigin !== input.expectedOrigin) ||
    (MUTATING_METHODS.has(method) && suppliedOrigin !== input.expectedOrigin)
  ) {
    return { ok: false, status: 403, error: "Invalid origin" }
  }

  return { ok: true, url }
}

export type JsonBodyValidationResult =
  | { readonly ok: true; readonly body: Readonly<Record<string, unknown>> }
  | { readonly ok: false; readonly status: 400 | 413 | 415; readonly error: string }

export function validateJsonRequestBody(input: {
  readonly contentType: string | null | undefined
  readonly contentLengthHeader?: string | null
  readonly rawBody: string
  readonly maxBytes?: number
}): JsonBodyValidationResult {
  const maxBytes = input.maxBytes ?? 4096
  const mediaType = input.contentType?.split(";")[0]?.trim().toLowerCase() ?? ""
  if (mediaType !== "application/json") {
    return { ok: false, status: 415, error: "Expected JSON" }
  }
  if (input.contentLengthHeader !== undefined && input.contentLengthHeader !== null) {
    const trimmed = input.contentLengthHeader.trim()
    if (!CONTENT_LENGTH_RE.test(trimmed)) {
      return { ok: false, status: 400, error: "Invalid Content-Length" }
    }
    const declared = Number(trimmed)
    if (!Number.isSafeInteger(declared) || declared > maxBytes) {
      return { ok: false, status: 413, error: "Request too large" }
    }
  }
  if (Buffer.byteLength(input.rawBody, "utf8") > maxBytes || input.rawBody.length > maxBytes) {
    return { ok: false, status: 413, error: "Request too large" }
  }
  let parsed: unknown
  try {
    parsed = JSON.parse(input.rawBody)
  } catch {
    return { ok: false, status: 400, error: "Invalid request" }
  }
  if (parsed === null || typeof parsed !== "object" || Array.isArray(parsed)) {
    return { ok: false, status: 400, error: "Invalid request" }
  }
  return { ok: true, body: parsed as Readonly<Record<string, unknown>> }
}
