const SAFE_ID_RE = /^[A-Za-z0-9._:-]{1,128}$/

export function assertNonEmptyToken(value: string, label: string, maxLength: number): void {
  if (typeof value !== "string" || value.length === 0 || value.length > maxLength || /\s/.test(value)) {
    throw new Error(`Invalid ${label}`)
  }
}

export function assertSafeBrand(value: string, label: string): void {
  if (typeof value !== "string" || !SAFE_ID_RE.test(value)) {
    throw new Error(`Invalid ${label}`)
  }
}
