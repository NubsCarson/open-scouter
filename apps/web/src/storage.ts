import { isPlanId, type PlanId } from "@open-scouter/core";

export const ACCOUNT_SESSION_KEY = "open-scouter-account-session";
export const ACCOUNT_PENDING_KEY = "open-scouter-account-pending";
export const OWNER_SESSION_KEY = "open-scouter-owner-session";

export interface StoredPendingLogin {
  readonly secret: string;
  readonly code: string;
  readonly expiresAt: number;
}

const LOGIN_LINK_TOKEN_RE = /^[A-Za-z0-9_-]{43}$/;

function getSessionStorage(): Storage | null {
  try {
    return typeof window !== "undefined" && window.sessionStorage ? window.sessionStorage : null;
  } catch {
    return null;
  }
}

export function readSessionValue(key: string): string | null {
  const storage = getSessionStorage();
  if (!storage) return null;
  try {
    return storage.getItem(key);
  } catch {
    return null;
  }
}

export function writeSessionValue(key: string, value: string): void {
  const storage = getSessionStorage();
  if (!storage) return;
  try {
    storage.setItem(key, value);
  } catch {
    return;
  }
}

export function removeSessionValue(key: string): void {
  const storage = getSessionStorage();
  if (!storage) return;
  try {
    storage.removeItem(key);
  } catch {
    return;
  }
}

export function readPendingLogin(): StoredPendingLogin | null {
  const raw = readSessionValue(ACCOUNT_PENDING_KEY);
  if (!raw) return null;
  try {
    const parsed = JSON.parse(raw) as Record<string, unknown>;
    if (
      typeof parsed.secret === "string" &&
      parsed.secret.length > 0 &&
      typeof parsed.code === "string" &&
      /^\d{6}$/.test(parsed.code)
    ) {
      return {
        secret: parsed.secret,
        code: parsed.code,
        expiresAt: typeof parsed.expiresAt === "number" ? parsed.expiresAt : Date.now() + 300_000,
      };
    }
    return null;
  } catch {
    return null;
  }
}

export function writePendingLogin(pending: StoredPendingLogin): void {
  writeSessionValue(ACCOUNT_PENDING_KEY, JSON.stringify(pending));
}

export function clearPendingLogin(): void {
  removeSessionValue(ACCOUNT_PENDING_KEY);
}

export function isValidLoginLinkToken(token: string): boolean {
  return LOGIN_LINK_TOKEN_RE.test(token);
}

function extractLoginTokenFromHash(rawHash: string): string | null {
  if (isValidLoginLinkToken(rawHash)) return rawHash;
  if (rawHash.startsWith("login=")) {
    const candidate = rawHash.slice("login=".length);
    return isValidLoginLinkToken(candidate) ? candidate : null;
  }
  const params = new URLSearchParams(rawHash);
  const paramToken = params.get("login");
  if (paramToken && isValidLoginLinkToken(paramToken)) {
    return paramToken;
  }
  return null;
}

export interface CapturedBrowserEntry {
  readonly linkToken: string | null;
  readonly isLoginRoute: boolean;
  readonly reviewPlanId: PlanId | null;
}

export function captureAndStripBrowserEntry(): CapturedBrowserEntry {
  if (typeof window === "undefined" || !window.location) {
    return { linkToken: null, isLoginRoute: false, reviewPlanId: null };
  }
  const pathname = window.location.pathname || "/";
  const search = window.location.search || "";
  const rawHash = window.location.hash.startsWith("#") ? window.location.hash.slice(1) : "";
  const isLoginPath = pathname === "/login" || pathname === "/account";
  const linkToken = extractLoginTokenFromHash(rawHash);
  const query = new URLSearchParams(search);
  const candidatePlan = query.get("review") ?? query.get("plan");
  const reviewPlanId = candidatePlan && isPlanId(candidatePlan) ? candidatePlan : null;

  if (rawHash.length > 0 || pathname === "/login") {
    const nextPath = pathname === "/login" ? "/" : pathname;
    const nextUrl = `${nextPath}${search}`;
    try {
      window.history.replaceState(null, "", nextUrl);
    } catch {
      return { linkToken, isLoginRoute: isLoginPath || linkToken !== null, reviewPlanId };
    }
  }
  return {
    linkToken,
    isLoginRoute: isLoginPath || linkToken !== null,
    reviewPlanId,
  };
}
