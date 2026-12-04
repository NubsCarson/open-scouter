import { createHash } from "node:crypto"
import { Effect } from "effect"
import {
  encodeBase58,
  parseTelegramUserId,
  parseWalletAddress,
  type AuthHandle,
  type CoreSpec,
  type WalletAddress,
} from "@open-scouter/core"
import type { Event as LoginEvent, LoginStatus, PublicLoginView } from "../gen/auth__login.ts"
import type { Event as PairingEvent, PublicPairingView } from "../gen/auth__pairing.ts"
import { generateOpaqueSecret, sha256Hex } from "./crypto.ts"
import { createAuthHandle } from "./login.vibe"
import { createPairingService, type PairingService } from "./pairing.vibe"
import { AuthStore } from "./store.ts"

const CONFORMANCE_ORIGIN = "http://127.0.0.1:18785"
const CONFORMANCE_TELEGRAM_ID = "101"
const CONFORMANCE_RATE_LIMIT = { maxRequests: 10_000, windowMs: 1_000 }
const WRONG_OPAQUE_SECRET = "A".repeat(43)

function deterministicWallet(seed: string): WalletAddress {
  const bytes = createHash("sha256").update(seed).digest()
  const parsed = parseWalletAddress(encodeBase58(bytes))
  if (parsed === undefined) {
    throw new Error("Failed generating deterministic conformance wallet")
  }
  return parsed
}

function deriveOpaqueSecret(label: string): string {
  return createHash("sha256").update(label).digest("base64url")
}

export interface RealPairingShellSlot {
  readonly store: AuthStore
  readonly service: PairingService
  readonly owner: WalletAddress
  nowSeconds: number
  lastIssuedCode: string
  admittedMessages: number
}

export function createRealPairingShellSlot(key: string): RealPairingShellSlot {
  const store = new AuthStore({ dbPath: ":memory:" })
  const slot: RealPairingShellSlot = {
    store,
    service: createPairingService({
      store,
      now: () => slot.nowSeconds * 1000,
      failedLinkRateLimit: CONFORMANCE_RATE_LIMIT,
    }),
    owner: deterministicWallet(`pairing-owner:${key}`),
    nowSeconds: 1000,
    lastIssuedCode: "",
    admittedMessages: 0,
  }
  return slot
}

export function closeRealPairingShellSlot(slot: RealPairingShellSlot): void {
  slot.store.close()
}

export async function applyRealPairingConformanceEvent(
  slot: RealPairingShellSlot,
  event: PairingEvent,
  by: CoreSpec.Actor,
): Promise<"accepted" | "refused"> {
  if (event.type === "issuePairingCode") {
    if (by !== "BrowserOwner") return "refused"
    const syntheticCode = `conformance-code-${slot.nowSeconds}-${slot.admittedMessages}`
    slot.store.insertPairingCode({
      digest: sha256Hex(syntheticCode),
      wallet: slot.owner,
      channel: "telegram",
      expiresAtSeconds: slot.nowSeconds + 300,
      nowSeconds: slot.nowSeconds,
    })
    slot.lastIssuedCode = syntheticCode
    return "accepted"
  }
  if (event.type === "consumePairingLink") {
    if (
      by !== "ChatAgent" ||
      !Number.isSafeInteger(event.botId) ||
      event.botId <= 0 ||
      !Number.isSafeInteger(event.chatId) ||
      event.chatId <= 0 ||
      !Number.isSafeInteger(event.messageId) ||
      event.messageId <= 0
    ) {
      return "refused"
    }
    const conversation = `${event.botId}:${event.chatId}`
    const existingLinks = slot.store.listTelegramChatLinks()
    if (existingLinks.length > 0 && existingLinks[0].conversation !== conversation) {
      return "refused"
    }
    const rawCode = event.codeMatched ? slot.lastIssuedCode : `${slot.lastIssuedCode}__mismatch__`
    try {
      const result = await Effect.runPromise(
        slot.service.consumePairingCommand(
          "telegram",
          conversation,
          String(event.messageId),
          `/link ${rawCode}`,
          {
            forwarded: event.forwarded,
            fromBot: event.fromBot,
            chatType: "private",
            senderId: event.senderId,
          },
        ),
      )
      return result.paired && !result.recovered ? "accepted" : "refused"
    } catch {
      return "refused"
    }
  }
  if (event.type === "admitPairedMessage") {
    if (by !== "ChatAgent") return "refused"
    try {
      const admitted = await Effect.runPromise(
        slot.service.admitTelegramMessage({
          botId: event.botId,
          chatId: event.chatId,
          senderId: event.senderId,
          messageId: event.messageId,
          fromBot: event.fromBot,
          chatType: "private",
        }),
      )
      if (!admitted) return "refused"
      slot.admittedMessages += 1
      return "accepted"
    } catch {
      return "refused"
    }
  }
  if (event.type === "advancePairingTime") {
    if (by !== "ChainWorld" || !Number.isSafeInteger(event.delta) || event.delta <= 0) {
      return "refused"
    }
    slot.nowSeconds += event.delta
    return "accepted"
  }
  return "refused"
}

export function observeRealPairingShellSlot(slot: RealPairingShellSlot): PublicPairingView {
  const links = slot.store.listTelegramChatLinks()
  const hasActiveCode = slot.store.hasAnyPairingCode("telegram")
  if (links.length === 0) {
    return {
      now: slot.nowSeconds,
      hasActiveCode,
      paired: false,
      pairedBotId: 0,
      pairedChatId: 0,
      firstPairedMessageId: 0,
      admittedMessages: 0,
    }
  }
  const conv = links[0].conversation
  const sep = conv.indexOf(":")
  const pairedBotId = Number(conv.slice(0, sep))
  const pairedChatId = Number(conv.slice(sep + 1))
  const firstPairedMessageId = slot.store.getTelegramPairingWatermark(conv) ?? 0
  return {
    now: slot.nowSeconds,
    hasActiveCode,
    paired: true,
    pairedBotId,
    pairedChatId,
    firstPairedMessageId,
    admittedMessages: slot.admittedMessages,
  }
}

export interface RealLoginShellSlot {
  readonly store: AuthStore
  readonly auth: AuthHandle
  readonly userId: string
  readonly organizationId: string
  nowSeconds: number
  beginSeq: number
  nextConfirmationCode: string
  activeLinkToken: string | null
  activeLinkDigest: string | null
  activeBrowserSecret: string | null
  lastApprovalToken: string | null
  activeSessionToken: string | null
  activeSessionDigest: string | null
  sessionRevoked: boolean
  sessionsIssued: number
}

export function createRealLoginShellSlot(key: string): RealLoginShellSlot {
  const store = new AuthStore({ dbPath: ":memory:" })
  const account = store.findOrCreateLocalAccount({
    telegramId: CONFORMANCE_TELEGRAM_ID,
    displayName: `Conformance ${key}`,
    username: `user_${key}`,
  })
  const signingKey = generateOpaqueSecret()
  const runtime = {
    nowSeconds: 1000,
    nextConfirmationCode: "123456",
    lastApprovalToken: null as string | null,
  }
  const auth = Effect.runSync(
    createAuthHandle({
      store,
      origin: CONFORMANCE_ORIGIN,
      signingKey,
      now: () => runtime.nowSeconds * 1000,
      generateCode: () => runtime.nextConfirmationCode,
      rateLimit: CONFORMANCE_RATE_LIMIT,
      accountResolver: {
        resolveUser: (id) => store.findLocalUserById(id),
        resolveOrganization: (id) => store.findLocalOrganizationById(id),
        findOrCreateByTelegram: (params) => {
          if (params.telegramId !== CONFORMANCE_TELEGRAM_ID) {
            throw new Error("Unknown conformance Telegram account")
          }
          const user = store.findLocalUserById(account.user.id)
          const organization = store.findLocalOrganizationById(account.organization.id)
          if (!user || !organization) {
            throw new Error("Missing conformance account")
          }
          return { user, organization }
        },
      },
      sendApproval: (_tgId, _code, approvalToken) => {
        runtime.lastApprovalToken = approvalToken
      },
    }),
  )
  return {
    store,
    auth,
    userId: account.user.id,
    organizationId: account.organization.id,
    get nowSeconds() {
      return runtime.nowSeconds
    },
    set nowSeconds(value: number) {
      runtime.nowSeconds = value
    },
    beginSeq: 0,
    get nextConfirmationCode() {
      return runtime.nextConfirmationCode
    },
    set nextConfirmationCode(value: string) {
      runtime.nextConfirmationCode = value
    },
    activeLinkToken: null,
    activeLinkDigest: null,
    activeBrowserSecret: null,
    get lastApprovalToken() {
      return runtime.lastApprovalToken
    },
    set lastApprovalToken(value: string | null) {
      runtime.lastApprovalToken = value
    },
    activeSessionToken: null,
    activeSessionDigest: null,
    sessionRevoked: false,
    sessionsIssued: 0,
  }
}

export function closeRealLoginShellSlot(slot: RealLoginShellSlot): void {
  slot.store.close()
}

function mapStoredLinkState(state: string | undefined): LoginStatus {
  switch (state) {
    case "issued":
      return "LoginIssued"
    case "pending":
      return "LoginPending"
    case "approved":
      return "LoginApproved"
    case "denied":
      return "LoginDenied"
    case "revoked":
      return "LoginRevoked"
    case "failed":
      return "LoginFailed"
    case "consumed":
      return "LoginConsumed"
    default:
      return "LoginNone"
  }
}

export async function applyRealLoginConformanceEvent(
  slot: RealLoginShellSlot,
  event: LoginEvent,
  by: CoreSpec.Actor,
): Promise<"accepted" | "refused"> {
  if (event.type === "issueLoginLink") {
    if (
      by !== "ChatAgent" ||
      !Number.isSafeInteger(event.tgId) ||
      event.tgId <= 0 ||
      !Number.isSafeInteger(event.eventId) ||
      event.eventId <= 0
    ) {
      return "refused"
    }
    const tgId = parseTelegramUserId(String(event.tgId))
    if (tgId === undefined) return "refused"
    try {
      const url = await Effect.runPromise(
        slot.auth.issueTelegramLoginLink(tgId, String(event.eventId), "Conformance User"),
      )
      if (url === null) return "refused"
      const token = new URL(url).hash.slice(1)
      slot.activeLinkToken = token
      slot.activeLinkDigest = sha256Hex(token)
      slot.activeBrowserSecret = null
      slot.lastApprovalToken = null
      return "accepted"
    } catch {
      return "refused"
    }
  }
  if (event.type === "beginBrowserLogin") {
    if (
      by !== "BrowserOwner" ||
      !Number.isSafeInteger(event.code) ||
      event.code < 100000 ||
      event.code > 999999
    ) {
      return "refused"
    }
    slot.nextConfirmationCode = String(event.code)
    const linkToken =
      event.tokenMatches && slot.activeLinkToken !== null
        ? slot.activeLinkToken
        : WRONG_OPAQUE_SECRET
    const browserSecret = deriveOpaqueSecret(`bsec:${++slot.beginSeq}`)
    try {
      await Effect.runPromise(slot.auth.beginBrowserLogin(linkToken, browserSecret))
      slot.activeBrowserSecret = browserSecret
      return "accepted"
    } catch {
      return "refused"
    }
  }
  if (event.type === "failApprovalDelivery") {
    if (by !== "ChainWorld" || slot.activeLinkDigest === null) return "refused"
    return slot.store.markLoginLinkFailed(slot.activeLinkDigest) ? "accepted" : "refused"
  }
  if (event.type === "confirmTelegramLogin") {
    if (
      by !== "ChatAgent" ||
      slot.lastApprovalToken === null ||
      !Number.isSafeInteger(event.tgId) ||
      event.tgId <= 0
    ) {
      return "refused"
    }
    const tgId = parseTelegramUserId(String(event.tgId))
    if (tgId === undefined) return "refused"
    try {
      const ok = await Effect.runPromise(
        slot.auth.confirmTelegramLogin(tgId, slot.lastApprovalToken, event.allow),
      )
      return ok ? "accepted" : "refused"
    } catch {
      return "refused"
    }
  }
  if (event.type === "exchangeBrowserLogin") {
    if (by !== "BrowserOwner") return "refused"
    const secret =
      event.secretMatches && slot.activeBrowserSecret !== null
        ? slot.activeBrowserSecret
        : WRONG_OPAQUE_SECRET
    try {
      const result = await Effect.runPromise(slot.auth.exchangeBrowserLogin(secret))
      if ("pending" in result) return "refused"
      slot.activeSessionToken = result.token
      slot.activeSessionDigest = sha256Hex(result.token)
      slot.sessionRevoked = false
      slot.sessionsIssued += 1
      return "accepted"
    } catch {
      return "refused"
    }
  }
  if (event.type === "revokeBrowserSession") {
    if (
      by !== "BrowserOwner" ||
      slot.activeSessionToken === null ||
      slot.activeSessionDigest === null ||
      !slot.store.hasBrowserSession(slot.activeSessionDigest)
    ) {
      return "refused"
    }
    try {
      await Effect.runPromise(slot.auth.revokeAccountSession(`Bearer ${slot.activeSessionToken}`))
      slot.activeSessionToken = null
      slot.activeSessionDigest = null
      slot.sessionRevoked = true
      return "accepted"
    } catch {
      return "refused"
    }
  }
  if (event.type === "suspendAccount") {
    if (by !== "ChainWorld") return "refused"
    const user = slot.store.findLocalUserById(slot.userId)
    if (!user || !user.is_active) return "refused"
    slot.store.setLocalUserActive(slot.userId, false)
    return "accepted"
  }
  if (event.type === "reactivateAccount") {
    if (by !== "ChainWorld") return "refused"
    const user = slot.store.findLocalUserById(slot.userId)
    if (!user || user.is_active) return "refused"
    slot.store.setLocalUserActive(slot.userId, true)
    return "accepted"
  }
  if (event.type === "advanceLoginTime") {
    if (by !== "ChainWorld" || !Number.isSafeInteger(event.delta) || event.delta <= 0) {
      return "refused"
    }
    slot.nowSeconds += event.delta
    return "accepted"
  }
  return "refused"
}

export function observeRealLoginShellSlot(slot: RealLoginShellSlot): PublicLoginView {
  const user = slot.store.findLocalUserById(slot.userId)
  const latestLink = slot.store.getLatestLoginLinkForTelegram(CONFORMANCE_TELEGRAM_ID)
  const sessionActive =
    slot.activeSessionDigest !== null && slot.store.hasBrowserSession(slot.activeSessionDigest)
  return {
    now: slot.nowSeconds,
    accountActive: user?.is_active ?? true,
    linkStatus: mapStoredLinkState(latestLink?.state),
    confirmationCode: latestLink?.code ? Number(latestLink.code) : 0,
    sessionActive,
    sessionRevoked: slot.sessionRevoked,
    sessionsIssued: slot.sessionsIssued,
  }
}
