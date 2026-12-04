import { randomUUID } from "node:crypto"
import { chmodSync, existsSync, lstatSync, mkdirSync } from "node:fs"
import { dirname } from "node:path"
import { DatabaseSync } from "node:sqlite"
import { parseWalletAddress, type ChatChannel, type WalletAddress } from "@open-scouter/core"

export type AllowedAuthPragma = "journal_mode" | "synchronous" | "integrity_check"

export interface LocalUserRecord {
  readonly id: string
  readonly organization_id: string
  readonly telegram_id: string
  readonly telegram_username: string | null
  readonly name: string | null
  readonly is_active: boolean
  readonly deleted_at: string | number | null
}

export interface LocalOrganizationRecord {
  readonly id: string
  readonly name: string
  readonly is_active: boolean
}

export interface LoginLinkRow {
  readonly digest: string
  readonly user_id: string
  readonly organization_id: string
  readonly telegram_id: string
  readonly event_id: string
  readonly expires: number
  readonly origin: string
  readonly state: string
  readonly browser_digest: string | null
  readonly approval_digest: string | null
  readonly code: string | null
}

export interface BrowserSessionRow {
  readonly digest: string
  readonly user_id: string
  readonly organization_id: string
  readonly telegram_id: string
  readonly expires: number
  readonly origin: string
  readonly assertion: string
}

export interface ChallengeRow {
  readonly nonce: string
  readonly wallet: string
  readonly message: string
  readonly expires_at: number
  readonly origin: string
}

export interface PairingCodeRow {
  readonly digest: string
  readonly wallet: string
  readonly channel: ChatChannel
  readonly expires_at: number
}

export interface ChatLinkRow {
  readonly channel: ChatChannel
  readonly conversation: string
  readonly wallet: string
}

export type AtomicPairingOutcome =
  | { readonly kind: "paired"; readonly wallet: WalletAddress }
  | { readonly kind: "recovered"; readonly wallet: WalletAddress }
  | { readonly kind: "rejected" }

export interface AuthStoreOptions {
  readonly dbPath?: string
  readonly db?: DatabaseSync
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

function ensurePrivateDirectory(dirPath: string): void {
  if (!existsSync(dirPath)) {
    mkdirSync(dirPath, { recursive: true, mode: 0o700 })
  }
  const stat = lstatSync(dirPath)
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error("Auth store directory must be a non-symlink directory")
  }
  chmodSync(dirPath, 0o700)
}

function ensurePrivateFile(filePath: string): void {
  if (!existsSync(filePath)) return
  const stat = lstatSync(filePath)
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error("Auth store file must not be a symlink")
  }
  chmodSync(filePath, 0o600)
}

function parseChatChannel(value: unknown): ChatChannel {
  if (value === "telegram" || value === "imessage") return value
  throw new Error("Malformed chat channel")
}

function requireWallet(value: unknown): WalletAddress {
  const parsed = typeof value === "string" ? parseWalletAddress(value) : undefined
  if (parsed === undefined) {
    throw new Error("Malformed stored wallet address")
  }
  return parsed
}

function parseChatLinkRow(row: unknown): ChatLinkRow {
  if (!isPlainRecord(row) || typeof row.conversation !== "string" || typeof row.wallet !== "string") {
    throw new Error("Malformed chat_links row")
  }
  return {
    channel: parseChatChannel(row.channel),
    conversation: row.conversation,
    wallet: row.wallet,
  }
}

function parsePairingCodeRow(row: unknown): PairingCodeRow {
  if (
    !isPlainRecord(row) ||
    typeof row.digest !== "string" ||
    typeof row.wallet !== "string" ||
    typeof row.expires_at !== "number"
  ) {
    throw new Error("Malformed pairing_codes row")
  }
  return {
    digest: row.digest,
    wallet: row.wallet,
    channel: parseChatChannel(row.channel),
    expires_at: row.expires_at,
  }
}

function parseChallengeRow(row: unknown): ChallengeRow {
  if (
    !isPlainRecord(row) ||
    typeof row.nonce !== "string" ||
    typeof row.wallet !== "string" ||
    typeof row.message !== "string" ||
    typeof row.expires_at !== "number" ||
    typeof row.origin !== "string"
  ) {
    throw new Error("Malformed challenges row")
  }
  return {
    nonce: row.nonce,
    wallet: row.wallet,
    message: row.message,
    expires_at: row.expires_at,
    origin: row.origin,
  }
}

function parseLoginLinkRow(row: unknown): LoginLinkRow {
  if (
    !isPlainRecord(row) ||
    typeof row.digest !== "string" ||
    typeof row.user_id !== "string" ||
    typeof row.organization_id !== "string" ||
    typeof row.telegram_id !== "string" ||
    typeof row.event_id !== "string" ||
    typeof row.expires !== "number" ||
    typeof row.origin !== "string" ||
    typeof row.state !== "string"
  ) {
    throw new Error("Malformed login_links row")
  }
  return {
    digest: row.digest,
    user_id: row.user_id,
    organization_id: row.organization_id,
    telegram_id: row.telegram_id,
    event_id: row.event_id,
    expires: row.expires,
    origin: row.origin,
    state: row.state,
    browser_digest: typeof row.browser_digest === "string" ? row.browser_digest : null,
    approval_digest: typeof row.approval_digest === "string" ? row.approval_digest : null,
    code: typeof row.code === "string" ? row.code : null,
  }
}

function parseBrowserSessionRow(row: unknown): BrowserSessionRow {
  if (
    !isPlainRecord(row) ||
    typeof row.digest !== "string" ||
    typeof row.user_id !== "string" ||
    typeof row.organization_id !== "string" ||
    typeof row.telegram_id !== "string" ||
    typeof row.expires !== "number" ||
    typeof row.origin !== "string" ||
    typeof row.assertion !== "string"
  ) {
    throw new Error("Malformed browser_sessions row")
  }
  return {
    digest: row.digest,
    user_id: row.user_id,
    organization_id: row.organization_id,
    telegram_id: row.telegram_id,
    expires: row.expires,
    origin: row.origin,
    assertion: row.assertion,
  }
}

function parseLocalUserRow(row: unknown): LocalUserRecord {
  if (
    !isPlainRecord(row) ||
    typeof row.id !== "string" ||
    typeof row.organization_id !== "string" ||
    typeof row.telegram_id !== "string" ||
    typeof row.name !== "string" ||
    typeof row.is_active !== "number"
  ) {
    throw new Error("Malformed local_users row")
  }
  return {
    id: row.id,
    organization_id: row.organization_id,
    telegram_id: row.telegram_id,
    telegram_username: typeof row.telegram_username === "string" ? row.telegram_username : null,
    name: row.name,
    is_active: row.is_active === 1,
    deleted_at:
      typeof row.deleted_at === "number" || typeof row.deleted_at === "string" ? row.deleted_at : null,
  }
}

function parseLocalOrgRow(row: unknown): LocalOrganizationRecord {
  if (
    !isPlainRecord(row) ||
    typeof row.id !== "string" ||
    typeof row.name !== "string" ||
    typeof row.is_active !== "number"
  ) {
    throw new Error("Malformed local_organizations row")
  }
  return {
    id: row.id,
    name: row.name,
    is_active: row.is_active === 1,
  }
}

export class AuthStore {
  private readonly db: DatabaseSync
  private readonly ownsDb: boolean
  private closed = false

  constructor(options: AuthStoreOptions = {}) {
    if (options.db) {
      this.db = options.db
      this.ownsDb = false
    } else {
      const target = options.dbPath ?? ":memory:"
      if (target !== ":memory:") {
        ensurePrivateDirectory(dirname(target))
        if (existsSync(target) && lstatSync(target).isSymbolicLink()) {
          throw new Error("Auth store file must not be a symlink")
        }
      }
      this.db = new DatabaseSync(target)
      this.ownsDb = true
      if (target !== ":memory:") {
        ensurePrivateFile(target)
      }
    }
    this.db.exec("PRAGMA busy_timeout = 5000; PRAGMA journal_mode = WAL; PRAGMA synchronous = FULL;")
    if (!options.db && options.dbPath && options.dbPath !== ":memory:") {
      ensurePrivateFile(options.dbPath)
      ensurePrivateFile(`${options.dbPath}-wal`)
      ensurePrivateFile(`${options.dbPath}-shm`)
    }
    this.db.exec(`
      CREATE TABLE IF NOT EXISTS login_links (
        digest TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        organization_id TEXT NOT NULL,
        telegram_id TEXT NOT NULL,
        event_id TEXT NOT NULL,
        expires INTEGER NOT NULL,
        origin TEXT NOT NULL,
        state TEXT NOT NULL,
        browser_digest TEXT,
        approval_digest TEXT,
        code TEXT,
        UNIQUE(telegram_id, event_id)
      );
      CREATE UNIQUE INDEX IF NOT EXISTS login_browser
        ON login_links(browser_digest) WHERE browser_digest IS NOT NULL;
      CREATE INDEX IF NOT EXISTS idx_login_links_approval
        ON login_links(approval_digest, telegram_id);
      CREATE INDEX IF NOT EXISTS idx_login_links_expires
        ON login_links(expires);
      CREATE TABLE IF NOT EXISTS login_link_events (
        telegram_id TEXT NOT NULL,
        event_id TEXT NOT NULL,
        PRIMARY KEY(telegram_id, event_id)
      );
      CREATE TABLE IF NOT EXISTS browser_sessions (
        digest TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        organization_id TEXT NOT NULL,
        telegram_id TEXT NOT NULL,
        expires INTEGER NOT NULL,
        origin TEXT NOT NULL,
        assertion TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_browser_sessions_expires
        ON browser_sessions(expires);
      CREATE TABLE IF NOT EXISTS challenges (
        nonce TEXT PRIMARY KEY,
        wallet TEXT NOT NULL,
        message TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        origin TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_challenges_expires
        ON challenges(expires_at);
      CREATE TABLE IF NOT EXISTS sessions (
        digest TEXT PRIMARY KEY,
        wallet TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        origin TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_sessions_expires
        ON sessions(expires_at);
      CREATE TABLE IF NOT EXISTS pairing_codes (
        digest TEXT PRIMARY KEY,
        wallet TEXT NOT NULL,
        channel TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_pairing_codes_expires
        ON pairing_codes(expires_at);
      CREATE TABLE IF NOT EXISTS chat_links (
        channel TEXT NOT NULL,
        conversation TEXT NOT NULL,
        wallet TEXT NOT NULL,
        PRIMARY KEY(channel, conversation)
      );
      CREATE INDEX IF NOT EXISTS idx_chat_links_channel_conv
        ON chat_links(channel, conversation);
      CREATE TABLE IF NOT EXISTS telegram_pairing_events (
        conversation TEXT PRIMARY KEY,
        message_id INTEGER NOT NULL,
        code_digest TEXT
      );
      CREATE TABLE IF NOT EXISTS local_organizations (
        id TEXT PRIMARY KEY,
        name TEXT NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 1
      );
      CREATE TABLE IF NOT EXISTS local_users (
        id TEXT PRIMARY KEY,
        organization_id TEXT NOT NULL,
        telegram_id TEXT NOT NULL UNIQUE,
        telegram_username TEXT,
        name TEXT NOT NULL,
        is_active INTEGER NOT NULL DEFAULT 1,
        deleted_at INTEGER
      );
    `)
    this.ensureTelegramPairingCodeDigestColumn()
  }

  private ensureTelegramPairingCodeDigestColumn(): void {
    const cols = this.db.prepare("PRAGMA table_info(telegram_pairing_events)").all()
    const hasCodeDigest = cols.some((col) => isPlainRecord(col) && col.name === "code_digest")
    if (!hasCodeDigest) {
      this.db.exec("ALTER TABLE telegram_pairing_events ADD COLUMN code_digest TEXT;")
    }
  }

  runInTransaction<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE")
    try {
      const value = fn()
      this.db.exec("COMMIT")
      return value
    } catch (error) {
      try {
        this.db.exec("ROLLBACK")
      } catch (rollbackError) {
        void rollbackError
      }
      throw error
    }
  }

  getPragmaValue(name: AllowedAuthPragma): string | number | undefined {
    let row: unknown
    switch (name) {
      case "journal_mode":
        row = this.db.prepare("PRAGMA journal_mode").get()
        break
      case "synchronous":
        row = this.db.prepare("PRAGMA synchronous").get()
        break
      case "integrity_check":
        row = this.db.prepare("PRAGMA integrity_check").get()
        break
      default:
        throw new Error("Unsupported PRAGMA name")
    }
    if (!isPlainRecord(row)) return undefined
    const val = Object.values(row)[0]
    return typeof val === "string" || typeof val === "number" ? val : undefined
  }

  findOrCreateLocalAccount(params: {
    readonly telegramId: string
    readonly displayName: string
    readonly username?: string | null
    readonly organizationName?: string
  }): { readonly user: LocalUserRecord; readonly organization: LocalOrganizationRecord } {
    return this.runInTransaction(() => {
      const existingRaw = this.db
        .prepare("SELECT * FROM local_users WHERE telegram_id = ?")
        .get(params.telegramId)
      if (existingRaw !== undefined) {
        const user = parseLocalUserRow(existingRaw)
        const org = this.findLocalOrganizationById(user.organization_id)
        if (!org) {
          throw new Error("Local organization missing for user")
        }
        return { user, organization: org }
      }
      const userId = randomUUID()
      const orgId = randomUUID()
      const orgName = params.organizationName ?? "Local Open Scouter account"
      this.db
        .prepare("INSERT INTO local_organizations(id, name, is_active) VALUES(?, ?, 1)")
        .run(orgId, orgName)
      this.db
        .prepare(
          "INSERT INTO local_users(id, organization_id, telegram_id, telegram_username, name, is_active, deleted_at) VALUES(?, ?, ?, ?, ?, 1, NULL)",
        )
        .run(userId, orgId, params.telegramId, params.username ?? null, params.displayName)
      return {
        user: {
          id: userId,
          organization_id: orgId,
          telegram_id: params.telegramId,
          telegram_username: params.username ?? null,
          name: params.displayName,
          is_active: true,
          deleted_at: null,
        },
        organization: { id: orgId, name: orgName, is_active: true },
      }
    })
  }

  findLocalUserById(userId: string): LocalUserRecord | null {
    const row = this.db.prepare("SELECT * FROM local_users WHERE id = ?").get(userId)
    return row === undefined ? null : parseLocalUserRow(row)
  }

  findLocalOrganizationById(orgId: string): LocalOrganizationRecord | null {
    const row = this.db.prepare("SELECT * FROM local_organizations WHERE id = ?").get(orgId)
    return row === undefined ? null : parseLocalOrgRow(row)
  }

  setLocalUserActive(userId: string, active: boolean): void {
    this.db.prepare("UPDATE local_users SET is_active = ? WHERE id = ?").run(active ? 1 : 0, userId)
  }

  insertChallenge(row: ChallengeRow, nowSeconds: number): void {
    this.runInTransaction(() => {
      this.db.prepare("DELETE FROM challenges WHERE expires_at <= ?").run(nowSeconds)
      this.db
        .prepare("INSERT INTO challenges(nonce, wallet, message, expires_at, origin) VALUES(?, ?, ?, ?, ?)")
        .run(row.nonce, row.wallet, row.message, row.expires_at, row.origin)
    })
  }

  getActiveChallenge(nonce: string, origin: string, nowSeconds: number): ChallengeRow | null {
    const row = this.db
      .prepare("SELECT * FROM challenges WHERE nonce = ? AND expires_at > ? AND origin = ?")
      .get(nonce, nowSeconds, origin)
    return row === undefined ? null : parseChallengeRow(row)
  }

  consumeChallengeAndInsertSession(params: {
    readonly nonce: string
    readonly sessionDigest: string
    readonly wallet: WalletAddress
    readonly expiresAtSeconds: number
    readonly origin: string
    readonly nowSeconds: number
  }): boolean {
    return this.runInTransaction(() => {
      const deleted = this.db
        .prepare("DELETE FROM challenges WHERE nonce = ? AND expires_at > ? AND origin = ?")
        .run(params.nonce, params.nowSeconds, params.origin)
      if (deleted.changes !== 1) return false
      this.db.prepare("DELETE FROM sessions WHERE expires_at <= ?").run(params.nowSeconds)
      this.db
        .prepare("INSERT INTO sessions(digest, wallet, expires_at, origin) VALUES(?, ?, ?, ?)")
        .run(params.sessionDigest, params.wallet, params.expiresAtSeconds, params.origin)
      return true
    })
  }

  getActiveWalletSession(sessionDigest: string, origin: string, nowSeconds: number): WalletAddress | null {
    const row = this.db
      .prepare("SELECT wallet FROM sessions WHERE digest = ? AND expires_at > ? AND origin = ?")
      .get(sessionDigest, nowSeconds, origin)
    if (!isPlainRecord(row) || typeof row.wallet !== "string") return null
    return requireWallet(row.wallet)
  }

  insertPairingCode(params: {
    readonly digest: string
    readonly wallet: WalletAddress
    readonly channel: ChatChannel
    readonly expiresAtSeconds: number
    readonly nowSeconds: number
  }): void {
    this.runInTransaction(() => {
      this.db
        .prepare("DELETE FROM pairing_codes WHERE expires_at <= ? OR (wallet = ? AND channel = ?)")
        .run(params.nowSeconds, params.wallet, params.channel)
      this.db
        .prepare("INSERT INTO pairing_codes(digest, wallet, channel, expires_at) VALUES(?, ?, ?, ?)")
        .run(params.digest, params.wallet, params.channel, params.expiresAtSeconds)
    })
  }

  hasAnyPairingCode(channel: ChatChannel): boolean {
    const row = this.db
      .prepare("SELECT 1 FROM pairing_codes WHERE channel = ? LIMIT 1")
      .get(channel)
    return row !== undefined
  }

  getActivePairingCode(digest: string, channel: ChatChannel, nowSeconds: number): PairingCodeRow | null {
    const row = this.db
      .prepare("SELECT digest, wallet, channel, expires_at FROM pairing_codes WHERE digest = ? AND channel = ? AND expires_at > ?")
      .get(digest, channel, nowSeconds)
    return row === undefined ? null : parsePairingCodeRow(row)
  }

  listTelegramChatLinks(): readonly ChatLinkRow[] {
    const rows = this.db
      .prepare("SELECT channel, conversation, wallet FROM chat_links WHERE channel = 'telegram'")
      .all()
    return rows.map(parseChatLinkRow)
  }

  getChatLink(channel: ChatChannel, conversation: string): ChatLinkRow | null {
    const row = this.db
      .prepare("SELECT channel, conversation, wallet FROM chat_links WHERE channel = ? AND conversation = ?")
      .get(channel, conversation)
    return row === undefined ? null : parseChatLinkRow(row)
  }

  getTelegramPairingWatermark(conversation: string): number | null {
    const row = this.db
      .prepare("SELECT message_id FROM telegram_pairing_events WHERE conversation = ?")
      .get(conversation)
    return isPlainRecord(row) && typeof row.message_id === "number" ? row.message_id : null
  }

  deleteTelegramPairingEvents(): void {
    this.db.prepare("DELETE FROM telegram_pairing_events").run()
  }

  expirePairingCodesForChannel(channel: ChatChannel): void {
    this.db.prepare("UPDATE pairing_codes SET expires_at = 0 WHERE channel = ?").run(channel)
  }

  consumePairingLinkAtomic(params: {
    readonly channel: ChatChannel
    readonly conversation: string
    readonly codeDigest: string
    readonly nowSeconds: number
    readonly telegramBotPrefix?: string
    readonly telegramMessageId?: number
  }): AtomicPairingOutcome {
    return this.runInTransaction(() => {
      if (params.channel === "telegram" && params.telegramBotPrefix !== undefined) {
        const links = this.listTelegramChatLinks()
        const boundElsewhere = links.some(
          (row) =>
            row.conversation.startsWith(params.telegramBotPrefix!) &&
            row.conversation !== params.conversation,
        )
        if (boundElsewhere) {
          return { kind: "rejected" }
        }
      }

      const existing = this.getChatLink(params.channel, params.conversation)
      const pairing = this.getActivePairingCode(
        params.codeDigest,
        params.channel,
        params.nowSeconds,
      )

      if (pairing === null) {
        if (
          params.channel === "telegram" &&
          existing !== null &&
          params.telegramMessageId !== undefined
        ) {
          const eventRow = this.db
            .prepare("SELECT message_id, code_digest FROM telegram_pairing_events WHERE conversation = ?")
            .get(params.conversation)
          if (
            isPlainRecord(eventRow) &&
            typeof eventRow.message_id === "number" &&
            eventRow.message_id === params.telegramMessageId &&
            (eventRow.code_digest === null ||
              eventRow.code_digest === undefined ||
              eventRow.code_digest === params.codeDigest)
          ) {
            return { kind: "recovered", wallet: requireWallet(existing.wallet) }
          }
        }
        return { kind: "rejected" }
      }

      if (existing !== null && existing.wallet !== pairing.wallet) {
        return { kind: "rejected" }
      }

      const consumed = this.db
        .prepare("DELETE FROM pairing_codes WHERE digest = ? AND channel = ? AND expires_at > ?")
        .run(params.codeDigest, params.channel, params.nowSeconds)
      if (consumed.changes !== 1) {
        return { kind: "rejected" }
      }

      const wallet = requireWallet(pairing.wallet)
      this.db
        .prepare("INSERT OR IGNORE INTO chat_links(channel, conversation, wallet) VALUES(?, ?, ?)")
        .run(params.channel, params.conversation, wallet)
      if (
        params.channel === "telegram" &&
        existing === null &&
        params.telegramMessageId !== undefined
      ) {
        this.db
          .prepare(
            "INSERT OR IGNORE INTO telegram_pairing_events(conversation, message_id, code_digest) VALUES(?, ?, ?)",
          )
          .run(params.conversation, params.telegramMessageId, params.codeDigest)
      }
      return { kind: "paired", wallet }
    })
  }

  hasLoginLinkEvent(telegramId: string, eventId: string): boolean {
    const tracked = this.db
      .prepare("SELECT 1 FROM login_link_events WHERE telegram_id = ? AND event_id = ?")
      .get(telegramId, eventId)
    if (tracked !== undefined) return true
    const row = this.db
      .prepare("SELECT 1 FROM login_links WHERE telegram_id = ? AND event_id = ?")
      .get(telegramId, eventId)
    return row !== undefined
  }

  issueLoginLinkRow(params: {
    readonly digest: string
    readonly userId: string
    readonly organizationId: string
    readonly telegramId: string
    readonly eventId: string
    readonly expiresMs: number
    readonly nowMs: number
    readonly origin: string
  }): boolean {
    return this.runInTransaction(() => {
      if (this.hasLoginLinkEvent(params.telegramId, params.eventId)) {
        return false
      }
      const insertedEvent = this.db
        .prepare("INSERT OR IGNORE INTO login_link_events(telegram_id, event_id) VALUES(?, ?)")
        .run(params.telegramId, params.eventId)
      if (insertedEvent.changes !== 1) {
        return false
      }
      this.db.prepare("DELETE FROM login_links WHERE expires <= ?").run(params.nowMs)
      this.db
        .prepare(
          "UPDATE login_links SET state = 'revoked' WHERE telegram_id = ? AND state IN ('issued', 'pending', 'approved')",
        )
        .run(params.telegramId)
      this.db
        .prepare(
          "INSERT INTO login_links(digest, user_id, organization_id, telegram_id, event_id, expires, origin, state) VALUES(?, ?, ?, ?, ?, ?, ?, 'issued')",
        )
        .run(
          params.digest,
          params.userId,
          params.organizationId,
          params.telegramId,
          params.eventId,
          params.expiresMs,
          params.origin,
        )
      return true
    })
  }

  getUnexpiredLoginLinkByDigest(linkDigest: string, nowMs: number): LoginLinkRow | null {
    const row = this.db
      .prepare("SELECT * FROM login_links WHERE digest = ? AND expires > ?")
      .get(linkDigest, nowMs)
    return row === undefined ? null : parseLoginLinkRow(row)
  }

  getLatestLoginLinkForTelegram(telegramId: string): LoginLinkRow | null {
    const row = this.db
      .prepare("SELECT * FROM login_links WHERE telegram_id = ? ORDER BY rowid DESC LIMIT 1")
      .get(telegramId)
    return row === undefined ? null : parseLoginLinkRow(row)
  }

  transitionLoginLinkToPending(params: {
    readonly linkDigest: string
    readonly browserDigest: string
    readonly approvalDigest: string
    readonly code: string
    readonly nowMs: number
  }): boolean {
    const res = this.db
      .prepare(
        "UPDATE login_links SET state = 'pending', browser_digest = ?, approval_digest = ?, code = ? WHERE digest = ? AND state = 'issued' AND expires > ?",
      )
      .run(params.browserDigest, params.approvalDigest, params.code, params.linkDigest, params.nowMs)
    return res.changes === 1
  }

  markLoginLinkFailed(linkDigest: string): boolean {
    const res = this.db
      .prepare("UPDATE login_links SET state = 'failed' WHERE digest = ? AND state = 'pending'")
      .run(linkDigest)
    return res.changes === 1
  }

  getPendingLoginLinkByApproval(
    approvalDigest: string,
    telegramId: string,
    nowMs: number,
  ): LoginLinkRow | null {
    const row = this.db
      .prepare(
        "SELECT * FROM login_links WHERE approval_digest = ? AND telegram_id = ? AND state = 'pending' AND expires > ?",
      )
      .get(approvalDigest, telegramId, nowMs)
    return row === undefined ? null : parseLoginLinkRow(row)
  }

  transitionPendingLoginLink(linkDigest: string, allow: boolean, nowMs: number): boolean {
    const res = this.db
      .prepare("UPDATE login_links SET state = ? WHERE digest = ? AND state = 'pending' AND expires > ?")
      .run(allow ? "approved" : "denied", linkDigest, nowMs)
    return res.changes === 1
  }

  getLatestLoginLinkByBrowserDigest(browserDigest: string): LoginLinkRow | null {
    const row = this.db
      .prepare("SELECT * FROM login_links WHERE browser_digest = ? ORDER BY expires DESC LIMIT 1")
      .get(browserDigest)
    return row === undefined ? null : parseLoginLinkRow(row)
  }

  consumeApprovedLoginAndCreateSession(params: {
    readonly linkDigest: string
    readonly browserDigest: string
    readonly sessionDigest: string
    readonly userId: string
    readonly organizationId: string
    readonly telegramId: string
    readonly expiresMs: number
    readonly origin: string
    readonly assertion: string
    readonly nowMs: number
  }): boolean {
    return this.runInTransaction(() => {
      const changed = this.db
        .prepare(
          "UPDATE login_links SET state = 'consumed' WHERE digest = ? AND state = 'approved' AND browser_digest = ? AND expires > ?",
        )
        .run(params.linkDigest, params.browserDigest, params.nowMs)
      if (changed.changes !== 1) return false
      this.db.prepare("DELETE FROM browser_sessions WHERE expires <= ?").run(params.nowMs)
      this.db
        .prepare(
          "INSERT INTO browser_sessions(digest, user_id, organization_id, telegram_id, expires, origin, assertion) VALUES(?, ?, ?, ?, ?, ?, ?)",
        )
        .run(
          params.sessionDigest,
          params.userId,
          params.organizationId,
          params.telegramId,
          params.expiresMs,
          params.origin,
          params.assertion,
        )
      return true
    })
  }

  getActiveBrowserSession(sessionDigest: string, nowMs: number): BrowserSessionRow | null {
    const row = this.db
      .prepare("SELECT * FROM browser_sessions WHERE digest = ? AND expires > ?")
      .get(sessionDigest, nowMs)
    return row === undefined ? null : parseBrowserSessionRow(row)
  }

  hasBrowserSession(sessionDigest: string): boolean {
    const row = this.db
      .prepare("SELECT 1 FROM browser_sessions WHERE digest = ? LIMIT 1")
      .get(sessionDigest)
    return row !== undefined
  }

  deleteBrowserSession(sessionDigest: string, origin: string): boolean {
    const res = this.db
      .prepare("DELETE FROM browser_sessions WHERE digest = ? AND origin = ?")
      .run(sessionDigest, origin)
    return res.changes > 0
  }

  close(): void {
    if (this.ownsDb && !this.closed) {
      this.closed = true
      this.db.close()
    }
  }
}
