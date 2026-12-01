import { randomUUID } from "node:crypto"
import { chmodSync, existsSync, mkdirSync } from "node:fs"
import { dirname } from "node:path"
import { DatabaseSync } from "node:sqlite"
import type { ChatChannel, WalletAddress } from "@open-scouter/core"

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

export interface AuthStoreOptions {
  readonly dbPath?: string
  readonly db?: DatabaseSync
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
        const parent = dirname(target)
        if (!existsSync(parent)) {
          mkdirSync(parent, { recursive: true, mode: 0o700 })
        }
      }
      this.db = new DatabaseSync(target)
      this.ownsDb = true
      if (target !== ":memory:" && existsSync(target)) {
        chmodSync(target, 0o600)
      }
    }
    this.db.exec("PRAGMA journal_mode=WAL; PRAGMA synchronous=FULL;")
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
      CREATE TABLE IF NOT EXISTS browser_sessions (
        digest TEXT PRIMARY KEY,
        user_id TEXT NOT NULL,
        organization_id TEXT NOT NULL,
        telegram_id TEXT NOT NULL,
        expires INTEGER NOT NULL,
        origin TEXT NOT NULL,
        assertion TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS challenges (
        nonce TEXT PRIMARY KEY,
        wallet TEXT NOT NULL,
        message TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        origin TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS sessions (
        digest TEXT PRIMARY KEY,
        wallet TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        origin TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS pairing_codes (
        digest TEXT PRIMARY KEY,
        wallet TEXT NOT NULL,
        channel TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS chat_links (
        channel TEXT NOT NULL,
        conversation TEXT NOT NULL,
        wallet TEXT NOT NULL,
        PRIMARY KEY(channel, conversation)
      );
      CREATE TABLE IF NOT EXISTS telegram_pairing_events (
        conversation TEXT PRIMARY KEY,
        message_id INTEGER NOT NULL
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
  }

  runInTransaction<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE")
    try {
      const value = fn()
      this.db.exec("COMMIT")
      return value
    } catch (error) {
      this.db.exec("ROLLBACK")
      throw error
    }
  }

  getPragmaValue(name: string): string | number | undefined {
    const row = this.db.prepare(`PRAGMA ${name}`).get() as Record<string, unknown> | undefined
    if (!row) return undefined
    const val = Object.values(row)[0]
    return typeof val === "string" || typeof val === "number" ? val : undefined
  }

  findOrCreateLocalAccount(params: {
    readonly telegramId: string
    readonly displayName: string
    readonly username?: string | null
    readonly organizationName?: string
  }): { readonly user: LocalUserRecord; readonly organization: LocalOrganizationRecord } {
    const existing = this.db
      .prepare("SELECT * FROM local_users WHERE telegram_id = ?")
      .get(params.telegramId) as
      | {
          readonly id: string
          readonly organization_id: string
          readonly telegram_id: string
          readonly telegram_username: string | null
          readonly name: string
          readonly is_active: number
          readonly deleted_at: number | null
        }
      | undefined
    if (existing) {
      const org = this.findLocalOrganizationById(existing.organization_id)
      if (!org) {
        throw new Error("Local organization missing for user")
      }
      return {
        user: {
          id: existing.id,
          organization_id: existing.organization_id,
          telegram_id: existing.telegram_id,
          telegram_username: existing.telegram_username,
          name: existing.name,
          is_active: existing.is_active === 1,
          deleted_at: existing.deleted_at,
        },
        organization: org,
      }
    }
    const userId = randomUUID()
    const orgId = randomUUID()
    const orgName = params.organizationName ?? "Local Open Scouter account"
    this.runInTransaction(() => {
      this.db
        .prepare("INSERT INTO local_organizations(id, name, is_active) VALUES(?, ?, 1)")
        .run(orgId, orgName)
      this.db
        .prepare(
          "INSERT INTO local_users(id, organization_id, telegram_id, telegram_username, name, is_active, deleted_at) VALUES(?, ?, ?, ?, ?, 1, NULL)",
        )
        .run(userId, orgId, params.telegramId, params.username ?? null, params.displayName)
    })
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
  }

  findLocalUserById(userId: string): LocalUserRecord | null {
    const row = this.db
      .prepare("SELECT * FROM local_users WHERE id = ?")
      .get(userId) as
      | {
          readonly id: string
          readonly organization_id: string
          readonly telegram_id: string
          readonly telegram_username: string | null
          readonly name: string
          readonly is_active: number
          readonly deleted_at: number | null
        }
      | undefined
    if (!row) return null
    return {
      id: row.id,
      organization_id: row.organization_id,
      telegram_id: row.telegram_id,
      telegram_username: row.telegram_username,
      name: row.name,
      is_active: row.is_active === 1,
      deleted_at: row.deleted_at,
    }
  }

  findLocalOrganizationById(orgId: string): LocalOrganizationRecord | null {
    const row = this.db
      .prepare("SELECT * FROM local_organizations WHERE id = ?")
      .get(orgId) as { readonly id: string; readonly name: string; readonly is_active: number } | undefined
    if (!row) return null
    return { id: row.id, name: row.name, is_active: row.is_active === 1 }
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
      .get(nonce, nowSeconds, origin) as ChallengeRow | undefined
    return row ?? null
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
      .get(sessionDigest, nowSeconds, origin) as { readonly wallet: WalletAddress } | undefined
    return row?.wallet ?? null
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

  getActivePairingCode(digest: string, channel: ChatChannel, nowSeconds: number): PairingCodeRow | null {
    const row = this.db
      .prepare("SELECT digest, wallet, channel, expires_at FROM pairing_codes WHERE digest = ? AND channel = ? AND expires_at > ?")
      .get(digest, channel, nowSeconds) as PairingCodeRow | undefined
    return row ?? null
  }

  listTelegramChatLinks(): readonly ChatLinkRow[] {
    return this.db
      .prepare("SELECT channel, conversation, wallet FROM chat_links WHERE channel = 'telegram'")
      .all() as unknown as ChatLinkRow[]
  }

  getChatLink(channel: ChatChannel, conversation: string): ChatLinkRow | null {
    const row = this.db
      .prepare("SELECT channel, conversation, wallet FROM chat_links WHERE channel = ? AND conversation = ?")
      .get(channel, conversation) as ChatLinkRow | undefined
    return row ?? null
  }

  getTelegramPairingWatermark(conversation: string): number | null {
    const row = this.db
      .prepare("SELECT message_id FROM telegram_pairing_events WHERE conversation = ?")
      .get(conversation) as { readonly message_id: number } | undefined
    return row ? row.message_id : null
  }

  deleteTelegramPairingEvents(): void {
    this.db.prepare("DELETE FROM telegram_pairing_events").run()
  }

  expirePairingCodesForChannel(channel: ChatChannel): void {
    this.db.prepare("UPDATE pairing_codes SET expires_at = 0 WHERE channel = ?").run(channel)
  }

  commitPairingLink(params: {
    readonly channel: ChatChannel
    readonly conversation: string
    readonly wallet: WalletAddress
    readonly codeDigest: string
    readonly telegramMessageId?: number
  }): void {
    this.runInTransaction(() => {
      const existing = this.getChatLink(params.channel, params.conversation)
      this.db
        .prepare("INSERT OR IGNORE INTO chat_links(channel, conversation, wallet) VALUES(?, ?, ?)")
        .run(params.channel, params.conversation, params.wallet)
      if (params.channel === "telegram" && !existing && params.telegramMessageId !== undefined) {
        this.db
          .prepare("INSERT OR IGNORE INTO telegram_pairing_events(conversation, message_id) VALUES(?, ?)")
          .run(params.conversation, params.telegramMessageId)
      }
      this.db.prepare("DELETE FROM pairing_codes WHERE digest = ?").run(params.codeDigest)
    })
  }

  hasLoginLinkEvent(telegramId: string, eventId: string): boolean {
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
    readonly origin: string
  }): void {
    this.runInTransaction(() => {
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
    })
  }

  getUnexpiredLoginLinkByDigest(linkDigest: string, nowMs: number): LoginLinkRow | null {
    const row = this.db
      .prepare("SELECT * FROM login_links WHERE digest = ? AND expires > ?")
      .get(linkDigest, nowMs) as LoginLinkRow | undefined
    return row ?? null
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

  markLoginLinkFailed(linkDigest: string): void {
    this.db.prepare("UPDATE login_links SET state = 'failed' WHERE digest = ?").run(linkDigest)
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
      .get(approvalDigest, telegramId, nowMs) as LoginLinkRow | undefined
    return row ?? null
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
      .get(browserDigest) as LoginLinkRow | undefined
    return row ?? null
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
      .get(sessionDigest, nowMs) as BrowserSessionRow | undefined
    return row ?? null
  }

  deleteBrowserSession(sessionDigest: string, origin: string): boolean {
    const res = this.db
      .prepare("DELETE FROM browser_sessions WHERE digest = ? AND origin = ?")
      .run(sessionDigest, origin)
    return res.changes > 0
  }

  dumpAllStoredStrings(): readonly string[] {
    const tables = [
      "login_links",
      "browser_sessions",
      "challenges",
      "sessions",
      "pairing_codes",
      "chat_links",
      "telegram_pairing_events",
    ]
    const out: string[] = []
    for (const table of tables) {
      const rows = this.db.prepare(`SELECT * FROM ${table}`).all() as Record<string, unknown>[]
      for (const row of rows) {
        out.push(JSON.stringify(row))
      }
    }
    return out
  }

  close(): void {
    if (this.ownsDb && !this.closed) {
      this.closed = true
      this.db.close()
    }
  }
}
