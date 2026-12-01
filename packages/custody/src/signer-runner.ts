import { execFileSync, spawn } from "node:child_process"
import { randomUUID } from "node:crypto"
import { chmodSync, existsSync, mkdirSync } from "node:fs"
import { dirname } from "node:path"
import { DatabaseSync } from "node:sqlite"
import { fileURLToPath } from "node:url"
import {
  DEFAULT_STEWARD_POLICY_CAPS,
  STEWARD_DEFAULT_TENANT_ID,
  type GovernedSolanaSigningGrant,
  type MessageDigest,
  type PolicyAuditEvent,
  type StewardPolicyCaps,
  type StewardPolicyRule,
  type StewardWalletRecord,
  type StewardWalletStatus,
  type WalletAddress,
} from "@open-scouter/core"
import { encodeBase58, pubkeyHexToBase58 } from "./base58.ts"

const WORKER_TIMEOUT_MS = 10_000

export function resolveSignerWorkerPath(): string {
  const selfPath = fileURLToPath(import.meta.url)
  const ext = selfPath.endsWith(".ts") ? ".ts" : ".js"
  return fileURLToPath(new URL(`./signer-worker${ext}`, import.meta.url))
}

export interface SignerWorkerInput {
  readonly operation: "create" | "verify" | "migrate" | "rewrap" | "sign"
  readonly owner: string
  readonly password: string
  readonly tenantId?: string
  readonly sourceTenant?: string
  readonly record?: StewardWalletRecord
  readonly message?: string
  readonly expectedExecutionDigest?: string
  readonly expectedMessageDigest?: string
}

export interface SignerCreateResult {
  readonly pubkey: string
  readonly salt: string
  readonly encrypted: StewardWalletRecord["encrypted"]
}

export interface SignerVerifyResult {
  readonly pubkey: string
}

export interface SignerSignResult {
  readonly signed_transaction: string
  readonly signature_hex: string
}

function validatePassword(password: string): void {
  if (typeof password !== "string" || password.length < 24) {
    throw new Error("Use a dedicated local custody password of at least 24 characters")
  }
}

function minimalWorkerEnv(): NodeJS.ProcessEnv {
  return {
    PATH: process.env.PATH ?? "",
    NODE_ENV: "production",
  }
}

export function runSignerWorkerSync<T>(input: SignerWorkerInput): T {
  validatePassword(input.password)
  const workerPath = resolveSignerWorkerPath()
  try {
    const stdout = execFileSync(process.execPath, [workerPath], {
      input: JSON.stringify(input),
      encoding: "utf8",
      timeout: WORKER_TIMEOUT_MS,
      env: minimalWorkerEnv(),
      stdio: ["pipe", "pipe", "pipe"],
    })
    return JSON.parse(stdout) as T
  } catch {
    throw new Error("Local Steward custody operation failed")
  }
}

export function runSignerWorker<T>(input: SignerWorkerInput): Promise<T> {
  return new Promise<T>((resolvePromise, rejectPromise) => {
    try {
      validatePassword(input.password)
    } catch (error) {
      rejectPromise(error instanceof Error ? error : new Error("Invalid custody configuration"))
      return
    }
    const workerPath = resolveSignerWorkerPath()
    const child = spawn(process.execPath, [workerPath], {
      env: minimalWorkerEnv(),
      stdio: ["pipe", "pipe", "pipe"],
      timeout: WORKER_TIMEOUT_MS,
    })
    const stdoutChunks: Buffer[] = []
    let settled = false
    const finish = (fn: () => void) => {
      if (settled) return
      settled = true
      fn()
    }
    child.stdout.on("data", (chunk: Buffer) => {
      stdoutChunks.push(chunk)
    })
    child.on("error", () => {
      finish(() => rejectPromise(new Error("Local Steward custody operation failed")))
    })
    child.on("close", (code) => {
      finish(() => {
        if (code !== 0) {
          rejectPromise(new Error("Local Steward custody operation failed"))
          return
        }
        try {
          const parsed = JSON.parse(Buffer.concat(stdoutChunks).toString("utf8")) as T
          resolvePromise(parsed)
        } catch {
          rejectPromise(new Error("Local Steward custody operation failed"))
        }
      })
    })
    child.stdin.on("error", () => {})
    child.stdin.end(JSON.stringify(input))
  })
}

export function signatureHexToBase58(signatureHex: string): string {
  const bytes = Buffer.from(signatureHex, "hex")
  return encodeBase58(bytes)
}

export interface StoredPolicyState {
  readonly policyVersion: number
  readonly caps: StewardPolicyCaps
  readonly rules: readonly StewardPolicyRule[]
  readonly status: StewardWalletStatus
  readonly dailySpentLamports: bigint
  readonly weeklySpentLamports: bigint
  readonly dailyWindowDay: string
  readonly weeklyWindowKey: string
}

export interface RewrapSummary {
  readonly rewrappedCount: number
  readonly skippedCount: number
  readonly verifiedPubkeys: readonly WalletAddress[]
}

function utcDayKey(nowMs: number): string {
  return new Date(nowMs).toISOString().slice(0, 10)
}

function utcWeekKey(nowMs: number): string {
  const date = new Date(nowMs)
  const day = date.getUTCDay()
  const mondayOffset = day === 0 ? -6 : 1 - day
  const monday = new Date(Date.UTC(date.getUTCFullYear(), date.getUTCMonth(), date.getUTCDate() + mondayOffset))
  return monday.toISOString().slice(0, 10)
}

export class StewardWalletStore {
  private readonly db: DatabaseSync
  private readonly ownsDb: boolean
  private readonly tenantId: string
  private readonly now: () => number
  private closed = false

  constructor(options: {
    readonly dbPath?: string
    readonly db?: DatabaseSync
    readonly tenantId?: string
    readonly now?: () => number
  }) {
    this.tenantId = options.tenantId ?? STEWARD_DEFAULT_TENANT_ID
    this.now = options.now ?? Date.now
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
      CREATE TABLE IF NOT EXISTS steward_wallets(
        owner TEXT PRIMARY KEY,
        record TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS steward_policies(
        owner TEXT PRIMARY KEY,
        policy_version INTEGER NOT NULL,
        status TEXT NOT NULL,
        caps TEXT NOT NULL,
        rules TEXT NOT NULL,
        daily_spent TEXT NOT NULL,
        weekly_spent TEXT NOT NULL,
        daily_window_day TEXT NOT NULL,
        weekly_window_key TEXT NOT NULL,
        updated_at TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS steward_policy_audit(
        id TEXT PRIMARY KEY,
        owner TEXT NOT NULL,
        signer TEXT NOT NULL,
        kind TEXT NOT NULL,
        policy_version TEXT NOT NULL,
        request_hash TEXT NOT NULL,
        outcome TEXT NOT NULL,
        timestamp TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS steward_rate_window(
        owner TEXT NOT NULL,
        recorded_at INTEGER NOT NULL
      );
    `)
  }

  getTenantId(): string {
    return this.tenantId
  }

  getRecord(owner: string): StewardWalletRecord | null {
    const row = this.db
      .prepare("SELECT record FROM steward_wallets WHERE owner = ?")
      .get(owner) as { readonly record: string } | undefined
    if (!row) return null
    return JSON.parse(row.record) as StewardWalletRecord
  }

  listRecords(): readonly { readonly owner: string; readonly record: StewardWalletRecord }[] {
    const rows = this.db
      .prepare("SELECT owner, record FROM steward_wallets ORDER BY owner ASC")
      .all() as { readonly owner: string; readonly record: string }[]
    return rows.map((row) => ({
      owner: row.owner,
      record: JSON.parse(row.record) as StewardWalletRecord,
    }))
  }

  insertRecord(owner: string, record: StewardWalletRecord): void {
    const nowMs = this.now()
    const day = utcDayKey(nowMs)
    const week = utcWeekKey(nowMs)
    this.db.exec("BEGIN IMMEDIATE")
    try {
      this.db
        .prepare("INSERT INTO steward_wallets(owner, record) VALUES(?, ?)")
        .run(owner, JSON.stringify(record))
      this.db
        .prepare(
          `INSERT OR IGNORE INTO steward_policies(
            owner, policy_version, status, caps, rules,
            daily_spent, weekly_spent, daily_window_day, weekly_window_key, updated_at
          ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .run(
          owner,
          1,
          "provisioned",
          JSON.stringify(DEFAULT_STEWARD_POLICY_CAPS),
          JSON.stringify([]),
          "0",
          "0",
          day,
          week,
          new Date(nowMs).toISOString(),
        )
      this.db.exec("COMMIT")
    } catch (error) {
      this.db.exec("ROLLBACK")
      throw error
    }
  }

  getPolicyState(owner: string): StoredPolicyState {
    const nowMs = this.now()
    const day = utcDayKey(nowMs)
    const week = utcWeekKey(nowMs)
    const hasWallet = this.getRecord(owner) !== null
    const row = this.db
      .prepare("SELECT * FROM steward_policies WHERE owner = ?")
      .get(owner) as
      | {
          readonly policy_version: number
          readonly status: StewardWalletStatus
          readonly caps: string
          readonly rules: string
          readonly daily_spent: string
          readonly weekly_spent: string
          readonly daily_window_day: string
          readonly weekly_window_key: string
        }
      | undefined
    if (!row) {
      return {
        policyVersion: 1,
        status: hasWallet ? "provisioned" : "uninitialized",
        caps: DEFAULT_STEWARD_POLICY_CAPS,
        rules: [],
        dailySpentLamports: 0n,
        weeklySpentLamports: 0n,
        dailyWindowDay: day,
        weeklyWindowKey: week,
      }
    }
    const dailySpent = row.daily_window_day === day ? BigInt(row.daily_spent) : 0n
    const weeklySpent = row.weekly_window_key === week ? BigInt(row.weekly_spent) : 0n
    const caps = JSON.parse(row.caps) as StewardPolicyCaps
    const status: StewardWalletStatus = caps.frozen
      ? "frozen"
      : row.status === "frozen"
        ? "frozen"
        : hasWallet
          ? "provisioned"
          : row.status
    return {
      policyVersion: row.policy_version,
      status,
      caps,
      rules: JSON.parse(row.rules) as StewardPolicyRule[],
      dailySpentLamports: dailySpent,
      weeklySpentLamports: weeklySpent,
      dailyWindowDay: day,
      weeklyWindowKey: week,
    }
  }

  savePolicyCaps(owner: string, caps: StewardPolicyCaps): StoredPolicyState {
    const current = this.getPolicyState(owner)
    const nowMs = this.now()
    const nextVersion = current.policyVersion + 1
    const nextStatus: StewardWalletStatus = caps.frozen
      ? "frozen"
      : current.status === "uninitialized"
        ? "uninitialized"
        : "provisioned"
    this.db
      .prepare(
        `INSERT INTO steward_policies(
          owner, policy_version, status, caps, rules,
          daily_spent, weekly_spent, daily_window_day, weekly_window_key, updated_at
        ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(owner) DO UPDATE SET
          policy_version = excluded.policy_version,
          status = excluded.status,
          caps = excluded.caps,
          updated_at = excluded.updated_at`,
      )
      .run(
        owner,
        nextVersion,
        nextStatus,
        JSON.stringify(caps),
        JSON.stringify(current.rules),
        current.dailySpentLamports.toString(),
        current.weeklySpentLamports.toString(),
        current.dailyWindowDay,
        current.weeklyWindowKey,
        new Date(nowMs).toISOString(),
      )
    return {
      ...current,
      policyVersion: nextVersion,
      status: nextStatus,
      caps,
    }
  }

  savePolicyRules(owner: string, rules: readonly StewardPolicyRule[]): StoredPolicyState {
    const current = this.getPolicyState(owner)
    const nowMs = this.now()
    const nextVersion = current.policyVersion + 1
    this.db
      .prepare(
        `INSERT INTO steward_policies(
          owner, policy_version, status, caps, rules,
          daily_spent, weekly_spent, daily_window_day, weekly_window_key, updated_at
        ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
        ON CONFLICT(owner) DO UPDATE SET
          policy_version = excluded.policy_version,
          rules = excluded.rules,
          updated_at = excluded.updated_at`,
      )
      .run(
        owner,
        nextVersion,
        current.status,
        JSON.stringify(current.caps),
        JSON.stringify(rules),
        current.dailySpentLamports.toString(),
        current.weeklySpentLamports.toString(),
        current.dailyWindowDay,
        current.weeklyWindowKey,
        new Date(nowMs).toISOString(),
      )
    return {
      ...current,
      policyVersion: nextVersion,
      rules,
    }
  }

  recordSpendAndRate(owner: string, amountLamports: bigint): void {
    const current = this.getPolicyState(owner)
    const nowMs = this.now()
    const nextDaily = current.dailySpentLamports + amountLamports
    const nextWeekly = current.weeklySpentLamports + amountLamports
    this.db.exec("BEGIN IMMEDIATE")
    try {
      this.db
        .prepare(
          `INSERT INTO steward_policies(
            owner, policy_version, status, caps, rules,
            daily_spent, weekly_spent, daily_window_day, weekly_window_key, updated_at
          ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(owner) DO UPDATE SET
            daily_spent = excluded.daily_spent,
            weekly_spent = excluded.weekly_spent,
            daily_window_day = excluded.daily_window_day,
            weekly_window_key = excluded.weekly_window_key,
            updated_at = excluded.updated_at`,
        )
        .run(
          owner,
          current.policyVersion,
          current.status,
          JSON.stringify(current.caps),
          JSON.stringify(current.rules),
          nextDaily.toString(),
          nextWeekly.toString(),
          current.dailyWindowDay,
          current.weeklyWindowKey,
          new Date(nowMs).toISOString(),
        )
      this.db
        .prepare("INSERT INTO steward_rate_window(owner, recorded_at) VALUES(?, ?)")
        .run(owner, nowMs)
      this.db.exec("COMMIT")
    } catch (error) {
      this.db.exec("ROLLBACK")
      throw error
    }
  }

  recentRequestTimestamps(owner: string, sinceMs: number): readonly number[] {
    const rows = this.db
      .prepare("SELECT recorded_at FROM steward_rate_window WHERE owner = ? AND recorded_at >= ? ORDER BY recorded_at ASC")
      .all(owner, sinceMs) as { readonly recorded_at: number }[]
    return rows.map((row) => row.recorded_at)
  }

  appendAuditEvent(event: Omit<PolicyAuditEvent, "id" | "timestamp">): PolicyAuditEvent {
    const full: PolicyAuditEvent = {
      id: randomUUID(),
      ...event,
      timestamp: new Date(this.now()).toISOString(),
    }
    this.db
      .prepare(
        `INSERT INTO steward_policy_audit(
          id, owner, signer, kind, policy_version, request_hash, outcome, timestamp
        ) VALUES(?, ?, ?, ?, ?, ?, ?, ?)`,
      )
      .run(
        full.id,
        full.owner,
        full.signer,
        full.kind,
        full.policyVersion,
        full.requestHash,
        full.outcome,
        full.timestamp,
      )
    return full
  }

  listAuditEvents(owner: string, limit = 50): readonly PolicyAuditEvent[] {
    const clamped = Math.max(1, Math.min(200, Math.floor(limit)))
    const rows = this.db
      .prepare(
        `SELECT id, owner, signer, kind, policy_version, request_hash, outcome, timestamp
         FROM steward_policy_audit
         WHERE owner = ?
         ORDER BY rowid DESC
         LIMIT ?`,
      )
      .all(owner, clamped) as {
      readonly id: string
      readonly owner: WalletAddress
      readonly signer: WalletAddress
      readonly kind: PolicyAuditEvent["kind"]
      readonly policy_version: string
      readonly request_hash: MessageDigest
      readonly outcome: PolicyAuditEvent["outcome"]
      readonly timestamp: string
    }[]
    return rows.map((row) => ({
      id: row.id,
      owner: row.owner,
      signer: row.signer,
      kind: row.kind,
      policyVersion: row.policy_version,
      requestHash: row.request_hash,
      outcome: row.outcome,
      timestamp: row.timestamp,
    }))
  }

  rewrapAllRecords(password: string, sourceTenant: string): RewrapSummary {
    validatePassword(password)
    if (typeof sourceTenant !== "string" || sourceTenant.trim().length === 0) {
      throw new Error("An explicit source tenant is required for migration")
    }
    const integrity = this.db.prepare("PRAGMA integrity_check").get() as Record<string, unknown> | undefined
    const statusValue = integrity ? Object.values(integrity)[0] : undefined
    if (statusValue !== "ok") {
      throw new Error("Custody store integrity check failed")
    }

    let rewrappedCount = 0
    let skippedCount = 0
    const verifiedPubkeys: WalletAddress[] = []

    this.db.exec("BEGIN IMMEDIATE")
    try {
      const rows = this.db
        .prepare("SELECT owner, record FROM steward_wallets ORDER BY owner ASC")
        .all() as { readonly owner: string; readonly record: string }[]

      for (const row of rows) {
        const record = JSON.parse(row.record) as StewardWalletRecord
        let alreadyCurrent = false
        try {
          const verified = runSignerWorkerSync<SignerVerifyResult>({
            operation: "verify",
            owner: row.owner,
            password,
            tenantId: this.tenantId,
            record,
          })
          if (verified.pubkey === record.pubkey) {
            alreadyCurrent = true
          }
        } catch {
          alreadyCurrent = false
        }

        if (alreadyCurrent) {
          skippedCount++
          verifiedPubkeys.push(pubkeyHexToBase58(record.pubkey))
          continue
        }

        const migrated = runSignerWorkerSync<StewardWalletRecord>({
          operation: "migrate",
          owner: row.owner,
          password,
          tenantId: this.tenantId,
          sourceTenant: sourceTenant.trim(),
          record,
        })
        if (migrated.pubkey !== record.pubkey) {
          throw new Error("Migration changed a wallet address")
        }
        const verifiedMigrated = runSignerWorkerSync<SignerVerifyResult>({
          operation: "verify",
          owner: row.owner,
          password,
          tenantId: this.tenantId,
          record: migrated,
        })
        if (verifiedMigrated.pubkey !== record.pubkey) {
          throw new Error("Rewrapped record verification failed")
        }
        const update = this.db
          .prepare("UPDATE steward_wallets SET record = ? WHERE owner = ? AND record = ?")
          .run(JSON.stringify(migrated), row.owner, row.record)
        if (update.changes !== 1) {
          throw new Error("Concurrent custody record modification detected during rewrap")
        }
        rewrappedCount++
        verifiedPubkeys.push(pubkeyHexToBase58(migrated.pubkey))
      }

      this.db.exec("COMMIT")
      return { rewrappedCount, skippedCount, verifiedPubkeys }
    } catch (error) {
      this.db.exec("ROLLBACK")
      throw error
    }
  }

  close(): void {
    if (this.ownsDb && !this.closed) {
      this.closed = true
      this.db.close()
    }
  }
}

export async function signWithIsolatedWorker(input: {
  readonly owner: string
  readonly password: string
  readonly tenantId: string
  readonly record: StewardWalletRecord
  readonly messageBytes: Uint8Array
  readonly grant: GovernedSolanaSigningGrant
}): Promise<{ readonly signedTransactionBase64: string; readonly signatureBase58: string }> {
  const result = await runSignerWorker<SignerSignResult>({
    operation: "sign",
    owner: input.owner,
    password: input.password,
    tenantId: input.tenantId,
    record: input.record,
    message: Buffer.from(input.messageBytes).toString("base64"),
    expectedExecutionDigest: input.grant.executionPayloadDigest,
    expectedMessageDigest: input.grant.messageDigest,
  })
  return {
    signedTransactionBase64: result.signed_transaction,
    signatureBase58: signatureHexToBase58(result.signature_hex),
  }
}
