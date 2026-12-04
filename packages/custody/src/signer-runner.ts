import { execFileSync, spawn } from "node:child_process"
import { randomUUID } from "node:crypto"
import { chmodSync, existsSync, lstatSync, mkdirSync } from "node:fs"
import { dirname } from "node:path"
import { DatabaseSync } from "node:sqlite"
import { fileURLToPath } from "node:url"
import {
  DEFAULT_STEWARD_POLICY_CAPS,
  STEWARD_DEFAULT_TENANT_ID,
  encodeBase58,
  type GovernedSolanaSigningGrant,
  type PolicyAuditEvent,
  type StewardPolicyCaps,
  type StewardPolicyRule,
  type StewardWalletRecord,
  type StewardWalletStatus,
  type WalletAddress,
} from "@open-scouter/core"
import {
  parseStewardPolicyCaps,
  parseStewardPolicyRules,
  validateStewardPolicyCaps,
  validateStewardPolicyRules,
} from "./policy-engine.ts"
import {
  pubkeyHexToBase58,
  requireMessageDigest,
  requireWalletAddress,
} from "./solana-grant.ts"

const WORKER_TIMEOUT_MS = 10_000
const MAX_STDOUT_BYTES = 64 * 1024
const MAX_STDERR_BYTES = 4 * 1024
const RATE_WINDOW_RETENTION_MS = 86_400_000
const HEX_64_RE = /^[0-9a-fA-F]{64}$/
const HEX_128_RE = /^[0-9a-fA-F]{128}$/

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

export interface SignerWorkerOptions {
  readonly signal?: AbortSignal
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

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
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

function parseWalletRecordObject(raw: unknown): StewardWalletRecord {
  if (!isPlainRecord(raw)) {
    throw new Error("Malformed Steward wallet record")
  }
  if (
    typeof raw.pubkey !== "string" ||
    !HEX_64_RE.test(raw.pubkey) ||
    typeof raw.salt !== "string" ||
    !isPlainRecord(raw.encrypted)
  ) {
    throw new Error("Malformed Steward wallet record")
  }
  const enc = raw.encrypted
  if (
    typeof enc.ciphertext !== "string" ||
    typeof enc.iv !== "string" ||
    typeof enc.tag !== "string" ||
    typeof enc.salt !== "string"
  ) {
    throw new Error("Malformed Steward encrypted key payload")
  }
  return {
    pubkey: raw.pubkey.toLowerCase(),
    salt: raw.salt,
    encrypted: {
      ciphertext: enc.ciphertext,
      iv: enc.iv,
      tag: enc.tag,
      salt: enc.salt,
    },
  }
}

function validateWorkerOutput(operation: SignerWorkerInput["operation"], parsed: unknown): unknown {
  if (operation === "verify") {
    if (!isPlainRecord(parsed) || typeof parsed.pubkey !== "string" || !HEX_64_RE.test(parsed.pubkey)) {
      throw new Error("Malformed signer verify output")
    }
    return { pubkey: parsed.pubkey.toLowerCase() }
  }
  if (operation === "create" || operation === "migrate" || operation === "rewrap") {
    return parseWalletRecordObject(parsed)
  }
  if (operation === "sign") {
    if (
      !isPlainRecord(parsed) ||
      typeof parsed.signed_transaction !== "string" ||
      parsed.signed_transaction.length === 0 ||
      typeof parsed.signature_hex !== "string" ||
      !HEX_128_RE.test(parsed.signature_hex)
    ) {
      throw new Error("Malformed signer sign output")
    }
    return {
      signed_transaction: parsed.signed_transaction,
      signature_hex: parsed.signature_hex.toLowerCase(),
    }
  }
  throw new Error("Unsupported signer operation")
}

export function runSignerWorkerSync<T>(input: SignerWorkerInput): T {
  validatePassword(input.password)
  const workerPath = resolveSignerWorkerPath()
  try {
    const stdout = execFileSync(process.execPath, [workerPath], {
      input: JSON.stringify(input),
      encoding: "utf8",
      timeout: WORKER_TIMEOUT_MS,
      killSignal: "SIGKILL",
      maxBuffer: MAX_STDOUT_BYTES,
      env: minimalWorkerEnv(),
      stdio: ["pipe", "pipe", "pipe"],
    })
    return validateWorkerOutput(input.operation, JSON.parse(stdout)) as T
  } catch {
    throw new Error("Local Steward custody operation failed")
  }
}

export function runSignerWorker<T>(
  input: SignerWorkerInput,
  options?: SignerWorkerOptions,
): Promise<T> {
  return new Promise<T>((resolvePromise, rejectPromise) => {
    try {
      validatePassword(input.password)
    } catch (error) {
      rejectPromise(error instanceof Error ? error : new Error("Invalid custody configuration"))
      return
    }
    const signal = options?.signal
    if (signal?.aborted) {
      rejectPromise(new Error("Local Steward custody operation aborted"))
      return
    }
    const workerPath = resolveSignerWorkerPath()
    const child = spawn(process.execPath, [workerPath], {
      env: minimalWorkerEnv(),
      stdio: ["pipe", "pipe", "pipe"],
      timeout: WORKER_TIMEOUT_MS,
      killSignal: "SIGKILL",
    })
    const stdoutChunks: Buffer[] = []
    let stdoutBytes = 0
    let stderrBytes = 0
    let settled = false
    const onAbort = () => {
      child.kill("SIGKILL")
      finish(() => rejectPromise(new Error("Local Steward custody operation aborted")))
    }
    const finish = (fn: () => void) => {
      if (settled) return
      settled = true
      signal?.removeEventListener("abort", onAbort)
      fn()
    }
    signal?.addEventListener("abort", onAbort, { once: true })
    child.stdout.on("data", (chunk: Buffer) => {
      if (settled) return
      stdoutBytes += chunk.length
      if (stdoutBytes > MAX_STDOUT_BYTES) {
        child.kill("SIGKILL")
        finish(() => rejectPromise(new Error("Local Steward custody operation failed")))
        return
      }
      stdoutChunks.push(chunk)
    })
    child.stderr.on("data", (chunk: Buffer) => {
      stderrBytes += chunk.length
      if (stderrBytes > MAX_STDERR_BYTES) {
        child.stderr.resume()
      }
    })
    child.on("error", () => {
      finish(() => rejectPromise(new Error("Local Steward custody operation failed")))
    })
    child.on("close", (code, closeSignal) => {
      finish(() => {
        if (code !== 0 || closeSignal !== null) {
          rejectPromise(new Error("Local Steward custody operation failed"))
          return
        }
        try {
          const parsed = validateWorkerOutput(
            input.operation,
            JSON.parse(Buffer.concat(stdoutChunks).toString("utf8")),
          )
          resolvePromise(parsed as T)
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
  if (!HEX_128_RE.test(signatureHex)) {
    throw new Error("Expected a 64-byte hex Ed25519 signature")
  }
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

function ensurePrivateDirectory(dirPath: string): void {
  if (!existsSync(dirPath)) {
    mkdirSync(dirPath, { recursive: true, mode: 0o700 })
  }
  const stat = lstatSync(dirPath)
  if (stat.isSymbolicLink() || !stat.isDirectory()) {
    throw new Error("Custody store parent directory must be a non-symlink directory")
  }
  chmodSync(dirPath, 0o700)
}

function ensurePrivateFile(filePath: string): void {
  if (!existsSync(filePath)) return
  const stat = lstatSync(filePath)
  if (stat.isSymbolicLink() || !stat.isFile()) {
    throw new Error("Custody store file must not be a symlink")
  }
  chmodSync(filePath, 0o600)
}

function parseWalletStatus(value: unknown): StewardWalletStatus {
  if (value === "uninitialized" || value === "provisioned" || value === "frozen") {
    return value
  }
  throw new Error("Malformed Steward wallet status")
}

function parseAuditKind(value: unknown): PolicyAuditEvent["kind"] {
  if (
    value === "policy.applied" ||
    value === "policy.denied" ||
    value === "policy.updated" ||
    value === "custody.provisioned" ||
    value === "custody.signed"
  ) {
    return value
  }
  throw new Error("Malformed custody audit kind")
}

function parseAuditOutcome(value: unknown): PolicyAuditEvent["outcome"] {
  if (value === "approved" || value === "requires_manual_approval" || value === "rejected") {
    return value
  }
  throw new Error("Malformed custody audit outcome")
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
        ensurePrivateDirectory(dirname(target))
        if (existsSync(target) && lstatSync(target).isSymbolicLink()) {
          throw new Error("Custody store file must not be a symlink")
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
      CREATE INDEX IF NOT EXISTS idx_steward_policy_audit_owner
        ON steward_policy_audit(owner);
      CREATE TABLE IF NOT EXISTS steward_rate_window(
        owner TEXT NOT NULL,
        recorded_at INTEGER NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_steward_rate_window_owner_ts
        ON steward_rate_window(owner, recorded_at);
    `)
  }

  private runInTransaction<T>(fn: () => T): T {
    this.db.exec("BEGIN IMMEDIATE")
    try {
      const result = fn()
      this.db.exec("COMMIT")
      return result
    } catch (error) {
      try {
        this.db.exec("ROLLBACK")
      } catch (rollbackError) {
        void rollbackError
      }
      throw error
    }
  }

  getTenantId(): string {
    return this.tenantId
  }

  getRecord(owner: string): StewardWalletRecord | null {
    const row = this.db.prepare("SELECT record FROM steward_wallets WHERE owner = ?").get(owner)
    if (!isPlainRecord(row) || typeof row.record !== "string") return null
    return parseWalletRecordObject(JSON.parse(row.record))
  }

  listRecords(): readonly { readonly owner: string; readonly record: StewardWalletRecord }[] {
    const rows = this.db
      .prepare("SELECT owner, record FROM steward_wallets ORDER BY owner ASC")
      .all()
    const out: { readonly owner: string; readonly record: StewardWalletRecord }[] = []
    for (const row of rows) {
      if (!isPlainRecord(row) || typeof row.owner !== "string" || typeof row.record !== "string") {
        throw new Error("Malformed steward_wallets row")
      }
      out.push({
        owner: row.owner,
        record: parseWalletRecordObject(JSON.parse(row.record)),
      })
    }
    return out
  }

  insertRecord(owner: string, record: StewardWalletRecord, initialCaps?: StewardPolicyCaps): void {
    const validatedRecord = parseWalletRecordObject(record)
    const caps = initialCaps ?? DEFAULT_STEWARD_POLICY_CAPS
    const capsError = validateStewardPolicyCaps(caps)
    if (capsError !== null) {
      throw new Error(capsError)
    }
    const nowMs = this.now()
    const day = utcDayKey(nowMs)
    const week = utcWeekKey(nowMs)
    this.runInTransaction(() => {
      this.db
        .prepare("INSERT INTO steward_wallets(owner, record) VALUES(?, ?)")
        .run(owner, JSON.stringify(validatedRecord))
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
          caps.frozen ? "frozen" : "provisioned",
          JSON.stringify(caps),
          JSON.stringify([]),
          "0",
          "0",
          day,
          week,
          new Date(nowMs).toISOString(),
        )
    })
  }

  getPolicyState(owner: string): StoredPolicyState {
    const nowMs = this.now()
    const day = utcDayKey(nowMs)
    const week = utcWeekKey(nowMs)
    const hasWallet = this.getRecord(owner) !== null
    const row = this.db.prepare("SELECT * FROM steward_policies WHERE owner = ?").get(owner)
    if (!isPlainRecord(row)) {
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
    if (
      typeof row.policy_version !== "number" ||
      typeof row.caps !== "string" ||
      typeof row.rules !== "string" ||
      typeof row.daily_spent !== "string" ||
      typeof row.weekly_spent !== "string" ||
      typeof row.daily_window_day !== "string" ||
      typeof row.weekly_window_key !== "string"
    ) {
      throw new Error("Malformed steward_policies row")
    }
    const caps = parseStewardPolicyCaps(JSON.parse(row.caps))
    const rules = parseStewardPolicyRules(JSON.parse(row.rules))
    if (caps === null || rules === null) {
      throw new Error("Corrupted stored Steward policy state")
    }
    const storedStatus = parseWalletStatus(row.status)
    const dailySpent = row.daily_window_day === day ? BigInt(row.daily_spent) : 0n
    const weeklySpent = row.weekly_window_key === week ? BigInt(row.weekly_spent) : 0n
    const status: StewardWalletStatus = caps.frozen
      ? "frozen"
      : storedStatus === "frozen"
        ? "frozen"
        : hasWallet
          ? "provisioned"
          : storedStatus
    return {
      policyVersion: row.policy_version,
      status,
      caps,
      rules,
      dailySpentLamports: dailySpent,
      weeklySpentLamports: weeklySpent,
      dailyWindowDay: day,
      weeklyWindowKey: week,
    }
  }

  savePolicyCaps(owner: string, caps: StewardPolicyCaps): StoredPolicyState {
    const capsError = validateStewardPolicyCaps(caps)
    if (capsError !== null) {
      throw new Error(capsError)
    }
    return this.runInTransaction(() => {
      const current = this.getPolicyState(owner)
      if (BigInt(caps.dailyCapLamports) < current.dailySpentLamports) {
        throw new Error("dailyCapLamports must be >= current dailySpentLamports")
      }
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
    })
  }

  setVaultFrozen(owner: string, frozen: boolean): StoredPolicyState {
    return this.runInTransaction(() => {
      const current = this.getPolicyState(owner)
      if (current.status === "uninitialized") {
        throw new Error("Steward wallet is not provisioned")
      }
      const nextCaps: StewardPolicyCaps = { ...current.caps, frozen }
      const nextStatus: StewardWalletStatus = frozen ? "frozen" : "provisioned"
      const nowMs = this.now()
      this.db
        .prepare(
          `INSERT INTO steward_policies(
            owner, policy_version, status, caps, rules,
            daily_spent, weekly_spent, daily_window_day, weekly_window_key, updated_at
          ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(owner) DO UPDATE SET
            status = excluded.status,
            caps = excluded.caps,
            updated_at = excluded.updated_at`,
        )
        .run(
          owner,
          current.policyVersion,
          nextStatus,
          JSON.stringify(nextCaps),
          JSON.stringify(current.rules),
          current.dailySpentLamports.toString(),
          current.weeklySpentLamports.toString(),
          current.dailyWindowDay,
          current.weeklyWindowKey,
          new Date(nowMs).toISOString(),
        )
      return {
        ...current,
        status: nextStatus,
        caps: nextCaps,
      }
    })
  }

  resetDailySpend(owner: string): StoredPolicyState {
    return this.runInTransaction(() => {
      const current = this.getPolicyState(owner)
      const nowMs = this.now()
      this.db
        .prepare(
          `INSERT INTO steward_policies(
            owner, policy_version, status, caps, rules,
            daily_spent, weekly_spent, daily_window_day, weekly_window_key, updated_at
          ) VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
          ON CONFLICT(owner) DO UPDATE SET
            daily_spent = excluded.daily_spent,
            daily_window_day = excluded.daily_window_day,
            updated_at = excluded.updated_at`,
        )
        .run(
          owner,
          current.policyVersion,
          current.status,
          JSON.stringify(current.caps),
          JSON.stringify(current.rules),
          "0",
          current.weeklySpentLamports.toString(),
          current.dailyWindowDay,
          current.weeklyWindowKey,
          new Date(nowMs).toISOString(),
        )
      return {
        ...current,
        dailySpentLamports: 0n,
      }
    })
  }

  savePolicyRules(owner: string, rules: readonly StewardPolicyRule[]): StoredPolicyState {
    const rulesError = validateStewardPolicyRules(rules)
    if (rulesError !== null) {
      throw new Error(rulesError)
    }
    return this.runInTransaction(() => {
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
    })
  }

  recordSpendAndRate(owner: string, amountLamports: bigint): void {
    this.runInTransaction(() => {
      const current = this.getPolicyState(owner)
      const nowMs = this.now()
      const nextDaily = current.dailySpentLamports + amountLamports
      const nextWeekly = current.weeklySpentLamports + amountLamports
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
        .prepare("DELETE FROM steward_rate_window WHERE recorded_at < ?")
        .run(nowMs - RATE_WINDOW_RETENTION_MS)
      this.db
        .prepare("INSERT INTO steward_rate_window(owner, recorded_at) VALUES(?, ?)")
        .run(owner, nowMs)
    })
  }

  recentRequestTimestamps(owner: string, sinceMs: number): readonly number[] {
    const rows = this.db
      .prepare("SELECT recorded_at FROM steward_rate_window WHERE owner = ? AND recorded_at >= ? ORDER BY recorded_at ASC")
      .all(owner, sinceMs)
    const out: number[] = []
    for (const row of rows) {
      if (isPlainRecord(row) && typeof row.recorded_at === "number") {
        out.push(row.recorded_at)
      }
    }
    return out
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
      .all(owner, clamped)
    const out: PolicyAuditEvent[] = []
    for (const row of rows) {
      if (
        !isPlainRecord(row) ||
        typeof row.id !== "string" ||
        typeof row.owner !== "string" ||
        typeof row.signer !== "string" ||
        typeof row.policy_version !== "string" ||
        typeof row.request_hash !== "string" ||
        typeof row.timestamp !== "string"
      ) {
        throw new Error("Malformed steward_policy_audit row")
      }
      out.push({
        id: row.id,
        owner: requireWalletAddress(row.owner),
        signer: requireWalletAddress(row.signer),
        kind: parseAuditKind(row.kind),
        policyVersion: row.policy_version,
        requestHash: requireMessageDigest(row.request_hash),
        outcome: parseAuditOutcome(row.outcome),
        timestamp: row.timestamp,
      })
    }
    return out
  }

  rewrapAllRecords(password: string, sourceTenant: string): RewrapSummary {
    validatePassword(password)
    if (typeof sourceTenant !== "string" || sourceTenant.trim().length === 0) {
      throw new Error("An explicit source tenant is required for migration")
    }
    const integrity = this.db.prepare("PRAGMA integrity_check").get()
    const statusValue = isPlainRecord(integrity) ? Object.values(integrity)[0] : undefined
    if (statusValue !== "ok") {
      throw new Error("Custody store integrity check failed")
    }

    return this.runInTransaction(() => {
      let rewrappedCount = 0
      let skippedCount = 0
      const verifiedPubkeys: WalletAddress[] = []
      const rows = this.db
        .prepare("SELECT owner, record FROM steward_wallets ORDER BY owner ASC")
        .all()

      for (const row of rows) {
        if (!isPlainRecord(row) || typeof row.owner !== "string" || typeof row.record !== "string") {
          throw new Error("Malformed steward_wallets row")
        }
        const record = parseWalletRecordObject(JSON.parse(row.record))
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

      return { rewrappedCount, skippedCount, verifiedPubkeys }
    })
  }

  close(): void {
    if (this.ownsDb && !this.closed) {
      this.closed = true
      this.db.close()
    }
  }
}

export async function signWithIsolatedWorker(
  input: {
    readonly owner: string
    readonly password: string
    readonly tenantId: string
    readonly record: StewardWalletRecord
    readonly messageBytes: Uint8Array
    readonly grant: GovernedSolanaSigningGrant
  },
  options?: SignerWorkerOptions,
): Promise<{ readonly signedTransactionBase64: string; readonly signatureBase58: string }> {
  const result = await runSignerWorker<SignerSignResult>(
    {
      operation: "sign",
      owner: input.owner,
      password: input.password,
      tenantId: input.tenantId,
      record: input.record,
      message: Buffer.from(input.messageBytes).toString("base64"),
      expectedExecutionDigest: input.grant.executionPayloadDigest,
      expectedMessageDigest: input.grant.messageDigest,
    },
    options,
  )
  return {
    signedTransactionBase64: result.signed_transaction,
    signatureBase58: signatureHexToBase58(result.signature_hex),
  }
}
