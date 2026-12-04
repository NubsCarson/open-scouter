import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  parseActionId,
  parsePlanId,
  parseWalletAddress,
  type ActionId,
  type ActionStateName,
  type BridgeEventResponseDto,
  type ChatChannel,
  type PendingApprovalSummaryDto,
  type PlanId,
  type SwapActionDto,
  type SwapActionReceiptDto,
  type SwapPlanReviewDto,
  type WalletAddress,
} from "@open-scouter/core";

const VALID_ACTION_STATES = new Set<ActionStateName>([
  "signed",
  "unknown",
  "finalized",
  "failed",
  "expired_unlanded",
]);

export interface StoredPlanRow {
  readonly id: PlanId;
  readonly wallet: WalletAddress;
  readonly request_key: string;
  readonly expires_at: number;
  readonly message: Uint8Array;
  readonly review: string;
}

export interface StoredActionRow {
  readonly id: ActionId;
  readonly plan_id: PlanId;
  readonly wallet: WalletAddress;
  readonly request_key: string;
  readonly signature: string;
  readonly signed: Uint8Array;
  readonly state: ActionStateName;
  readonly updated_at: number;
  readonly receipt: string | null;
  readonly attempts: number;
}

export interface StoredActionWithPlanRow extends StoredActionRow {
  readonly review: string;
}

export interface StoredChatEventRow {
  readonly prompt: string;
  readonly response: string;
}

export interface StoredReceiptEvidence {
  readonly output: string;
  readonly wallet_usdc_delta: string;
  readonly wallet_sol_delta: string;
  readonly signature: string;
  readonly network: "offline-fixture";
  readonly slot: number;
  readonly commitment: "finalized";
  readonly execution_result: "success" | "failed";
  readonly fee_lamports: string;
  readonly observed_at: number;
  readonly transaction_evidence: string;
  readonly chain_error?: string;
}

export function formatUtcTimestamp(epochSeconds: number): string {
  return new Date(epochSeconds * 1000).toISOString().replace(".000Z", "Z");
}

export function inSqliteTransaction<T>(db: DatabaseSync, fn: () => T): T {
  db.exec("BEGIN IMMEDIATE");
  try {
    const result = fn();
    db.exec("COMMIT");
    return result;
  } catch (error) {
    try {
      db.exec("ROLLBACK");
    } catch {
      throw error;
    }
    throw error;
  }
}

function tightenSqliteFileModes(dbPath: string): void {
  for (const suffix of ["", "-wal", "-shm"]) {
    const candidate = `${dbPath}${suffix}`;
    if (fs.existsSync(candidate)) {
      fs.chmodSync(candidate, 0o600);
    }
  }
}

function tableHasColumn(db: DatabaseSync, table: string, column: string): boolean {
  const rows = db.prepare(`PRAGMA table_info(${table})`).all() as Array<{ name: string }>;
  return rows.some((row) => row.name === column);
}

export function formatActionDto(
  row: StoredActionRow,
): SwapActionDto {
  let receipt: SwapActionReceiptDto | null = null;
  if (row.receipt) {
    const evidence = JSON.parse(row.receipt) as StoredReceiptEvidence;
    receipt = {
      output: evidence.output,
      wallet_usdc_delta: evidence.wallet_usdc_delta,
      wallet_sol_delta: evidence.wallet_sol_delta,
      signature: evidence.signature,
      network: evidence.network,
      slot: evidence.slot,
      commitment: evidence.commitment,
      execution_result: evidence.execution_result,
      fee_lamports: evidence.fee_lamports,
      observed_at: formatUtcTimestamp(evidence.observed_at),
      transaction_evidence: evidence.transaction_evidence,
      observed_wallet_deltas: {
        SOL: evidence.wallet_sol_delta,
        USDC: evidence.wallet_usdc_delta,
      },
      network_fee: {
        asset: "SOL",
        lamports: evidence.fee_lamports,
      },
      ...(evidence.chain_error ? { chain_error: evidence.chain_error } : {}),
    };
  }
  return {
    id: row.id,
    action_id: row.id,
    plan_id: row.plan_id,
    wallet: row.wallet,
    signature: row.signature,
    state: row.state,
    updated_at: formatUtcTimestamp(row.updated_at),
    receipt,
  };
}

export class LedgerDatabase {
  readonly dbPath: string;
  readonly db: DatabaseSync;

  constructor(directory: string) {
    fs.mkdirSync(directory, { recursive: true, mode: 0o700 });
    this.dbPath = path.join(directory, "application.sqlite3");
    this.db = new DatabaseSync(this.dbPath);
    this.db.exec(`
      PRAGMA journal_mode=WAL;
      PRAGMA synchronous=FULL;
      PRAGMA busy_timeout=5000;
      CREATE TABLE IF NOT EXISTS plans(
        id TEXT PRIMARY KEY,
        wallet TEXT NOT NULL,
        request_key TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        message BLOB NOT NULL,
        review TEXT NOT NULL,
        UNIQUE(wallet, request_key)
      );
      CREATE TABLE IF NOT EXISTS actions(
        id TEXT PRIMARY KEY,
        plan_id TEXT NOT NULL UNIQUE,
        wallet TEXT NOT NULL,
        request_key TEXT NOT NULL,
        signature TEXT NOT NULL UNIQUE,
        signed BLOB NOT NULL,
        state TEXT NOT NULL,
        updated_at INTEGER NOT NULL,
        receipt TEXT,
        UNIQUE(wallet, request_key)
      );
      CREATE TABLE IF NOT EXISTS steward_wallets(
        owner TEXT PRIMARY KEY,
        record TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS challenges(
        nonce TEXT PRIMARY KEY,
        wallet TEXT NOT NULL,
        message TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        origin TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS sessions(
        digest TEXT PRIMARY KEY,
        wallet TEXT NOT NULL,
        expires_at INTEGER NOT NULL,
        origin TEXT NOT NULL
      );
      CREATE TABLE IF NOT EXISTS chat_events(
        wallet TEXT NOT NULL,
        channel TEXT NOT NULL,
        conversation TEXT NOT NULL,
        event_id TEXT NOT NULL,
        prompt TEXT NOT NULL,
        response TEXT NOT NULL,
        PRIMARY KEY(wallet, channel, conversation, event_id)
      );
      CREATE TABLE IF NOT EXISTS pairing_codes(
        digest TEXT PRIMARY KEY,
        wallet TEXT NOT NULL,
        channel TEXT NOT NULL,
        expires_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS chat_links(
        channel TEXT NOT NULL,
        conversation TEXT NOT NULL,
        wallet TEXT NOT NULL,
        PRIMARY KEY(channel, conversation)
      );
      CREATE TABLE IF NOT EXISTS telegram_pairing_events(
        conversation TEXT PRIMARY KEY,
        message_id INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS custody_policies(
        owner TEXT PRIMARY KEY,
        policy_version TEXT NOT NULL,
        caps TEXT NOT NULL,
        rules TEXT NOT NULL,
        updated_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS policy_audit_events(
        id TEXT PRIMARY KEY,
        owner TEXT NOT NULL,
        signer TEXT NOT NULL,
        kind TEXT NOT NULL,
        policy_version TEXT NOT NULL,
        request_hash TEXT NOT NULL,
        outcome TEXT NOT NULL,
        timestamp TEXT NOT NULL,
        created_at INTEGER NOT NULL
      );
      CREATE TABLE IF NOT EXISTS ledger_machine_state(
        key TEXT PRIMARY KEY,
        state TEXT NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_actions_wallet ON actions(wallet);
      CREATE INDEX IF NOT EXISTS idx_policy_audit_owner_created ON policy_audit_events(owner, created_at DESC);
    `);

    if (!tableHasColumn(this.db, "actions", "attempts")) {
      inSqliteTransaction(this.db, () => {
        this.db.exec("ALTER TABLE actions ADD COLUMN attempts INTEGER NOT NULL DEFAULT 0");
      });
    }
    for (const table of ["challenges", "sessions"] as const) {
      if (!tableHasColumn(this.db, table, "origin")) {
        inSqliteTransaction(this.db, () => {
          this.db.exec(`ALTER TABLE ${table} ADD COLUMN origin TEXT`);
        });
      }
    }
    tightenSqliteFileModes(this.dbPath);
  }

  close(): void {
    this.db.close();
  }

  findPlanReviewByRequestKey(wallet: WalletAddress, requestKey: string): SwapPlanReviewDto | null {
    const row = this.db
      .prepare("SELECT review FROM plans WHERE wallet = ? AND request_key = ?")
      .get(wallet, requestKey) as { review: string } | undefined;
    return row ? (JSON.parse(row.review) as SwapPlanReviewDto) : null;
  }

  findPlanById(wallet: WalletAddress, planId: PlanId): StoredPlanRow | null {
    const row = this.db
      .prepare("SELECT id, wallet, request_key, expires_at, message, review FROM plans WHERE id = ? AND wallet = ?")
      .get(planId, wallet) as
      | {
          id: string;
          wallet: string;
          request_key: string;
          expires_at: number;
          message: Uint8Array;
          review: string;
        }
      | undefined;
    if (!row) return null;
    const id = parsePlanId(row.id);
    const parsedWallet = parseWalletAddress(row.wallet);
    if (!id || !parsedWallet) {
      throw new Error(`Invalid persisted plan row: ${row.id}`);
    }
    return {
      id,
      wallet: parsedWallet,
      request_key: row.request_key,
      expires_at: Number(row.expires_at),
      message: new Uint8Array(row.message),
      review: row.review,
    };
  }

  insertPlan(params: {
    readonly id: PlanId;
    readonly wallet: WalletAddress;
    readonly requestKey: string;
    readonly expiresAt: number;
    readonly message: Uint8Array;
    readonly review: SwapPlanReviewDto;
  }): void {
    inSqliteTransaction(this.db, () => {
      this.db
        .prepare("INSERT INTO plans(id, wallet, request_key, expires_at, message, review) VALUES(?, ?, ?, ?, ?, ?)")
        .run(
          params.id,
          params.wallet,
          params.requestKey,
          params.expiresAt,
          params.message,
          JSON.stringify(params.review),
        );
    });
  }

  findActionByPlanId(planId: PlanId): StoredActionRow | null {
    const row = this.db
      .prepare(
        "SELECT id, plan_id, wallet, request_key, signature, signed, state, updated_at, receipt, attempts FROM actions WHERE plan_id = ?",
      )
      .get(planId) as Record<string, unknown> | undefined;
    return row ? toStoredActionRow(row) : null;
  }

  findActionByRequestKey(wallet: WalletAddress, requestKey: string): StoredActionRow | null {
    const row = this.db
      .prepare(
        "SELECT id, plan_id, wallet, request_key, signature, signed, state, updated_at, receipt, attempts FROM actions WHERE wallet = ? AND request_key = ?",
      )
      .get(wallet, requestKey) as Record<string, unknown> | undefined;
    return row ? toStoredActionRow(row) : null;
  }

  hasActionSignature(sig: string): boolean {
    const row = this.db.prepare("SELECT 1 AS found FROM actions WHERE signature = ?").get(sig);
    return row !== undefined;
  }

  insertSignedAction(params: {
    readonly id: ActionId;
    readonly planId: PlanId;
    readonly wallet: WalletAddress;
    readonly requestKey: string;
    readonly signature: string;
    readonly signed: Uint8Array;
    readonly now: number;
  }): void {
    inSqliteTransaction(this.db, () => {
      this.db
        .prepare(
          `INSERT INTO actions(id, plan_id, wallet, request_key, signature, signed, state, updated_at, receipt, attempts)
           VALUES(?, ?, ?, ?, ?, ?, 'signed', ?, NULL, 0)`,
        )
        .run(
          params.id,
          params.planId,
          params.wallet,
          params.requestKey,
          params.signature,
          params.signed,
          params.now,
        );
    });
  }

  claimBroadcastAttempt(actionId: ActionId, now: number, maxAttempts: number): boolean {
    return inSqliteTransaction(this.db, () => {
      const res = this.db
        .prepare(
          `UPDATE actions SET state = 'unknown', updated_at = ?, attempts = attempts + 1
           WHERE id = ? AND state IN ('signed', 'unknown') AND attempts < ?`,
        )
        .run(now, actionId, maxAttempts);
      return Number(res.changes) > 0;
    });
  }

  getActionWithPlan(wallet: WalletAddress, actionId: ActionId): StoredActionWithPlanRow | null {
    const row = this.db
      .prepare(
        `SELECT actions.id, actions.plan_id, actions.wallet, actions.request_key, actions.signature,
                actions.signed, actions.state, actions.updated_at, actions.receipt, actions.attempts,
                plans.review
         FROM actions
         JOIN plans ON plans.id = actions.plan_id
         WHERE actions.id = ? AND actions.wallet = ?`,
      )
      .get(actionId, wallet) as Record<string, unknown> | undefined;
    if (!row) return null;
    return {
      ...toStoredActionRow(row),
      review: String(row.review),
    };
  }

  updateActionState(
    actionId: ActionId,
    state: ActionStateName,
    receipt: string | null,
    now: number,
  ): void {
    inSqliteTransaction(this.db, () => {
      this.db
        .prepare("UPDATE actions SET state = ?, receipt = ?, updated_at = ? WHERE id = ?")
        .run(state, receipt, now, actionId);
    });
  }

  listActionsWithPlan(
    wallet: WalletAddress,
    cursor: ActionId | undefined,
    limit: number,
  ): readonly StoredActionWithPlanRow[] {
    let beforeRowId: number | null = null;
    if (cursor !== undefined) {
      const found = this.db
        .prepare("SELECT rowid FROM actions WHERE wallet = ? AND id = ?")
        .get(wallet, cursor) as { rowid: number } | undefined;
      if (!found) {
        throw new Error("History cursor not found");
      }
      beforeRowId = Number(found.rowid);
    }
    const rows = this.db
      .prepare(
        `SELECT actions.id, actions.plan_id, actions.wallet, actions.request_key, actions.signature,
                actions.signed, actions.state, actions.updated_at, actions.receipt, actions.attempts,
                plans.review
         FROM actions
         JOIN plans ON plans.id = actions.plan_id
         WHERE actions.wallet = ? AND (? IS NULL OR actions.rowid < ?)
         ORDER BY actions.rowid DESC LIMIT ?`,
      )
      .all(wallet, beforeRowId, beforeRowId, limit) as Array<Record<string, unknown>>;
    return rows.map((row) => ({
      ...toStoredActionRow(row),
      review: String(row.review),
    }));
  }

  listPendingApprovalPlans(
    wallet: WalletAddress,
    nowSeconds: number,
    limit = 50,
  ): readonly PendingApprovalSummaryDto[] {
    const rows = this.db
      .prepare(
        `SELECT p.id, p.review
         FROM plans p
         LEFT JOIN actions a ON a.plan_id = p.id
         WHERE p.wallet = ? AND a.id IS NULL AND p.expires_at > ?
         ORDER BY p.rowid DESC LIMIT ?`,
      )
      .all(wallet, nowSeconds, limit) as Array<{ id: string; review: string }>;
    const pending: PendingApprovalSummaryDto[] = [];
    for (const row of rows) {
      const planId = parsePlanId(row.id);
      if (!planId) continue;
      let review: SwapPlanReviewDto;
      try {
        review = JSON.parse(row.review) as SwapPlanReviewDto;
      } catch {
        continue;
      }
      pending.push({
        plan_id: planId,
        status: "pending_approval",
        expires_at: review.expires_at,
        venue: review.venue,
        input_asset: review.input_asset,
        output_asset: review.output_asset,
        input_amount: review.input_amount,
        minimum_output: review.minimum_output,
        slippage_bps: review.slippage_bps,
      });
    }
    return pending;
  }

  listActionIds(wallet: WalletAddress, cursor: ActionId | undefined, limit: number): readonly ActionId[] {
    let beforeRowId: number | null = null;
    if (cursor !== undefined) {
      const found = this.db
        .prepare("SELECT rowid FROM actions WHERE wallet = ? AND id = ?")
        .get(wallet, cursor) as { rowid: number } | undefined;
      if (!found) {
        throw new Error("History cursor not found");
      }
      beforeRowId = Number(found.rowid);
    }
    const rows = this.db
      .prepare(
        `SELECT id FROM actions
         WHERE wallet = ? AND (? IS NULL OR rowid < ?)
         ORDER BY rowid DESC LIMIT ?`,
      )
      .all(wallet, beforeRowId, beforeRowId, limit) as Array<{ id: string }>;
    return rows.map((r) => {
      const parsed = parseActionId(r.id);
      if (!parsed) {
        throw new Error(`Invalid persisted action id: ${r.id}`);
      }
      return parsed;
    });
  }

  getChatEvent(
    wallet: WalletAddress,
    channel: ChatChannel,
    conversation: string,
    eventId: string,
  ): StoredChatEventRow | null {
    const row = this.db
      .prepare(
        "SELECT prompt, response FROM chat_events WHERE wallet = ? AND channel = ? AND conversation = ? AND event_id = ?",
      )
      .get(wallet, channel, conversation, eventId) as
      | { prompt: string; response: string }
      | undefined;
    return row ?? null;
  }

  insertChatEvent(
    wallet: WalletAddress,
    channel: ChatChannel,
    conversation: string,
    eventId: string,
    prompt: string,
    response: BridgeEventResponseDto,
  ): void {
    inSqliteTransaction(this.db, () => {
      this.db
        .prepare(
          "INSERT INTO chat_events(wallet, channel, conversation, event_id, prompt, response) VALUES(?, ?, ?, ?, ?, ?)",
        )
        .run(wallet, channel, conversation, eventId, prompt, JSON.stringify(response));
    });
  }

  loadMachineState(key: string): string | null {
    const row = this.db
      .prepare("SELECT state FROM ledger_machine_state WHERE key = ?")
      .get(key) as { state: string } | undefined;
    return row ? row.state : null;
  }

  saveMachineState(key: string, stateJson: string): void {
    inSqliteTransaction(this.db, () => {
      this.db
        .prepare(
          `INSERT INTO ledger_machine_state(key, state) VALUES(?, ?)
           ON CONFLICT(key) DO UPDATE SET state = excluded.state`,
        )
        .run(key, stateJson);
    });
  }

  clearMachineStates(): void {
    inSqliteTransaction(this.db, () => {
      this.db.exec("DELETE FROM ledger_machine_state");
    });
  }
}

function toStoredActionRow(row: Record<string, unknown>): StoredActionRow {
  const idRaw = String(row.id);
  const planRaw = String(row.plan_id);
  const walletRaw = String(row.wallet);
  const stateRaw = String(row.state);
  const id = parseActionId(idRaw);
  const planId = parsePlanId(planRaw);
  const wallet = parseWalletAddress(walletRaw);
  if (!id || !planId || !wallet) {
    throw new Error("Invalid persisted action, plan, or wallet identifier");
  }
  if (!VALID_ACTION_STATES.has(stateRaw as ActionStateName)) {
    throw new Error(`Invalid persisted action state: ${stateRaw}`);
  }
  if (!(row.signed instanceof Uint8Array)) {
    throw new Error("Invalid persisted signed transaction bytes");
  }
  return {
    id,
    plan_id: planId,
    wallet,
    request_key: String(row.request_key),
    signature: String(row.signature),
    signed: new Uint8Array(row.signed),
    state: stateRaw as ActionStateName,
    updated_at: Number(row.updated_at),
    receipt: typeof row.receipt === "string" ? row.receipt : null,
    attempts: Number(row.attempts ?? 0),
  };
}
