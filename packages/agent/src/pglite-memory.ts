// spec/agent/index.md, "Story: Isolate agent secrets, enforce sender authorization, and require receipts for memory writes"
import { randomUUID } from "node:crypto"
import { readFile, rm } from "node:fs/promises"
import { join } from "node:path"
import { PGlite } from "@electric-sql/pglite"
import type { MemoryEffectReceipt } from "./memory-intent.ts"
import { containsSensitiveSecret, stringToUuid } from "./secrets.ts"

export interface MemoryScope {
  readonly roomId: string
  readonly entityId: string
  readonly roomName?: string
  readonly entityName?: string
  readonly channelId?: string
}

export interface StoredMemoryRecord {
  readonly id: string
  readonly type: "messages" | "facts"
  readonly agentId: string
  readonly roomId: string
  readonly entityId: string
  readonly content: {
    readonly text: string
    readonly source?: string
  }
  readonly metadata: Readonly<Record<string, unknown>>
  readonly createdAt: string
}

export interface SaveMessageInput {
  readonly id?: string
  readonly text: string
  readonly senderEntityId: string
  readonly source?: string
  readonly metadata?: Readonly<Record<string, unknown>>
  readonly createdAt?: Date
}

export interface FactMutationResult {
  readonly success: boolean
  readonly fact?: StoredMemoryRecord
  readonly receipt: MemoryEffectReceipt
  readonly userFacingText: string
  readonly error?: string
}

export interface UpdateFactInput {
  readonly id?: string
  readonly target?: string
  readonly text: string
  readonly confirm?: boolean
  readonly isPhotoTurn?: boolean
  readonly knownSecrets?: readonly string[]
}

export interface CreateFactOptions {
  readonly id?: string
  readonly isPhotoTurn?: boolean
  readonly knownSecrets?: readonly string[]
}

export interface OpenPGliteMemoryStoreOptions {
  readonly dataDir?: string
  readonly agentId: string
  readonly agentName?: string
  readonly cleanStaleLockFiles?: boolean
}

interface MemoryRow {
  readonly id: string
  readonly type: string
  readonly agent_id: string
  readonly room_id: string
  readonly entity_id: string
  readonly content: Record<string, unknown> | string
  readonly metadata: Record<string, unknown> | string | null
  readonly created_at: Date | string
}

const UUID_RE = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

function normalizeUuid(value: string): string {
  return UUID_RE.test(value) ? value.toLowerCase() : stringToUuid(value)
}

function parseJsonObject(raw: Record<string, unknown> | string | null): Record<string, unknown> {
  if (raw === null || raw === undefined) return {}
  if (typeof raw === "string") {
    try {
      const parsed: unknown = JSON.parse(raw)
      return typeof parsed === "object" && parsed !== null && !Array.isArray(parsed)
        ? (parsed as Record<string, unknown>)
        : {}
    } catch {
      return {}
    }
  }
  return raw
}

function mapMemoryRow(row: MemoryRow): StoredMemoryRecord {
  const content = parseJsonObject(row.content)
  const metadata = parseJsonObject(row.metadata)
  return {
    id: row.id,
    type: row.type === "facts" ? "facts" : "messages",
    agentId: row.agent_id,
    roomId: row.room_id,
    entityId: row.entity_id,
    content: {
      text: typeof content["text"] === "string" ? content["text"] : "",
      ...(typeof content["source"] === "string" ? { source: content["source"] } : {}),
    },
    metadata,
    createdAt: row.created_at instanceof Date ? row.created_at.toISOString() : String(row.created_at),
  }
}

function scoreFactMatch(factText: string, query: string): number {
  const haystack = factText.toLowerCase()
  const needle = query.trim().toLowerCase()
  if (needle.length === 0) return 0
  if (haystack === needle) return 100
  if (haystack.includes(needle)) return 60
  const tokens = needle.split(/[^a-z0-9]+/i).filter((t) => t.length >= 2)
  if (tokens.length === 0) return 0
  let hits = 0
  for (const token of tokens) {
    if (haystack.includes(token)) hits += 1
  }
  return hits === 0 ? 0 : Math.round((hits / tokens.length) * 50)
}

export class PGliteMemoryStore {
  readonly agentId: string
  readonly dataDir: string | undefined
  private readonly db: PGlite
  private closed = false

  constructor(db: PGlite, agentId: string, dataDir?: string) {
    this.db = db
    this.agentId = agentId
    this.dataDir = dataDir
  }

  private assertOpen(): void {
    if (this.closed) {
      throw new Error("Memory store is closed")
    }
  }

  async initialize(agentName = "Open Scouter"): Promise<void> {
    await this.db.exec(`
      CREATE TABLE IF NOT EXISTS agents (
        id uuid PRIMARY KEY NOT NULL,
        enabled boolean DEFAULT true NOT NULL,
        server_id uuid,
        created_at timestamptz DEFAULT now() NOT NULL,
        updated_at timestamptz DEFAULT now() NOT NULL,
        name text NOT NULL,
        username text,
        system text DEFAULT '',
        bio jsonb DEFAULT '[]'::jsonb,
        message_examples jsonb DEFAULT '[]'::jsonb NOT NULL,
        post_examples jsonb DEFAULT '[]'::jsonb NOT NULL,
        topics jsonb DEFAULT '[]'::jsonb NOT NULL,
        adjectives jsonb DEFAULT '[]'::jsonb NOT NULL,
        knowledge jsonb DEFAULT '[]'::jsonb NOT NULL,
        plugins jsonb DEFAULT '[]'::jsonb NOT NULL,
        settings jsonb DEFAULT '{}'::jsonb NOT NULL,
        style jsonb DEFAULT '{}'::jsonb NOT NULL
      );
      CREATE TABLE IF NOT EXISTS entities (
        id uuid PRIMARY KEY NOT NULL,
        agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        created_at timestamp DEFAULT now() NOT NULL,
        names text[] DEFAULT '{}'::text[] NOT NULL,
        metadata jsonb DEFAULT '{}'::jsonb NOT NULL
      );
      CREATE TABLE IF NOT EXISTS rooms (
        id uuid PRIMARY KEY NOT NULL,
        agent_id uuid REFERENCES agents(id) ON DELETE CASCADE,
        source text NOT NULL,
        type text NOT NULL,
        message_server_id uuid,
        world_id uuid,
        name text,
        metadata jsonb,
        channel_id text,
        created_at timestamp DEFAULT now() NOT NULL
      );
      CREATE TABLE IF NOT EXISTS memories (
        id uuid PRIMARY KEY NOT NULL,
        type text NOT NULL,
        created_at timestamp DEFAULT now() NOT NULL,
        content jsonb NOT NULL,
        entity_id uuid REFERENCES entities(id) ON DELETE CASCADE,
        agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        room_id uuid REFERENCES rooms(id) ON DELETE CASCADE,
        world_id uuid,
        "unique" boolean DEFAULT true NOT NULL,
        metadata jsonb DEFAULT '{}'::jsonb NOT NULL
      );
      CREATE INDEX IF NOT EXISTS idx_memories_type_room ON memories (type, room_id);
      CREATE INDEX IF NOT EXISTS idx_memories_scope_recent ON memories (type, agent_id, room_id, entity_id, created_at DESC);
      CREATE TABLE IF NOT EXISTS cache (
        key text NOT NULL,
        agent_id uuid NOT NULL REFERENCES agents(id) ON DELETE CASCADE,
        value jsonb NOT NULL,
        created_at timestamptz DEFAULT now() NOT NULL,
        expires_at timestamptz,
        PRIMARY KEY (key, agent_id)
      );
    `)
    await this.db.query(
      `INSERT INTO agents (id, name) VALUES ($1::uuid, $2) ON CONFLICT (id) DO NOTHING`,
      [this.agentId, agentName],
    )
    await this.ensureEntity(this.agentId, agentName)
  }

  private async ensureEntity(entityId: string, name?: string): Promise<void> {
    await this.db.query(
      `INSERT INTO entities (id, agent_id, names, metadata)
       VALUES ($1::uuid, $2::uuid, $3::text[], '{}'::jsonb)
       ON CONFLICT (id) DO NOTHING`,
      [entityId, this.agentId, name ? [name] : []],
    )
  }

  private async ensureRoom(roomId: string, roomName?: string, channelId?: string): Promise<void> {
    await this.db.query(
      `INSERT INTO rooms (id, agent_id, source, type, name, channel_id, metadata)
       VALUES ($1::uuid, $2::uuid, 'telegram', 'DM', $3, $4, '{}'::jsonb)
       ON CONFLICT (id) DO NOTHING`,
      [roomId, this.agentId, roomName ?? null, channelId ?? null],
    )
  }

  async ensureScope(scope: MemoryScope): Promise<{ readonly roomId: string; readonly entityId: string }> {
    this.assertOpen()
    const roomId = normalizeUuid(scope.roomId)
    const entityId = normalizeUuid(scope.entityId)
    await this.ensureRoom(roomId, scope.roomName, scope.channelId)
    await this.ensureEntity(entityId, scope.entityName)
    return { roomId, entityId }
  }

  async saveMessage(
    scope: MemoryScope,
    input: SaveMessageInput,
    knownSecrets?: readonly string[],
  ): Promise<StoredMemoryRecord> {
    this.assertOpen()
    if (containsSensitiveSecret(input.text, knownSecrets)) {
      throw new Error("Refused to persist sensitive secret material in memory store")
    }
    const normalized = await this.ensureScope(scope)
    const senderId = normalizeUuid(input.senderEntityId)
    await this.ensureEntity(senderId)
    const id = input.id ? normalizeUuid(input.id) : randomUUID()
    const content = {
      text: input.text,
      ...(input.source ? { source: input.source } : {}),
    }
    const metadata = input.metadata ?? {}
    const createdAt = input.createdAt ?? new Date()
    const result = await this.db.query<MemoryRow>(
      `INSERT INTO memories (id, type, created_at, content, entity_id, agent_id, room_id, "unique", metadata)
       VALUES ($1::uuid, 'messages', $2::timestamp, $3::jsonb, $4::uuid, $5::uuid, $6::uuid, false, $7::jsonb)
       ON CONFLICT (id) DO UPDATE SET content = EXCLUDED.content
       WHERE memories.agent_id = EXCLUDED.agent_id AND memories.room_id = EXCLUDED.room_id
       RETURNING id, type, agent_id, room_id, entity_id, content, metadata, created_at`,
      [id, createdAt.toISOString(), JSON.stringify(content), senderId, this.agentId, normalized.roomId, JSON.stringify(metadata)],
    )
    const row = result.rows[0]
    if (!row) {
      throw new Error("Failed to persist message record")
    }
    return mapMemoryRow(row)
  }

  async listMessages(scope: MemoryScope, limit = 100): Promise<readonly StoredMemoryRecord[]> {
    this.assertOpen()
    const roomId = normalizeUuid(scope.roomId)
    const result = await this.db.query<MemoryRow>(
      `SELECT id, type, agent_id, room_id, entity_id, content, metadata, created_at
       FROM (
         SELECT id, type, agent_id, room_id, entity_id, content, metadata, created_at
         FROM memories
         WHERE type = 'messages' AND agent_id = $1::uuid AND room_id = $2::uuid
         ORDER BY created_at DESC, id DESC
         LIMIT $3
       ) AS recent
       ORDER BY created_at ASC, id ASC`,
      [this.agentId, roomId, Math.max(1, Math.min(limit, 500))],
    )
    return result.rows.map(mapMemoryRow)
  }

  async listFacts(scope: MemoryScope): Promise<readonly StoredMemoryRecord[]> {
    this.assertOpen()
    const roomId = normalizeUuid(scope.roomId)
    const entityId = normalizeUuid(scope.entityId)
    const result = await this.db.query<MemoryRow>(
      `SELECT id, type, agent_id, room_id, entity_id, content, metadata, created_at
       FROM memories
       WHERE type = 'facts'
         AND agent_id = $1::uuid
         AND room_id = $2::uuid
         AND entity_id = $3::uuid
         AND (
           content->>'source' = 'MEMORY'
           OR metadata->>'source' IN ('MEMORY', 'facts_and_relationships_stage')
         )
       ORDER BY created_at ASC, id ASC`,
      [this.agentId, roomId, entityId],
    )
    return result.rows.map(mapMemoryRow)
  }

  async getFactById(scope: MemoryScope, factId: string): Promise<StoredMemoryRecord | null> {
    this.assertOpen()
    const roomId = normalizeUuid(scope.roomId)
    const entityId = normalizeUuid(scope.entityId)
    const normalizedId = normalizeUuid(factId)
    const result = await this.db.query<MemoryRow>(
      `SELECT id, type, agent_id, room_id, entity_id, content, metadata, created_at
       FROM memories
       WHERE id = $1::uuid
         AND type = 'facts'
         AND agent_id = $2::uuid
         AND room_id = $3::uuid
         AND entity_id = $4::uuid
         AND (
           content->>'source' = 'MEMORY'
           OR metadata->>'source' IN ('MEMORY', 'facts_and_relationships_stage')
         )`,
      [normalizedId, this.agentId, roomId, entityId],
    )
    const row = result.rows[0]
    return row ? mapMemoryRow(row) : null
  }

  async searchFacts(scope: MemoryScope, query: string): Promise<readonly StoredMemoryRecord[]> {
    const facts = await this.listFacts(scope)
    if (!query.trim()) return facts
    return facts
      .map((fact) => ({ fact, score: scoreFactMatch(fact.content.text, query) }))
      .filter((entry) => entry.score > 0)
      .sort((a, b) => b.score - a.score)
      .map((entry) => entry.fact)
  }

  async countFacts(scope: MemoryScope): Promise<number> {
    const facts = await this.listFacts(scope)
    return facts.length
  }

  async createFact(
    scope: MemoryScope,
    text: string,
    options?: CreateFactOptions,
  ): Promise<FactMutationResult> {
    this.assertOpen()
    if (options?.isPhotoTurn) {
      return {
        success: false,
        receipt: {
          operation: "memory.create",
          outcome: "rejected",
          resource: { kind: "memory.fact" },
          commit: { kind: "none" },
        },
        userFacingText: "Photo turns are read-only and cannot modify saved facts.",
        error: "photo_turn_read_only",
      }
    }
    const trimmed = text.trim()
    if (!trimmed) {
      return {
        success: false,
        receipt: {
          operation: "memory.create",
          outcome: "rejected",
          resource: { kind: "memory.fact" },
          commit: { kind: "none" },
        },
        userFacingText: "I couldn't verify a saved memory change.",
        error: "empty_fact",
      }
    }
    if (containsSensitiveSecret(trimmed, options?.knownSecrets)) {
      return {
        success: false,
        receipt: {
          operation: "memory.create",
          outcome: "rejected",
          resource: { kind: "memory.fact" },
          commit: { kind: "none" },
        },
        userFacingText: "Sensitive credentials cannot be stored in chat memory.",
        error: "secret_rejected",
      }
    }
    const normalized = await this.ensureScope(scope)
    const id = options?.id ? normalizeUuid(options.id) : randomUUID()
    const content = { text: trimmed, source: "MEMORY" }
    const metadata = { source: "MEMORY" }
    const result = await this.db.query<MemoryRow>(
      `INSERT INTO memories (id, type, content, entity_id, agent_id, room_id, "unique", metadata)
       VALUES ($1::uuid, 'facts', $2::jsonb, $3::uuid, $4::uuid, $5::uuid, true, $6::jsonb)
       RETURNING id, type, agent_id, room_id, entity_id, content, metadata, created_at`,
      [id, JSON.stringify(content), normalized.entityId, this.agentId, normalized.roomId, JSON.stringify(metadata)],
    )
    const row = result.rows[0]
    if (!row) {
      return {
        success: false,
        receipt: {
          operation: "memory.create",
          outcome: "unresolved",
          resource: { kind: "memory.fact", id },
          commit: { kind: "none" },
        },
        userFacingText: "I couldn't verify a saved memory change.",
        error: "insert_unconfirmed",
      }
    }
    const fact = mapMemoryRow(row)
    return {
      success: true,
      fact,
      receipt: {
        operation: "memory.create",
        outcome: "applied",
        resource: { kind: "memory.fact", id: fact.id },
        commit: { kind: "durable" },
        factId: fact.id,
        text: fact.content.text,
      },
      userFacingText: `Saved fact: ${fact.content.text}`,
    }
  }

  async updateFact(scope: MemoryScope, input: UpdateFactInput): Promise<FactMutationResult> {
    this.assertOpen()
    if (input.isPhotoTurn) {
      return {
        success: false,
        receipt: {
          operation: "memory.update",
          outcome: "rejected",
          resource: { kind: "memory.fact" },
          commit: { kind: "none" },
        },
        userFacingText: "Photo turns are read-only and cannot modify saved facts.",
        error: "photo_turn_read_only",
      }
    }
    const trimmed = input.text.trim()
    if (!trimmed) {
      return {
        success: false,
        receipt: {
          operation: "memory.update",
          outcome: "rejected",
          resource: { kind: "memory.fact" },
          commit: { kind: "none" },
        },
        userFacingText: "I couldn't verify a saved memory change.",
        error: "empty_fact",
      }
    }
    if (containsSensitiveSecret(trimmed, input.knownSecrets)) {
      return {
        success: false,
        receipt: {
          operation: "memory.update",
          outcome: "rejected",
          resource: { kind: "memory.fact" },
          commit: { kind: "none" },
        },
        userFacingText: "Sensitive credentials cannot be stored in chat memory.",
        error: "secret_rejected",
      }
    }
    const existing = input.id
      ? await this.getFactById(scope, input.id)
      : (await this.searchFacts(scope, input.target ?? ""))[0] ?? null
    if (!existing) {
      return {
        success: false,
        receipt: {
          operation: "memory.update",
          outcome: "rejected",
          resource: { kind: "memory.fact" },
          commit: { kind: "none" },
        },
        userFacingText: "I couldn't find an existing saved fact to update in this chat.",
        error: "fact_not_found",
      }
    }
    const roomId = normalizeUuid(scope.roomId)
    const entityId = normalizeUuid(scope.entityId)
    const updatedContent = { ...existing.content, text: trimmed, source: "MEMORY" }
    const result = await this.db.query<MemoryRow>(
      `UPDATE memories
       SET content = $1::jsonb
       WHERE id = $2::uuid
         AND type = 'facts'
         AND agent_id = $3::uuid
         AND room_id = $4::uuid
         AND entity_id = $5::uuid
       RETURNING id, type, agent_id, room_id, entity_id, content, metadata, created_at`,
      [JSON.stringify(updatedContent), existing.id, this.agentId, roomId, entityId],
    )
    const row = result.rows[0]
    if (!row) {
      return {
        success: false,
        receipt: {
          operation: "memory.update",
          outcome: "unresolved",
          resource: { kind: "memory.fact", id: existing.id },
          commit: { kind: "none" },
        },
        userFacingText: "I couldn't verify a saved memory change.",
        error: "update_unconfirmed",
      }
    }
    const fact = mapMemoryRow(row)
    return {
      success: true,
      fact,
      receipt: {
        operation: "memory.update",
        outcome: "applied",
        resource: { kind: "memory.fact", id: fact.id },
        commit: { kind: "durable" },
        factId: fact.id,
        text: fact.content.text,
      },
      userFacingText: `Updated saved fact: ${fact.content.text}`,
    }
  }

  async getCache<T>(key: string): Promise<T | undefined> {
    this.assertOpen()
    const result = await this.db.query<{ readonly value: T }>(
      `SELECT value FROM cache WHERE key = $1 AND agent_id = $2::uuid`,
      [key, this.agentId],
    )
    return result.rows[0]?.value
  }

  async setCache(key: string, value: unknown): Promise<void> {
    this.assertOpen()
    await this.db.query(
      `INSERT INTO cache (key, agent_id, value)
       VALUES ($1, $2::uuid, $3::jsonb)
       ON CONFLICT (key, agent_id) DO UPDATE SET value = EXCLUDED.value`,
      [key, this.agentId, JSON.stringify(value)],
    )
  }

  async close(): Promise<void> {
    if (this.closed) return
    this.closed = true
    await this.db.close()
  }
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    return (err as NodeJS.ErrnoException).code === "EPERM"
  }
}

async function readLockPid(lockPath: string): Promise<number | null> {
  try {
    const raw = (await readFile(lockPath, "utf8")).trim()
    if (!raw) return null
    const firstLine = raw.split(/\r?\n/)[0]?.trim() ?? ""
    const direct = Number.parseInt(firstLine, 10)
    if (Number.isInteger(direct) && direct > 0 && String(direct) === firstLine) {
      return direct
    }
    const parsed: unknown = JSON.parse(raw)
    if (typeof parsed === "object" && parsed !== null && "pid" in parsed) {
      const pid = (parsed as { readonly pid?: unknown }).pid
      if (typeof pid === "number" && Number.isInteger(pid) && pid > 0) {
        return pid
      }
    }
    return null
  } catch {
    return null
  }
}

async function removeStaleLockFile(lockPath: string): Promise<void> {
  const pid = await readLockPid(lockPath)
  if (pid !== null && isProcessAlive(pid)) {
    throw new Error(`PGlite lock file is held by live process ${String(pid)}`)
  }
  await rm(lockPath, { force: true })
}

export async function openPGliteMemoryStore(
  options: OpenPGliteMemoryStoreOptions,
): Promise<PGliteMemoryStore> {
  if (options.dataDir && options.cleanStaleLockFiles) {
    await removeStaleLockFile(join(options.dataDir, "postmaster.pid"))
    await removeStaleLockFile(join(options.dataDir, "eliza-pglite.lock"))
  }
  const db = options.dataDir ? new PGlite(options.dataDir) : new PGlite()
  await db.waitReady
  const store = new PGliteMemoryStore(db, normalizeUuid(options.agentId), options.dataDir)
  await store.initialize(options.agentName)
  return store
}
