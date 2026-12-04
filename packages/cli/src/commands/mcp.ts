import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import type { Readable } from "node:stream";
import {
  DEFAULT_STEWARD_POLICY_CAPS,
  OPEN_SCOUTER_VERSION,
  type MarketResearchHandle,
  type StewardPolicyCaps,
  type StewardPolicyRule,
} from "@open-scouter/core";
import { defineCommand } from "../runner.ts";
import { checkStatePermissions, verifyFixturesProvenance } from "./doctor.ts";
import { runMarketQuery, type MarketQueryDeps } from "./market.ts";
import { runNlQuote, type QuoteCommandDeps } from "./quote.ts";

export const MCP_PROTOCOL_VERSION = "2024-11-05";
export const MCP_SERVER_NAME = "open-scouter-mcp";
const MAX_MCP_LINE_BYTES = 262_144;

export type OpenScouterMcpToolName =
  | "open_scouter_quote"
  | "open_scouter_market_token"
  | "open_scouter_market_protocol"
  | "open_scouter_portfolio"
  | "open_scouter_status"
  | "open_scouter_policy_read";

export interface McpToolDefinition {
  readonly name: OpenScouterMcpToolName;
  readonly description: string;
  readonly inputSchema: Readonly<Record<string, unknown>>;
}

export interface JsonRpcRequest {
  readonly jsonrpc?: unknown;
  readonly id?: string | number | null;
  readonly method?: unknown;
  readonly params?: unknown;
}

export interface JsonRpcError {
  readonly code: number;
  readonly message: string;
  readonly data?: unknown;
}

export interface JsonRpcResponse {
  readonly jsonrpc: "2.0";
  readonly id: string | number | null;
  readonly result?: unknown;
  readonly error?: JsonRpcError;
}

export interface McpServerRuntime {
  readonly rootDir: string;
  readonly cwd: string;
  readonly env: Readonly<Record<string, string | undefined>>;
  readonly defaultStateDir?: string;
  readonly defaultOffline?: boolean;
  readonly marketPort?: MarketResearchHandle;
  readonly fetchFn?: typeof fetch;
  readonly quoteDeps?: QuoteCommandDeps;
  readonly marketDeps?: MarketQueryDeps;
  readonly nowIso?: () => string;
}

export const OPEN_SCOUTER_MCP_TOOLS: readonly McpToolDefinition[] = [
  {
    name: "open_scouter_quote",
    description:
      "Parse a natural-language Solana swap request into a verified read-only quote preview or clarification prompt (offline-fixture uses strict-whirlpool-route-v2 SOL/USDC; live-quote uses general-jupiter-sim across any Solana SPL mint/AMM; mainnetSendEnabled=false; Steward browser approval always required).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["text"],
      properties: {
        text: { type: "string", minLength: 1, description: "Natural-language swap request (e.g. 'swap 0.1 SOL to USDC max 50 bps' or 'swap 0.1 SOL to BONK max 50 bps')." },
        mode: { type: "string", enum: ["offline-fixture", "live-quote"], description: "Quote mode: offline-fixture (default, strict-whirlpool-route-v2) or live-quote (general-jupiter-sim for any Solana token/AMM)." },
        verifySim: { type: "boolean", description: "Optional read-only Jupiter v2 build + Solana RPC balance-delta simulation verification (requires mode='live-quote' and taker)." },
        taker: { type: "string", minLength: 32, description: "Optional base58 Solana wallet public address for read-only verifySim simulation." },
      },
    },
  },
  {
    name: "open_scouter_market_token",
    description:
      "Fetch a read-only Solana token market snapshot from DexScreener (with optional local Birdeye enrichment when configured).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["query"],
      properties: {
        query: { type: "string", minLength: 1, description: "Token symbol or base58 Solana mint address." },
        offline: { type: "boolean", description: "Use deterministic offline market fixtures without network calls." },
      },
    },
  },
  {
    name: "open_scouter_market_protocol",
    description: "Fetch read-only DeFiLlama protocol TVL, 1d change, and chain coverage.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["slug"],
      properties: {
        slug: { type: "string", minLength: 1, description: "DeFiLlama protocol slug (e.g. jupiter, orca, jito)." },
        offline: { type: "boolean", description: "Use deterministic offline protocol fixtures without network calls." },
      },
    },
  },
  {
    name: "open_scouter_portfolio",
    description: "Read-only Steward wallet SOL and SPL token balance snapshot (never reads keys or signs).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["wallet"],
      properties: {
        wallet: { type: "string", minLength: 32, description: "Base58 Solana Steward wallet public address." },
        mode: { type: "string", enum: ["offline-fixture", "live-rpc"], description: "Portfolio mode (defaults to offline-fixture)." },
        offline: { type: "boolean", description: "Use deterministic offline fixtures without network calls." },
      },
    },
  },
  {
    name: "open_scouter_status",
    description: "Inspect read-only Open Scouter version, fixture ELF SHA-256 provenance, and Steward custody airgap status.",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        stateDir: { type: "string", description: "Optional local state directory path for permission and manifest checks." },
      },
    },
  },
  {
    name: "open_scouter_policy_read",
    description:
      "Read Steward spending caps, allowed assets/venues, and Solana program allowlist (strictly read-only; policy changes require BrowserOwner auth).",
    inputSchema: {
      type: "object",
      additionalProperties: false,
      properties: {
        stateDir: { type: "string", description: "Optional state directory containing ledger/application.sqlite3." },
        owner: { type: "string", description: "Optional base58 owner wallet address to query from steward_policies." },
      },
    },
  },
];

const SECRET_ENV_KEYS = [
  "OPEN_SCOUTER_STEWARD_PASSWORD",
  "OPEN_SCOUTER_BRIDGE_KEY",
  "OPEN_SCOUTER_TG_TEXT_TOKEN",
  "OPEN_SCOUTER_SOLANA_RPC_URL",
  "OPEN_SCOUTER_JUPITER_API_BASE",
  "BIRDEYE_API_KEY",
  "HELIUS_API_KEY",
  "ALCHEMY_API_KEY",
  "TELEGRAM_BOT_TOKEN",
  "CEREBRAS_API_KEY",
  "OPENAI_API_KEY",
  "ANTHROPIC_API_KEY",
] as const;

const URL_USERINFO_RE = /([a-z][a-z0-9+.-]*:\/\/)([^/@\s:]+:[^/@\s]+)@/gi;
const URL_SECRET_QUERY_RE = /([?&](?:api[-_]?key|apikey|token|secret|key|auth)=)([^&#\s]+)/gi;
const BEARER_TOKEN_RE = /\bBearer\s+[A-Za-z0-9._~+/-]{12,}=*/gi;
const TELEGRAM_TOKEN_RE = /\b[0-9]{4,20}:[A-Za-z0-9_-]{25,}\b/g;
const LOGIN_FRAGMENT_RE =
  /https?:\/\/(?:127\.0\.0\.1|localhost)(?::\d+)?\/login(?:#[^\s]+|\?[^\s]+)/gi;

function scrubSecrets(text: string, env: Readonly<Record<string, string | undefined>>): string {
  let clean = text
    .replace(URL_USERINFO_RE, "$1[REDACTED]@")
    .replace(URL_SECRET_QUERY_RE, "$1[REDACTED]")
    .replace(BEARER_TOKEN_RE, "Bearer [REDACTED]")
    .replace(TELEGRAM_TOKEN_RE, "[REDACTED_BOT_TOKEN]")
    .replace(LOGIN_FRAGMENT_RE, "[REDACTED_LOGIN_LINK]");
  for (const key of SECRET_ENV_KEYS) {
    const val = env[key];
    if (val && val.length >= 4) {
      clean = clean.split(val).join("[REDACTED]");
    }
  }
  return clean;
}

function scrubValue(
  value: unknown,
  env: Readonly<Record<string, string | undefined>>,
): unknown {
  if (typeof value === "string") {
    return scrubSecrets(value, env);
  }
  if (Array.isArray(value)) {
    return value.map((item) => scrubValue(item, env));
  }
  if (value !== null && typeof value === "object") {
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) {
      out[k] = scrubValue(v, env);
    }
    return out;
  }
  return value;
}

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function assertAllowedKeys(args: Record<string, unknown>, allowed: readonly string[], toolName: string): void {
  const allowedSet = new Set(allowed);
  for (const key of Object.keys(args)) {
    if (!allowedSet.has(key)) {
      throw new Error(`Tool "${toolName}" rejected unexpected argument "${key}".`);
    }
  }
}

function readOptionalString(args: Record<string, unknown>, key: string): string | undefined {
  const val = args[key];
  if (val === undefined) return undefined;
  if (typeof val !== "string") {
    throw new Error(`Argument "${key}" must be a string.`);
  }
  return val;
}

function readRequiredString(args: Record<string, unknown>, key: string): string {
  const val = readOptionalString(args, key)?.trim();
  if (!val) {
    throw new Error(`Missing required non-empty string argument "${key}".`);
  }
  return val;
}

function readOptionalBoolean(args: Record<string, unknown>, key: string): boolean | undefined {
  const val = args[key];
  if (val === undefined) return undefined;
  if (typeof val !== "boolean") {
    throw new Error(`Argument "${key}" must be a boolean.`);
  }
  return val;
}

interface StoredStewardPolicyRow {
  readonly owner: string;
  readonly policy_version: number | string;
  readonly status?: string;
  readonly caps: string;
  readonly rules: string;
  readonly updated_at: string | number;
}

function canonicalizePath(targetPath: string): string {
  const resolved = path.resolve(targetPath);
  const missingSegments: string[] = [];
  let probe = resolved;
  while (!fs.existsSync(probe)) {
    const parent = path.dirname(probe);
    if (parent === probe) return resolved;
    missingSegments.unshift(path.basename(probe));
    probe = parent;
  }
  const realBase = fs.realpathSync(probe);
  return missingSegments.length > 0 ? path.join(realBase, ...missingSegments) : realBase;
}

function findLedgerSqlitePath(resolvedStateDir: string): string | null {
  const candidates = [
    path.join(resolvedStateDir, "ledger", "application.sqlite3"),
    path.join(resolvedStateDir, "application.sqlite3"),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate) && fs.lstatSync(candidate).isFile()) return candidate;
  }
  return null;
}

function readStoredCustodyPolicy(
  resolvedStateDir: string,
  owner?: string,
): {
  readonly owner: string;
  readonly policyVersion: string;
  readonly status: string;
  readonly caps: StewardPolicyCaps;
  readonly rules: readonly StewardPolicyRule[];
  readonly updatedAt: string | number;
} | null {
  const dbPath = findLedgerSqlitePath(resolvedStateDir);
  if (!dbPath) return null;
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const tables = db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name IN ('steward_policies', 'custody_policies')")
      .all() as unknown as readonly { readonly name: string }[];
    const hasStewardPolicies = tables.some((t) => t.name === "steward_policies");
    const hasLegacyCustodyPolicies = tables.some((t) => t.name === "custody_policies");
    let row: StoredStewardPolicyRow | undefined;
    if (hasStewardPolicies) {
      row = (
        owner
          ? db
              .prepare(
                "SELECT owner, policy_version, status, caps, rules, updated_at FROM steward_policies WHERE owner = ?",
              )
              .get(owner)
          : db
              .prepare(
                "SELECT owner, policy_version, status, caps, rules, updated_at FROM steward_policies ORDER BY updated_at DESC LIMIT 1",
              )
              .get()
      ) as StoredStewardPolicyRow | undefined;
    }
    if (!row && hasLegacyCustodyPolicies) {
      row = (
        owner
          ? db
              .prepare(
                "SELECT owner, policy_version, caps, rules, updated_at FROM custody_policies WHERE owner = ?",
              )
              .get(owner)
          : db
              .prepare(
                "SELECT owner, policy_version, caps, rules, updated_at FROM custody_policies ORDER BY updated_at DESC LIMIT 1",
              )
              .get()
      ) as StoredStewardPolicyRow | undefined;
    }
    if (!row) return null;
    const parsedCaps = JSON.parse(row.caps) as StewardPolicyCaps;
    const isFrozen = row.status === "frozen" || parsedCaps.frozen === true;
    const caps: StewardPolicyCaps = {
      ...parsedCaps,
      frozen: isFrozen,
    };
    const status = row.status ?? (isFrozen ? "frozen" : "provisioned");
    return {
      owner: row.owner,
      policyVersion: String(row.policy_version),
      status,
      caps,
      rules: JSON.parse(row.rules) as readonly StewardPolicyRule[],
      updatedAt: row.updated_at,
    };
  } finally {
    db.close();
  }
}

function resolveStateDir(runtime: McpServerRuntime, requested?: string): string | undefined {
  const defaultRaw = runtime.defaultStateDir?.trim();
  const requestedRaw = requested?.trim();
  if (defaultRaw) {
    const pinned = canonicalizePath(path.resolve(runtime.cwd, defaultRaw));
    if (!requestedRaw) return pinned;
    const candidate = canonicalizePath(path.resolve(runtime.cwd, requestedRaw));
    if (candidate !== pinned && !candidate.startsWith(`${pinned}${path.sep}`)) {
      throw new Error("Argument \"stateDir\" must stay within the configured --state directory.");
    }
    return candidate;
  }
  if (!requestedRaw) return undefined;
  const candidate = canonicalizePath(path.resolve(runtime.cwd, requestedRaw));
  if (path.parse(candidate).root === candidate) {
    throw new Error("Argument \"stateDir\" must not point to the filesystem root.");
  }
  return candidate;
}

async function executeMcpTool(
  toolName: OpenScouterMcpToolName,
  args: Record<string, unknown>,
  runtime: McpServerRuntime,
): Promise<unknown> {
  const marketDeps: MarketQueryDeps = {
    marketPort: runtime.marketPort ?? runtime.marketDeps?.marketPort,
    fetchFn: runtime.fetchFn ?? runtime.marketDeps?.fetchFn,
    birdeyeApiKey: runtime.marketDeps?.birdeyeApiKey ?? runtime.env.BIRDEYE_API_KEY,
    solanaRpcUrl: runtime.marketDeps?.solanaRpcUrl ?? runtime.env.OPEN_SCOUTER_SOLANA_RPC_URL,
  };

  if (toolName === "open_scouter_quote") {
    assertAllowedKeys(args, ["text", "mode", "verifySim", "taker"], toolName);
    const text = readRequiredString(args, "text");
    const rawMode = readOptionalString(args, "mode");
    if (rawMode !== undefined && rawMode !== "offline-fixture" && rawMode !== "live-quote") {
      throw new Error('Argument "mode" must be "offline-fixture" or "live-quote".');
    }
    const verifySim = readOptionalBoolean(args, "verifySim");
    const taker = readOptionalString(args, "taker")?.trim() || undefined;
    return runNlQuote(
      { rootDir: runtime.rootDir, text, mode: rawMode, verifySim, taker },
      {
        jupiterApiBase: runtime.env.OPEN_SCOUTER_JUPITER_API_BASE,
        solanaRpcUrl: runtime.env.OPEN_SCOUTER_SOLANA_RPC_URL,
        fetchFn: runtime.fetchFn,
        nowIso: runtime.nowIso,
        ...runtime.quoteDeps,
      },
    );
  }

  if (toolName === "open_scouter_market_token") {
    assertAllowedKeys(args, ["query", "offline"], toolName);
    const query = readRequiredString(args, "query");
    const offline = readOptionalBoolean(args, "offline") ?? runtime.defaultOffline ?? false;
    const report = await runMarketQuery({ token: query, offline }, marketDeps);
    return report.token;
  }

  if (toolName === "open_scouter_market_protocol") {
    assertAllowedKeys(args, ["slug", "offline"], toolName);
    const slug = readRequiredString(args, "slug");
    const offline = readOptionalBoolean(args, "offline") ?? runtime.defaultOffline ?? false;
    const report = await runMarketQuery({ protocol: slug, offline }, marketDeps);
    return report.protocol;
  }

  if (toolName === "open_scouter_portfolio") {
    assertAllowedKeys(args, ["wallet", "mode", "offline"], toolName);
    const wallet = readRequiredString(args, "wallet");
    const rawMode = readOptionalString(args, "mode") ?? "offline-fixture";
    if (rawMode !== "offline-fixture" && rawMode !== "live-rpc") {
      throw new Error('Argument "mode" must be "offline-fixture" or "live-rpc".');
    }
    const offline = readOptionalBoolean(args, "offline") ?? runtime.defaultOffline ?? false;
    const report = await runMarketQuery({ portfolio: wallet, mode: rawMode, offline }, marketDeps);
    return report.portfolio;
  }

  if (toolName === "open_scouter_status") {
    assertAllowedKeys(args, ["stateDir"], toolName);
    const resolvedState = resolveStateDir(runtime, readOptionalString(args, "stateDir"));
    const fixtures = verifyFixturesProvenance(runtime.rootDir);
    const state = resolvedState
      ? {
          stateDir: resolvedState,
          permissions: checkStatePermissions(resolvedState),
          hasLedgerDb: findLedgerSqlitePath(resolvedState) !== null,
          hasMigrationManifest: fs.existsSync(path.join(resolvedState, "migration-manifest.json")),
        }
      : null;
    return {
      name: "open-scouter",
      version: OPEN_SCOUTER_VERSION,
      custody: "steward",
      mainnetSendEnabled: false,
      launchAgent: false,
      fixtures,
      state,
    };
  }

  assertAllowedKeys(args, ["stateDir", "owner"], toolName);
  const resolvedState = resolveStateDir(runtime, readOptionalString(args, "stateDir"));
  const owner = readOptionalString(args, "owner")?.trim() || undefined;
  const stored = resolvedState ? readStoredCustodyPolicy(resolvedState, owner) : null;
  return {
    custody: "steward",
    source: stored ? "sqlite" : "default",
    owner: stored?.owner ?? owner ?? null,
    status: stored?.status ?? "provisioned",
    policyVersion: stored?.policyVersion ?? "default-v1",
    caps: stored?.caps ?? DEFAULT_STEWARD_POLICY_CAPS,
    rules: stored?.rules ?? [],
    updatedAt: stored?.updatedAt ?? null,
    mutatingAllowed: false,
    browserOwnerApprovalRequired: true,
  };
}

function isKnownToolName(name: string): name is OpenScouterMcpToolName {
  return OPEN_SCOUTER_MCP_TOOLS.some((tool) => tool.name === name);
}

export function describeMcpServer() {
  return {
    protocolVersion: MCP_PROTOCOL_VERSION,
    serverInfo: {
      name: MCP_SERVER_NAME,
      version: OPEN_SCOUTER_VERSION,
    },
    capabilities: {
      tools: {},
    },
    airgap: {
      stewardOnlyCustody: true,
      signingToolsExposed: 0,
      policyMutationToolsExposed: 0,
      mainnetSendEnabled: false,
    },
    tools: OPEN_SCOUTER_MCP_TOOLS,
  };
}

export async function handleMcpJsonRpcRequest(
  request: JsonRpcRequest,
  runtime: McpServerRuntime,
): Promise<JsonRpcResponse | null> {
  const hasId = request.id !== undefined;
  const id: string | number | null =
    typeof request.id === "string" || typeof request.id === "number" || request.id === null ? request.id : null;

  if (request.jsonrpc !== "2.0" || typeof request.method !== "string" || request.method.length === 0) {
    return {
      jsonrpc: "2.0",
      id,
      error: { code: -32600, message: "Invalid Request" },
    };
  }

  if (request.method === "notifications/initialized" || request.method.startsWith("notifications/")) {
    return hasId ? { jsonrpc: "2.0", id, result: {} } : null;
  }

  if (request.method === "initialize") {
    return {
      jsonrpc: "2.0",
      id,
      result: {
        protocolVersion: MCP_PROTOCOL_VERSION,
        capabilities: { tools: {} },
        serverInfo: {
          name: MCP_SERVER_NAME,
          version: OPEN_SCOUTER_VERSION,
        },
      },
    };
  }

  if (request.method === "ping") {
    return { jsonrpc: "2.0", id, result: {} };
  }

  if (request.method === "tools/list") {
    return {
      jsonrpc: "2.0",
      id,
      result: { tools: OPEN_SCOUTER_MCP_TOOLS },
    };
  }

  if (request.method === "tools/call") {
    if (!isRecord(request.params) || typeof request.params.name !== "string") {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: "Invalid tools/call params: expected { name, arguments? }." },
      };
    }
    const toolName = request.params.name;
    if (!isKnownToolName(toolName)) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: `Unknown or airgap-forbidden tool "${toolName}".` },
      };
    }
    const rawArgs = request.params.arguments === undefined ? {} : request.params.arguments;
    if (!isRecord(rawArgs)) {
      return {
        jsonrpc: "2.0",
        id,
        error: { code: -32602, message: `Tool "${toolName}" arguments must be a JSON object.` },
      };
    }
    try {
      const payload = await executeMcpTool(toolName, rawArgs, runtime);
      const cleanPayload = scrubValue(payload, runtime.env);
      const serialized = JSON.stringify(cleanPayload, null, 2);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: serialized }],
          structuredContent: cleanPayload,
        },
      };
    } catch (error: unknown) {
      const message = scrubSecrets(error instanceof Error ? error.message : String(error), runtime.env);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          isError: true,
          content: [{ type: "text", text: message }],
        },
      };
    }
  }

  if (!hasId) {
    return null;
  }

  return {
    jsonrpc: "2.0",
    id,
    error: { code: -32601, message: `Method not found: ${request.method}` },
  };
}

export async function handleMcpJsonLine(line: string, runtime: McpServerRuntime): Promise<JsonRpcResponse | null> {
  if (Buffer.byteLength(line, "utf8") > MAX_MCP_LINE_BYTES) {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid Request: line exceeds 256 KiB limit" },
    };
  }
  const trimmed = line.trim();
  if (!trimmed) return null;
  let parsed: unknown;
  try {
    parsed = JSON.parse(trimmed);
  } catch {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32700, message: "Parse error" },
    };
  }
  if (!isRecord(parsed)) {
    return {
      jsonrpc: "2.0",
      id: null,
      error: { code: -32600, message: "Invalid Request" },
    };
  }
  return handleMcpJsonRpcRequest(parsed, runtime);
}

export async function runMcpStdioLoop(options: {
  readonly input: Readable;
  readonly writeOut: (text: string) => void;
  readonly runtime: McpServerRuntime;
}): Promise<{ readonly requestsHandled: number }> {
  let requestsHandled = 0;
  let lineBuffers: Buffer[] = [];
  let lineByteLen = 0;
  let discardingOversized = false;

  const dispatchLine = async (line: string): Promise<void> => {
    const response = await handleMcpJsonLine(line, options.runtime);
    if (response !== null) {
      requestsHandled += 1;
      options.writeOut(`${JSON.stringify(response)}\n`);
    }
  };

  const emitOversizedError = (): void => {
    requestsHandled += 1;
    options.writeOut(
      `${JSON.stringify({
        jsonrpc: "2.0",
        id: null,
        error: { code: -32600, message: "Invalid Request: line exceeds 256 KiB limit" },
      })}\n`,
    );
  };

  for await (const rawChunk of options.input) {
    const chunk = Buffer.isBuffer(rawChunk) ? rawChunk : Buffer.from(String(rawChunk), "utf8");
    let cursor = 0;
    while (cursor < chunk.length) {
      const nlIdx = chunk.indexOf(0x0a, cursor);
      if (nlIdx === -1) {
        const slice = chunk.subarray(cursor);
        if (!discardingOversized) {
          if (lineByteLen + slice.length > MAX_MCP_LINE_BYTES) {
            lineBuffers = [];
            lineByteLen = 0;
            discardingOversized = true;
            emitOversizedError();
          } else {
            lineBuffers.push(slice);
            lineByteLen += slice.length;
          }
        }
        break;
      }
      const slice = chunk.subarray(cursor, nlIdx);
      cursor = nlIdx + 1;
      if (discardingOversized) {
        discardingOversized = false;
        continue;
      }
      if (lineByteLen + slice.length > MAX_MCP_LINE_BYTES) {
        lineBuffers = [];
        lineByteLen = 0;
        emitOversizedError();
        continue;
      }
      lineBuffers.push(slice);
      const completeLine = Buffer.concat(lineBuffers, lineByteLen + slice.length).toString("utf8");
      lineBuffers = [];
      lineByteLen = 0;
      await dispatchLine(completeLine);
    }
  }

  if (!discardingOversized && lineByteLen > 0) {
    const trailingLine = Buffer.concat(lineBuffers, lineByteLen).toString("utf8");
    await dispatchLine(trailingLine);
  }
  return { requestsHandled };
}

export const mcpCommand = defineCommand({
  name: "mcp",
  summary: "Run the zero-dependency airgap-safe JSON-RPC 2.0 stdio MCP server (6 read-only/draft tools)",
  usage: "pnpm cli mcp [--describe] [--offline] [--state <dir>] [--json]",
  flags: {
    describe: { kind: "boolean", description: "Print the MCP server metadata and 6-tool catalog without reading stdin" },
    offline: { kind: "boolean", description: "Default market and portfolio tool calls to offline fixtures" },
    state: { kind: "string", description: "Optional default private state directory for status and policy reads" },
  },
  run: async ({ flags }, ctx) => {
    if (flags.describe) {
      const catalog = describeMcpServer();
      return {
        ok: true,
        data: catalog,
        lines: [
          `${MCP_SERVER_NAME} v${OPEN_SCOUTER_VERSION} (MCP ${MCP_PROTOCOL_VERSION}, ${catalog.tools.length} airgap-safe tools)`,
          ...catalog.tools.map((tool) => `- ${tool.name}: ${tool.description}`),
        ],
      };
    }
    const result = await runMcpStdioLoop({
      input: process.stdin,
      writeOut: ctx.io.writeOut,
      runtime: {
        rootDir: ctx.rootDir,
        cwd: ctx.cwd,
        env: ctx.env,
        defaultStateDir: flags.state,
        defaultOffline: flags.offline,
      },
    });
    return {
      ok: true,
      data: result,
      silentStdout: true,
    };
  },
});
