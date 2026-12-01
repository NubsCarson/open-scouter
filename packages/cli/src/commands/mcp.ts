import fs from "node:fs";
import path from "node:path";
import readline from "node:readline";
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
        owner: { type: "string", description: "Optional base58 owner wallet address to query from custody_policies." },
      },
    },
  },
];

const SECRET_ENV_KEYS = [
  "OPEN_SCOUTER_STEWARD_PASSWORD",
  "OPEN_SCOUTER_BRIDGE_KEY",
  "BIRDEYE_API_KEY",
  "TELEGRAM_BOT_TOKEN",
  "CEREBRAS_API_KEY",
  "OPENAI_API_KEY",
  "ANTHROPIC_API_KEY",
] as const;

function scrubSecrets(text: string, env: Readonly<Record<string, string | undefined>>): string {
  let clean = text;
  for (const key of SECRET_ENV_KEYS) {
    const val = env[key];
    if (val && val.length >= 4) {
      clean = clean.split(val).join("[REDACTED]");
    }
  }
  return clean;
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

interface StoredPolicyRow {
  readonly owner: string;
  readonly policy_version: string;
  readonly caps: string;
  readonly rules: string;
  readonly updated_at: number;
}

function findLedgerSqlitePath(resolvedStateDir: string): string | null {
  const candidates = [
    path.join(resolvedStateDir, "ledger", "application.sqlite3"),
    path.join(resolvedStateDir, "application.sqlite3"),
  ];
  for (const candidate of candidates) {
    if (fs.existsSync(candidate)) return candidate;
  }
  return null;
}

function readStoredCustodyPolicy(
  resolvedStateDir: string,
  owner?: string,
): {
  readonly owner: string;
  readonly policyVersion: string;
  readonly caps: StewardPolicyCaps;
  readonly rules: readonly StewardPolicyRule[];
  readonly updatedAt: number;
} | null {
  const dbPath = findLedgerSqlitePath(resolvedStateDir);
  if (!dbPath) return null;
  const db = new DatabaseSync(dbPath, { readOnly: true });
  try {
    const tableCheck = db
      .prepare("SELECT name FROM sqlite_master WHERE type = 'table' AND name = 'custody_policies'")
      .get() as { readonly name?: string } | undefined;
    if (!tableCheck?.name) return null;
    const row = (
      owner
        ? db
            .prepare("SELECT owner, policy_version, caps, rules, updated_at FROM custody_policies WHERE owner = ?")
            .get(owner)
        : db
            .prepare(
              "SELECT owner, policy_version, caps, rules, updated_at FROM custody_policies ORDER BY updated_at DESC LIMIT 1",
            )
            .get()
    ) as StoredPolicyRow | undefined;
    if (!row) return null;
    return {
      owner: row.owner,
      policyVersion: row.policy_version,
      caps: JSON.parse(row.caps) as StewardPolicyCaps,
      rules: JSON.parse(row.rules) as readonly StewardPolicyRule[],
      updatedAt: row.updated_at,
    };
  } finally {
    db.close();
  }
}

function resolveStateDir(runtime: McpServerRuntime, requested?: string): string | undefined {
  const raw = requested?.trim() || runtime.defaultStateDir?.trim();
  if (!raw) return undefined;
  return path.resolve(runtime.cwd, raw);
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
    assertAllowedKeys(args, ["text", "mode"], toolName);
    const text = readRequiredString(args, "text");
    const rawMode = readOptionalString(args, "mode");
    if (rawMode !== undefined && rawMode !== "offline-fixture" && rawMode !== "live-quote") {
      throw new Error('Argument "mode" must be "offline-fixture" or "live-quote".');
    }
    return runNlQuote(
      { rootDir: runtime.rootDir, text, mode: rawMode },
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
      const serialized = scrubSecrets(JSON.stringify(payload, null, 2), runtime.env);
      return {
        jsonrpc: "2.0",
        id,
        result: {
          content: [{ type: "text", text: serialized }],
          structuredContent: JSON.parse(serialized) as unknown,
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
  const rl = readline.createInterface({
    input: options.input,
    crlfDelay: Infinity,
  });
  for await (const line of rl) {
    const response = await handleMcpJsonLine(line, options.runtime);
    if (response !== null) {
      requestsHandled += 1;
      options.writeOut(`${JSON.stringify(response)}\n`);
    }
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
    };
  },
});
