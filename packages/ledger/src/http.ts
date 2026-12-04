import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import path from "node:path";
import {
  AuthError,
  CustodyError,
  DEFAULT_BROWSER_IDENTITY_NAMESPACE,
  LedgerError,
  MarketResearchError,
  POLICY_VERSION,
  SolanaPolicyError,
  asPolicyId,
  parseActionId,
  parseIdempotencyKey,
  parseMessageDigest,
  parsePlanId,
  parseWalletAddress,
  type ActionHistoryResponseDto,
  type AgentWalletResponseDto,
  type ApiErrorDto,
  type AuthHandle,
  type BridgeEventRequestDto,
  type BridgePolicySummaryDto,
  type ChatChannel,
  type CustodyHandle,
  type CustodyPoliciesResponseDto,
  type CustodyPolicyResponseDto,
  type LedgerHandle,
  type LogoutResponseDto,
  type MarketResearchHandle,
  type NlSwapPlanResponse,
  type PendingApprovalsResponseDto,
  type SolanaChainHandle,
  type StewardPolicyCaps,
  type StewardPolicyRule,
  type StewardPolicyType,
  type SwapIntentDto,
  type WalletAddress,
} from "@open-scouter/core";
import {
  extractUnknownInputMint,
  parseNlSwapIntent,
  type LiveJupiterClient,
  type LiveSolanaRpcClient,
} from "@open-scouter/solana";
import { Cause, Effect, Exit } from "effect";
import { epochNowSeconds, randomRequestId, timingSafeStringEqual } from "./ledger-ops.ts";
import { renderOpenScouterSkillMarkdown } from "./skill.ts";
import type { LedgerDatabase } from "./store.ts";

const BROWSER_NS_RE = /^[a-z0-9-]{1,80}$/;
const UINT_STRING_RE = /^[0-9]{1,30}$/;
const MAX_BODY_BYTES = 16_384;
const ALLOWED_POLICY_TYPES = new Set<StewardPolicyType>([
  "spending-limit",
  "auto-approve-threshold",
  "approved-addresses",
  "contract-allowlist",
  "rate-limit",
  "time-window",
  "allowed-chains",
  "trade-order",
]);

export interface LoopbackHttpPorts {
  readonly chain: SolanaChainHandle;
  readonly custody: CustodyHandle;
  readonly ledger: LedgerHandle;
  readonly auth: AuthHandle;
  readonly market?: MarketResearchHandle;
  readonly liveJupiter?: LiveJupiterClient;
  readonly liveRpc?: LiveSolanaRpcClient;
}

export interface LoopbackHttpOptions {
  readonly port?: number;
  readonly browserIdentityNamespace?: string;
  readonly bridgeKey?: string;
  readonly db?: LedgerDatabase;
  readonly staticDir?: string;
  readonly market?: MarketResearchHandle;
  readonly liveJupiter?: LiveJupiterClient;
  readonly liveRpc?: LiveSolanaRpcClient;
  readonly ports?: LoopbackHttpPorts;
  readonly portsFactory?: (boundOrigin: string) => Promise<LoopbackHttpPorts> | LoopbackHttpPorts;
}

export interface LoopbackHttpServerHandle {
  readonly origin: string;
  readonly host: string;
  readonly port: number;
  readonly server: http.Server;
  readonly close: () => Promise<void>;
}

interface RouteContext {
  readonly method: string;
  readonly pathname: string;
  readonly parsedUrl: URL;
  readonly authorization: string;
  readonly payload: Record<string, unknown>;
  readonly res: http.ServerResponse;
  readonly boundOrigin: string;
  readonly browserIdentityNamespace: string;
  readonly bridgeKey: string | undefined;
  readonly db: LedgerDatabase | undefined;
  readonly staticDir: string | undefined;
  readonly market: MarketResearchHandle | undefined;
  readonly liveJupiter: LiveJupiterClient | undefined;
  readonly liveRpc: LiveSolanaRpcClient | undefined;
  readonly ports: LoopbackHttpPorts;
}

class HttpRejection extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.status = status;
    this.code = code;
  }
}

async function runPort<A, E>(eff: Effect.Effect<A, E, never>): Promise<A> {
  const result = await Effect.runPromiseExit(eff);
  if (Exit.isSuccess(result)) {
    return result.value;
  }
  const failure = Cause.squash(result.cause);
  if (failure instanceof AuthError) {
    const status =
      failure.code === "forbidden"
        ? 403
        : failure.code === "invalid_request"
          ? 400
          : failure.code === "conflict"
            ? 409
            : failure.code === "unavailable"
              ? 503
              : 401;
    throw new HttpRejection(status, failure.code, failure.message);
  }
  if (failure instanceof LedgerError) {
    const status =
      failure.code === "invalid_request"
        ? 400
        : failure.code === "not_found"
          ? 404
          : failure.code === "conflict"
            ? 409
            : failure.code === "unavailable"
              ? 503
              : 422;
    throw new HttpRejection(status, failure.code, failure.message);
  }
  if (failure instanceof CustodyError) {
    const status =
      failure.code === "policy_rejected" ||
      failure.code === "frozen" ||
      failure.code === "owner_mismatch"
        ? 403
        : failure.code === "signer_failed" || failure.code === "migration_failed"
          ? 503
          : 422;
    throw new HttpRejection(status, failure.code, failure.message);
  }
  if (failure instanceof SolanaPolicyError) {
    throw new HttpRejection(422, "ineligible_transaction", failure.message);
  }
  if (failure instanceof MarketResearchError) {
    const status =
      failure.code === "invalid_query"
        ? 400
        : failure.code === "not_found"
          ? 404
          : failure.code === "rate_limited"
            ? 429
            : 503;
    throw new HttpRejection(status, failure.code, failure.message);
  }
  throw new HttpRejection(
    503,
    "unavailable",
    "Local operation unresolved. Check the existing action before retrying.",
  );
}

function sendJson(
  res: http.ServerResponse,
  status: number,
  body: unknown,
  nextCursor?: string | null,
  closeConnection = false,
): void {
  if (res.writableEnded || res.destroyed) return;
  const data = Buffer.from(JSON.stringify(body), "utf8");
  res.statusCode = status;
  res.setHeader("Content-Type", "application/json");
  res.setHeader("Content-Length", String(data.length));
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; style-src 'self' 'unsafe-inline'; frame-ancestors 'none'",
  );
  if (closeConnection) {
    res.setHeader("Connection", "close");
  }
  if (nextCursor) {
    res.setHeader("X-Next-Cursor", nextCursor);
  }
  res.end(data);
}

function sendMarkdown(res: http.ServerResponse, markdown: string): void {
  if (res.writableEnded || res.destroyed) return;
  const data = Buffer.from(markdown, "utf8");
  res.statusCode = 200;
  res.setHeader("Content-Type", "text/markdown; charset=utf-8");
  res.setHeader("Content-Length", String(data.length));
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader("Content-Security-Policy", "default-src 'none'; frame-ancestors 'none'");
  res.end(data);
}

function sendError(
  res: http.ServerResponse,
  status: number,
  code: string,
  message: string,
  closeConnection = false,
): void {
  const dto: ApiErrorDto = {
    code,
    message,
    request_id: randomRequestId(),
  };
  sendJson(res, status, dto, undefined, closeConnection);
}

const STATIC_MIME_TYPES = new Map<string, string>([
  [".html", "text/html; charset=utf-8"],
  [".js", "application/javascript; charset=utf-8"],
  [".mjs", "application/javascript; charset=utf-8"],
  [".css", "text/css; charset=utf-8"],
  [".svg", "image/svg+xml"],
  [".json", "application/json; charset=utf-8"],
  [".png", "image/png"],
  [".ico", "image/x-icon"],
  [".woff2", "font/woff2"],
  [".txt", "text/plain; charset=utf-8"],
]);

function serveStaticAsset(staticDir: string, pathname: string, res: http.ServerResponse): boolean {
  const resolvedRoot = path.resolve(staticDir);
  if (!fs.existsSync(resolvedRoot) || !fs.statSync(resolvedRoot).isDirectory()) {
    return false;
  }
  let realRoot: string;
  try {
    realRoot = fs.realpathSync(resolvedRoot);
  } catch {
    return false;
  }
  const relativePath =
    pathname === "/" || pathname === "/index.html" || pathname === "/account"
      ? "index.html"
      : pathname.replace(/^\/+/, "");
  let decodedPath: string;
  try {
    decodedPath = decodeURIComponent(relativePath);
  } catch {
    return false;
  }
  const resolvedFile = path.resolve(resolvedRoot, decodedPath);
  if (resolvedFile !== resolvedRoot && !resolvedFile.startsWith(`${resolvedRoot}${path.sep}`)) {
    return false;
  }
  let realFile: string;
  try {
    realFile = fs.realpathSync(resolvedFile);
  } catch {
    return false;
  }
  if (realFile !== realRoot && !realFile.startsWith(`${realRoot}${path.sep}`)) {
    return false;
  }
  if (!fs.statSync(realFile).isFile()) {
    return false;
  }
  if (res.writableEnded || res.destroyed) {
    return true;
  }
  const ext = path.extname(realFile).toLowerCase();
  const contentType = STATIC_MIME_TYPES.get(ext) ?? "application/octet-stream";
  const data = fs.readFileSync(realFile);
  res.statusCode = 200;
  res.setHeader("Content-Type", contentType);
  res.setHeader("Content-Length", String(data.length));
  res.setHeader(
    "Cache-Control",
    pathname.startsWith("/assets/") ? "public, max-age=31536000, immutable" : "no-store",
  );
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("Referrer-Policy", "no-referrer");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'self'; style-src 'self' 'unsafe-inline'; img-src 'self' data:; frame-ancestors 'none'",
  );
  res.end(data);
  return true;
}

function readBodyBytes(req: http.IncomingMessage, allowEmpty: boolean): Promise<Buffer> {
  return new Promise((resolve, reject) => {
    const rawLength = req.headers["content-length"];
    if (rawLength !== undefined) {
      const declared = Number(rawLength);
      if (!Number.isInteger(declared) || declared < 0 || declared > MAX_BODY_BYTES) {
        reject(new HttpRejection(422, "ineligible_transaction", "Invalid request size"));
        return;
      }
      if (declared === 0 && !allowEmpty) {
        reject(new HttpRejection(422, "ineligible_transaction", "Invalid request size"));
        return;
      }
    }
    const chunks: Buffer[] = [];
    let total = 0;
    let settled = false;
    req.on("data", (chunk: Buffer) => {
      if (settled) return;
      total += chunk.length;
      if (total > MAX_BODY_BYTES) {
        settled = true;
        req.pause();
        reject(new HttpRejection(422, "ineligible_transaction", "Invalid request size"));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (settled) return;
      settled = true;
      const combined = Buffer.concat(chunks);
      if (!allowEmpty && (combined.length < 1 || combined.length > MAX_BODY_BYTES)) {
        reject(new HttpRejection(422, "ineligible_transaction", "Invalid request size"));
        return;
      }
      resolve(combined);
    });
    req.on("error", () => {
      if (settled) return;
      settled = true;
      reject(new HttpRejection(400, "invalid_request", "Unable to read request body"));
    });
  });
}

function parseJsonObject(buf: Buffer): Record<string, unknown> {
  let parsed: unknown;
  try {
    parsed = JSON.parse(buf.toString("utf8")) as unknown;
  } catch {
    throw new HttpRejection(400, "invalid_request", "Expected valid JSON");
  }
  if (typeof parsed !== "object" || parsed === null || Array.isArray(parsed)) {
    throw new HttpRejection(422, "ineligible_transaction", "Expected a JSON object");
  }
  return parsed as Record<string, unknown>;
}

function isStringArray(value: unknown): value is readonly string[] {
  return (
    Array.isArray(value) &&
    value.every((item) => typeof item === "string" && item.length > 0 && item.length <= 128)
  );
}

function parsePolicyCaps(raw: unknown): StewardPolicyCaps {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new HttpRejection(422, "ineligible_transaction", "Expected custody policy caps object");
  }
  const obj = raw as Record<string, unknown>;
  const daily = obj.dailyCapLamports;
  const perOrder = obj.perOrderCapLamports;
  const autoApprove = obj.autoApproveThresholdLamports;
  const maxSlippage = obj.maxSlippageBps;
  if (
    typeof daily !== "string" ||
    !UINT_STRING_RE.test(daily) ||
    typeof perOrder !== "string" ||
    !UINT_STRING_RE.test(perOrder) ||
    typeof autoApprove !== "string" ||
    !UINT_STRING_RE.test(autoApprove) ||
    typeof maxSlippage !== "number" ||
    !Number.isInteger(maxSlippage) ||
    maxSlippage < 0 ||
    maxSlippage >= 10_000 ||
    !isStringArray(obj.allowedAssets) ||
    !isStringArray(obj.allowedVenues) ||
    !isStringArray(obj.allowedPrograms) ||
    typeof obj.requireBrowserApproval !== "boolean" ||
    typeof obj.frozen !== "boolean"
  ) {
    throw new HttpRejection(422, "ineligible_transaction", "Invalid Steward custody policy caps");
  }
  return {
    dailyCapLamports: daily,
    perOrderCapLamports: perOrder,
    maxSlippageBps: maxSlippage,
    autoApproveThresholdLamports: autoApprove,
    allowedAssets: [...obj.allowedAssets],
    allowedVenues: [...obj.allowedVenues],
    allowedPrograms: [...obj.allowedPrograms],
    requireBrowserApproval: obj.requireBrowserApproval,
    frozen: obj.frozen,
  };
}

function parsePolicyRules(raw: unknown): readonly StewardPolicyRule[] {
  if (!Array.isArray(raw) || raw.length > 64) {
    throw new HttpRejection(
      422,
      "ineligible_transaction",
      "Expected an array of Steward policy rules",
    );
  }
  const rules: StewardPolicyRule[] = [];
  for (const item of raw) {
    if (typeof item !== "object" || item === null || Array.isArray(item)) {
      throw new HttpRejection(422, "ineligible_transaction", "Invalid Steward policy rule");
    }
    const obj = item as Record<string, unknown>;
    if (
      typeof obj.id !== "string" ||
      obj.id.length === 0 ||
      obj.id.length > 128 ||
      typeof obj.type !== "string" ||
      !ALLOWED_POLICY_TYPES.has(obj.type as StewardPolicyType) ||
      typeof obj.enabled !== "boolean" ||
      typeof obj.requiresManualApproval !== "boolean" ||
      typeof obj.config !== "object" ||
      obj.config === null ||
      Array.isArray(obj.config)
    ) {
      throw new HttpRejection(422, "ineligible_transaction", "Invalid Steward policy rule");
    }
    rules.push({
      id: asPolicyId(obj.id),
      type: obj.type as StewardPolicyType,
      enabled: obj.enabled,
      requiresManualApproval: obj.requiresManualApproval,
      config: { ...(obj.config as Record<string, unknown>) },
    });
  }
  return rules;
}

function parseChannel(value: unknown): ChatChannel {
  if (value === "telegram" || value === "imessage") {
    return value;
  }
  throw new HttpRejection(422, "ineligible_transaction", "Unknown channel");
}

function parseBoundedText(value: unknown, label: string): string {
  if (typeof value !== "string" || value.length === 0 || value.length > 128) {
    throw new HttpRejection(422, "ineligible_transaction", `Invalid ${label}`);
  }
  return value;
}

async function handlePublicOrBridgeOrAccount(ctx: RouteContext): Promise<boolean> {
  const { method, pathname, authorization, payload, res, boundOrigin, browserIdentityNamespace, bridgeKey, ports } = ctx;
  const { chain, ledger, auth } = ports;

  if (
    method === "GET" &&
    (pathname === "/SKILL.md" || pathname === "/.well-known/agent-skills/open-scouter/SKILL.md")
  ) {
    sendMarkdown(res, renderOpenScouterSkillMarkdown(boundOrigin));
    return true;
  }
  if (method === "GET" && pathname === "/v1/fixture") {
    sendJson(res, 200, await runPort(chain.fixtureConfig(browserIdentityNamespace)));
    return true;
  }
  if (method === "POST" && pathname === "/v1/challenges") {
    const wallet = typeof payload.wallet === "string" ? parseWalletAddress(payload.wallet) : undefined;
    if (!wallet) {
      throw new HttpRejection(422, "ineligible_transaction", "Expected a Solana public key");
    }
    sendJson(res, 201, await runPort(auth.issueChallenge(wallet, boundOrigin)));
    return true;
  }
  if (method === "POST" && pathname === "/v1/sessions") {
    if (typeof payload.nonce !== "string" || typeof payload.signature !== "string") {
      throw new HttpRejection(422, "ineligible_transaction", "Expected nonce and signature");
    }
    sendJson(res, 201, await runPort(auth.createSession(payload.nonce, payload.signature, boundOrigin)));
    return true;
  }
  if (method === "POST" && pathname === "/v1/bridge") {
    if (!bridgeKey || !timingSafeStringEqual(authorization, `Bearer ${bridgeKey}`)) {
      throw new HttpRejection(401, "unauthenticated", "Local bridge authentication required");
    }
    const channel = parseChannel(payload.channel);
    const conversation = parseBoundedText(payload.conversation, "bridge conversation");
    const eventId = parseBoundedText(payload.event_id, "bridge event_id");
    const text = parseBoundedText(payload.text, "bridge text");
    if (text.startsWith("/link ")) {
      const result = await runPort(auth.consumePairingCommand(channel, conversation, eventId, text));
      sendJson(res, 200, { text: result.text });
      return true;
    }
    const linkedWallet = await runPort(auth.resolveLinkedWallet(channel, conversation));
    if (!linkedWallet) {
      sendJson(res, 200, { text: null });
      return true;
    }
    const event: BridgeEventRequestDto = { channel, conversation, event_id: eventId, text };
    sendJson(res, 200, await runPort(ledger.handleChatEvent(linkedWallet, event)));
    return true;
  }
  if (method === "GET" && pathname === "/api/account") {
    sendJson(res, 200, await runPort(auth.authenticateAccountSession(authorization)));
    return true;
  }
  if (method === "POST" && pathname === "/api/login/begin") {
    if (typeof payload.linkToken !== "string" || typeof payload.browserSecret !== "string") {
      throw new HttpRejection(400, "invalid_request", "Expected linkToken and browserSecret");
    }
    sendJson(res, 200, await runPort(auth.beginBrowserLogin(payload.linkToken, payload.browserSecret)));
    return true;
  }
  if (method === "POST" && pathname === "/api/login/exchange") {
    if (typeof payload.browserSecret !== "string") {
      throw new HttpRejection(400, "invalid_request", "Expected browserSecret");
    }
    const exchange = await runPort(auth.exchangeBrowserLogin(payload.browserSecret));
    sendJson(res, "pending" in exchange ? 202 : 200, exchange);
    return true;
  }
  if (method === "POST" && pathname === "/api/logout") {
    await runPort(auth.revokeAccountSession(authorization));
    const body: LogoutResponseDto = { ok: true };
    sendJson(res, 200, body);
    return true;
  }
  return false;
}

async function handleOwnerCustodyAndPairing(ctx: RouteContext, wallet: WalletAddress): Promise<boolean> {
  const { method, pathname, payload, res, ports } = ctx;
  const { custody, auth } = ports;

  if (method === "POST" && pathname === "/v1/pairing-codes") {
    sendJson(res, 201, await runPort(auth.createPairingCode(wallet, parseChannel(payload.channel))));
    return true;
  }
  if (method === "POST" && pathname === "/v1/agent-wallet") {
    const summary = await runPort(custody.provision(wallet));
    const dto: AgentWalletResponseDto = {
      signer: summary.signer,
      owner: summary.owner,
      custody: summary.custody,
      status: summary.status,
      created: summary.created,
    };
    sendJson(res, 200, dto);
    return true;
  }
  if (method === "GET" && pathname === "/v1/agent-wallet") {
    const summary = await runPort(custody.getSummary(wallet));
    if (!summary) {
      throw new HttpRejection(404, "not_found", "Steward wallet not provisioned");
    }
    const dto: AgentWalletResponseDto = {
      signer: summary.signer,
      owner: summary.owner,
      custody: summary.custody,
      status: summary.status,
      created: summary.created,
    };
    sendJson(res, 200, dto);
    return true;
  }
  if (method === "GET" && pathname === "/v1/custody/policy") {
    const summary = await runPort(custody.getSummary(wallet));
    const caps = await runPort(custody.getPolicy(wallet));
    const recentEvents = await runPort(custody.listAuditEvents(wallet, 20));
    const dto: CustodyPolicyResponseDto = {
      owner: wallet,
      signer: summary?.signer ?? null,
      custody: "steward",
      policy_version: POLICY_VERSION,
      caps,
      recent_events: recentEvents,
    };
    sendJson(res, 200, dto);
    return true;
  }
  if (method === "PUT" && pathname === "/v1/custody/policy") {
    const updated = await runPort(custody.setPolicy(wallet, parsePolicyCaps(payload.caps)));
    const summary = await runPort(custody.getSummary(wallet));
    const recentEvents = await runPort(custody.listAuditEvents(wallet, 20));
    const dto: CustodyPolicyResponseDto = {
      owner: wallet,
      signer: summary?.signer ?? null,
      custody: "steward",
      policy_version: POLICY_VERSION,
      caps: updated,
      recent_events: recentEvents,
    };
    sendJson(res, 200, dto);
    return true;
  }
  if (method === "GET" && pathname === "/v1/custody/policies") {
    const rules = await runPort(custody.getRules(wallet));
    const dto: CustodyPoliciesResponseDto = { owner: wallet, policy_version: POLICY_VERSION, rules };
    sendJson(res, 200, dto);
    return true;
  }
  if (method === "PUT" && pathname === "/v1/custody/policies") {
    const updated = await runPort(custody.setRules(wallet, parsePolicyRules(payload.rules)));
    const dto: CustodyPoliciesResponseDto = { owner: wallet, policy_version: POLICY_VERSION, rules: updated };
    sendJson(res, 200, dto);
    return true;
  }
  return false;
}

async function handleOwnerSwapAndChat(ctx: RouteContext, wallet: WalletAddress): Promise<boolean> {
  const { method, pathname, parsedUrl, payload, res, db, ports } = ctx;
  const { custody, ledger } = ports;

  if (method === "POST" && pathname === "/v1/swap-plans") {
    const expectedKeys = new Set([
      "wallet",
      "network",
      "idempotency_key",
      "input_asset",
      "output_asset",
      "input_amount",
      "slippage_bps",
    ]);
    const keys = Object.keys(payload);
    if (keys.length !== expectedKeys.size || !keys.every((k) => expectedKeys.has(k))) {
      throw new HttpRejection(400, "invalid_request", "Expected a complete swap intent");
    }
    if (payload.wallet !== wallet || payload.network !== "offline-fixture") {
      throw new HttpRejection(
        401,
        "unauthenticated",
        "Swap intent is outside the authenticated wallet or network",
      );
    }
    const key =
      typeof payload.idempotency_key === "string"
        ? parseIdempotencyKey(payload.idempotency_key)
        : undefined;
    if (!key) {
      throw new HttpRejection(400, "invalid_request", "Expected a nonempty idempotency key");
    }
    if (
      typeof payload.input_asset !== "string" ||
      typeof payload.output_asset !== "string" ||
      typeof payload.input_amount !== "string" ||
      typeof payload.slippage_bps !== "number"
    ) {
      throw new HttpRejection(422, "ineligible_transaction", "Invalid swap intent fields");
    }
    const intent: SwapIntentDto = {
      input_asset: payload.input_asset,
      output_asset: payload.output_asset,
      input_amount: payload.input_amount,
      slippage_bps: payload.slippage_bps,
    };
    const alreadyExists = db ? db.findPlanReviewByRequestKey(wallet, key) !== null : false;
    const summary = await runPort(custody.provision(wallet));
    const plan = await runPort(ledger.createPlan(wallet, key, intent, summary.signer));
    sendJson(res, alreadyExists ? 200 : 201, plan);
    return true;
  }
  const approveMatch = /^\/v1\/swap-plans\/([^/]+)\/approve$/.exec(pathname);
  if (method === "POST" && approveMatch) {
    const planId = parsePlanId(approveMatch[1]);
    if (!planId) {
      throw new HttpRejection(404, "not_found", "Plan not found");
    }
    const key =
      typeof payload.idempotency_key === "string"
        ? parseIdempotencyKey(payload.idempotency_key)
        : undefined;
    if (!key) {
      throw new HttpRejection(422, "ineligible_transaction", "Invalid submission key");
    }
    const digest =
      typeof payload.message_sha256 === "string"
        ? parseMessageDigest(payload.message_sha256)
        : undefined;
    if (!digest) {
      throw new HttpRejection(
        422,
        "ineligible_transaction",
        "Approval does not match this managed review",
      );
    }
    sendJson(res, 202, await runPort(ledger.approveStewardPlan(wallet, planId, key, digest)));
    return true;
  }
  const planMatch = /^\/v1\/swap-plans\/([^/]+)$/.exec(pathname);
  if (method === "GET" && planMatch) {
    const planId = parsePlanId(planMatch[1]);
    if (!planId) {
      throw new HttpRejection(404, "not_found", "Plan not found");
    }
    sendJson(res, 200, await runPort(ledger.getPlan(wallet, planId)));
    return true;
  }
  if (method === "GET" && pathname === "/v1/actions") {
    const paramKeys = new Set<string>();
    const cursors: string[] = [];
    for (const [k, v] of parsedUrl.searchParams.entries()) {
      paramKeys.add(k);
      if (k === "cursor") cursors.push(v);
    }
    paramKeys.delete("cursor");
    if (paramKeys.size > 0 || cursors.length > 1) {
      throw new HttpRejection(400, "invalid_request", "Expected at most one history cursor");
    }
    let cursorId;
    if (cursors.length === 1) {
      cursorId = parseActionId(cursors[0]);
      if (!cursorId) {
        throw new HttpRejection(404, "not_found", "History cursor not found");
      }
    }
    const rows = await runPort(ledger.listHistory(wallet, cursorId, 51));
    const page = rows.slice(0, 50);
    const nextCursor = rows.length === 51 ? page[49].action_id : null;
    const dto: ActionHistoryResponseDto = { actions: page, next_cursor: nextCursor };
    sendJson(res, 200, dto, nextCursor);
    return true;
  }
  const actionMatch = /^\/v1\/actions\/([^/]+)$/.exec(pathname);
  if (method === "GET" && actionMatch) {
    const actionId = parseActionId(actionMatch[1]);
    if (!actionId) {
      throw new HttpRejection(404, "not_found", "Action not found");
    }
    sendJson(res, 200, await runPort(ledger.getAction(wallet, actionId)));
    return true;
  }
  if (method === "POST" && pathname === "/v1/local-chat") {
    const reply = await runPort(
      ledger.handleChatEvent(wallet, {
        channel: parseChannel(payload.channel),
        conversation: parseBoundedText(payload.conversation, "chat conversation"),
        event_id: parseBoundedText(payload.event_id, "chat event_id"),
        text: parseBoundedText(payload.text, "chat text"),
      }),
    );
    sendJson(res, 200, reply);
    return true;
  }
  return false;
}

function isBridgeAuthorized(ctx: RouteContext): boolean {
  return Boolean(ctx.bridgeKey && timingSafeStringEqual(ctx.authorization, `Bearer ${ctx.bridgeKey}`));
}

async function resolveOwnerOrPairedBridgeWallet(
  ctx: RouteContext,
  channelRaw: unknown,
  conversationRaw: unknown,
): Promise<WalletAddress> {
  if (isBridgeAuthorized(ctx)) {
    if (
      (channelRaw !== "telegram" && channelRaw !== "imessage") ||
      typeof conversationRaw !== "string" ||
      conversationRaw.length === 0 ||
      conversationRaw.length > 128
    ) {
      throw new HttpRejection(
        401,
        "unauthenticated",
        "Bridge tokens require a paired chat channel and conversation",
      );
    }
    const linked = await runPort(ctx.ports.auth.resolveLinkedWallet(channelRaw, conversationRaw));
    if (!linked) {
      throw new HttpRejection(401, "unauthenticated", "Chat conversation is not paired");
    }
    return linked;
  }
  return runPort(ctx.ports.auth.authenticateBearer(ctx.authorization, ctx.boundOrigin));
}

async function handleResearchAndNlRoutes(ctx: RouteContext): Promise<boolean> {
  const { method, pathname, parsedUrl, payload, res, market, liveJupiter, liveRpc, ports } = ctx;
  const { custody, ledger, auth } = ports;

  if (method === "GET" && pathname === "/v1/market/token") {
    if (!isBridgeAuthorized(ctx)) {
      await runPort(auth.authenticateBearer(ctx.authorization, ctx.boundOrigin));
    }
    const query = parsedUrl.searchParams.get("query")?.trim() ?? "";
    if (query.length === 0 || query.length > 128) {
      throw new HttpRejection(400, "invalid_request", "Expected query parameter");
    }
    if (!market) {
      throw new HttpRejection(503, "unavailable", "Market research service is not configured");
    }
    sendJson(res, 200, await runPort(market.getTokenSnapshot(query)));
    return true;
  }

  if (method === "GET" && pathname === "/v1/market/protocol") {
    if (!isBridgeAuthorized(ctx)) {
      await runPort(auth.authenticateBearer(ctx.authorization, ctx.boundOrigin));
    }
    const slug = parsedUrl.searchParams.get("slug")?.trim() ?? "";
    if (slug.length === 0 || slug.length > 64) {
      throw new HttpRejection(400, "invalid_request", "Expected slug parameter");
    }
    if (!market) {
      throw new HttpRejection(503, "unavailable", "Market research service is not configured");
    }
    sendJson(res, 200, await runPort(market.getProtocolTvl(slug)));
    return true;
  }

  if (method === "GET" && pathname === "/v1/portfolio") {
    const ownerWallet = await resolveOwnerOrPairedBridgeWallet(
      ctx,
      parsedUrl.searchParams.get("channel"),
      parsedUrl.searchParams.get("conversation"),
    );
    const modeRaw = parsedUrl.searchParams.get("mode");
    let mode: "offline-fixture" | "live-rpc" | undefined;
    if (modeRaw !== null) {
      if (modeRaw !== "offline-fixture" && modeRaw !== "live-rpc") {
        throw new HttpRejection(400, "invalid_request", "Invalid portfolio mode");
      }
      mode = modeRaw;
    }
    if (!market) {
      throw new HttpRejection(503, "unavailable", "Market research service is not configured");
    }
    const summary = await runPort(custody.getSummary(ownerWallet));
    if (!summary) {
      throw new HttpRejection(404, "not_found", "Steward wallet not provisioned");
    }
    sendJson(res, 200, await runPort(market.getPortfolioSnapshot(summary.signer, mode)));
    return true;
  }

  if (method === "GET" && pathname === "/v1/policy") {
    const ownerWallet = await resolveOwnerOrPairedBridgeWallet(
      ctx,
      parsedUrl.searchParams.get("channel"),
      parsedUrl.searchParams.get("conversation"),
    );
    const summary = await runPort(custody.getSummary(ownerWallet));
    const caps = await runPort(custody.getPolicy(ownerWallet));
    const dto: BridgePolicySummaryDto = {
      owner: ownerWallet,
      signer: summary?.signer ?? null,
      custody: "steward",
      policy_version: POLICY_VERSION,
      caps,
    };
    sendJson(res, 200, dto);
    return true;
  }

  if (
    method === "GET" &&
    pathname === "/v1/actions" &&
    parsedUrl.searchParams.get("state") === "pending_approval"
  ) {
    for (const key of parsedUrl.searchParams.keys()) {
      if (key !== "state" && key !== "channel" && key !== "conversation") {
        throw new HttpRejection(400, "invalid_request", "Unexpected pending approvals query parameter");
      }
    }
    const ownerWallet = await resolveOwnerOrPairedBridgeWallet(
      ctx,
      parsedUrl.searchParams.get("channel"),
      parsedUrl.searchParams.get("conversation"),
    );
    const pending = ctx.db
      ? ctx.db.listPendingApprovalPlans(ownerWallet, epochNowSeconds(), 50)
      : [];
    const dto: PendingApprovalsResponseDto = { pending };
    sendJson(res, 200, dto);
    return true;
  }

  if (method === "POST" && pathname === "/v1/swap-plans/nl") {
    const ownerWallet = await resolveOwnerOrPairedBridgeWallet(
      ctx,
      payload.channel,
      payload.conversation,
    );
    if (
      typeof payload.text !== "string" ||
      payload.text.trim().length === 0 ||
      payload.text.length > 256
    ) {
      throw new HttpRejection(400, "invalid_request", "Expected swap text between 1 and 256 characters");
    }
    const modeRaw = payload.mode ?? "offline-fixture";
    if (modeRaw !== "offline-fixture" && modeRaw !== "live-quote") {
      throw new HttpRejection(400, "invalid_request", "Mode must be offline-fixture or live-quote");
    }
    let tokenDecimals: Record<string, number> | undefined;
    if (modeRaw === "live-quote") {
      const unknownInputMint = extractUnknownInputMint(payload.text);
      if (unknownInputMint && liveRpc) {
        try {
          const decimals = await liveRpc.getMintDecimals(unknownInputMint);
          tokenDecimals = { [unknownInputMint]: decimals };
        } catch (error) {
          const message = error instanceof Error ? error.message : "Failed to resolve mint decimals";
          throw new HttpRejection(422, "ineligible_transaction", message);
        }
      }
    }
    const parse = parseNlSwapIntent(payload.text, { tokenDecimals });
    if (parse.status !== "ready") {
      const response: NlSwapPlanResponse = { parse, mode: modeRaw };
      sendJson(res, 200, response);
      return true;
    }
    if (modeRaw === "live-quote") {
      if (!liveJupiter) {
        throw new HttpRejection(503, "unavailable", "Live Jupiter quote client is not configured");
      }
      let liveQuote;
      try {
        liveQuote = await liveJupiter.getQuote({
          inputMint: parse.intent.inputMint,
          outputMint: parse.intent.outputMint,
          amountAtomic: parse.intent.inputAmountAtomic,
          slippageBps: parse.intent.slippageBps,
          onlyOrcaWhirlpool: false,
          verificationTier: "general-jupiter-sim",
        });
      } catch (error) {
        const message = error instanceof Error ? error.message : "Live quote request failed";
        throw new HttpRejection(422, "ineligible_transaction", message);
      }
      const alignedParse = {
        status: "ready" as const,
        intent: {
          ...parse.intent,
          venue: liveQuote.venue,
        },
      };
      const response: NlSwapPlanResponse = { parse: alignedParse, mode: "live-quote", liveQuote };
      sendJson(res, 200, response);
      return true;
    }
    const rawKey =
      typeof payload.idempotency_key === "string"
        ? payload.idempotency_key
        : `nl:${randomRequestId()}`;
    const key = parseIdempotencyKey(rawKey);
    if (!key) {
      throw new HttpRejection(400, "invalid_request", "Invalid idempotency key");
    }
    const summary = await runPort(custody.provision(ownerWallet));
    const intent: SwapIntentDto = {
      input_asset: parse.intent.inputMint,
      output_asset: parse.intent.outputMint,
      input_amount: parse.intent.inputAmountAtomic,
      slippage_bps: parse.intent.slippageBps,
    };
    const plan = await runPort(ledger.createPlan(ownerWallet, key, intent, summary.signer));
    const response: NlSwapPlanResponse = { parse, mode: "offline-fixture", plan };
    sendJson(res, 201, response);
    return true;
  }

  return false;
}

async function dispatchRoute(ctx: RouteContext): Promise<void> {
  if (
    ctx.method === "GET" &&
    ctx.staticDir !== undefined &&
    ctx.pathname !== "/SKILL.md" &&
    ctx.pathname !== "/.well-known/agent-skills/open-scouter/SKILL.md" &&
    !ctx.pathname.startsWith("/v1/") &&
    !ctx.pathname.startsWith("/api/") &&
    serveStaticAsset(ctx.staticDir, ctx.pathname, ctx.res)
  ) {
    return;
  }
  if (await handlePublicOrBridgeOrAccount(ctx)) {
    return;
  }
  if (await handleResearchAndNlRoutes(ctx)) {
    return;
  }
  if (isBridgeAuthorized(ctx)) {
    throw new HttpRejection(
      401,
      "unauthenticated",
      "Bridge tokens are not authorized for browser owner routes",
    );
  }
  const wallet = await runPort(ctx.ports.auth.authenticateBearer(ctx.authorization, ctx.boundOrigin));
  if (await handleOwnerCustodyAndPairing(ctx, wallet)) {
    return;
  }
  if (await handleOwnerSwapAndChat(ctx, wallet)) {
    return;
  }
  throw new HttpRejection(404, "not_found", "Route not found");
}

export async function createLoopbackHttpServer(
  options: LoopbackHttpOptions,
): Promise<LoopbackHttpServerHandle> {
  const browserIdentityNamespace =
    options.browserIdentityNamespace ?? DEFAULT_BROWSER_IDENTITY_NAMESPACE;
  if (!BROWSER_NS_RE.test(browserIdentityNamespace)) {
    throw new Error("Invalid browser identity namespace");
  }
  const bridgeKey = options.bridgeKey;
  if (bridgeKey !== undefined && bridgeKey.length < 32) {
    throw new Error("Use a random bridge key of at least 32 characters");
  }

  if (!options.ports && !options.portsFactory) {
    throw new Error("Expected either ports or portsFactory for loopback HTTP server");
  }

  let boundHost = "";
  let boundOrigin = "";
  let resolvedPorts: LoopbackHttpPorts | null = options.ports ?? null;

  const server = http.createServer((req, res) => {
    void (async () => {
      try {
        if (!resolvedPorts) {
          throw new HttpRejection(503, "unavailable", "Loopback server is still initializing");
        }
        if (req.headers.host !== boundHost) {
          throw new HttpRejection(401, "unauthenticated", "Expected the loopback origin");
        }
        const method = req.method ?? "GET";
        if (method !== "GET" && method !== "POST" && method !== "PUT") {
          throw new HttpRejection(405, "invalid_request", "Method not allowed");
        }
        let parsedUrl: URL;
        try {
          parsedUrl = new URL(req.url ?? "/", boundOrigin);
        } catch {
          throw new HttpRejection(400, "invalid_request", "Malformed request URL");
        }
        const pathname = parsedUrl.pathname;
        let payload: Record<string, unknown> = {};
        if (method === "POST" || method === "PUT") {
          if (req.headers.origin !== boundOrigin) {
            throw new HttpRejection(401, "unauthenticated", "Origin does not match the review app");
          }
          const allowEmpty = method === "POST" && pathname === "/api/logout";
          const contentType = String(req.headers["content-type"] ?? "")
            .split(";")[0]
            .trim()
            .toLowerCase();
          const body = await readBodyBytes(req, allowEmpty);
          if (body.length > 0) {
            if (contentType !== "application/json") {
              throw new HttpRejection(422, "ineligible_transaction", "Expected JSON");
            }
            payload = parseJsonObject(body);
          } else if (!allowEmpty) {
            throw new HttpRejection(422, "ineligible_transaction", "Invalid request size");
          }
        }
        await dispatchRoute({
          method,
          pathname,
          parsedUrl,
          authorization: req.headers.authorization ?? "",
          payload,
          res,
          boundOrigin,
          browserIdentityNamespace,
          bridgeKey,
          db: options.db,
          staticDir: options.staticDir,
          market: options.market ?? resolvedPorts.market,
          liveJupiter: options.liveJupiter ?? resolvedPorts.liveJupiter,
          liveRpc: options.liveRpc ?? resolvedPorts.liveRpc,
          ports: resolvedPorts,
        });
      } catch (error) {
        const shouldClose = req.readable && !req.complete;
        if (error instanceof HttpRejection) {
          sendError(res, error.status, error.code, error.message, shouldClose);
          return;
        }
        sendError(
          res,
          503,
          "unavailable",
          "Local operation unresolved. Check the existing action before retrying.",
          shouldClose,
        );
      }
    })();
  });
  server.requestTimeout = 30_000;
  server.headersTimeout = 10_000;
  server.keepAliveTimeout = 5_000;

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(options.port ?? 0, "127.0.0.1", () => {
      server.removeListener("error", reject);
      resolve();
    });
  });

  const addr = server.address() as AddressInfo;
  boundHost = `127.0.0.1:${addr.port}`;
  boundOrigin = `http://${boundHost}`;

  if (!resolvedPorts && options.portsFactory) {
    try {
      resolvedPorts = await options.portsFactory(boundOrigin);
    } catch (error) {
      await new Promise<void>((resolve) => {
        server.close(() => resolve());
      });
      throw error;
    }
  }

  return {
    origin: boundOrigin,
    host: boundHost,
    port: addr.port,
    server,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      }),
  };
}
