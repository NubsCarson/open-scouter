import { createHash } from "node:crypto"
import {
  asAgentId,
  asTenantId,
  parseWalletAddress,
  type AgentId,
  type GovernedSolanaSigningGrant,
  type MessageDigest,
  type PolicyEvaluationReason,
  type StewardPolicyCaps,
  type StewardPolicyRule,
  type StewardSignOutcome,
  type StewardWalletSummary,
  type WalletAddress,
} from "@open-scouter/core"
import {
  isStewardPolicyType,
  parseStewardPolicyCaps,
  parseStewardPolicyRules,
  validateStewardPolicyCaps,
  validateStewardPolicyRules,
} from "./policy-engine.ts"
import { normalizedSolanaMessageDigest, sha256BytesHex, verifyGrantMatchesMessage } from "./solana-grant.ts"

const DEFAULT_REMOTE_TIMEOUT_MS = 15_000
const LOOPBACK_HOSTS = new Set(["127.0.0.1", "localhost", "::1", "[::1]"])

export type StewardSignerErrorKind = "policy_rejected" | "pending_approval" | "auth" | "api"

export class StewardSignerError extends Error {
  readonly kind: StewardSignerErrorKind
  readonly status?: number
  readonly approvalId?: string
  readonly reasons?: readonly PolicyEvaluationReason[]

  constructor(params: {
    readonly kind: StewardSignerErrorKind
    readonly message: string
    readonly status?: number
    readonly approvalId?: string
    readonly reasons?: readonly PolicyEvaluationReason[]
  }) {
    super(params.message)
    this.name = "StewardSignerError"
    this.kind = params.kind
    this.status = params.status
    this.approvalId = params.approvalId
    this.reasons = params.reasons
  }
}

export type FetchLike = (
  input: string | URL,
  init?: RequestInit,
) => Promise<Response>

export interface RemoteStewardConfig {
  readonly baseUrl: string
  readonly tenantId: string
  readonly apiKey?: string
  readonly bearerToken?: string
  readonly timeoutMs?: number
  readonly fetch?: FetchLike
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

function normalizeRemoteBaseUrl(rawUrl: string): string {
  let parsed: URL
  try {
    parsed = new URL(rawUrl)
  } catch {
    throw new Error("Remote Steward baseUrl must be a valid URL")
  }
  if (parsed.username.length > 0 || parsed.password.length > 0) {
    throw new Error("Remote Steward baseUrl must not include embedded credentials")
  }
  if (parsed.protocol === "https:") {
    return rawUrl.replace(/\/+$/, "")
  }
  if (parsed.protocol === "http:" && LOOPBACK_HOSTS.has(parsed.hostname)) {
    return rawUrl.replace(/\/+$/, "")
  }
  throw new Error("Remote Steward baseUrl must use https:// or loopback http://")
}

export function deterministicStewardIdempotencyKey(params: {
  readonly tenantId: string
  readonly agentId: string
  readonly chainId: string
  readonly messageDigest: MessageDigest
}): string {
  return createHash("sha256")
    .update(
      `steward-solana-sign-v1:${params.tenantId}:${params.agentId}:${params.chainId}:broadcast=false:${params.messageDigest}`,
    )
    .digest("hex")
}

export function deriveStewardAgentId(owner: WalletAddress): AgentId {
  const hash = createHash("sha256").update(`open-scouter-agent:${owner}`).digest("hex").slice(0, 24)
  return asAgentId(`os-${hash}`)
}

function buildHeaders(
  config: RemoteStewardConfig,
  extra?: Readonly<Record<string, string>>,
): Record<string, string> {
  const headers: Record<string, string> = {
    "Content-Type": "application/json",
    "X-Steward-Tenant": config.tenantId,
  }
  if (config.apiKey) {
    headers["X-Steward-Key"] = config.apiKey
  }
  if (config.bearerToken) {
    headers.Authorization = `Bearer ${config.bearerToken}`
  }
  if (extra) {
    for (const [key, value] of Object.entries(extra)) {
      headers[key] = value
    }
  }
  return headers
}

function parseReasons(raw: unknown): readonly PolicyEvaluationReason[] {
  if (!Array.isArray(raw)) return []
  const out: PolicyEvaluationReason[] = []
  for (const item of raw) {
    if (!isPlainRecord(item)) continue
    out.push({
      ruleId: typeof item.ruleId === "string" ? item.ruleId : "remote-policy",
      ruleType: isStewardPolicyType(item.ruleType) ? item.ruleType : "spending-limit",
      passed: item.passed === true,
      requiresManualApproval: item.requiresManualApproval === true,
      detail: typeof item.detail === "string" ? item.detail : "Remote Steward policy evaluation",
    })
  }
  return out
}

async function readJsonSafe(response: Response): Promise<Record<string, unknown>> {
  try {
    const parsed: unknown = await response.json()
    return isPlainRecord(parsed) ? parsed : {}
  } catch {
    return {}
  }
}

export class RemoteStewardClient {
  private readonly config: RemoteStewardConfig
  private readonly fetchFn: FetchLike
  private readonly baseUrl: string
  private readonly timeoutMs: number

  constructor(config: RemoteStewardConfig) {
    if (!config.baseUrl || !config.tenantId || config.tenantId.trim().length === 0) {
      throw new Error("Remote Steward config requires baseUrl and tenantId")
    }
    const timeoutMs = config.timeoutMs ?? DEFAULT_REMOTE_TIMEOUT_MS
    if (!Number.isSafeInteger(timeoutMs) || timeoutMs <= 0) {
      throw new Error("Remote Steward timeoutMs must be a positive integer")
    }
    this.config = config
    this.baseUrl = normalizeRemoteBaseUrl(config.baseUrl)
    this.timeoutMs = timeoutMs
    this.fetchFn = config.fetch ?? globalThis.fetch.bind(globalThis)
  }

  async provisionAgentWallet(owner: WalletAddress): Promise<StewardWalletSummary> {
    const agentId = deriveStewardAgentId(owner)
    const getUrl = `${this.baseUrl}/agents/${encodeURIComponent(agentId)}`
    const existing = await this.requestJson(getUrl, { method: "GET" })
    if (existing.status === 200) {
      const signer = this.extractSolanaAddress(existing.body)
      return {
        owner,
        stewardAgentId: agentId,
        tenantId: asTenantId(this.config.tenantId),
        signer,
        status: existing.body.frozen === true ? "frozen" : "provisioned",
        custody: "steward",
        created: false,
      }
    }
    if (existing.status === 401 || existing.status === 403) {
      throw new StewardSignerError({
        kind: "auth",
        status: existing.status,
        message: "Remote Steward authentication failed",
      })
    }
    if (existing.status !== 404) {
      throw new StewardSignerError({
        kind: "api",
        status: existing.status,
        message: `Unexpected Steward agent lookup status ${existing.status}`,
      })
    }

    const createRes = await this.requestJson(`${this.baseUrl}/agents`, {
      method: "POST",
      body: JSON.stringify({
        agentId,
        owner,
        chainFamily: "solana",
      }),
    })
    if (createRes.status === 200 || createRes.status === 201) {
      const signer = this.extractSolanaAddress(createRes.body)
      return {
        owner,
        stewardAgentId: agentId,
        tenantId: asTenantId(this.config.tenantId),
        signer,
        status: "provisioned",
        custody: "steward",
        created: true,
      }
    }
    if (createRes.status === 409 || createRes.status === 400) {
      const raced = await this.requestJson(getUrl, { method: "GET" })
      if (raced.status === 200) {
        return {
          owner,
          stewardAgentId: agentId,
          tenantId: asTenantId(this.config.tenantId),
          signer: this.extractSolanaAddress(raced.body),
          status: raced.body.frozen === true ? "frozen" : "provisioned",
          custody: "steward",
          created: false,
        }
      }
    }
    if (createRes.status === 401 || createRes.status === 403) {
      throw new StewardSignerError({
        kind: "auth",
        status: createRes.status,
        message: "Remote Steward authentication failed",
      })
    }
    throw new StewardSignerError({
      kind: "api",
      status: createRes.status,
      message: `Failed to provision remote Steward agent (${createRes.status})`,
    })
  }

  async getPolicy(agentId: AgentId): Promise<StewardPolicyCaps> {
    const res = await this.requestJson(
      `${this.baseUrl}/v1/agents/${encodeURIComponent(agentId)}/policy`,
      { method: "GET" },
    )
    if (res.status === 401 || res.status === 403) {
      throw new StewardSignerError({ kind: "auth", status: res.status, message: "Unauthorized policy read" })
    }
    const parsedCaps = parseStewardPolicyCaps(res.body.caps)
    if (res.status !== 200 || parsedCaps === null) {
      throw new StewardSignerError({ kind: "api", status: res.status, message: "Failed to read remote Steward policy" })
    }
    return parsedCaps
  }

  async setPolicy(agentId: AgentId, caps: StewardPolicyCaps): Promise<StewardPolicyCaps> {
    const capsErr = validateStewardPolicyCaps(caps)
    if (capsErr !== null) {
      throw new StewardSignerError({ kind: "api", message: capsErr })
    }
    const res = await this.requestJson(
      `${this.baseUrl}/v1/agents/${encodeURIComponent(agentId)}/policy`,
      { method: "PUT", body: JSON.stringify({ caps }) },
    )
    if (res.status === 401 || res.status === 403) {
      throw new StewardSignerError({ kind: "auth", status: res.status, message: "Unauthorized policy update" })
    }
    if (res.status !== 200) {
      throw new StewardSignerError({ kind: "api", status: res.status, message: "Failed to update remote Steward policy" })
    }
    if (res.body.caps === undefined) return caps
    const parsedCaps = parseStewardPolicyCaps(res.body.caps)
    if (parsedCaps === null) {
      throw new StewardSignerError({
        kind: "api",
        status: res.status,
        message: "Remote Steward returned malformed policy caps",
      })
    }
    return parsedCaps
  }

  async getRules(agentId: AgentId): Promise<readonly StewardPolicyRule[]> {
    const res = await this.requestJson(
      `${this.baseUrl}/v1/agents/${encodeURIComponent(agentId)}/policies`,
      { method: "GET" },
    )
    if (res.status === 401 || res.status === 403) {
      throw new StewardSignerError({ kind: "auth", status: res.status, message: "Unauthorized policy rules read" })
    }
    const parsedRules = parseStewardPolicyRules(res.body.rules)
    if (res.status !== 200 || parsedRules === null) {
      throw new StewardSignerError({ kind: "api", status: res.status, message: "Failed to read remote Steward rules" })
    }
    return parsedRules
  }

  async setRules(
    agentId: AgentId,
    rules: readonly StewardPolicyRule[],
  ): Promise<readonly StewardPolicyRule[]> {
    const rulesErr = validateStewardPolicyRules(rules)
    if (rulesErr !== null) {
      throw new StewardSignerError({ kind: "api", message: rulesErr })
    }
    const res = await this.requestJson(
      `${this.baseUrl}/v1/agents/${encodeURIComponent(agentId)}/policies`,
      { method: "PUT", body: JSON.stringify({ rules }) },
    )
    if (res.status === 401 || res.status === 403) {
      throw new StewardSignerError({ kind: "auth", status: res.status, message: "Unauthorized policy rules update" })
    }
    if (res.status !== 200) {
      throw new StewardSignerError({ kind: "api", status: res.status, message: "Failed to update remote Steward rules" })
    }
    if (res.body.rules === undefined) return rules
    const parsedRules = parseStewardPolicyRules(res.body.rules)
    if (parsedRules === null) {
      throw new StewardSignerError({
        kind: "api",
        status: res.status,
        message: "Remote Steward returned malformed policy rules",
      })
    }
    return parsedRules
  }

  async signSolanaOutcome(params: {
    readonly agentId: AgentId
    readonly messageBytes: Uint8Array
    readonly grant: GovernedSolanaSigningGrant
  }): Promise<StewardSignOutcome> {
    if (params.grant.agentId !== params.agentId) {
      throw new StewardSignerError({
        kind: "auth",
        message: "Signing grant agentId does not match target Steward agent",
      })
    }
    verifyGrantMatchesMessage(params.grant, params.messageBytes, params.grant.signer)
    const messageDigest = normalizedSolanaMessageDigest(params.messageBytes)
    const executionPayloadDigest = sha256BytesHex(params.messageBytes)
    const idempotencyKey = deterministicStewardIdempotencyKey({
      tenantId: this.config.tenantId,
      agentId: params.agentId,
      chainId: params.grant.chainId,
      messageDigest,
    })

    const res = await this.requestJson(
      `${this.baseUrl}/vault/${encodeURIComponent(params.agentId)}/sign-solana`,
      {
        method: "POST",
        body: JSON.stringify({
          transaction: Buffer.from(params.messageBytes).toString("base64"),
          broadcast: false,
          chainId: params.grant.chainId,
          messageDigest,
          executionPayloadDigest,
        }),
      },
      { "Idempotency-Key": idempotencyKey },
    )

    if (res.status === 200) {
      const signedTransaction = res.body.signedTransaction ?? res.body.signed_transaction
      const signature = res.body.signature
      if (typeof signedTransaction !== "string" || typeof signature !== "string") {
        throw new StewardSignerError({
          kind: "api",
          status: res.status,
          message: "Remote Steward returned malformed sign-solana response",
        })
      }
      return {
        kind: "signed_raw",
        signedTransactionBase64: signedTransaction,
        signature,
        messageDigest,
      }
    }

    if (res.status === 202 || res.body.status === "pending_approval") {
      const approvalId =
        typeof res.body.approvalId === "string"
          ? res.body.approvalId
          : typeof res.body.approval_id === "string"
            ? res.body.approval_id
            : "pending"
      return {
        kind: "pending_approval",
        approvalId,
        messageDigest,
        reasons: parseReasons(res.body.reasons),
      }
    }

    if (res.status === 401) {
      throw new StewardSignerError({
        kind: "auth",
        status: 401,
        message: "Remote Steward signer authentication failed",
      })
    }

    if (res.status === 403 && res.body.code === "auth_error") {
      throw new StewardSignerError({
        kind: "auth",
        status: 403,
        message: "Remote Steward signer forbidden",
      })
    }

    if (res.status === 403 || res.body.status === "policy_rejected") {
      return {
        kind: "policy_rejected",
        messageDigest,
        reasons: parseReasons(res.body.reasons),
      }
    }

    throw new StewardSignerError({
      kind: "api",
      status: res.status,
      message:
        typeof res.body.error === "string"
          ? res.body.error
          : `Remote Steward signer failed with status ${res.status}`,
    })
  }

  createSolanaSigner(params: { readonly agentId: AgentId; readonly publicKey: WalletAddress }) {
    const signTransaction = async (
      messageBytes: Uint8Array,
      grant: GovernedSolanaSigningGrant,
    ): Promise<{ readonly signedTransactionBase64: string; readonly signature: string }> => {
      if (grant.signer !== params.publicKey) {
        throw new StewardSignerError({
          kind: "auth",
          message: "Signing grant signer does not match configured remote Solana signer",
        })
      }
      const outcome = await this.signSolanaOutcome({
        agentId: params.agentId,
        messageBytes,
        grant,
      })
      if (outcome.kind === "signed_raw") {
        return {
          signedTransactionBase64: outcome.signedTransactionBase64,
          signature: outcome.signature,
        }
      }
      if (outcome.kind === "pending_approval") {
        throw new StewardSignerError({
          kind: "pending_approval",
          status: 202,
          approvalId: outcome.approvalId,
          reasons: outcome.reasons,
          message: "Transaction requires manual Steward approval",
        })
      }
      throw new StewardSignerError({
        kind: "policy_rejected",
        status: 403,
        reasons: outcome.reasons,
        message: "Transaction rejected by Steward policy",
      })
    }

    const signAllTransactions = async (
      items: readonly { readonly messageBytes: Uint8Array; readonly grant: GovernedSolanaSigningGrant }[],
    ) => {
      const results: { readonly signedTransactionBase64: string; readonly signature: string }[] = []
      for (const item of items) {
        results.push(await signTransaction(item.messageBytes, item.grant))
      }
      return results
    }

    return {
      publicKey: params.publicKey,
      signTransaction,
      signAllTransactions,
    }
  }

  private extractSolanaAddress(body: Record<string, unknown>): WalletAddress {
    const nested = isPlainRecord(body.walletAddresses) ? body.walletAddresses : undefined
    const candidate = body.solanaAddress ?? nested?.solana ?? body.walletAddress
    const parsed = typeof candidate === "string" ? parseWalletAddress(candidate) : undefined
    if (parsed === undefined) {
      throw new StewardSignerError({
        kind: "api",
        message: "Remote Steward agent response missing valid 32-byte Solana address",
      })
    }
    return parsed
  }

  private async requestJson(
    url: string,
    init: RequestInit,
    extraHeaders?: Readonly<Record<string, string>>,
  ): Promise<{ readonly status: number; readonly body: Record<string, unknown> }> {
    let response: Response
    try {
      response = await this.fetchFn(url, {
        ...init,
        redirect: "error",
        signal: AbortSignal.timeout(this.timeoutMs),
        headers: buildHeaders(this.config, extraHeaders),
      })
    } catch {
      throw new StewardSignerError({
        kind: "api",
        message: "Remote Steward network request failed",
      })
    }
    const body = await readJsonSafe(response)
    return { status: response.status, body }
  }
}
