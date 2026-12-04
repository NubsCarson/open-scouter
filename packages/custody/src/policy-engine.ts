import {
  FULL_BPS,
  POLICY_VERSION,
  asPolicyId,
  type CoreSpec,
  type GovernedSolanaSigningGrant,
  type PolicyDecision,
  type PolicyEvaluationReason,
  type StewardPolicyCaps,
  type StewardPolicyRule,
  type StewardPolicyType,
  type StewardWalletStatus,
} from "@open-scouter/core"

export interface PolicyEvaluationContext {
  readonly vaultStatus: StewardWalletStatus
  readonly caps: StewardPolicyCaps
  readonly rules: readonly StewardPolicyRule[]
  readonly grant: GovernedSolanaSigningGrant
  readonly dailySpentLamports: bigint
  readonly weeklySpentLamports: bigint
  readonly recentRequestTimestampsMs: readonly number[]
  readonly nowMs: number
  readonly programIds?: readonly string[]
  readonly recipientAddresses?: readonly string[]
  readonly venue?: string
  readonly policyVersion?: string
}

const NON_NEGATIVE_INT_RE = /^[0-9]+$/
const VALID_POLICY_TYPES: ReadonlySet<StewardPolicyType> = new Set([
  "spending-limit",
  "auto-approve-threshold",
  "approved-addresses",
  "contract-allowlist",
  "rate-limit",
  "time-window",
  "allowed-chains",
  "trade-order",
])

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value)
}

export function isStewardPolicyType(value: unknown): value is StewardPolicyType {
  return typeof value === "string" && VALID_POLICY_TYPES.has(value as StewardPolicyType)
}

function parseNonNegativeBigInt(value: unknown): bigint | null {
  if (typeof value === "bigint") return value >= 0n ? value : null
  if (typeof value === "number") {
    return Number.isSafeInteger(value) && value >= 0 ? BigInt(value) : null
  }
  if (typeof value === "string" && NON_NEGATIVE_INT_RE.test(value)) {
    return BigInt(value)
  }
  return null
}

function parsePositiveBigInt(value: unknown): bigint | null {
  const parsed = parseNonNegativeBigInt(value)
  return parsed !== null && parsed > 0n ? parsed : null
}

function asStringArray(value: unknown): readonly string[] | null {
  if (!Array.isArray(value)) return null
  const out: string[] = []
  for (const item of value) {
    if (typeof item !== "string" || item.length === 0) return null
    out.push(item)
  }
  return out
}

function asDayOfWeekArray(value: unknown): readonly number[] | null {
  if (!Array.isArray(value) || value.length === 0) return null
  const out: number[] = []
  for (const item of value) {
    if (typeof item !== "number" || !Number.isSafeInteger(item) || item < 0 || item > 6) {
      return null
    }
    out.push(item)
  }
  return out
}

export function assertOwnerActor(actor: CoreSpec.Actor): void {
  if (actor !== "BrowserOwner") {
    throw new Error("Only the authenticated browser owner may mutate Steward custody or authorize signing")
  }
}

export function validateStewardPolicyCaps(caps: StewardPolicyCaps): string | null {
  if (!isPlainRecord(caps)) {
    return "Policy caps must be an object"
  }
  const perOrder = parseNonNegativeBigInt(caps.perOrderCapLamports)
  const daily = parseNonNegativeBigInt(caps.dailyCapLamports)
  const autoApprove = parseNonNegativeBigInt(caps.autoApproveThresholdLamports)
  if (perOrder === null || perOrder <= 0n) {
    return "perOrderCapLamports must be a positive integer string"
  }
  if (daily === null || daily < perOrder) {
    return "dailyCapLamports must be >= perOrderCapLamports"
  }
  if (autoApprove === null || autoApprove < 0n || autoApprove > perOrder) {
    return "autoApproveThresholdLamports must be between 0 and perOrderCapLamports"
  }
  if (!Number.isSafeInteger(caps.maxSlippageBps) || caps.maxSlippageBps < 0 || caps.maxSlippageBps >= FULL_BPS) {
    return "maxSlippageBps must be between 0 and 9999"
  }
  const assets = asStringArray(caps.allowedAssets)
  const programs = asStringArray(caps.allowedPrograms)
  const venues = asStringArray(caps.allowedVenues)
  if (!assets || assets.length === 0 || !programs || programs.length === 0 || !venues || venues.length === 0) {
    return "allowedAssets, allowedPrograms, and allowedVenues must be non-empty"
  }
  if (typeof caps.requireBrowserApproval !== "boolean" || typeof caps.frozen !== "boolean") {
    return "requireBrowserApproval and frozen must be booleans"
  }
  return null
}

export function parseStewardPolicyCaps(raw: unknown): StewardPolicyCaps | null {
  if (!isPlainRecord(raw)) return null
  if (
    typeof raw.dailyCapLamports !== "string" ||
    typeof raw.perOrderCapLamports !== "string" ||
    typeof raw.autoApproveThresholdLamports !== "string" ||
    typeof raw.maxSlippageBps !== "number" ||
    typeof raw.requireBrowserApproval !== "boolean" ||
    typeof raw.frozen !== "boolean"
  ) {
    return null
  }
  const allowedAssets = asStringArray(raw.allowedAssets)
  const allowedVenues = asStringArray(raw.allowedVenues)
  const allowedPrograms = asStringArray(raw.allowedPrograms)
  if (!allowedAssets || !allowedVenues || !allowedPrograms) return null
  const candidate: StewardPolicyCaps = {
    dailyCapLamports: raw.dailyCapLamports,
    perOrderCapLamports: raw.perOrderCapLamports,
    maxSlippageBps: raw.maxSlippageBps,
    autoApproveThresholdLamports: raw.autoApproveThresholdLamports,
    allowedAssets,
    allowedVenues,
    allowedPrograms,
    requireBrowserApproval: raw.requireBrowserApproval,
    frozen: raw.frozen,
  }
  return validateStewardPolicyCaps(candidate) === null ? candidate : null
}

function validateSpendingLimitConfig(cfg: Readonly<Record<string, unknown>>): string | null {
  const hasAny =
    cfg.maxPerTx !== undefined || cfg.maxPerDay !== undefined || cfg.maxPerWeek !== undefined
  if (!hasAny) {
    return "spending-limit rule requires maxPerTx, maxPerDay, or maxPerWeek"
  }
  if (cfg.maxPerTx !== undefined && parseNonNegativeBigInt(cfg.maxPerTx) === null) {
    return "Malformed spending-limit maxPerTx"
  }
  if (cfg.maxPerDay !== undefined && parseNonNegativeBigInt(cfg.maxPerDay) === null) {
    return "Malformed spending-limit maxPerDay"
  }
  if (cfg.maxPerWeek !== undefined && parseNonNegativeBigInt(cfg.maxPerWeek) === null) {
    return "Malformed spending-limit maxPerWeek"
  }
  return null
}

function validateTimeWindowConfig(cfg: Readonly<Record<string, unknown>>): string | null {
  const startHour = cfg.startHourUtc === undefined ? 0 : cfg.startHourUtc
  const endHour = cfg.endHourUtc === undefined ? 24 : cfg.endHourUtc
  if (
    typeof startHour !== "number" ||
    typeof endHour !== "number" ||
    !Number.isSafeInteger(startHour) ||
    !Number.isSafeInteger(endHour) ||
    startHour < 0 ||
    startHour > 23 ||
    endHour < 1 ||
    endHour > 24 ||
    startHour === endHour
  ) {
    return "Malformed time-window rule configuration"
  }
  if (cfg.allowedDaysUtc !== undefined && asDayOfWeekArray(cfg.allowedDaysUtc) === null) {
    return "Malformed time-window allowedDaysUtc configuration"
  }
  return null
}

function validateTradeOrderConfig(cfg: Readonly<Record<string, unknown>>): string | null {
  if (cfg.venueAllowlist !== undefined) {
    const venues = asStringArray(cfg.venueAllowlist)
    if (!venues || venues.length === 0) return "Malformed trade-order venueAllowlist"
  }
  if (cfg.assetAllowlist !== undefined) {
    const assets = asStringArray(cfg.assetAllowlist)
    if (!assets || assets.length === 0) return "Malformed trade-order assetAllowlist"
  }
  if (cfg.perOrderCapLamports !== undefined && parsePositiveBigInt(cfg.perOrderCapLamports) === null) {
    return "Malformed trade-order perOrderCapLamports"
  }
  if (cfg.dailyCapLamports !== undefined && parsePositiveBigInt(cfg.dailyCapLamports) === null) {
    return "Malformed trade-order dailyCapLamports"
  }
  if (cfg.maxSlippageBps !== undefined) {
    if (
      typeof cfg.maxSlippageBps !== "number" ||
      !Number.isSafeInteger(cfg.maxSlippageBps) ||
      cfg.maxSlippageBps < 0 ||
      cfg.maxSlippageBps >= FULL_BPS
    ) {
      return "Malformed trade-order maxSlippageBps"
    }
  }
  return null
}

function validateSingleRuleConfig(type: StewardPolicyType, cfg: Readonly<Record<string, unknown>>): string | null {
  if (type === "spending-limit") return validateSpendingLimitConfig(cfg)
  if (type === "auto-approve-threshold") {
    const threshold = parseNonNegativeBigInt(cfg.thresholdLamports ?? cfg.threshold ?? "0")
    return threshold === null ? "Malformed auto-approve-threshold rule configuration" : null
  }
  if (type === "approved-addresses" || type === "contract-allowlist") {
    const entries = asStringArray(cfg.addresses ?? cfg.programs)
    return !entries || entries.length === 0 ? "Allowlist policy has no approved entries" : null
  }
  if (type === "rate-limit") {
    if (
      typeof cfg.maxRequests !== "number" ||
      !Number.isSafeInteger(cfg.maxRequests) ||
      cfg.maxRequests <= 0 ||
      typeof cfg.windowSeconds !== "number" ||
      !Number.isSafeInteger(cfg.windowSeconds) ||
      cfg.windowSeconds <= 0
    ) {
      return "Malformed rate-limit rule configuration"
    }
    return null
  }
  if (type === "time-window") return validateTimeWindowConfig(cfg)
  if (type === "allowed-chains") {
    const chains = asStringArray(cfg.chains)
    return !chains || chains.length === 0 ? "Malformed allowed-chains rule configuration" : null
  }
  if (type === "trade-order") return validateTradeOrderConfig(cfg)
  return "Unsupported Steward policy type"
}

export function validateStewardPolicyRules(rules: unknown): string | null {
  if (!Array.isArray(rules)) {
    return "Policy rules must be an array"
  }
  const seenIds = new Set<string>()
  for (const item of rules) {
    if (!isPlainRecord(item)) {
      return "Each policy rule must be an object"
    }
    if (typeof item.id !== "string" || item.id.trim().length === 0) {
      return "Each policy rule must have a non-empty id"
    }
    if (seenIds.has(item.id)) {
      return `Duplicate policy rule id ${item.id}`
    }
    seenIds.add(item.id)
    if (!isStewardPolicyType(item.type)) {
      return "Unsupported Steward policy type"
    }
    if (typeof item.enabled !== "boolean" || typeof item.requiresManualApproval !== "boolean") {
      return "Policy rule enabled and requiresManualApproval must be booleans"
    }
    if (!isPlainRecord(item.config)) {
      return "Policy rule config must be an object"
    }
    const cfgError = validateSingleRuleConfig(item.type, item.config)
    if (cfgError !== null) return cfgError
  }
  return null
}

export function parseStewardPolicyRules(raw: unknown): readonly StewardPolicyRule[] | null {
  if (validateStewardPolicyRules(raw) !== null || !Array.isArray(raw)) {
    return null
  }
  const out: StewardPolicyRule[] = []
  for (const item of raw) {
    if (!isPlainRecord(item) || typeof item.id !== "string" || !isStewardPolicyType(item.type)) {
      return null
    }
    if (
      typeof item.enabled !== "boolean" ||
      typeof item.requiresManualApproval !== "boolean" ||
      !isPlainRecord(item.config)
    ) {
      return null
    }
    out.push({
      id: asPolicyId(item.id),
      type: item.type,
      enabled: item.enabled,
      requiresManualApproval: item.requiresManualApproval,
      config: { ...item.config },
    })
  }
  return out
}

function makeReason(
  rule: StewardPolicyRule,
  passed: boolean,
  requiresManualApproval: boolean,
  detail: string,
): PolicyEvaluationReason {
  return {
    ruleId: rule.id,
    ruleType: rule.type,
    passed,
    requiresManualApproval,
    detail,
  }
}

function evaluateSpendingLimitRule(
  rule: StewardPolicyRule,
  ctx: PolicyEvaluationContext,
  amount: bigint,
  manual: boolean,
): PolicyEvaluationReason {
  const cfg = rule.config
  const cfgErr = validateSpendingLimitConfig(cfg)
  if (cfgErr !== null) {
    return makeReason(rule, false, false, cfgErr)
  }
  const maxPerTx = cfg.maxPerTx !== undefined ? parseNonNegativeBigInt(cfg.maxPerTx) : null
  const maxPerDay = cfg.maxPerDay !== undefined ? parseNonNegativeBigInt(cfg.maxPerDay) : null
  const maxPerWeek = cfg.maxPerWeek !== undefined ? parseNonNegativeBigInt(cfg.maxPerWeek) : null
  if (maxPerTx !== null && amount > maxPerTx) {
    return makeReason(rule, false, manual, `Amount ${amount.toString()} exceeds maxPerTx ${maxPerTx.toString()}`)
  }
  if (maxPerDay !== null && ctx.dailySpentLamports + amount > maxPerDay) {
    return makeReason(rule, false, manual, "Projected daily spend exceeds maxPerDay")
  }
  if (maxPerWeek !== null && ctx.weeklySpentLamports + amount > maxPerWeek) {
    return makeReason(rule, false, manual, "Projected weekly spend exceeds maxPerWeek")
  }
  return makeReason(rule, true, false, "Spending limit satisfied")
}

function evaluateAllowlistRule(
  rule: StewardPolicyRule,
  ctx: PolicyEvaluationContext,
  manual: boolean,
): PolicyEvaluationReason {
  const allowed = asStringArray(rule.config.addresses ?? rule.config.programs)
  if (!allowed || allowed.length === 0) {
    return makeReason(rule, false, false, "Allowlist policy has no approved entries")
  }
  const allowSet = new Set(allowed)
  const targets = rule.type === "contract-allowlist" ? ctx.programIds : ctx.recipientAddresses
  if (!targets || targets.length === 0) {
    return makeReason(
      rule,
      false,
      false,
      rule.type === "contract-allowlist"
        ? "Contract allowlist requires verified transaction programIds"
        : "Approved-addresses policy requires verified recipientAddresses",
    )
  }
  const disallowed = targets.find((item) => !allowSet.has(item))
  if (disallowed !== undefined) {
    return makeReason(rule, false, manual, `Address or program ${disallowed} is not on allowlist`)
  }
  return makeReason(rule, true, false, "All addresses/programs are approved")
}

function evaluateRateLimitRule(
  rule: StewardPolicyRule,
  ctx: PolicyEvaluationContext,
  manual: boolean,
): PolicyEvaluationReason {
  const maxRequests = typeof rule.config.maxRequests === "number" ? rule.config.maxRequests : -1
  const windowSeconds = typeof rule.config.windowSeconds === "number" ? rule.config.windowSeconds : -1
  if (
    !Number.isSafeInteger(maxRequests) ||
    maxRequests <= 0 ||
    !Number.isSafeInteger(windowSeconds) ||
    windowSeconds <= 0
  ) {
    return makeReason(rule, false, false, "Malformed rate-limit rule configuration")
  }
  const cutoff = ctx.nowMs - windowSeconds * 1000
  const recentCount = ctx.recentRequestTimestampsMs.filter((ts) => ts >= cutoff).length
  if (recentCount >= maxRequests) {
    return makeReason(rule, false, manual, `Rate limit exceeded (${recentCount}/${maxRequests} in ${windowSeconds}s)`)
  }
  return makeReason(rule, true, false, "Rate limit satisfied")
}

function evaluateTimeWindowRule(
  rule: StewardPolicyRule,
  ctx: PolicyEvaluationContext,
  manual: boolean,
): PolicyEvaluationReason {
  const cfgErr = validateTimeWindowConfig(rule.config)
  if (cfgErr !== null) {
    return makeReason(rule, false, false, cfgErr)
  }
  const startHour = typeof rule.config.startHourUtc === "number" ? rule.config.startHourUtc : 0
  const endHour = typeof rule.config.endHourUtc === "number" ? rule.config.endHourUtc : 24
  const allowedDays =
    rule.config.allowedDaysUtc !== undefined ? asDayOfWeekArray(rule.config.allowedDaysUtc) : null
  const nowDate = new Date(ctx.nowMs)
  const hour = nowDate.getUTCHours()
  const inHours =
    startHour < endHour ? hour >= startHour && hour < endHour : hour >= startHour || hour < endHour
  const inDays = allowedDays === null || allowedDays.includes(nowDate.getUTCDay())
  if (!inHours || !inDays) {
    return makeReason(rule, false, manual, `Current UTC hour ${hour} is outside allowed window`)
  }
  return makeReason(rule, true, false, "Within allowed time window")
}

function evaluateTradeOrderRule(
  rule: StewardPolicyRule,
  ctx: PolicyEvaluationContext,
  amount: bigint,
  manual: boolean,
): PolicyEvaluationReason {
  const cfg = rule.config
  const cfgErr = validateTradeOrderConfig(cfg)
  if (cfgErr !== null) {
    return makeReason(rule, false, false, cfgErr)
  }
  const venues = cfg.venueAllowlist !== undefined ? asStringArray(cfg.venueAllowlist) : null
  const assets = cfg.assetAllowlist !== undefined ? asStringArray(cfg.assetAllowlist) : null
  const cap = cfg.perOrderCapLamports !== undefined ? parsePositiveBigInt(cfg.perOrderCapLamports) : null
  const dailyCap = cfg.dailyCapLamports !== undefined ? parsePositiveBigInt(cfg.dailyCapLamports) : null
  const maxSlippage = typeof cfg.maxSlippageBps === "number" ? cfg.maxSlippageBps : null
  if (venues) {
    if (!ctx.venue || ctx.venue.length === 0) {
      return makeReason(rule, false, false, "Trade-order venueAllowlist requires a verified venue")
    }
    if (!venues.includes(ctx.venue)) {
      return makeReason(rule, false, manual, `Venue ${ctx.venue} is not in trade-order venueAllowlist`)
    }
  }
  if (
    assets &&
    (!assets.includes(ctx.grant.decodedInputMint) || !assets.includes(ctx.grant.decodedOutputMint))
  ) {
    return makeReason(rule, false, manual, "Trade asset is not in trade-order assetAllowlist")
  }
  if (cap !== null && amount > cap) {
    return makeReason(rule, false, manual, "Trade order exceeds perOrderCapLamports")
  }
  if (dailyCap !== null && ctx.dailySpentLamports + amount > dailyCap) {
    return makeReason(rule, false, manual, "Projected daily spend exceeds trade-order dailyCapLamports")
  }
  if (maxSlippage !== null && ctx.grant.decodedSlippageBps > maxSlippage) {
    return makeReason(rule, false, manual, "Trade order slippage exceeds maxSlippageBps")
  }
  return makeReason(rule, true, false, "Trade order constraints satisfied")
}

function evaluateSingleRule(
  rule: StewardPolicyRule,
  ctx: PolicyEvaluationContext,
  amount: bigint,
): PolicyEvaluationReason {
  const manual = rule.requiresManualApproval === true
  if (rule.type === "spending-limit") {
    return evaluateSpendingLimitRule(rule, ctx, amount, manual)
  }
  if (rule.type === "auto-approve-threshold") {
    const threshold = parseNonNegativeBigInt(rule.config.thresholdLamports ?? rule.config.threshold ?? "0")
    if (threshold === null) {
      return makeReason(rule, false, false, "Malformed auto-approve-threshold rule configuration")
    }
    return amount > threshold
      ? makeReason(rule, false, true, `Amount ${amount.toString()} exceeds auto-approve threshold ${threshold.toString()}`)
      : makeReason(rule, true, false, "Within auto-approve threshold")
  }
  if (rule.type === "approved-addresses" || rule.type === "contract-allowlist") {
    return evaluateAllowlistRule(rule, ctx, manual)
  }
  if (rule.type === "rate-limit") {
    return evaluateRateLimitRule(rule, ctx, manual)
  }
  if (rule.type === "time-window") {
    return evaluateTimeWindowRule(rule, ctx, manual)
  }
  if (rule.type === "allowed-chains") {
    const chains = asStringArray(rule.config.chains)
    if (!chains || chains.length === 0) {
      return makeReason(rule, false, false, "Malformed allowed-chains rule configuration")
    }
    return chains.includes(ctx.grant.chainId)
      ? makeReason(rule, true, false, "Chain allowed")
      : makeReason(rule, false, manual, `Chain ${ctx.grant.chainId} is not allowed`)
  }
  if (rule.type === "trade-order") {
    return evaluateTradeOrderRule(rule, ctx, amount, manual)
  }
  return makeReason(rule, false, false, "Unsupported Steward policy type")
}

function evaluateCapsChecks(
  ctx: PolicyEvaluationContext,
  amount: bigint,
  reasons: PolicyEvaluationReason[],
): void {
  const perOrderCap = BigInt(ctx.caps.perOrderCapLamports)
  const dailyCap = BigInt(ctx.caps.dailyCapLamports)
  if (amount > perOrderCap) {
    reasons.push({
      ruleId: "caps-per-order",
      ruleType: "spending-limit",
      passed: false,
      requiresManualApproval: false,
      detail: `Amount ${amount.toString()} exceeds perOrderCap ${perOrderCap.toString()}`,
    })
  }
  if (ctx.dailySpentLamports + amount > dailyCap) {
    reasons.push({
      ruleId: "caps-daily",
      ruleType: "spending-limit",
      passed: false,
      requiresManualApproval: false,
      detail: "Projected daily spend exceeds dailyCap",
    })
  }
  if (
    !Number.isSafeInteger(ctx.grant.decodedSlippageBps) ||
    ctx.grant.decodedSlippageBps < 0 ||
    ctx.grant.decodedSlippageBps > ctx.caps.maxSlippageBps
  ) {
    reasons.push({
      ruleId: "caps-slippage",
      ruleType: "trade-order",
      passed: false,
      requiresManualApproval: false,
      detail: `Slippage ${ctx.grant.decodedSlippageBps}bps exceeds maxSlippageBps ${ctx.caps.maxSlippageBps}`,
    })
  }
  if (
    !ctx.caps.allowedAssets.includes(ctx.grant.decodedInputMint) ||
    !ctx.caps.allowedAssets.includes(ctx.grant.decodedOutputMint)
  ) {
    reasons.push({
      ruleId: "caps-assets",
      ruleType: "trade-order",
      passed: false,
      requiresManualApproval: false,
      detail: "Swap input or output asset is not in allowedAssets",
    })
  }
  if (!ctx.venue || ctx.venue.length === 0 || !ctx.caps.allowedVenues.includes(ctx.venue)) {
    reasons.push({
      ruleId: "caps-venues",
      ruleType: "trade-order",
      passed: false,
      requiresManualApproval: false,
      detail: ctx.venue ? `Venue ${ctx.venue} is not in allowedVenues` : "Verified swap venue is required",
    })
  }
  if (!ctx.programIds || ctx.programIds.length === 0) {
    reasons.push({
      ruleId: "caps-programs",
      ruleType: "contract-allowlist",
      passed: false,
      requiresManualApproval: false,
      detail: "Verified transaction programIds are required",
    })
  } else {
    const allowedPrograms = new Set(ctx.caps.allowedPrograms)
    const badProgram = ctx.programIds.find((program) => !allowedPrograms.has(program))
    if (badProgram !== undefined) {
      reasons.push({
        ruleId: "caps-programs",
        ruleType: "contract-allowlist",
        passed: false,
        requiresManualApproval: false,
        detail: `Program ${badProgram} is not in allowedPrograms`,
      })
    }
  }
}

export function evaluateStewardPolicyEngine(ctx: PolicyEvaluationContext): PolicyDecision {
  const policyVersion = ctx.policyVersion ?? POLICY_VERSION
  const reasons: PolicyEvaluationReason[] = []

  if (ctx.vaultStatus !== "provisioned" || ctx.caps.frozen) {
    reasons.push({
      ruleId: "vault-status",
      ruleType: "spending-limit",
      passed: false,
      requiresManualApproval: false,
      detail: `Vault is ${ctx.caps.frozen ? "frozen" : ctx.vaultStatus}`,
    })
    return { kind: "rejected", policyVersion, reasons }
  }

  const capsError = validateStewardPolicyCaps(ctx.caps)
  if (capsError !== null) {
    reasons.push({
      ruleId: "caps-valid",
      ruleType: "spending-limit",
      passed: false,
      requiresManualApproval: false,
      detail: capsError,
    })
    return { kind: "rejected", policyVersion, reasons }
  }

  const amount = parseNonNegativeBigInt(ctx.grant.decodedInputAmount)
  if (amount === null || amount <= 0n) {
    reasons.push({
      ruleId: "amount-positive",
      ruleType: "spending-limit",
      passed: false,
      requiresManualApproval: false,
      detail: "Input amount must be a positive integer",
    })
    return { kind: "rejected", policyVersion, reasons }
  }

  evaluateCapsChecks(ctx, amount, reasons)

  for (const rule of ctx.rules) {
    if (!rule.enabled) continue
    reasons.push(evaluateSingleRule(rule, ctx, amount))
  }

  const autoApproveThreshold = BigInt(ctx.caps.autoApproveThresholdLamports)
  if (ctx.caps.requireBrowserApproval || amount > autoApproveThreshold) {
    reasons.push({
      ruleId: "caps-auto-approve",
      ruleType: "auto-approve-threshold",
      passed: false,
      requiresManualApproval: true,
      detail: ctx.caps.requireBrowserApproval
        ? "Browser manual approval is required by custody policy"
        : `Amount ${amount.toString()} exceeds autoApproveThreshold ${autoApproveThreshold.toString()}`,
    })
  } else {
    reasons.push({
      ruleId: "caps-auto-approve",
      ruleType: "auto-approve-threshold",
      passed: true,
      requiresManualApproval: false,
      detail: "Eligible for automatic policy approval",
    })
  }

  const failed = reasons.filter((reason) => !reason.passed)
  if (failed.some((reason) => !reason.requiresManualApproval)) {
    return { kind: "rejected", policyVersion, reasons }
  }
  if (failed.length > 0) {
    return { kind: "requires_manual_approval", policyVersion, reasons }
  }
  return { kind: "approved", policyVersion, reasons }
}
