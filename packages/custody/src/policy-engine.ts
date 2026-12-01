import {
  FULL_BPS,
  POLICY_VERSION,
  type CoreSpec,
  type GovernedSolanaSigningGrant,
  type PolicyDecision,
  type PolicyEvaluationReason,
  type StewardPolicyCaps,
  type StewardPolicyRule,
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

function asStringArray(value: unknown): readonly string[] | null {
  if (!Array.isArray(value)) return null
  for (const item of value) {
    if (typeof item !== "string" || item.length === 0) return null
  }
  return value as readonly string[]
}

export function assertOwnerActor(actor: CoreSpec.Actor): void {
  if (actor !== "BrowserOwner") {
    throw new Error("Only the authenticated browser owner may mutate Steward custody or authorize signing")
  }
}

export function validateStewardPolicyCaps(caps: StewardPolicyCaps): string | null {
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
  if (caps.allowedAssets.length === 0 || caps.allowedPrograms.length === 0 || caps.allowedVenues.length === 0) {
    return "allowedAssets, allowedPrograms, and allowedVenues must be non-empty"
  }
  return null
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
  const maxPerTx = cfg.maxPerTx !== undefined ? parseNonNegativeBigInt(cfg.maxPerTx) : null
  const maxPerDay = cfg.maxPerDay !== undefined ? parseNonNegativeBigInt(cfg.maxPerDay) : null
  const maxPerWeek = cfg.maxPerWeek !== undefined ? parseNonNegativeBigInt(cfg.maxPerWeek) : null
  if (
    (cfg.maxPerTx !== undefined && maxPerTx === null) ||
    (cfg.maxPerDay !== undefined && maxPerDay === null) ||
    (cfg.maxPerWeek !== undefined && maxPerWeek === null)
  ) {
    return makeReason(rule, false, false, "Malformed spending-limit rule configuration")
  }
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
  const targets =
    rule.type === "contract-allowlist"
      ? (ctx.programIds ?? ctx.caps.allowedPrograms)
      : (ctx.recipientAddresses ?? ctx.programIds ?? [ctx.grant.signer])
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
  const startHour = typeof rule.config.startHourUtc === "number" ? rule.config.startHourUtc : 0
  const endHour = typeof rule.config.endHourUtc === "number" ? rule.config.endHourUtc : 24
  if (
    !Number.isSafeInteger(startHour) ||
    !Number.isSafeInteger(endHour) ||
    startHour < 0 ||
    startHour > 23 ||
    endHour < 1 ||
    endHour > 24
  ) {
    return makeReason(rule, false, false, "Malformed time-window rule configuration")
  }
  const nowDate = new Date(ctx.nowMs)
  const hour = nowDate.getUTCHours()
  const inHours =
    startHour < endHour ? hour >= startHour && hour < endHour : hour >= startHour || hour < endHour
  const inDays = !Array.isArray(rule.config.allowedDaysUtc) || rule.config.allowedDaysUtc.includes(nowDate.getUTCDay())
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
  const venues = cfg.venueAllowlist !== undefined ? asStringArray(cfg.venueAllowlist) : null
  const assets = cfg.assetAllowlist !== undefined ? asStringArray(cfg.assetAllowlist) : null
  const cap = cfg.perOrderCapLamports !== undefined ? parseNonNegativeBigInt(cfg.perOrderCapLamports) : null
  const maxSlippage = typeof cfg.maxSlippageBps === "number" ? cfg.maxSlippageBps : null
  if (venues && ctx.venue && !venues.includes(ctx.venue)) {
    return makeReason(rule, false, manual, `Venue ${ctx.venue} is not in trade-order venueAllowlist`)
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

  const perOrderCap = BigInt(ctx.caps.perOrderCapLamports)
  const dailyCap = BigInt(ctx.caps.dailyCapLamports)
  const autoApproveThreshold = BigInt(ctx.caps.autoApproveThresholdLamports)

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
  if (ctx.venue !== undefined && !ctx.caps.allowedVenues.includes(ctx.venue)) {
    reasons.push({
      ruleId: "caps-venues",
      ruleType: "trade-order",
      passed: false,
      requiresManualApproval: false,
      detail: `Venue ${ctx.venue} is not in allowedVenues`,
    })
  }
  if (ctx.programIds !== undefined) {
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

  for (const rule of ctx.rules) {
    if (!rule.enabled) continue
    reasons.push(evaluateSingleRule(rule, ctx, amount))
  }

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
