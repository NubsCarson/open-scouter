import {
  DEFAULT_BROWSER_IDENTITY_NAMESPACE,
  DEFAULT_STEWARD_POLICY_CAPS,
  PLAN_TTL_SECONDS,
  POLICY_VERSION,
  USDC_MINT,
  WRAPPED_SOL_MINT,
  asPolicyId,
  type AccountInfoDto,
  type ActionId,
  type CustodyPolicyResponseDto,
  type FeeBreakdownDto,
  type FixtureConfigDto,
  type MessageDigest,
  type PlanId,
  type PolicyAuditEvent,
  type StewardPolicyRule,
  type SwapActionDto,
  type SwapDirectionName,
  type SwapPlanReviewDto,
  type WalletAddress,
} from "@open-scouter/core";
import { bytesToBase64, randomHex, sha256Hex } from "./crypto.ts";

export const LOCAL_STEWARD_SIGNER = "BLjtCRN7w2x6y3A8f8T7gH5qU1vN4kP9mR6sW2xZ1APy" as WalletAddress;
export const LOCAL_OWNER_WALLET = "BQ72nSv9f3PRyRKCBnHLVrerrv37CYTHm5h3s9VSGQDV" as WalletAddress;

export function createFixtureConfig(direction: SwapDirectionName): FixtureConfigDto {
  if (direction === "usdc-to-sol") {
    return {
      input_asset: USDC_MINT,
      output_asset: WRAPPED_SOL_MINT,
      input_amount: "10000000",
      slippage_bps: 50,
      direction: "usdc-to-sol",
      browser_identity_namespace: DEFAULT_BROWSER_IDENTITY_NAMESPACE,
      custody: "steward",
    };
  }
  return {
    input_asset: WRAPPED_SOL_MINT,
    output_asset: USDC_MINT,
    input_amount: "100000000",
    slippage_bps: 50,
    direction: "sol-to-usdc",
    browser_identity_namespace: DEFAULT_BROWSER_IDENTITY_NAMESPACE,
    custody: "steward",
  };
}

export function createLocalAccountInfo(): AccountInfoDto {
  return {
    userId: "user-local-owner-1",
    organizationId: "org-open-scouter-local",
    telegramId: "748291045",
    username: "local-owner",
    name: "Local Owner",
    mode: "free-local",
    fundingEnabled: false,
  };
}

export function createDefaultPolicyRules(): readonly StewardPolicyRule[] {
  return [
    {
      id: asPolicyId("rule-spending-limit"),
      type: "spending-limit",
      enabled: true,
      requiresManualApproval: true,
      config: {
        maxPerTx: DEFAULT_STEWARD_POLICY_CAPS.perOrderCapLamports,
        maxPerDay: DEFAULT_STEWARD_POLICY_CAPS.dailyCapLamports,
      },
    },
    {
      id: asPolicyId("rule-auto-approve"),
      type: "auto-approve-threshold",
      enabled: true,
      requiresManualApproval: true,
      config: {
        thresholdLamports: DEFAULT_STEWARD_POLICY_CAPS.autoApproveThresholdLamports,
      },
    },
    {
      id: asPolicyId("rule-program-allowlist"),
      type: "contract-allowlist",
      enabled: true,
      requiresManualApproval: false,
      config: {
        programs: [...DEFAULT_STEWARD_POLICY_CAPS.allowedPrograms],
      },
    },
  ];
}

export function createInitialPolicyResponse(
  owner: WalletAddress = LOCAL_OWNER_WALLET,
  signer: WalletAddress | null = null,
): CustodyPolicyResponseDto {
  return {
    owner,
    signer,
    custody: "steward",
    policy_version: POLICY_VERSION,
    caps: { ...DEFAULT_STEWARD_POLICY_CAPS },
    recent_events: [],
  };
}

export function createAuditEvent(input: {
  readonly kind: PolicyAuditEvent["kind"];
  readonly owner: WalletAddress;
  readonly signer: WalletAddress;
  readonly policyVersion: string;
  readonly requestHash: MessageDigest;
  readonly outcome: PolicyAuditEvent["outcome"];
}): PolicyAuditEvent {
  return {
    id: `evt_${randomHex(8)}`,
    kind: input.kind,
    owner: input.owner,
    signer: input.signer,
    policyVersion: input.policyVersion,
    requestHash: input.requestHash,
    outcome: input.outcome,
    timestamp: new Date().toISOString(),
  };
}

export async function createLocalSwapReview(options: {
  readonly direction: SwapDirectionName;
  readonly owner: WalletAddress;
  readonly signer: WalletAddress;
  readonly policyVersion: string;
  readonly planId?: PlanId;
  readonly tamperDigest?: boolean;
}): Promise<SwapPlanReviewDto> {
  const planId = options.planId ?? (randomHex(16) as PlanId);
  const isSolToUsdc = options.direction === "sol-to-usdc";
  const inputAsset = isSolToUsdc ? WRAPPED_SOL_MINT : USDC_MINT;
  const outputAsset = isSolToUsdc ? USDC_MINT : WRAPPED_SOL_MINT;
  const inputAmount = isSolToUsdc ? "100000000" : "10000000";
  const quotedOutput = isSolToUsdc ? "9014047" : "110911204";
  const minimumOutput = isSolToUsdc ? "8968977" : "110356648";
  const walletSolDelta = isSolToUsdc ? "-100006000" : "110905204";
  const walletUsdcDelta = isSolToUsdc ? "9014047" : "-10000000";
  const feeBreakdown: FeeBreakdownDto = {
    base_lamports: "5000",
    priority_lamports: "1000",
    venue_surcharge_lamports: "0",
    wrapped_sol_rent_locked_lamports: "2039280",
    wrapped_sol_rent_refund_lamports: "2039280",
  };
  const payloadText = `open-scouter:v0:route_v2:${options.direction}:${planId}:${options.signer}:${inputAmount}:${minimumOutput}`;
  const encodedPayload = new TextEncoder().encode(payloadText);
  const buffer = new ArrayBuffer(encodedPayload.byteLength);
  const bytes = new Uint8Array(buffer);
  bytes.set(encodedPayload);
  const realDigest = await sha256Hex(bytes);
  const reportedDigest = options.tamperDigest
    ? (`${realDigest.startsWith("0") ? "1" : "0"}${realDigest.slice(1)}` as MessageDigest)
    : realDigest;
  const expiresAt = new Date(Date.now() + PLAN_TTL_SECONDS * 1000).toISOString();
  const blockhash = isSolToUsdc
    ? "G6vM7p5V8oW9u2Z1a3B4c5D6e7F8g9H1j2K3m4N5p6Q7"
    : "H8xN9q6W1pX2v3A4b5C6d7E8f9G1h2J3k4M5n6P7r8S9";

  return {
    plan_id: planId,
    wallet: options.owner,
    network: "offline-fixture",
    input_asset: inputAsset,
    output_asset: outputAsset,
    input_amount: inputAmount,
    slippage_bps: 50,
    venue: "Jupiter / Orca Whirlpools",
    expected_output: quotedOutput,
    quoted_output: quotedOutput,
    minimum_output: minimumOutput,
    fee_lamports: "6000",
    fee_breakdown: feeBreakdown,
    expires_at: expiresAt,
    recent_blockhash: blockhash,
    last_valid_block_height: 466240900,
    message_bytes: bytesToBase64(bytes),
    message_sha256: reportedDigest,
    policy_version: options.policyVersion,
    simulation: {
      slot: 466240743,
      result: "passed",
      output: quotedOutput,
      wallet_sol_delta: walletSolDelta,
      wallet_usdc_delta: walletUsdcDelta,
      fee_lamports: "6000",
      fee_breakdown: feeBreakdown,
      account_changes: [
        {
          address: "8ctcHN52LY21FEipCjr1MVWtoZa1irJQTPyAaTj72h7S",
          change: "close",
          refund_wallet: options.signer,
        },
      ],
      message_sha256: reportedDigest,
    },
    signer: options.signer,
    custody: "steward",
  };
}

export function createLocalFinalizedAction(review: SwapPlanReviewDto): SwapActionDto {
  const actionId = randomHex(16) as ActionId;
  const signature = `5${randomHex(43)}`;
  const observedAt = new Date().toISOString();
  return {
    id: actionId,
    action_id: actionId,
    plan_id: review.plan_id,
    wallet: review.wallet,
    signature,
    state: "finalized",
    updated_at: observedAt,
    receipt: {
      output: review.simulation.output,
      wallet_usdc_delta: review.simulation.wallet_usdc_delta,
      wallet_sol_delta: review.simulation.wallet_sol_delta,
      signature,
      network: review.network,
      slot: review.simulation.slot + 1,
      commitment: "finalized",
      execution_result: "success",
      fee_lamports: review.fee_lamports,
      observed_at: observedAt,
      transaction_evidence: review.message_sha256,
      observed_wallet_deltas: {
        SOL: review.simulation.wallet_sol_delta,
        USDC: review.simulation.wallet_usdc_delta,
      },
      network_fee: {
        asset: "SOL",
        lamports: review.fee_lamports,
      },
    },
  };
}
