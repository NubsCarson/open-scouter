import { createHash } from "node:crypto"
import {
  CoreSpec,
  DEFAULT_STEWARD_POLICY_CAPS,
  FULL_BPS,
  GOVERNED_SOLANA_SIGNING_GRANT_BRAND,
  JUPITER_PROGRAM,
  POLICY_VERSION,
  STEWARD_DEFAULT_TENANT_ID,
  USDC_MINT,
  WRAPPED_SOL_MINT,
  asTenantId,
  type GovernedSolanaSigningGrant,
  type MessageDigest,
  type StewardPolicyCaps,
  type WalletAddress,
} from "@open-scouter/core"
import {
  declassifyPubkey,
  type CustodyEffect,
  type Event as CustodyEvent,
  type PublicCustodyView,
  type VaultStatus,
} from "../gen/custody.ts"
import { KeyStore, defaultCustodyContext } from "./keystore.ts"
import { evaluateStewardPolicyEngine } from "./policy-engine.ts"
import { deriveStewardAgentId } from "./remote-signer.ts"
import { StewardWalletStore } from "./signer-runner.ts"
import { pubkeyHexToBase58, requireMessageDigest } from "./solana-grant.ts"

const ZERO_DIGEST: MessageDigest = requireMessageDigest(
  "0000000000000000000000000000000000000000000000000000000000000000",
)
const DEFAULT_VENUE = DEFAULT_STEWARD_POLICY_CAPS.allowedVenues[0]
const CONFORMANCE_SALT = "11".repeat(32)
const CONFORMANCE_NOW_MS = 1_700_000_000_000
const CONFORMANCE_INITIAL_CAPS: StewardPolicyCaps = {
  ...DEFAULT_STEWARD_POLICY_CAPS,
  perOrderCapLamports: "100",
  dailyCapLamports: "300",
  maxSlippageBps: 50,
  autoApproveThresholdLamports: "0",
  requireBrowserApproval: true,
  frozen: false,
}

export interface RealCustodyShellSlot {
  readonly store: StewardWalletStore
  readonly owner: WalletAddress
  readonly signer: WalletAddress
  pubkeyLabel: string
  lastSignedDigest: string
  lastOutput: readonly CustodyEffect[]
}

function deterministicWalletForLabel(label: string): WalletAddress {
  return pubkeyHexToBase58(createHash("sha256").update(label).digest("hex"))
}

export function createRealCustodyShellSlot(key: string): RealCustodyShellSlot {
  return {
    store: new StewardWalletStore({ dbPath: ":memory:", now: () => CONFORMANCE_NOW_MS }),
    owner: deterministicWalletForLabel(`conformance-owner:${key}`),
    signer: deterministicWalletForLabel(`conformance-signer:${key}`),
    pubkeyLabel: "",
    lastSignedDigest: "",
    lastOutput: [],
  }
}

export function closeRealCustodyShellSlot(slot: RealCustodyShellSlot): void {
  slot.store.close()
}

function makeConformanceGrant(params: {
  readonly owner: WalletAddress
  readonly signer: WalletAddress
  readonly digestLabel: string
  readonly amount: number
  readonly slippageBps: number
  readonly assetAllowed: boolean
}): GovernedSolanaSigningGrant {
  const digest = requireMessageDigest(createHash("sha256").update(params.digestLabel).digest("hex"))
  return Object.freeze({
    [GOVERNED_SOLANA_SIGNING_GRANT_BRAND]: true as const,
    tenantId: asTenantId(STEWARD_DEFAULT_TENANT_ID),
    agentId: deriveStewardAgentId(params.owner),
    chainId: "solana:offline-fixture",
    broadcast: false as const,
    executionPayloadDigest: digest,
    messageDigest: digest,
    signer: params.signer,
    decodedInputMint: params.assetAllowed ? WRAPPED_SOL_MINT : "DisallowedAssetMint",
    decodedOutputMint: USDC_MINT,
    decodedInputAmount: String(params.amount),
    decodedMinimumOutput: "1",
    decodedSlippageBps: params.slippageBps,
  })
}

export function applyRealCustodyConformanceEvent(
  slot: RealCustodyShellSlot,
  event: CustodyEvent,
  by: CoreSpec.Actor,
): "accepted" | "refused" {
  slot.lastOutput = []
  if (event.type === "provisionVault") {
    if (!CoreSpec.canMutateStewardPolicy(by) || slot.store.getRecord(slot.owner) !== null) {
      return "refused"
    }
    const effectivePassword = "conformance-vault-passphrase"
    const vault = new KeyStore(effectivePassword, CONFORMANCE_SALT, "signing-vault", {
      nodeEnvironment: "production",
      allowLegacyDecryptFallback: false,
    })
    try {
      const publicSeed = declassifyPubkey(event.seed)
      const seedHex = createHash("sha256").update(publicSeed).digest("hex")
      const encrypted = vault.encrypt(seedHex, defaultCustodyContext(slot.owner))
      const pubkeyHex = createHash("sha256").update(`signer:${slot.owner}`).digest("hex")
      slot.store.insertRecord(
        slot.owner,
        { pubkey: pubkeyHex, salt: CONFORMANCE_SALT, encrypted },
        CONFORMANCE_INITIAL_CAPS,
      )
      slot.pubkeyLabel = publicSeed
      return "accepted"
    } finally {
      vault.destroy()
    }
  }
  if (event.type === "updatePolicy") {
    if (!CoreSpec.canMutateStewardPolicy(by) || slot.store.getRecord(slot.owner) === null) {
      return "refused"
    }
    if (
      !Number.isSafeInteger(event.perOrderCap) ||
      event.perOrderCap <= 0 ||
      !Number.isSafeInteger(event.dailyCap) ||
      event.dailyCap < event.perOrderCap ||
      !Number.isSafeInteger(event.autoApproveThreshold) ||
      event.autoApproveThreshold < 0 ||
      event.autoApproveThreshold > event.perOrderCap ||
      !Number.isSafeInteger(event.maxSlippageBps) ||
      event.maxSlippageBps < 0 ||
      event.maxSlippageBps >= FULL_BPS
    ) {
      return "refused"
    }
    const current = slot.store.getPolicyState(slot.owner)
    const nextCaps: StewardPolicyCaps = {
      ...current.caps,
      perOrderCapLamports: String(event.perOrderCap),
      dailyCapLamports: String(event.dailyCap),
      maxSlippageBps: event.maxSlippageBps,
      autoApproveThresholdLamports: String(event.autoApproveThreshold),
      requireBrowserApproval: event.requireBrowserApproval,
    }
    try {
      const saved = slot.store.savePolicyCaps(slot.owner, nextCaps)
      slot.store.appendAuditEvent({
        kind: "policy.updated",
        owner: slot.owner,
        signer: slot.signer,
        policyVersion: `${POLICY_VERSION}:v${saved.policyVersion}`,
        requestHash: ZERO_DIGEST,
        outcome: "approved",
      })
      slot.lastOutput = [{ tag: "AuditPolicyUpdated", version: saved.policyVersion }]
      return "accepted"
    } catch {
      return "refused"
    }
  }
  if (event.type === "freezeVault") {
    if (by !== "BrowserOwner" || slot.store.getPolicyState(slot.owner).status !== "provisioned") {
      return "refused"
    }
    slot.store.setVaultFrozen(slot.owner, true)
    return "accepted"
  }
  if (event.type === "unfreezeVault") {
    if (by !== "BrowserOwner" || slot.store.getPolicyState(slot.owner).status !== "frozen") {
      return "refused"
    }
    slot.store.setVaultFrozen(slot.owner, false)
    return "accepted"
  }
  if (event.type === "authorizeStewardSign") {
    if (
      !CoreSpec.canAuthorizeStewardSign(by, "StewardOnly") ||
      event.planDigest.length === 0 ||
      event.planDigest !== event.grantDigest ||
      !Number.isSafeInteger(event.amount) ||
      event.amount <= 0
    ) {
      return "refused"
    }
    const state = slot.store.getPolicyState(slot.owner)
    if (state.status !== "provisioned") {
      return "refused"
    }
    const grant = makeConformanceGrant({
      owner: slot.owner,
      signer: slot.signer,
      digestLabel: event.grantDigest,
      amount: event.amount,
      slippageBps: event.slippageBps,
      assetAllowed: event.assetAllowed,
    })
    const decision = evaluateStewardPolicyEngine({
      vaultStatus: state.status,
      caps: state.caps,
      rules: state.rules,
      grant,
      dailySpentLamports: state.dailySpentLamports,
      weeklySpentLamports: state.weeklySpentLamports,
      recentRequestTimestampsMs: [],
      nowMs: CONFORMANCE_NOW_MS,
      programIds: [event.programAllowed ? JUPITER_PROGRAM : "DisallowedProgram"],
      venue: event.venueAllowed ? DEFAULT_VENUE : "DisallowedVenue",
      policyVersion: `${POLICY_VERSION}:v${state.policyVersion}`,
    })
    if (decision.kind === "rejected") {
      return "refused"
    }
    slot.store.recordSpendAndRate(slot.owner, BigInt(event.amount))
    slot.store.appendAuditEvent({
      kind: "custody.signed",
      owner: slot.owner,
      signer: slot.signer,
      policyVersion: decision.policyVersion,
      requestHash: grant.messageDigest,
      outcome: decision.kind,
    })
    slot.lastSignedDigest = event.grantDigest
    slot.lastOutput = [{ tag: "AuditStewardSigned", digest: event.grantDigest, amount: event.amount }]
    return "accepted"
  }
  if (event.type === "resetDailySpend") {
    if (by !== "ChainWorld" || slot.store.getPolicyState(slot.owner).dailySpentLamports <= 0n) {
      return "refused"
    }
    slot.store.resetDailySpend(slot.owner)
    return "accepted"
  }
  return "refused"
}

export function observeRealCustodyShellSlot(
  slot: RealCustodyShellSlot,
  initialView: PublicCustodyView,
): PublicCustodyView {
  if (slot.store.getRecord(slot.owner) === null) {
    return initialView
  }
  const state = slot.store.getPolicyState(slot.owner)
  const signedCount = slot.store
    .listAuditEvents(slot.owner, 200)
    .filter((event) => event.kind === "custody.signed").length
  const status: VaultStatus =
    state.status === "frozen"
      ? "VaultFrozen"
      : state.status === "provisioned"
        ? "VaultProvisioned"
        : "VaultUninitialized"
  return {
    custody: "StewardOnly",
    status,
    pubkey: slot.pubkeyLabel,
    policyVersion: state.policyVersion,
    perOrderCap: Number(state.caps.perOrderCapLamports),
    dailyCap: Number(state.caps.dailyCapLamports),
    dailySpent: Number(state.dailySpentLamports),
    maxSlippageBps: state.caps.maxSlippageBps,
    autoApproveThreshold: Number(state.caps.autoApproveThresholdLamports),
    requireBrowserApproval: state.caps.requireBrowserApproval,
    signedCount,
    lastSignedDigest: slot.lastSignedDigest,
  }
}
