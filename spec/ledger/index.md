# Durable Swap Ledger

Formal state machine for swap plan creation, Steward-only browser approval, signed-before-broadcast durability, bounded send retries, idempotent resubmission, and terminal settlement.

## Story: Persist signed transactions before broadcast and enforce Steward-only approval

> As a trader, I want chat to propose swap reviews without ever signing, browser approval to persist the Steward-signed transaction before any broadcast attempt, retries to stay idempotent and bounded, and terminal receipts to remain immutable.

### Ledger state and constants

The ledger tracks monotonic time and local finalized block height, the active reviewed plan, the admitted action (if any), and sets of used plan request keys, submission idempotency keys, and transaction signatures.

```quint
import core as C from "../core"

type PlanStatus = PlanNone | PlanPending | PlanAdmitted

type LedgerState = {
  now: int,
  blockHeight: int,
  activePolicyVersion: int,
  planStatus: PlanStatus,
  planId: str,
  planRequestKey: str,
  planDigest: str,
  planCustody: C::CustodyMode,
  planDirection: C::SwapDirection,
  planMinOutput: int,
  planExpiresAt: int,
  planLastValidHeight: int,
  planPolicyVersion: int,
  actionExists: bool,
  actionLifecycle: C::ActionLifecycle,
  actionPlanId: str,
  actionSubmitKey: str,
  actionDigest: str,
  actionSignature: str,
  actionAttempts: int,
  receiptOutput: int,
  usedPlanKeys: Set[str],
  usedPlanIds: Set[str],
  usedSubmitKeys: Set[str],
  usedSignatures: Set[str],
}

pure val initial: LedgerState = {
  now: 1000,
  blockHeight: 0,
  activePolicyVersion: 1,
  planStatus: PlanNone,
  planId: "",
  planRequestKey: "",
  planDigest: "",
  planCustody: C::StewardOnly,
  planDirection: C::SolToUsdc,
  planMinOutput: 0,
  planExpiresAt: 0,
  planLastValidHeight: 0,
  planPolicyVersion: 1,
  actionExists: false,
  actionLifecycle: C::ActionSigned,
  actionPlanId: "",
  actionSubmitKey: "",
  actionDigest: "",
  actionSignature: "",
  actionAttempts: 0,
  receiptOutput: 0,
  usedPlanKeys: Set(),
  usedPlanIds: Set(),
  usedSubmitKeys: Set(),
  usedSignatures: Set(),
}
```

### Plan creation, Steward approval, broadcast attempts, and settlement transitions

Chat agents and browser owners may create a swap plan, but **only** `BrowserOwner` may approve and sign a Steward plan. Broadcast attempts, settlement, and block/clock progression are owned by `ChainWorld`.

```quint
pure val planIdValues = Set("plan-1", "plan-2")
pure val reqKeyValues = Set("req-1", "req-2")
pure val submitKeyValues = Set("sub-1", "sub-2")
pure val digestValues = Set("dig-1", "dig-2")
pure val sigValues = Set("sig-1", "sig-2")
pure val minOutValues = Set(100, 500)
pure val outputValues = Set(100, 500, 600)
pure val deltaValues = Set(10, 120)
pure val directionValues = Set(C::SolToUsdc, C::UsdcToSol)

pure def canCreatePlan(
  s: LedgerState,
  planId: str,
  reqKey: str,
  digest: str,
  direction: C::SwapDirection,
  minOut: int,
  by: C::Actor
): bool =
  (by == C::BrowserOwner or by == C::ChatAgent) and
  not(s.actionExists) and
  (s.planStatus == PlanNone or (s.planStatus == PlanPending and s.now >= s.planExpiresAt)) and
  planId != "" and
  reqKey != "" and
  digest != "" and
  minOut > 0 and
  not(s.usedPlanKeys.contains(reqKey)) and
  not(s.usedPlanIds.contains(planId))

pure def createPlan(
  s: LedgerState,
  planId: str,
  reqKey: str,
  digest: str,
  direction: C::SwapDirection,
  minOut: int,
  by: C::Actor
): LedgerState =
  {
    ...s,
    planStatus: PlanPending,
    planId: planId,
    planRequestKey: reqKey,
    planDigest: digest,
    planCustody: C::StewardOnly,
    planDirection: direction,
    planMinOutput: minOut,
    planExpiresAt: s.now + C::planTtlSeconds,
    planLastValidHeight: s.blockHeight,
    planPolicyVersion: s.activePolicyVersion,
    usedPlanKeys: s.usedPlanKeys.union(Set(reqKey)),
    usedPlanIds: s.usedPlanIds.union(Set(planId)),
  }

pure def canApproveStewardPlan(
  s: LedgerState,
  submitKey: str,
  digest: str,
  sig: str,
  by: C::Actor
): bool =
  C::canAuthorizeStewardSign(by, s.planCustody) and
  s.planStatus == PlanPending and
  not(s.actionExists) and
  s.now < s.planExpiresAt and
  s.planPolicyVersion == s.activePolicyVersion and
  digest == s.planDigest and
  submitKey != "" and
  sig != "" and
  not(s.usedSubmitKeys.contains(submitKey)) and
  not(s.usedSignatures.contains(sig))

pure def approveStewardPlan(
  s: LedgerState,
  submitKey: str,
  digest: str,
  sig: str,
  by: C::Actor
): LedgerState =
  {
    ...s,
    planStatus: PlanAdmitted,
    actionExists: true,
    actionLifecycle: C::ActionSigned,
    actionPlanId: s.planId,
    actionSubmitKey: submitKey,
    actionDigest: digest,
    actionSignature: sig,
    actionAttempts: 0,
    receiptOutput: 0,
    usedSubmitKeys: s.usedSubmitKeys.union(Set(submitKey)),
    usedSignatures: s.usedSignatures.union(Set(sig)),
  }

pure def canRetrySameApproval(s: LedgerState, submitKey: str, digest: str, by: C::Actor): bool =
  by == C::BrowserOwner and
  s.actionExists and
  submitKey == s.actionSubmitKey and
  digest == s.actionDigest

pure def retrySameApproval(s: LedgerState, submitKey: str, digest: str, by: C::Actor): LedgerState =
  s

pure def canAttemptBroadcast(s: LedgerState, by: C::Actor): bool =
  by == C::ChainWorld and
  s.actionExists and
  (s.actionLifecycle == C::ActionSigned or s.actionLifecycle == C::ActionUnknown) and
  s.now < s.planExpiresAt and
  s.blockHeight <= s.planLastValidHeight and
  s.actionAttempts < C::maxSendAttempts

pure def attemptBroadcast(s: LedgerState, by: C::Actor): LedgerState =
  {
    ...s,
    actionLifecycle: C::ActionUnknown,
    actionAttempts: s.actionAttempts + 1,
  }

pure def canSettleFinalized(s: LedgerState, output: int, by: C::Actor): bool =
  by == C::ChainWorld and
  s.actionExists and
  s.actionLifecycle == C::ActionUnknown and
  s.actionAttempts >= 1 and
  output >= s.planMinOutput

pure def settleFinalized(s: LedgerState, output: int, by: C::Actor): LedgerState =
  {
    ...s,
    actionLifecycle: C::ActionFinalized,
    receiptOutput: output,
    blockHeight: s.blockHeight + 1,
  }

pure def canSettleFailed(s: LedgerState, by: C::Actor): bool =
  by == C::ChainWorld and
  s.actionExists and
  s.actionLifecycle == C::ActionUnknown and
  s.actionAttempts >= 1

pure def settleFailed(s: LedgerState, by: C::Actor): LedgerState =
  {
    ...s,
    actionLifecycle: C::ActionFailed,
    receiptOutput: 0,
    blockHeight: s.blockHeight + 1,
  }

pure def canExpireUnlanded(s: LedgerState, by: C::Actor): bool =
  by == C::ChainWorld and
  s.actionExists and
  (s.actionLifecycle == C::ActionSigned or s.actionLifecycle == C::ActionUnknown) and
  s.blockHeight > s.planLastValidHeight

pure def expireUnlanded(s: LedgerState, by: C::Actor): LedgerState =
  {
    ...s,
    actionLifecycle: C::ActionExpiredUnlanded,
    receiptOutput: 0,
  }

pure def canAdvanceTime(s: LedgerState, delta: int, by: C::Actor): bool =
  by == C::ChainWorld and delta > 0

pure def advanceTime(s: LedgerState, delta: int, by: C::Actor): LedgerState =
  { ...s, now: s.now + delta }

pure def canAdvanceBlockHeight(s: LedgerState, by: C::Actor): bool =
  by == C::ChainWorld

pure def advanceBlockHeight(s: LedgerState, by: C::Actor): LedgerState =
  { ...s, blockHeight: s.blockHeight + 1 }
```

### Ledger safety invariants, step properties, and witnesses

```quint
pure def alwaysCustodyIsSteward(s: LedgerState): bool =
  s.planCustody == C::StewardOnly

pure def alwaysCountersValid(s: LedgerState): bool =
  s.now >= 0 and
  s.blockHeight >= 0 and
  s.activePolicyVersion >= 1 and
  s.actionAttempts >= 0 and
  s.actionAttempts <= C::maxSendAttempts and
  s.receiptOutput >= 0

pure def alwaysPendingPlanRecordedAndPositive(s: LedgerState): bool =
  s.planStatus == PlanPending implies (
    s.planMinOutput > 0 and
    s.planId != "" and
    s.planRequestKey != "" and
    s.usedPlanIds.contains(s.planId) and
    s.usedPlanKeys.contains(s.planRequestKey)
  )

pure def alwaysActionBindsAdmittedPlan(s: LedgerState): bool =
  s.actionExists implies (
    s.planStatus == PlanAdmitted and
    s.actionPlanId == s.planId and
    s.actionDigest == s.planDigest and
    s.planMinOutput > 0 and
    s.actionSubmitKey != "" and
    s.actionSignature != "" and
    s.usedSubmitKeys.contains(s.actionSubmitKey) and
    s.usedSignatures.contains(s.actionSignature) and
    s.usedPlanIds.contains(s.planId) and
    s.usedPlanKeys.contains(s.planRequestKey)
  )

pure def alwaysNoActionMeansZeroAttempts(s: LedgerState): bool =
  not(s.actionExists) implies (
    s.planStatus != PlanAdmitted and
    s.actionAttempts == 0 and
    s.actionLifecycle == C::ActionSigned and
    s.receiptOutput == 0
  )

pure def alwaysFinalizedMeetsMinimum(s: LedgerState): bool =
  (s.actionExists and s.actionLifecycle == C::ActionFinalized) implies (
    s.actionAttempts >= 1 and s.receiptOutput >= s.planMinOutput
  )

pure def alwaysUnknownOrFailedHadBroadcastAttempt(s: LedgerState): bool =
  (s.actionExists and (s.actionLifecycle == C::ActionUnknown or s.actionLifecycle == C::ActionFailed)) implies (
    s.actionAttempts >= 1
  )

pure def stepSignedPersistedBeforeBroadcast(before: LedgerState, via: str, after: LedgerState): bool =
  (before.actionAttempts == 0 and after.actionAttempts > 0) implies before.actionExists

pure def stepTerminalActionImmutable(before: LedgerState, via: str, after: LedgerState): bool =
  (before.actionExists and C::isTerminalAction(before.actionLifecycle)) implies (
    after.actionExists and
    after.actionLifecycle == before.actionLifecycle and
    after.actionAttempts == before.actionAttempts and
    after.receiptOutput == before.receiptOutput and
    after.actionSignature == before.actionSignature
  )

pure def stepMonotonicTimeAndHeight(before: LedgerState, via: str, after: LedgerState): bool =
  after.now >= before.now and after.blockHeight >= before.blockHeight

pure def lawChatNeverApprovesStewardPlan(s: LedgerState, submitKey: str, digest: str, sig: str): bool =
  not(canApproveStewardPlan(s, submitKey, digest, sig, C::ChatAgent))

pure def sometimesFinalized(s: LedgerState): bool =
  s.actionExists and s.actionLifecycle == C::ActionFinalized

pure def sometimesFailed(s: LedgerState): bool =
  s.actionExists and s.actionLifecycle == C::ActionFailed

pure def sometimesExpiredUnlanded(s: LedgerState): bool =
  s.actionExists and s.actionLifecycle == C::ActionExpiredUnlanded

pure val eval_witness_sometimesFinalized = (
  ("createPlan", "plan-1", "req-1", "dig-1", C::SolToUsdc, 100, C::ChatAgent),
  ("approveStewardPlan", "sub-1", "dig-1", "sig-1", C::BrowserOwner),
  ("attemptBroadcast", C::ChainWorld),
  ("settleFinalized", 100, C::ChainWorld)
)

pure val eval_witness_sometimesFailed = (
  ("createPlan", "plan-1", "req-1", "dig-1", C::SolToUsdc, 100, C::BrowserOwner),
  ("approveStewardPlan", "sub-1", "dig-1", "sig-1", C::BrowserOwner),
  ("attemptBroadcast", C::ChainWorld),
  ("settleFailed", C::ChainWorld)
)

pure val eval_witness_sometimesExpiredUnlanded = (
  ("createPlan", "plan-1", "req-1", "dig-1", C::SolToUsdc, 100, C::BrowserOwner),
  ("approveStewardPlan", "sub-1", "dig-1", "sig-1", C::BrowserOwner),
  ("advanceBlockHeight", C::ChainWorld),
  ("expireUnlanded", C::ChainWorld)
)

pure val eval_witness_canRetrySameApproval = (
  ("createPlan", "plan-1", "req-1", "dig-1", C::SolToUsdc, 100, C::BrowserOwner),
  ("approveStewardPlan", "sub-1", "dig-1", "sig-1", C::BrowserOwner),
  ("retrySameApproval", "sub-1", "dig-1", C::BrowserOwner)
)
```
