# Minimal Agent-First Browser Airgap

Formal UI state machine for the minimal Open Scouter browser surface. Agents (Telegram, Codex, Claude Code, Antigravity, Cursor, OpenClaw, Hermes, CLI) own chat, market research, portfolio lookups, and swap quote drafting via `/SKILL.md`; the browser provides a single quiet agent-connect surface plus contextual human-airgap checkpoints for Steward wallet approval, Telegram `/login` confirmation, and owner-only Steward guardrails.

## Story: Connect an agent and enforce human-airgap Steward checkpoints in one quiet surface

> As a user, I want one quiet browser surface to copy `/SKILL.md` or launch an agent deeplink, connect Telegram via a single-use pairing code, confirm `/login` codes, review and approve Steward-managed swaps after verifying the exact message SHA-256 digest, and manage Steward spending guardrails and receipts without dashboard clutter.

### Contextual surfaces and transitions

```quint
import core as C from "../core"

type ActiveSurface = SurfaceConnect | SurfaceApproval | SurfaceLogin
type AccountViewStatus = AccountSignedOut | AccountAwaitingApproval | AccountSignedIn

type WorkspaceState = {
  activeSurface: ActiveSurface,
  ownerAuthenticated: bool,
  accountStatus: AccountViewStatus,
  accountCode: int,
  walletProvisioned: bool,
  walletFrozen: bool,
  policyVersion: int,
  perOrderCap: int,
  dailyCap: int,
  maxSlippageBps: int,
  skillCopied: bool,
  telegramPanelOpen: bool,
  pairingCodeActive: bool,
  telegramPaired: bool,
  guardrailsOpen: bool,
  reviewLoaded: bool,
  reviewCustody: C::CustodyMode,
  reviewDigestMatches: bool,
  reviewExpired: bool,
  approvalInFlight: bool,
  retryReady: bool,
  receiptCount: int,
}

pure val initial: WorkspaceState = {
  activeSurface: SurfaceConnect,
  ownerAuthenticated: false,
  accountStatus: AccountSignedOut,
  accountCode: 0,
  walletProvisioned: false,
  walletFrozen: false,
  policyVersion: 1,
  perOrderCap: 100,
  dailyCap: 300,
  maxSlippageBps: 50,
  skillCopied: false,
  telegramPanelOpen: false,
  pairingCodeActive: false,
  telegramPaired: false,
  guardrailsOpen: false,
  reviewLoaded: false,
  reviewCustody: C::StewardOnly,
  reviewDigestMatches: false,
  reviewExpired: false,
  approvalInFlight: false,
  retryReady: false,
  receiptCount: 0,
}

pure val codeValues = Set(123456, 654321)
pure val perOrderValues = Set(50, 100)
pure val dailyValues = Set(150, 300)
pure val slippageValues = Set(25, 50)

pure def canAuthenticateOwner(w: WorkspaceState): bool =
  not(w.ownerAuthenticated)

pure def authenticateOwner(w: WorkspaceState): WorkspaceState =
  { ...w, ownerAuthenticated: true }

pure def canCopySkillPrompt(w: WorkspaceState): bool =
  not(w.skillCopied)

pure def copySkillPrompt(w: WorkspaceState): WorkspaceState =
  { ...w, skillCopied: true }

pure def canToggleTelegramPanel(w: WorkspaceState): bool =
  not(w.approvalInFlight)

pure def toggleTelegramPanel(w: WorkspaceState): WorkspaceState =
  {
    ...w,
    activeSurface: if (not(w.telegramPanelOpen)) SurfaceConnect else w.activeSurface,
    telegramPanelOpen: not(w.telegramPanelOpen),
  }

pure def canGeneratePairingCode(w: WorkspaceState): bool =
  w.ownerAuthenticated and w.telegramPanelOpen and not(w.pairingCodeActive) and not(w.approvalInFlight)

pure def generatePairingCode(w: WorkspaceState): WorkspaceState =
  { ...w, pairingCodeActive: true }

pure def canConfirmTelegramPaired(w: WorkspaceState): bool =
  w.pairingCodeActive and not(w.approvalInFlight)

pure def confirmTelegramPaired(w: WorkspaceState): WorkspaceState =
  { ...w, pairingCodeActive: false, telegramPaired: true }

pure def canProvisionStewardWallet(w: WorkspaceState): bool =
  w.ownerAuthenticated and not(w.walletProvisioned) and not(w.approvalInFlight)

pure def provisionStewardWallet(w: WorkspaceState): WorkspaceState =
  { ...w, walletProvisioned: true }

pure def canToggleGuardrailsDialog(w: WorkspaceState): bool =
  w.ownerAuthenticated and not(w.approvalInFlight)

pure def toggleGuardrailsDialog(w: WorkspaceState): WorkspaceState =
  { ...w, guardrailsOpen: not(w.guardrailsOpen) }

pure def canSaveStewardPolicy(w: WorkspaceState, perOrder: int, daily: int, slippage: int, frozen: bool): bool =
  w.ownerAuthenticated and
  w.walletProvisioned and
  w.guardrailsOpen and
  not(w.approvalInFlight) and
  perOrder > 0 and
  daily >= perOrder and
  slippage >= 0 and
  slippage < C::fullBps

pure def saveStewardPolicy(w: WorkspaceState, perOrder: int, daily: int, slippage: int, frozen: bool): WorkspaceState =
  {
    ...w,
    walletFrozen: frozen,
    policyVersion: w.policyVersion + 1,
    perOrderCap: perOrder,
    dailyCap: daily,
    maxSlippageBps: slippage,
  }

pure def canStartTelegramLogin(w: WorkspaceState, code: int): bool =
  w.accountStatus == AccountSignedOut and
  not(w.approvalInFlight) and
  code >= 100000 and
  code <= 999999

pure def startTelegramLogin(w: WorkspaceState, code: int): WorkspaceState =
  { ...w, activeSurface: SurfaceLogin, accountStatus: AccountAwaitingApproval, accountCode: code }

pure def canCompleteTelegramLogin(w: WorkspaceState): bool =
  w.accountStatus == AccountAwaitingApproval and not(w.approvalInFlight)

pure def completeTelegramLogin(w: WorkspaceState): WorkspaceState =
  { ...w, accountStatus: AccountSignedIn }

pure def canSignOutAccount(w: WorkspaceState): bool =
  w.accountStatus != AccountSignedOut and not(w.approvalInFlight)

pure def signOutAccount(w: WorkspaceState): WorkspaceState =
  { ...w, activeSurface: SurfaceConnect, accountStatus: AccountSignedOut, accountCode: 0 }

pure def canLoadApprovalReview(w: WorkspaceState, digestMatches: bool): bool =
  w.ownerAuthenticated and w.walletProvisioned and not(w.approvalInFlight)

pure def loadApprovalReview(w: WorkspaceState, digestMatches: bool): WorkspaceState =
  {
    ...w,
    activeSurface: SurfaceApproval,
    guardrailsOpen: false,
    reviewLoaded: true,
    reviewCustody: C::StewardOnly,
    reviewDigestMatches: digestMatches,
    reviewExpired: false,
    retryReady: false,
  }

pure def canExpireLoadedReview(w: WorkspaceState): bool =
  w.reviewLoaded and not(w.reviewExpired) and not(w.approvalInFlight)

pure def expireLoadedReview(w: WorkspaceState): WorkspaceState =
  { ...w, reviewExpired: true }

pure def canBeginStewardApproval(w: WorkspaceState): bool =
  w.ownerAuthenticated and
  w.walletProvisioned and
  not(w.walletFrozen) and
  w.activeSurface == SurfaceApproval and
  w.reviewLoaded and
  w.reviewCustody == C::StewardOnly and
  w.reviewDigestMatches and
  not(w.reviewExpired) and
  not(w.approvalInFlight)

pure def beginStewardApproval(w: WorkspaceState): WorkspaceState =
  { ...w, approvalInFlight: true, retryReady: true }

pure def canCompleteApprovalFinalized(w: WorkspaceState): bool =
  w.approvalInFlight

pure def completeApprovalFinalized(w: WorkspaceState): WorkspaceState =
  {
    ...w,
    activeSurface: SurfaceConnect,
    approvalInFlight: false,
    reviewLoaded: false,
    reviewDigestMatches: false,
    reviewExpired: false,
    retryReady: false,
    receiptCount: w.receiptCount + 1,
  }

pure def canFailApprovalUnresolved(w: WorkspaceState): bool =
  w.approvalInFlight

pure def failApprovalUnresolved(w: WorkspaceState): WorkspaceState =
  { ...w, approvalInFlight: false, retryReady: true }

pure def canCancelReview(w: WorkspaceState): bool =
  w.reviewLoaded and not(w.approvalInFlight)

pure def cancelReview(w: WorkspaceState): WorkspaceState =
  {
    ...w,
    activeSurface: SurfaceConnect,
    reviewLoaded: false,
    reviewDigestMatches: false,
    reviewExpired: false,
    retryReady: false,
  }
```

### Airgap invariants and journeys

```quint
pure def alwaysStewardOnlyCustody(w: WorkspaceState): bool =
  w.reviewCustody == C::StewardOnly

pure def alwaysApprovalInFlightRequiresValidReview(w: WorkspaceState): bool =
  w.approvalInFlight implies (
    w.ownerAuthenticated and
    w.walletProvisioned and
    not(w.walletFrozen) and
    w.activeSurface == SurfaceApproval and
    w.reviewLoaded and
    w.reviewDigestMatches and
    not(w.reviewExpired)
  )

pure def alwaysPolicyAndCountersValid(w: WorkspaceState): bool =
  w.policyVersion >= 1 and
  w.perOrderCap > 0 and
  w.dailyCap >= w.perOrderCap and
  w.maxSlippageBps >= 0 and
  w.maxSlippageBps < C::fullBps and
  w.receiptCount >= 0

pure def alwaysOwnerRequiredForWalletAndGuardrails(w: WorkspaceState): bool =
  (w.walletProvisioned or w.guardrailsOpen or w.pairingCodeActive) implies w.ownerAuthenticated

pure def alwaysLoginCodeValidWhenAwaiting(w: WorkspaceState): bool =
  (w.accountStatus == AccountAwaitingApproval) implies (w.accountCode >= 100000 and w.accountCode <= 999999)

pure def stepAccountSignOutPreservesReceiptsAndWallet(before: WorkspaceState, via: str, after: WorkspaceState): bool =
  (via == "signOutAccount") implies (
    after.walletProvisioned == before.walletProvisioned and
    after.receiptCount == before.receiptCount and
    after.telegramPaired == before.telegramPaired
  )

pure def stepReceiptsMonotonic(before: WorkspaceState, via: str, after: WorkspaceState): bool =
  after.receiptCount >= before.receiptCount

pure def sometimesSkillCopiedAndTelegramPaired(w: WorkspaceState): bool =
  w.skillCopied and w.telegramPaired

pure def sometimesFullStewardSwapFinalized(w: WorkspaceState): bool =
  w.receiptCount >= 1 and w.walletProvisioned and w.telegramPaired

pure def sometimesRetryAfterUnresolved(w: WorkspaceState): bool =
  w.retryReady and not(w.approvalInFlight) and w.reviewLoaded

pure def sometimesAccountSignedIn(w: WorkspaceState): bool =
  w.accountStatus == AccountSignedIn

pure def sometimesGuardrailsUpdated(w: WorkspaceState): bool =
  w.policyVersion >= 2 and w.guardrailsOpen

pure val eval_witness_sometimesSkillCopiedAndTelegramPaired = (
  ("copySkillPrompt"),
  ("authenticateOwner"),
  ("toggleTelegramPanel"),
  ("generatePairingCode"),
  ("confirmTelegramPaired")
)

pure val eval_witness_sometimesFullStewardSwapFinalized = (
  ("authenticateOwner"),
  ("provisionStewardWallet"),
  ("toggleTelegramPanel"),
  ("generatePairingCode"),
  ("confirmTelegramPaired"),
  ("loadApprovalReview", true),
  ("beginStewardApproval"),
  ("completeApprovalFinalized")
)

pure val eval_witness_sometimesRetryAfterUnresolved = (
  ("authenticateOwner"),
  ("provisionStewardWallet"),
  ("loadApprovalReview", true),
  ("beginStewardApproval"),
  ("failApprovalUnresolved")
)

pure val eval_witness_sometimesAccountSignedIn = (
  ("startTelegramLogin", 123456),
  ("completeTelegramLogin")
)

pure val eval_witness_sometimesGuardrailsUpdated = (
  ("authenticateOwner"),
  ("provisionStewardWallet"),
  ("toggleGuardrailsDialog"),
  ("saveStewardPolicy", 50, 150, 25, false)
)
```
