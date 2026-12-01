# Trading Agent and Telegram Transport

Formal model for bounded agent turns, secret isolation for bot tokens and pairing inputs, Steward PR #932 sender authorization (`read` vs `propose` owner-DM-only), read-only photo handling, read-only market research (`ActionMarketRead`) and portfolio inspection (`ActionPortfolioRead`), receipt-backed PGlite memory writes, read-only streaming previews, and crash-safe delivery recovery.

## Story: Isolate agent secrets, enforce sender authorization, and require receipts for memory writes

> As a Telegram user, I want pairing inputs and bot tokens excluded from model context, unknown senders rejected fail-closed, photo turns kept strictly read-only, memory writes confirmed only after a durable PGlite receipt, and queued deliveries preserved across restarts.

### Agent actors, secrets, effects, and model visibility

`SecretBotToken` and `SecretPairingInput` are secret types. `ModelSeen` and `AgentEffect` contain zero secret fields, so `check` proves secrets never enter model context or outgoing replies.

```quint
type Actor = Person | Agent | World
type TurnPhase = TurnIdle | TurnPlanning | TurnDone
type SenderRole = SenderUnknown | SenderUser | SenderOwnerDm
type ActionKind =
  | ActionReply
  | ActionMemoryRead
  | ActionMemoryWrite
  | ActionProposeQuote
  | ActionCheckStatus
  | ActionReadPolicy
  | ActionMarketRead
  | ActionPortfolioRead

type SecretBotToken = str
type SecretPairingInput = str

pure val maxTurnActions = 4

type AgentEffect =
  | SentReply({ label: str })
  | ProposedQuote({ reviewTag: str })
  | SavedFact({ totalFacts: int })

type ModelSeen = {
  phase: TurnPhase,
  budget: int,
  senderRole: SenderRole,
  isPhotoTurn: bool,
  sanitizedPrompt: str,
  factCount: int,
  hasMemoryReceipt: bool,
}

type AgentState = {
  phase: TurnPhase,
  budget: int,
  senderRole: SenderRole,
  isPhotoTurn: bool,
  explicitMemoryWrite: bool,
  hasMemoryReceipt: bool,
  streamPreviewAllowed: bool,
  sanitizedPrompt: str,
  botToken: SecretBotToken,
  lastRawPairing: SecretPairingInput,
  factCount: int,
  proposedQuotes: int,
  previewCount: int,
  requestSeq: int,
  pending: List[AgentEffect],
  delivered: int,
}

type AgentStep = { state: AgentState, out: List[AgentEffect] }

pure def modelSeen(s: AgentState): ModelSeen = {
  phase: s.phase,
  budget: s.budget,
  senderRole: s.senderRole,
  isPhotoTurn: s.isPhotoTurn,
  sanitizedPrompt: s.sanitizedPrompt,
  factCount: s.factCount,
  hasMemoryReceipt: s.hasMemoryReceipt,
}

pure val initial: AgentState = {
  phase: TurnIdle,
  budget: 0,
  senderRole: SenderUnknown,
  isPhotoTurn: false,
  explicitMemoryWrite: false,
  hasMemoryReceipt: false,
  streamPreviewAllowed: false,
  sanitizedPrompt: "",
  botToken: "",
  lastRawPairing: "",
  factCount: 0,
  proposedQuotes: 0,
  previewCount: 0,
  requestSeq: 0,
  pending: List(),
  delivered: 0,
}
```

### Bounded turn lifecycle, sender authorization, receipt gating, and crash recovery

```quint
pure val roleValues = Set(SenderUnknown, SenderUser, SenderOwnerDm)
pure val rawPairingValues = Set("link-secret-1")
pure val deliveryValues = Set(1, 2, 3)

pure def canBeginTurn(
  s: AgentState,
  role: SenderRole,
  isPhoto: bool,
  isPairingCmd: bool,
  rawPairing: SecretPairingInput,
  wantWrite: bool,
  wantStream: bool,
  by: Actor
): bool =
  by == Person and
  (s.phase == TurnIdle or s.phase == TurnDone) and
  role != SenderUnknown

pure def beginTurn(
  s: AgentState,
  role: SenderRole,
  isPhoto: bool,
  isPairingCmd: bool,
  rawPairing: SecretPairingInput,
  wantWrite: bool,
  wantStream: bool,
  by: Actor
): AgentStep =
  val effectiveWrite = wantWrite and not(isPhoto) and not(isPairingCmd) and role == SenderOwnerDm
  val effectiveStream = wantStream and not(effectiveWrite) and not(isPairingCmd)
  val prompt = if (isPairingCmd) "/start" else if (isPhoto) "photo-evidence" else "user-message"
  {
    state: {
      ...s,
      phase: TurnPlanning,
      budget: maxTurnActions,
      senderRole: role,
      isPhotoTurn: isPhoto,
      explicitMemoryWrite: effectiveWrite,
      hasMemoryReceipt: false,
      streamPreviewAllowed: effectiveStream,
      sanitizedPrompt: prompt,
      lastRawPairing: if (isPairingCmd) rawPairing else s.lastRawPairing,
      requestSeq: s.requestSeq + 1,
    },
    out: List(),
  }

pure def canCommitMemoryReceipt(s: AgentState, by: Actor): bool =
  by == World and
  s.phase == TurnPlanning and
  s.senderRole == SenderOwnerDm and
  not(s.isPhotoTurn) and
  s.explicitMemoryWrite and
  not(s.hasMemoryReceipt)

pure def commitMemoryReceipt(s: AgentState, by: Actor): AgentStep =
  val nextFacts = s.factCount + 1
  val effects = List(SavedFact({ totalFacts: nextFacts }))
  {
    state: {
      ...s,
      hasMemoryReceipt: true,
      factCount: nextFacts,
      pending: s.pending.concat(effects),
    },
    out: effects,
  }

pure def canEmitStreamPreview(s: AgentState, by: Actor): bool =
  by == Agent and
  s.phase == TurnPlanning and
  s.budget > 0 and
  s.streamPreviewAllowed and
  not(s.explicitMemoryWrite)

pure def emitStreamPreview(s: AgentState, by: Actor): AgentStep =
  val nextBudget = s.budget - 1
  {
    state: {
      ...s,
      budget: nextBudget,
      phase: if (nextBudget == 0) TurnDone else TurnPlanning,
      previewCount: s.previewCount + 1,
    },
    out: List(),
  }

pure def actionAllowedForTurn(s: AgentState, kind: ActionKind): bool =
  if (s.senderRole == SenderUnknown)
    false
  else if (kind == ActionMemoryWrite)
    s.senderRole == SenderOwnerDm and not(s.isPhotoTurn) and s.explicitMemoryWrite and s.hasMemoryReceipt
  else if (kind == ActionProposeQuote)
    s.senderRole == SenderOwnerDm and not(s.isPhotoTurn)
  else if (kind == ActionReply)
    (not(s.explicitMemoryWrite) or s.hasMemoryReceipt)
  else
    true

pure def canExecuteAction(s: AgentState, kind: ActionKind, by: Actor): bool =
  by == Agent and
  s.phase == TurnPlanning and
  s.budget > 0 and
  actionAllowedForTurn(s, kind)

pure def executeAction(s: AgentState, kind: ActionKind, by: Actor): AgentStep =
  val nextBudget = s.budget - 1
  val effects =
    if (kind == ActionProposeQuote) List(ProposedQuote({ reviewTag: "review" }))
    else if (kind == ActionReply) List(SentReply({ label: if (s.hasMemoryReceipt) "memory-confirmed" else "reply" }))
    else if (kind == ActionMemoryWrite) List(SentReply({ label: "memory-confirmed" }))
    else List()
  val nextPhase =
    if (kind == ActionReply or kind == ActionMemoryWrite or nextBudget == 0) TurnDone
    else TurnPlanning
  {
    state: {
      ...s,
      budget: nextBudget,
      phase: nextPhase,
      proposedQuotes: if (kind == ActionProposeQuote) s.proposedQuotes + 1 else s.proposedQuotes,
      pending: s.pending.concat(effects),
    },
    out: effects,
  }

pure def canFinishTurn(s: AgentState, by: Actor): bool =
  by == Agent and s.phase == TurnPlanning

pure def finishTurn(s: AgentState, by: Actor): AgentStep =
  { state: { ...s, phase: TurnDone }, out: List() }

pure def canAcknowledgeDelivery(s: AgentState, delivery: int, by: Actor): bool =
  by == World and s.pending.length() > 0 and delivery == s.delivered + 1

pure def acknowledgeDelivery(s: AgentState, delivery: int, by: Actor): AgentStep =
  {
    state: {
      ...s,
      pending: s.pending.removeAt(0),
      delivered: s.delivered + 1,
    },
    out: List(),
  }

pure def canRestartWorker(s: AgentState, by: Actor): bool =
  by == World

pure def restartWorker(s: AgentState, by: Actor): AgentStep =
  {
    state: {
      ...s,
      phase: TurnIdle,
      budget: 0,
      senderRole: SenderUnknown,
      isPhotoTurn: false,
      explicitMemoryWrite: false,
      hasMemoryReceipt: false,
      streamPreviewAllowed: false,
      sanitizedPrompt: "",
    },
    out: List(),
  }
```

### Agent invariants, step rules, and witnesses

```quint
pure def alwaysBudgetAndCountersValid(s: AgentState): bool =
  s.budget >= 0 and
  s.budget <= maxTurnActions and
  s.factCount >= 0 and
  s.proposedQuotes >= 0 and
  s.previewCount >= 0 and
  s.requestSeq >= 0 and
  s.delivered >= 0

pure def alwaysPhotoTurnReadOnly(s: AgentState): bool =
  s.isPhotoTurn implies (not(s.explicitMemoryWrite) and not(s.hasMemoryReceipt))

pure def alwaysWriteTurnNeverStreamsPreview(s: AgentState): bool =
  s.explicitMemoryWrite implies not(s.streamPreviewAllowed)

pure def alwaysUnknownSenderNeverInPlanning(s: AgentState): bool =
  s.phase == TurnPlanning implies s.senderRole != SenderUnknown

pure def alwaysMemoryReceiptRequiresOwnerDmWrite(s: AgentState): bool =
  s.hasMemoryReceipt implies (s.senderRole == SenderOwnerDm and s.explicitMemoryWrite and not(s.isPhotoTurn) and s.factCount >= 1)

pure def stepRestartPreservesDurableHistory(before: AgentState, via: str, after: AgentState, out: List[AgentEffect]): bool =
  (via == "restartWorker") implies (
    after.factCount == before.factCount and
    after.delivered == before.delivered and
    after.requestSeq == before.requestSeq and
    after.pending == before.pending and
    out.length() == 0
  )

pure def stepPhotoTurnNeverIncreasesFactsOrQuotes(before: AgentState, via: str, after: AgentState, out: List[AgentEffect]): bool =
  before.isPhotoTurn implies (
    after.factCount == before.factCount and
    after.proposedQuotes == before.proposedQuotes
  )

pure def stepMonotonicDeliveryAndFacts(before: AgentState, via: str, after: AgentState, out: List[AgentEffect]): bool =
  after.factCount >= before.factCount and
  after.delivered >= before.delivered and
  after.requestSeq >= before.requestSeq

pure def lawUnknownSenderDeniedAllActions(s: AgentState, kind: ActionKind): bool =
  (s.senderRole == SenderUnknown) implies not(actionAllowedForTurn(s, kind))

pure def lawPhotoTurnDeniedProposeAndMemoryWrite(s: AgentState): bool =
  s.isPhotoTurn implies (
    not(actionAllowedForTurn(s, ActionMemoryWrite)) and
    not(actionAllowedForTurn(s, ActionProposeQuote))
  )

pure def lawResearchActionsReadOnlyAllowed(s: AgentState): bool =
  (s.senderRole != SenderUnknown) implies (
    actionAllowedForTurn(s, ActionMarketRead) and
    actionAllowedForTurn(s, ActionPortfolioRead)
  )

pure def sometimesReceiptBackedFactSaved(s: AgentState): bool =
  s.factCount >= 1 and s.delivered >= 1

pure def sometimesQuoteProposed(s: AgentState): bool =
  s.proposedQuotes >= 1

pure def sometimesStreamedPreview(s: AgentState): bool =
  s.previewCount >= 1

pure def sometimesRestartedWithDelivered(s: AgentState): bool =
  s.phase == TurnIdle and s.delivered >= 1

pure val eval_witness_sometimesReceiptBackedFactSaved = (
  ("beginTurn", SenderOwnerDm, false, false, "link-secret-1", true, false, Person),
  ("commitMemoryReceipt", World),
  ("executeAction", ActionMemoryWrite, Agent),
  ("acknowledgeDelivery", 1, World)
)

pure val eval_witness_sometimesRestartedWithDelivered = (
  ("beginTurn", SenderOwnerDm, false, false, "link-secret-1", true, false, Person),
  ("commitMemoryReceipt", World),
  ("acknowledgeDelivery", 1, World),
  ("restartWorker", World)
)

pure val eval_witness_sometimesQuoteProposed = (
  ("beginTurn", SenderOwnerDm, false, false, "link-secret-1", false, false, Person),
  ("executeAction", ActionProposeQuote, Agent)
)

pure val eval_witness_sometimesStreamedPreview = (
  ("beginTurn", SenderUser, false, false, "link-secret-1", false, true, Person),
  ("emitStreamPreview", Agent)
)
```
