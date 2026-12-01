# Open Scouter Core

Canonical domain vocabulary and cross-boundary safety invariants shared across Solana route verification, Steward custody, the durable swap ledger, authentication, the Eliza agent, and the browser workspace.

## Story: Share one verified trading and custody vocabulary

> As an Open Scouter integrator, I want canonical types for actors, assets, swap directions, custody mode, policy decisions, and action states so every package enforces the same boundaries.

### Actors, assets, directions, and Steward-only custody are closed enumerations

Only three actors interact with the system: the chat agent, the authenticated browser owner, and the chain world. Swaps operate over native SOL and canonical USDC in two directions. Every managed wallet uses Steward custody; chat actors are never permitted to authorize signing or mutate Steward policies.

```quint
type Actor = ChatAgent | BrowserOwner | ChainWorld
type Asset = Sol | Usdc
type SwapDirection = SolToUsdc | UsdcToSol
type CustodyMode = StewardOnly | UnsupportedCustody
type PolicyOutcome = PolicyApproved | PolicyRequiresManualApproval | PolicyRejected
type ActionLifecycle = ActionSigned | ActionUnknown | ActionFinalized | ActionFailed | ActionExpiredUnlanded

pure val fullBps = 10000
pure val planTtlSeconds = 120
pure val maxSendAttempts = 3

pure def inputAssetOf(direction: SwapDirection): Asset =
  if (direction == SolToUsdc) Sol else Usdc

pure def outputAssetOf(direction: SwapDirection): Asset =
  if (direction == SolToUsdc) Usdc else Sol

pure def canAuthorizeStewardSign(actor: Actor, custody: CustodyMode): bool =
  actor == BrowserOwner and custody == StewardOnly

pure def canMutateStewardPolicy(actor: Actor): bool =
  actor == BrowserOwner

pure def isTerminalAction(lifecycle: ActionLifecycle): bool =
  lifecycle == ActionFinalized or lifecycle == ActionFailed or lifecycle == ActionExpiredUnlanded

pure def lawDirectionPairsDistinctAssets(direction: SwapDirection): bool =
  inputAssetOf(direction) != outputAssetOf(direction)

pure def lawChatAgentNeverAuthorizesSign(custody: CustodyMode): bool =
  not(canAuthorizeStewardSign(ChatAgent, custody))

pure def lawOnlyBrowserOwnerMutatesPolicy(actor: Actor): bool =
  canMutateStewardPolicy(actor) iff actor == BrowserOwner

pure def lawOnlyBrowserOwnerAuthorizesSign(actor: Actor, custody: CustodyMode): bool =
  canAuthorizeStewardSign(actor, custody) implies (actor == BrowserOwner and custody == StewardOnly)

pure def lawUnsupportedCustodyNeverSigns(actor: Actor): bool =
  not(canAuthorizeStewardSign(actor, UnsupportedCustody))

pure def lawSignedAndUnknownAreNotTerminal(lifecycle: ActionLifecycle): bool =
  (lifecycle == ActionSigned or lifecycle == ActionUnknown) implies not(isTerminalAction(lifecycle))
```
