# Solana Route Verification

Formal model and pure laws for Jupiter `route_v2` exact-input qualification, Orca Whirlpool split validation, ceiling slippage bounds, program SHA-256 provenance, and exact fee/rent simulation checks.

## Story: Qualify only verified Jupiter route_v2 Orca Whirlpool swaps

> As a trader, I want every swap route verified against strict Jupiter `route_v2` and Orca Whirlpool constraints, program provenance hashes, ceiling slippage math, and exact simulation deltas before signing is ever considered.

### Route qualification vocabulary and ceiling minimum output

Only `RouteV2` exact-in swaps over `WhirlpoolV1` (variant 17) or `WhirlpoolV2` (variant 47) pools are accepted. Slippage minimum output uses integer ceiling division over `10000` bps.

```quint
import core as C from "../core"

type RouteDiscriminator = RouteV2 | UnsupportedDiscriminator
type WhirlpoolVariant = WhirlpoolV1 | WhirlpoolV2 | UnsupportedVenue

pure val baseFeeLamports = 5000

pure def minimumOutputCeil(quotedOutput: int, slippageBps: int): int =
  val numerator = quotedOutput * (C::fullBps - slippageBps)
  if (quotedOutput > 0 and slippageBps >= 0 and slippageBps < C::fullBps)
    (numerator + C::fullBps - 1) / C::fullBps
  else
    0

pure def isQualifiedWhirlpoolVariant(poolKind: WhirlpoolVariant): bool =
  poolKind == WhirlpoolV1 or poolKind == WhirlpoolV2

pure def legsSplitValid(
  legCount: int,
  v1: WhirlpoolVariant,
  bps1: int,
  inIdx1: int,
  outIdx1: int,
  v2: WhirlpoolVariant,
  bps2: int,
  inIdx2: int,
  outIdx2: int
): bool =
  if (legCount == 1)
    isQualifiedWhirlpoolVariant(v1) and bps1 == C::fullBps and inIdx1 != outIdx1
  else if (legCount == 2)
    isQualifiedWhirlpoolVariant(v1) and isQualifiedWhirlpoolVariant(v2) and
    bps1 > 0 and bps2 > 0 and bps1 + bps2 == C::fullBps and
    inIdx1 != outIdx1 and inIdx1 == inIdx2 and outIdx1 == outIdx2
  else
    false

pure def isQualifiedRoute(
  disc: RouteDiscriminator,
  isExactIn: bool,
  inputAmount: int,
  quotedOutput: int,
  slippageBps: int,
  platformFeeBps: int,
  positiveSlippageBps: int,
  legCount: int,
  v1: WhirlpoolVariant,
  bps1: int,
  inIdx1: int,
  outIdx1: int,
  v2: WhirlpoolVariant,
  bps2: int,
  inIdx2: int,
  outIdx2: int,
  provenanceValid: bool,
  hasExtraInstructions: bool
): bool =
  disc == RouteV2 and
  isExactIn and
  provenanceValid and
  not(hasExtraInstructions) and
  inputAmount > 0 and
  quotedOutput > 0 and
  slippageBps >= 0 and
  slippageBps < C::fullBps and
  platformFeeBps == 0 and
  positiveSlippageBps == 0 and
  legsSplitValid(legCount, v1, bps1, inIdx1, outIdx1, v2, bps2, inIdx2, outIdx2)

pure def simulationDeltasValid(
  direction: C::SwapDirection,
  inputAmount: int,
  minOut: int,
  priorityFee: int,
  rentRefund: int,
  solDelta: int,
  usdcDelta: int,
  wsolClosed: bool
): bool =
  val expectedFee = baseFeeLamports + priorityFee
  inputAmount > 0 and minOut > 0 and priorityFee >= 0 and rentRefund >= 0 and wsolClosed and (
    if (direction == C::SolToUsdc)
      solDelta + expectedFee - rentRefund == -inputAmount and usdcDelta >= minOut
    else
      usdcDelta == -inputAmount and solDelta + expectedFee - rentRefund >= minOut
  )
```

### Pure qualification laws hold for all inputs

Ceiling minimum output never understates the fractional floor, unsupported discriminators, missing program provenance, non-zero platform fees, extra instructions, and invalid splits are always refused.

```quint
pure def lawMinimumOutputBoundedByQuote(quotedOutput: int, slippageBps: int): bool =
  (quotedOutput > 0 and slippageBps >= 0 and slippageBps < C::fullBps) implies (
    minimumOutputCeil(quotedOutput, slippageBps) >= 1 and
    minimumOutputCeil(quotedOutput, slippageBps) <= quotedOutput and
    minimumOutputCeil(quotedOutput, slippageBps) * C::fullBps >= quotedOutput * (C::fullBps - slippageBps)
  )

pure def lawUnsupportedDiscriminatorRejected(
  inputAmount: int,
  quotedOutput: int,
  slippageBps: int,
  v1: WhirlpoolVariant
): bool =
  not(isQualifiedRoute(
    UnsupportedDiscriminator, true, inputAmount, quotedOutput, slippageBps,
    0, 0, 1, v1, C::fullBps, 0, 1, v1, 0, 0, 1, true, false
  ))

pure def lawUnverifiedProvenanceRejected(
  inputAmount: int,
  quotedOutput: int,
  slippageBps: int,
  v1: WhirlpoolVariant
): bool =
  not(isQualifiedRoute(
    RouteV2, true, inputAmount, quotedOutput, slippageBps,
    0, 0, 1, v1, C::fullBps, 0, 1, v1, 0, 0, 1, false, false
  ))

pure def lawNonZeroFeeOrExtraInstructionRejected(
  platformFeeBps: int,
  hasExtra: bool
): bool =
  (platformFeeBps != 0 or hasExtra) implies not(isQualifiedRoute(
    RouteV2, true, 100, 100, 50,
    platformFeeBps, 0, 1, WhirlpoolV1, C::fullBps, 0, 1, WhirlpoolV1, 0, 0, 1, true, hasExtra
  ))

pure def lawUnclosedWsolFailsSimulation(
  direction: C::SwapDirection,
  inputAmount: int,
  minOut: int,
  solDelta: int,
  usdcDelta: int
): bool =
  not(simulationDeltasValid(direction, inputAmount, minOut, 1000, 2039280, solDelta, usdcDelta, false))
```

### Natural-language swap intent qualification

Natural-language swap requests resolve deterministically to `NlReady`, `NlClarify`, or `NlRejected`. Unambiguous requests over a supported pair with a positive atomic input amount and slippage within `1..500` bps qualify as `NlReady` while `mainnetSendEnabled` remains `false` by default; ambiguous requests require clarification; unsupported pairs, out-of-range slippage, or mainnet send attempts are rejected.

```quint
type NlIntentStatus = NlReady | NlClarify | NlRejected

pure val minNlSlippageBps = 1
pure val maxNlSlippageBps = 500
pure val defaultMainnetSendEnabled = false

pure def qualifyNlSwapIntent(
  ambiguous: bool,
  supportedPair: bool,
  inputAmount: int,
  slippageBps: int,
  mainnetSendEnabled: bool
): NlIntentStatus =
  if (mainnetSendEnabled)
    NlRejected
  else if (ambiguous)
    NlClarify
  else if (
    supportedPair and
    inputAmount > 0 and
    slippageBps >= minNlSlippageBps and
    slippageBps <= maxNlSlippageBps
  )
    NlReady
  else
    NlRejected

pure def lawNlIntentAmbiguousClarifies(
  supportedPair: bool,
  inputAmount: int,
  slippageBps: int
): bool =
  qualifyNlSwapIntent(true, supportedPair, inputAmount, slippageBps, defaultMainnetSendEnabled) == NlClarify

pure def lawNlIntentMainnetSendRejected(
  ambiguous: bool,
  supportedPair: bool,
  inputAmount: int,
  slippageBps: int
): bool =
  not(defaultMainnetSendEnabled) and
  qualifyNlSwapIntent(ambiguous, supportedPair, inputAmount, slippageBps, true) == NlRejected

pure def lawNlIntentReadyRequiresBounds(
  ambiguous: bool,
  supportedPair: bool,
  inputAmount: int,
  slippageBps: int,
  mainnetSendEnabled: bool
): bool =
  (qualifyNlSwapIntent(ambiguous, supportedPair, inputAmount, slippageBps, mainnetSendEnabled) == NlReady) implies (
    not(mainnetSendEnabled) and
    not(ambiguous) and
    supportedPair and
    inputAmount > 0 and
    slippageBps >= minNlSlippageBps and
    slippageBps <= maxNlSlippageBps
  )
```

## Story: Gate local fixture verification on SHA-256 program provenance

> As an operator, I want the offline chain loader to refuse route simulation until both Jupiter and Orca Whirlpool ELF binaries pass SHA-256 provenance verification.

### Provenance gate state machine

A fixture verifier starts unverified, verifies program ELF SHA-256 digests, and only then accepts qualified routes whose simulation satisfies exact fee, rent, and minimum-output checks.

```quint
type VerifierState = {
  provenanceVerified: bool,
  direction: C::SwapDirection,
  qualifiedQuotes: int,
  passedSimulations: int,
  currentQuoteSimulated: bool,
  lastMinOutput: int,
  lastSimulatedOutput: int,
}

pure val initial: VerifierState = {
  provenanceVerified: false,
  direction: C::SolToUsdc,
  qualifiedQuotes: 0,
  passedSimulations: 0,
  currentQuoteSimulated: false,
  lastMinOutput: 0,
  lastSimulatedOutput: 0,
}

pure val quotedValues = Set(100, 500, 10000)
pure val slippageValues = Set(0, 50, 100)
pure val outputValues = Set(100, 498, 9950, 10000)
pure val dirValues = Set(C::SolToUsdc, C::UsdcToSol)

pure def canVerifyProvenance(v: VerifierState, jupiterHashOk: bool, whirlpoolHashOk: bool, dir: C::SwapDirection): bool =
  not(v.provenanceVerified) and jupiterHashOk and whirlpoolHashOk

pure def verifyProvenance(v: VerifierState, jupiterHashOk: bool, whirlpoolHashOk: bool, dir: C::SwapDirection): VerifierState =
  { ...v, provenanceVerified: true, direction: dir }

pure def canQualifyQuote(v: VerifierState, quoted: int, slippage: int): bool =
  v.provenanceVerified and quoted > 0 and slippage >= 0 and slippage < C::fullBps

pure def qualifyQuote(v: VerifierState, quoted: int, slippage: int): VerifierState =
  val minOut = minimumOutputCeil(quoted, slippage)
  { ...v, qualifiedQuotes: v.qualifiedQuotes + 1, currentQuoteSimulated: false, lastMinOutput: minOut, lastSimulatedOutput: 0 }

pure def canRecordSimulation(v: VerifierState, output: int, wsolClosed: bool): bool =
  v.provenanceVerified and v.qualifiedQuotes > 0 and wsolClosed and output >= v.lastMinOutput and v.lastMinOutput > 0

pure def recordSimulation(v: VerifierState, output: int, wsolClosed: bool): VerifierState =
  { ...v, passedSimulations: v.passedSimulations + 1, currentQuoteSimulated: true, lastSimulatedOutput: output }

pure def alwaysNoSimulationWithoutProvenance(v: VerifierState): bool =
  not(v.provenanceVerified) implies (v.qualifiedQuotes == 0 and v.passedSimulations == 0 and not(v.currentQuoteSimulated))

pure def alwaysCountsNonNegative(v: VerifierState): bool =
  v.qualifiedQuotes >= 0 and v.passedSimulations >= 0 and v.lastMinOutput >= 0 and v.lastSimulatedOutput >= 0

pure def alwaysCurrentSimulationMeetsMinOutput(v: VerifierState): bool =
  v.currentQuoteSimulated implies (v.qualifiedQuotes > 0 and v.passedSimulations > 0 and v.lastMinOutput > 0 and v.lastSimulatedOutput >= v.lastMinOutput)

pure def stepProvenanceNeverRevoked(before: VerifierState, after: VerifierState): bool =
  before.provenanceVerified implies after.provenanceVerified

pure def sometimesSimulationPassed(v: VerifierState): bool =
  v.currentQuoteSimulated and v.passedSimulations >= 1
```
