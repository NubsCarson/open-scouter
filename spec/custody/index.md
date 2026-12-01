# Steward Custody

Formal model for Steward-only agent wallet custody, secret isolation, owner-only policy updates, fail-closed 3-way policy evaluation, and governed Solana signing grants.

## Story: Isolate custody secrets and provision a Steward-only wallet

> As a wallet owner, I want Steward to own every managed Solana signing key, keep master passwords and wallet seeds statically isolated from public views, and reject any non-Steward custody path.

### Custody secrets, public projection, and initial vault state

Master passwords and wallet seeds are `Secret*` types. Only `declassifyPubkey` may project a public wallet address. The `PublicCustodyView` and emitted `CustodyEffect` carry zero secret fields.

```quint
import core as C from "../core"

type SecretMasterPassword = str
type SecretWalletSeed = str

type VaultStatus = VaultUninitialized | VaultProvisioned | VaultFrozen

type CustodyEffect =
  | AuditPolicyUpdated({ version: int })
  | AuditStewardSigned({ digest: str, amount: int })

type CustodyState = {
  custody: C::CustodyMode,
  status: VaultStatus,
  masterPassword: SecretMasterPassword,
  encryptedSeed: SecretWalletSeed,
  pubkey: str,
  policyVersion: int,
  perOrderCap: int,
  dailyCap: int,
  dailySpent: int,
  maxSlippageBps: int,
  autoApproveThreshold: int,
  requireBrowserApproval: bool,
  signedCount: int,
  lastSignedDigest: str,
}

type CustodyStep = { state: CustodyState, out: List[CustodyEffect] }

type PublicCustodyView = {
  custody: C::CustodyMode,
  status: VaultStatus,
  pubkey: str,
  policyVersion: int,
  perOrderCap: int,
  dailyCap: int,
  dailySpent: int,
  maxSlippageBps: int,
  autoApproveThreshold: int,
  requireBrowserApproval: bool,
  signedCount: int,
  lastSignedDigest: str,
}

pure def declassifyPubkey(seed: SecretWalletSeed): str = seed

pure def publicView(s: CustodyState): PublicCustodyView = {
  custody: s.custody,
  status: s.status,
  pubkey: s.pubkey,
  policyVersion: s.policyVersion,
  perOrderCap: s.perOrderCap,
  dailyCap: s.dailyCap,
  dailySpent: s.dailySpent,
  maxSlippageBps: s.maxSlippageBps,
  autoApproveThreshold: s.autoApproveThreshold,
  requireBrowserApproval: s.requireBrowserApproval,
  signedCount: s.signedCount,
  lastSignedDigest: s.lastSignedDigest,
}

pure val initial: CustodyState = {
  custody: C::StewardOnly,
  status: VaultUninitialized,
  masterPassword: "",
  encryptedSeed: "",
  pubkey: "",
  policyVersion: 1,
  perOrderCap: 100,
  dailyCap: 300,
  dailySpent: 0,
  maxSlippageBps: 50,
  autoApproveThreshold: 0,
  requireBrowserApproval: true,
  signedCount: 0,
  lastSignedDigest: "",
}
```

### Steward fail-closed 3-way policy evaluation

Any hard policy violation returns `PolicyRejected`. Only requests passing every hard check either return `PolicyRequiresManualApproval` (default when `autoApproveThreshold == 0` or `requireBrowserApproval == true`) or `PolicyApproved`.

```quint
pure def evaluateStewardPolicy(
  s: CustodyState,
  amount: int,
  slippageBps: int,
  programAllowed: bool,
  assetAllowed: bool,
  venueAllowed: bool
): C::PolicyOutcome =
  if (
    s.status != VaultProvisioned or
    not(programAllowed) or
    not(assetAllowed) or
    not(venueAllowed) or
    amount <= 0 or
    amount > s.perOrderCap or
    s.dailySpent + amount > s.dailyCap or
    slippageBps < 0 or
    slippageBps > s.maxSlippageBps
  )
    C::PolicyRejected
  else if (s.requireBrowserApproval or amount > s.autoApproveThreshold)
    C::PolicyRequiresManualApproval
  else
    C::PolicyApproved
```

## Story: Restrict provisioning, policy writes, freeze, and signing to the authenticated owner

> As a wallet owner, I want only my authenticated browser session to provision my Steward wallet, update trading policy caps, freeze or unfreeze custody, and authorize governed Solana signing grants. Chat agents must never perform any of these actions.

### Authenticated Steward transitions

Every state mutation requires an explicit authenticated `by: C::Actor` supplied outside untrusted inputs. Only `BrowserOwner` may provision, mutate policy, freeze/unfreeze, or authorize a governed signing grant; only `ChainWorld` resets the daily spending window.

```quint
pure val seedValues = Set("seed-a", "seed-b")
pure val passwordValues = Set("secret-passphrase-24-chars")
pure val amountValues = Set(0, 10, 50, 100, 200)
pure val slippageBpsValues = Set(0, 50, 100)
pure val perOrderCapValues = Set(50, 100, 150)
pure val dailyCapValues = Set(100, 300, 500)
pure val maxSlippageBpsValues = Set(25, 50, 100)
pure val autoApproveThresholdValues = Set(0, 25, 100)
pure val planDigestValues = Set("", "digest-1", "digest-2")
pure val grantDigestValues = Set("", "digest-1", "digest-2")

pure def canProvisionVault(s: CustodyState, seed: SecretWalletSeed, password: SecretMasterPassword, by: C::Actor): bool =
  by == C::BrowserOwner and s.status == VaultUninitialized and s.custody == C::StewardOnly

pure def provisionVault(s: CustodyState, seed: SecretWalletSeed, password: SecretMasterPassword, by: C::Actor): CustodyStep =
  {
    state: {
      ...s,
      status: VaultProvisioned,
      masterPassword: password,
      encryptedSeed: seed,
      pubkey: declassifyPubkey(seed),
    },
    out: List(),
  }

pure def canUpdatePolicy(
  s: CustodyState,
  perOrderCap: int,
  dailyCap: int,
  maxSlippageBps: int,
  autoApproveThreshold: int,
  requireBrowserApproval: bool,
  by: C::Actor
): bool =
  C::canMutateStewardPolicy(by) and
  s.status != VaultUninitialized and
  perOrderCap > 0 and
  dailyCap >= perOrderCap and
  dailyCap >= s.dailySpent and
  maxSlippageBps >= 0 and
  maxSlippageBps < C::fullBps and
  autoApproveThreshold >= 0 and
  autoApproveThreshold <= perOrderCap

pure def updatePolicy(
  s: CustodyState,
  perOrderCap: int,
  dailyCap: int,
  maxSlippageBps: int,
  autoApproveThreshold: int,
  requireBrowserApproval: bool,
  by: C::Actor
): CustodyStep =
  val nextVersion = s.policyVersion + 1
  {
    state: {
      ...s,
      policyVersion: nextVersion,
      perOrderCap: perOrderCap,
      dailyCap: dailyCap,
      maxSlippageBps: maxSlippageBps,
      autoApproveThreshold: autoApproveThreshold,
      requireBrowserApproval: requireBrowserApproval,
    },
    out: List(AuditPolicyUpdated({ version: nextVersion })),
  }

pure def canFreezeVault(s: CustodyState, by: C::Actor): bool =
  by == C::BrowserOwner and s.status == VaultProvisioned

pure def freezeVault(s: CustodyState, by: C::Actor): CustodyStep =
  { state: { ...s, status: VaultFrozen }, out: List() }

pure def canUnfreezeVault(s: CustodyState, by: C::Actor): bool =
  by == C::BrowserOwner and s.status == VaultFrozen

pure def unfreezeVault(s: CustodyState, by: C::Actor): CustodyStep =
  { state: { ...s, status: VaultProvisioned }, out: List() }

pure def canAuthorizeStewardSign(
  s: CustodyState,
  planDigest: str,
  grantDigest: str,
  amount: int,
  slippageBps: int,
  programAllowed: bool,
  assetAllowed: bool,
  venueAllowed: bool,
  by: C::Actor
): bool =
  C::canAuthorizeStewardSign(by, s.custody) and
  s.status == VaultProvisioned and
  planDigest != "" and
  planDigest == grantDigest and
  evaluateStewardPolicy(s, amount, slippageBps, programAllowed, assetAllowed, venueAllowed) != C::PolicyRejected

pure def authorizeStewardSign(
  s: CustodyState,
  planDigest: str,
  grantDigest: str,
  amount: int,
  slippageBps: int,
  programAllowed: bool,
  assetAllowed: bool,
  venueAllowed: bool,
  by: C::Actor
): CustodyStep =
  {
    state: {
      ...s,
      dailySpent: s.dailySpent + amount,
      signedCount: s.signedCount + 1,
      lastSignedDigest: grantDigest,
    },
    out: List(AuditStewardSigned({ digest: grantDigest, amount: amount })),
  }

pure def canResetDailySpend(s: CustodyState, by: C::Actor): bool =
  by == C::ChainWorld and s.dailySpent > 0

pure def resetDailySpend(s: CustodyState, by: C::Actor): CustodyStep =
  { state: { ...s, dailySpent: 0 }, out: List() }
```

### Custody invariants, step guarantees, and reachability witnesses

```quint
pure def alwaysCustodyIsStewardOnly(s: CustodyState): bool =
  s.custody == C::StewardOnly

pure def alwaysPolicyCapsConsistent(s: CustodyState): bool =
  s.policyVersion >= 1 and
  s.perOrderCap > 0 and
  s.dailyCap >= s.perOrderCap and
  s.dailySpent >= 0 and
  s.dailySpent <= s.dailyCap and
  s.maxSlippageBps >= 0 and
  s.maxSlippageBps < C::fullBps and
  s.autoApproveThreshold >= 0 and
  s.autoApproveThreshold <= s.perOrderCap and
  s.signedCount >= 0

pure def alwaysUninitializedHasNoActivity(s: CustodyState): bool =
  s.status == VaultUninitialized implies (s.dailySpent == 0 and s.signedCount == 0 and s.lastSignedDigest == "")

pure def alwaysSignedHasNonEmptyDigest(s: CustodyState): bool =
  s.signedCount > 0 implies s.lastSignedDigest != ""

pure def stepFrozenOrUninitializedNeverSigns(before: CustodyState, via: str, after: CustodyState, out: List[CustodyEffect]): bool =
  (before.status != VaultProvisioned) implies (after.signedCount == before.signedCount)

pure def stepPolicyVersionNeverRegresses(before: CustodyState, via: str, after: CustodyState): bool =
  after.policyVersion >= before.policyVersion

pure def stepSignEmitsAuditEffect(before: CustodyState, via: str, after: CustodyState, out: List[CustodyEffect]): bool =
  (via == "authorizeStewardSign") implies (
    after.signedCount == before.signedCount + 1 and
    after.dailySpent > before.dailySpent and
    out.length() == 1
  )

pure def lawChatNeverAuthorizesSign(
  s: CustodyState,
  planDigest: str,
  amount: int,
  slippageBps: int
): bool =
  not(canAuthorizeStewardSign(s, planDigest, planDigest, amount, slippageBps, true, true, true, C::ChatAgent))

pure def lawChatNeverEditsPolicy(
  s: CustodyState,
  perOrderCap: int,
  dailyCap: int,
  maxSlippageBps: int
): bool =
  not(canUpdatePolicy(s, perOrderCap, dailyCap, maxSlippageBps, 0, true, C::ChatAgent))

pure def sometimesProvisioned(s: CustodyState): bool =
  s.status == VaultProvisioned

pure def sometimesStewardSigned(s: CustodyState): bool =
  s.signedCount >= 1

pure def sometimesFrozen(s: CustodyState): bool =
  s.status == VaultFrozen

pure def sometimesPolicyUpdated(s: CustodyState): bool =
  s.policyVersion >= 2
```
