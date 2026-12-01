# Telegram Browser Login

Formal state machine for `/login` single-use links, six-digit browser confirmation in Telegram, one-hour revocable browser sessions, and suspended-account rejection.

## Story: Confirm browser sign-in in Telegram and enforce permanent session revocation

> As an account owner, I want `/login` to require an explicit Telegram confirmation matching a six-digit browser code, revoke prior pending links on reissue, reject suspended accounts, and permanently invalidate signed-out browser sessions.

### Login secrets, lifecycle states, and public projection

Link tokens, browser secrets, and session tokens are `Secret*` types that cannot reach `PublicLoginView`.

```quint
import core as C from "../core"

type SecretLinkToken = str
type SecretBrowserSecret = str
type SecretSessionToken = str

type LoginStatus =
  | LoginNone
  | LoginIssued
  | LoginPending
  | LoginApproved
  | LoginDenied
  | LoginRevoked
  | LoginFailed
  | LoginConsumed

pure val loginLinkTtlSeconds = 300
pure val sessionTtlSeconds = 3600

type LoginState = {
  now: int,
  accountActive: bool,
  telegramId: int,
  linkStatus: LoginStatus,
  linkToken: SecretLinkToken,
  browserSecret: SecretBrowserSecret,
  confirmationCode: int,
  linkExpiresAt: int,
  usedEventIds: Set[int],
  sessionActive: bool,
  sessionRevoked: bool,
  sessionToken: SecretSessionToken,
  sessionExpiresAt: int,
  sessionsIssued: int,
}

type PublicLoginView = {
  now: int,
  accountActive: bool,
  linkStatus: LoginStatus,
  confirmationCode: int,
  sessionActive: bool,
  sessionRevoked: bool,
  sessionsIssued: int,
}

pure def publicLoginView(s: LoginState): PublicLoginView = {
  now: s.now,
  accountActive: s.accountActive,
  linkStatus: s.linkStatus,
  confirmationCode: s.confirmationCode,
  sessionActive: s.sessionActive,
  sessionRevoked: s.sessionRevoked,
  sessionsIssued: s.sessionsIssued,
}

pure def isSessionValid(s: LoginState): bool =
  s.sessionActive and not(s.sessionRevoked) and s.accountActive and s.now < s.sessionExpiresAt

pure val initial: LoginState = {
  now: 1000,
  accountActive: true,
  telegramId: 101,
  linkStatus: LoginNone,
  linkToken: "",
  browserSecret: "",
  confirmationCode: 0,
  linkExpiresAt: 0,
  usedEventIds: Set(),
  sessionActive: false,
  sessionRevoked: false,
  sessionToken: "",
  sessionExpiresAt: 0,
  sessionsIssued: 0,
}
```

### Login issuance, confirmation, exchange, revocation, and account status transitions

```quint
pure val eventIdValues = Set(1, 2, 3)
pure val tokenValues = Set("link-1", "link-2")
pure val bSecretValues = Set("bsec-1", "bsec-2")
pure val sTokenValues = Set("sess-1", "sess-2")
pure val codeValues = Set(123456, 654321)
pure val tgIdValues = Set(101, 202)
pure val deltaValues = Set(60, 300, 3600)

pure def canIssueLoginLink(
  s: LoginState,
  tgId: int,
  eventId: int,
  token: SecretLinkToken,
  by: C::Actor
): bool =
  by == C::ChatAgent and
  s.accountActive and
  tgId == s.telegramId and
  eventId > 0 and
  not(s.usedEventIds.contains(eventId))

pure def issueLoginLink(
  s: LoginState,
  tgId: int,
  eventId: int,
  token: SecretLinkToken,
  by: C::Actor
): LoginState =
  {
    ...s,
    linkStatus: LoginIssued,
    linkToken: token,
    browserSecret: "",
    confirmationCode: 0,
    linkExpiresAt: s.now + loginLinkTtlSeconds,
    usedEventIds: s.usedEventIds.union(Set(eventId)),
  }

pure def canBeginBrowserLogin(
  s: LoginState,
  bSecret: SecretBrowserSecret,
  code: int,
  tokenMatches: bool,
  by: C::Actor
): bool =
  by == C::BrowserOwner and
  s.accountActive and
  s.linkStatus == LoginIssued and
  s.now < s.linkExpiresAt and
  tokenMatches and
  code >= 100000 and
  code <= 999999

pure def beginBrowserLogin(
  s: LoginState,
  bSecret: SecretBrowserSecret,
  code: int,
  tokenMatches: bool,
  by: C::Actor
): LoginState =
  {
    ...s,
    linkStatus: LoginPending,
    browserSecret: bSecret,
    confirmationCode: code,
  }

pure def canFailApprovalDelivery(s: LoginState, by: C::Actor): bool =
  by == C::ChainWorld and s.linkStatus == LoginPending

pure def failApprovalDelivery(s: LoginState, by: C::Actor): LoginState =
  { ...s, linkStatus: LoginFailed }

pure def canConfirmTelegramLogin(
  s: LoginState,
  tgId: int,
  allow: bool,
  by: C::Actor
): bool =
  by == C::ChatAgent and
  s.accountActive and
  tgId == s.telegramId and
  s.linkStatus == LoginPending and
  s.now < s.linkExpiresAt

pure def confirmTelegramLogin(
  s: LoginState,
  tgId: int,
  allow: bool,
  by: C::Actor
): LoginState =
  { ...s, linkStatus: if (allow) LoginApproved else LoginDenied }

pure def canExchangeBrowserLogin(
  s: LoginState,
  sToken: SecretSessionToken,
  secretMatches: bool,
  by: C::Actor
): bool =
  by == C::BrowserOwner and
  s.accountActive and
  s.linkStatus == LoginApproved and
  s.now < s.linkExpiresAt and
  secretMatches

pure def exchangeBrowserLogin(
  s: LoginState,
  sToken: SecretSessionToken,
  secretMatches: bool,
  by: C::Actor
): LoginState =
  {
    ...s,
    linkStatus: LoginConsumed,
    sessionActive: true,
    sessionRevoked: false,
    sessionToken: sToken,
    sessionExpiresAt: s.now + sessionTtlSeconds,
    sessionsIssued: s.sessionsIssued + 1,
  }

pure def canRevokeBrowserSession(s: LoginState, by: C::Actor): bool =
  by == C::BrowserOwner and s.sessionActive

pure def revokeBrowserSession(s: LoginState, by: C::Actor): LoginState =
  {
    ...s,
    sessionActive: false,
    sessionRevoked: true,
    sessionToken: "",
    sessionExpiresAt: 0,
  }

pure def canSuspendAccount(s: LoginState, by: C::Actor): bool =
  by == C::ChainWorld and s.accountActive

pure def suspendAccount(s: LoginState, by: C::Actor): LoginState =
  { ...s, accountActive: false }

pure def canReactivateAccount(s: LoginState, by: C::Actor): bool =
  by == C::ChainWorld and not(s.accountActive)

pure def reactivateAccount(s: LoginState, by: C::Actor): LoginState =
  { ...s, accountActive: true }

pure def canAdvanceLoginTime(s: LoginState, delta: int, by: C::Actor): bool =
  by == C::ChainWorld and delta > 0

pure def advanceLoginTime(s: LoginState, delta: int, by: C::Actor): LoginState =
  { ...s, now: s.now + delta }
```

### Login invariants, revocation proofs, and witnesses

```quint
pure def alwaysLoginStateConsistent(s: LoginState): bool =
  s.now >= 0 and
  s.telegramId > 0 and
  s.sessionsIssued >= 0 and
  (s.sessionActive implies not(s.sessionRevoked)) and
  (s.sessionActive implies s.sessionsIssued >= 1) and
  ((s.linkStatus == LoginPending or s.linkStatus == LoginApproved or s.linkStatus == LoginConsumed) implies (s.confirmationCode >= 100000 and s.confirmationCode <= 999999))

pure def alwaysSuspendedAccountInvalidatesSession(s: LoginState): bool =
  not(s.accountActive) implies not(isSessionValid(s))

pure def alwaysRevokedSessionNeverValid(s: LoginState): bool =
  s.sessionRevoked implies not(isSessionValid(s))

pure def stepReactivateNeverRevivesRevokedSession(before: LoginState, via: str, after: LoginState): bool =
  (via == "reactivateAccount" and before.sessionRevoked) implies (after.sessionRevoked and not(after.sessionActive))

pure def stepExchangeConsumesApprovedLink(before: LoginState, via: str, after: LoginState): bool =
  (via == "exchangeBrowserLogin") implies (
    before.linkStatus == LoginApproved and
    after.linkStatus == LoginConsumed and
    after.sessionActive and
    after.sessionsIssued == before.sessionsIssued + 1
  )

pure def sometimesSessionEstablished(s: LoginState): bool =
  isSessionValid(s)

pure def sometimesSessionRevokedAfterSuspend(s: LoginState): bool =
  s.sessionRevoked and not(s.accountActive)

pure val eval_witness_sometimesSessionEstablished = (
  ("issueLoginLink", 101, 1, "link-1", C::ChatAgent),
  ("beginBrowserLogin", "bsec-1", 123456, true, C::BrowserOwner),
  ("confirmTelegramLogin", 101, true, C::ChatAgent),
  ("exchangeBrowserLogin", "sess-1", true, C::BrowserOwner)
)

pure val eval_witness_sometimesSessionRevokedAfterSuspend = (
  ("issueLoginLink", 101, 1, "link-1", C::ChatAgent),
  ("beginBrowserLogin", "bsec-1", 123456, true, C::BrowserOwner),
  ("confirmTelegramLogin", 101, true, C::ChatAgent),
  ("exchangeBrowserLogin", "sess-1", true, C::BrowserOwner),
  ("suspendAccount", C::ChainWorld),
  ("revokeBrowserSession", C::BrowserOwner)
)

pure val eval_witness_canFailApprovalDelivery = (
  ("issueLoginLink", 101, 1, "link-1", C::ChatAgent),
  ("beginBrowserLogin", "bsec-1", 123456, true, C::BrowserOwner),
  ("failApprovalDelivery", C::ChainWorld)
)

pure val eval_witness_canReactivateAccount = (
  ("suspendAccount", C::ChainWorld),
  ("reactivateAccount", C::ChainWorld)
)
```
