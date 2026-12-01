# Telegram Channel Pairing

Formal state machine for single-bot single-direct-chat Telegram pairing, five-minute single-use pairing codes, secret code isolation, and first-message replay fencing.

## Story: Pair one private Telegram chat per bot with replay protection

> As a wallet owner, I want a five-minute browser-generated pairing code to bind at most one private Telegram direct chat to my bot, keep the pairing code out of chat context, and reject older unpaired updates after restart.

### Pairing secrets, public view, and state

The pairing code is a `SecretPairingCode` that cannot leak into `PublicPairingView`.

```quint
import core as C from "../core"

type SecretPairingCode = str

pure val pairingCodeTtlSeconds = 300

type PairingState = {
  now: int,
  activeCode: SecretPairingCode,
  activeCodeIssuedAt: int,
  activeCodeExpiresAt: int,
  hasActiveCode: bool,
  paired: bool,
  pairedBotId: int,
  pairedChatId: int,
  firstPairedMessageId: int,
  admittedMessages: int,
}

type PublicPairingView = {
  now: int,
  hasActiveCode: bool,
  paired: bool,
  pairedBotId: int,
  pairedChatId: int,
  firstPairedMessageId: int,
  admittedMessages: int,
}

pure def publicPairingView(s: PairingState): PublicPairingView = {
  now: s.now,
  hasActiveCode: s.hasActiveCode,
  paired: s.paired,
  pairedBotId: s.pairedBotId,
  pairedChatId: s.pairedChatId,
  firstPairedMessageId: s.firstPairedMessageId,
  admittedMessages: s.admittedMessages,
}

pure val initial: PairingState = {
  now: 1000,
  activeCode: "",
  activeCodeIssuedAt: 0,
  activeCodeExpiresAt: 0,
  hasActiveCode: false,
  paired: false,
  pairedBotId: 0,
  pairedChatId: 0,
  firstPairedMessageId: 0,
  admittedMessages: 0,
}
```

### Pairing code issuance, consumption, and DM admission transitions

Only `BrowserOwner` issues pairing codes. A single bot binds at most one direct private chat (`senderId == chatId`, not forwarded, not from a bot) with a positive message ID recorded as the replay watermark.

```quint
pure val codeValues = Set("code-a", "code-b")
pure val botIdValues = Set(1)
pure val chatIdValues = Set(101, 202)
pure val senderIdValues = Set(101, 202)
pure val messageIdValues = Set(5, 10, 15)
pure val deltaValues = Set(60, 300)

pure def canIssuePairingCode(s: PairingState, code: SecretPairingCode, by: C::Actor): bool =
  by == C::BrowserOwner

pure def issuePairingCode(s: PairingState, code: SecretPairingCode, by: C::Actor): PairingState =
  {
    ...s,
    activeCode: code,
    activeCodeIssuedAt: s.now,
    activeCodeExpiresAt: s.now + pairingCodeTtlSeconds,
    hasActiveCode: true,
  }

pure def canConsumePairingLink(
  s: PairingState,
  botId: int,
  chatId: int,
  senderId: int,
  messageId: int,
  codeMatched: bool,
  forwarded: bool,
  fromBot: bool,
  by: C::Actor
): bool =
  by == C::ChatAgent and
  s.hasActiveCode and
  s.now < s.activeCodeExpiresAt and
  codeMatched and
  not(forwarded) and
  not(fromBot) and
  botId > 0 and
  chatId > 0 and
  senderId == chatId and
  messageId > 0 and
  (not(s.paired) or (s.pairedBotId == botId and s.pairedChatId == chatId))

pure def consumePairingLink(
  s: PairingState,
  botId: int,
  chatId: int,
  senderId: int,
  messageId: int,
  codeMatched: bool,
  forwarded: bool,
  fromBot: bool,
  by: C::Actor
): PairingState =
  {
    ...s,
    activeCode: "",
    activeCodeExpiresAt: 0,
    hasActiveCode: false,
    paired: true,
    pairedBotId: botId,
    pairedChatId: chatId,
    firstPairedMessageId: if (s.paired) s.firstPairedMessageId else messageId,
  }

pure def canAdmitPairedMessage(
  s: PairingState,
  botId: int,
  chatId: int,
  senderId: int,
  messageId: int,
  fromBot: bool,
  by: C::Actor
): bool =
  by == C::ChatAgent and
  s.paired and
  not(fromBot) and
  botId == s.pairedBotId and
  chatId == s.pairedChatId and
  senderId == chatId and
  messageId >= s.firstPairedMessageId

pure def admitPairedMessage(
  s: PairingState,
  botId: int,
  chatId: int,
  senderId: int,
  messageId: int,
  fromBot: bool,
  by: C::Actor
): PairingState =
  { ...s, admittedMessages: s.admittedMessages + 1 }

pure def canAdvancePairingTime(s: PairingState, delta: int, by: C::Actor): bool =
  by == C::ChainWorld and delta > 0

pure def advancePairingTime(s: PairingState, delta: int, by: C::Actor): PairingState =
  { ...s, now: s.now + delta }
```

### Pairing invariants and replay-fence proofs

```quint
pure def alwaysPairingMetadataConsistent(s: PairingState): bool =
  s.now >= 0 and
  s.admittedMessages >= 0 and
  (s.paired implies (s.pairedBotId > 0 and s.pairedChatId > 0 and s.firstPairedMessageId > 0)) and
  (not(s.paired) implies (s.pairedBotId == 0 and s.pairedChatId == 0 and s.firstPairedMessageId == 0 and s.admittedMessages == 0))

pure def stepSingleChatPerBotImmutable(before: PairingState, via: str, after: PairingState): bool =
  before.paired implies (
    after.paired and
    after.pairedBotId == before.pairedBotId and
    after.pairedChatId == before.pairedChatId and
    after.firstPairedMessageId == before.firstPairedMessageId
  )

pure def stepConsumeClearsCode(before: PairingState, via: str, after: PairingState): bool =
  (via == "consumePairingLink") implies (not(after.hasActiveCode) and after.paired)

pure def lawOlderMessageRefusedAfterPairing(s: PairingState, msgId: int): bool =
  (s.paired and msgId < s.firstPairedMessageId) implies
    not(canAdmitPairedMessage(s, s.pairedBotId, s.pairedChatId, s.pairedChatId, msgId, false, C::ChatAgent))

pure def lawSecondChatRefusedForSameBot(s: PairingState, otherChat: int, msgId: int): bool =
  (s.paired and otherChat != s.pairedChatId) implies
    not(canConsumePairingLink(s, s.pairedBotId, otherChat, otherChat, msgId, true, false, false, C::ChatAgent))

pure def sometimesPairedAndAdmitted(s: PairingState): bool =
  s.paired and s.admittedMessages >= 1

pure val eval_witness_sometimesPairedAndAdmitted = (
  ("issuePairingCode", "code-a", C::BrowserOwner),
  ("consumePairingLink", 1, 101, 101, 10, true, false, false, C::ChatAgent),
  ("admitPairedMessage", 1, 101, 101, 15, false, C::ChatAgent)
)
```
