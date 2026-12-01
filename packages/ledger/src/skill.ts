import { OPEN_SCOUTER_VERSION } from "@open-scouter/core";

export function renderOpenScouterSkillMarkdown(origin: string): string {
  const baseOrigin = origin.replace(/\/+$/, "");
  return `---
name: open-scouter
description: Connect to, research Solana markets with, and draft Steward-governed swaps on a local-first Open Scouter trading agent via HTTP or CLI while strictly respecting the Steward Security Airgap.
---

# Open Scouter Agent Skill

Open Scouter (v${OPEN_SCOUTER_VERSION}) is a formally verified, local-first Solana trading agent built on VibeStack, Steward custody, and elizaOS. You act as the user's primary interface for market research, portfolio inspection, and natural-language swap drafting while **Steward** holds the signing keys behind an explicit browser approval checkpoint.

- **Active loopback origin:** \`${baseOrigin}\`
- **Skill URL:** \`${baseOrigin}/SKILL.md\`

---

## 0. Zero-Touch Local Onboarding

When the user hands you this skill, perform setup checks automatically instead of making them run commands manually:

1. **Ensure Node 26+ and pnpm 10+:**
   - Check \`node -v\`. If below \`v26\`, prepend local Node 26 (e.g. \`export PATH="$HOME/.local/share/node-v26.13.0/bin:$PATH"\`).
2. **Verify local server availability:**
   - Probe \`GET ${baseOrigin}/v1/fixture\`. Confirm HTTP \`200\` and \`"custody": "steward"\`.
   - If the server is not running yet, locate the \`open-scouter\` workspace, run \`pnpm cli doctor --json\`, and ask the user to start \`pnpm cli serve --state <private-state-dir> --port 8782\` (or start it if they already exported \`OPEN_SCOUTER_STEWARD_PASSWORD\` and \`OPEN_SCOUTER_BRIDGE_KEY\` in their local environment).
3. **Never touch secrets in chat — hand off browser checkpoints cleanly:**
   - Send the user to \`${baseOrigin}\` ONLY to sign in, connect Telegram, adjust Steward guardrails, or approve a prepared swap review (\`${baseOrigin}/?review=<plan_id>\`).

---

## Hard Steward Security Airgap Rules (NEVER Violate)

1. **NEVER ask the user to paste \`OPEN_SCOUTER_STEWARD_PASSWORD\`, \`OPEN_SCOUTER_BRIDGE_KEY\`, Telegram bot tokens, \`BIRDEYE_API_KEY\`, seed phrases, or private keys into chat.**
2. **NEVER attempt to self-approve a swap or mutate Steward custody policies.** Owner routes (\`/v1/custody/policy\`, \`/v1/custody/policies\`, \`/v1/agent-wallet\`, \`/v1/swap-plans/:id/approve\`) strictly reject bridge tokens with HTTP \`401\`.
3. **Always verify before proposing.** Draft swap intents via \`POST ${baseOrigin}/v1/swap-plans/nl\` (or \`pnpm cli quote\`); if the parser returns \`"clarify"\`, ask the user the exact clarification question instead of guessing.
4. **Always hand the browser review link to the human.** When a swap plan is ready, share the exact pair, input amount, minimum output floor, slippage bps, and \`${baseOrigin}/?review=<plan_id>\` so the human verifies the SHA-256 digest and clicks **Approve & Sign with Steward**.
5. **Mainnet send is disabled by default (\`mainnetSendEnabled: false\`).** Live quote previews are strictly read-only unless explicitly opted in locally.

---

## 1. Local Loopback HTTP API (\`${baseOrigin}\`)

All mutating requests require matching \`Host\` and \`Origin: ${baseOrigin}\` headers. Read-only market and NL drafting routes accept either a paired bridge token (\`Authorization: Bearer <OPEN_SCOUTER_BRIDGE_KEY>\`) or an authenticated browser owner session token.

### Public Discovery
- \`GET ${baseOrigin}/SKILL.md\` — This agent skill document
- \`GET ${baseOrigin}/v1/fixture\` — Active offline fixture configuration (\`custody: "steward"\`, direction, pair, slippage)

### Read-Only Market Research & Portfolio
- \`GET ${baseOrigin}/v1/market/token?query=SOL\` — Solana token snapshot via DexScreener (+ optional Birdeye enrichment when configured locally) with price, 24h change, volume, liquidity, FDV, source, and timestamp
- \`GET ${baseOrigin}/v1/market/protocol?slug=jupiter\` — DeFiLlama protocol TVL, 1d change, and chains
- \`GET ${baseOrigin}/v1/portfolio?mode=offline-fixture\` — Steward wallet balances and estimated USD valuation (\`offline-fixture\` or \`live-rpc\`)

### Natural-Language Swap Drafting (Never Signs)
- \`POST ${baseOrigin}/v1/swap-plans/nl\`
  \`\`\`json
  {
    "text": "swap 0.05 SOL to USDC max 50 bps",
    "mode": "offline-fixture",
    "channel": "telegram",
    "conversation": "<botId>:<chatId>"
  }
  \`\`\`
  - Returns \`parse.status = "clarify"\` (with \`question\` and \`missingFields\`), \`"rejected"\` (with \`reason\`), or \`"ready"\` with a prepared \`plan\` (\`plan_id\`, \`minimum_output\`, \`message_sha256\`, \`custody: "steward"\`) or read-only \`liveQuote\` (\`mainnetSendEnabled: false\`).
  - Hand the human \`${baseOrigin}/?review=<plan_id>\` to approve and sign with Steward.

### Paired Chat Bridge
- \`POST ${baseOrigin}/v1/bridge\` — Forward paired Telegram or iMessage commands (\`/link <code>\`, \`/quote\`, \`/status <action_id>\`). Pairing codes are stripped to \`/start\` before entering model context.

---

## 2. Local CLI Reference (\`--json\`)

\`\`\`sh
# Diagnostics & fixture/LiteSVM rehearsal
pnpm cli doctor --json
pnpm cli rehearse --json

# Read-only market research & portfolio
pnpm cli market --token SOL --protocol jupiter --json
pnpm cli market --token SOL --offline --json

# Natural-language swap quote preview (read-only, Steward approval required)
pnpm cli quote "swap 0.05 SOL to USDC max 50 bps" --json

# Serve the unified loopback API + minimal browser airgap UI
pnpm cli serve --state /path/to/private/state --port 8782 --direction sol-to-usdc

# Read-only WAL-safe state migration & Steward custody verification
pnpm cli migrate --source /path/to/old-state --target /path/to/new-state --json
pnpm cli custody verify --ledger /path/to/state/ledger --json
\`\`\`

---

## 3. Telegram Commands

Once paired via **Connect Telegram** on \`${baseOrigin}\` (single-use 5-minute \`/link <code>\` command):
- \`/price <token-or-protocol>\` — Read-only Solana token or DeFiLlama TVL snapshot
- \`/portfolio [offline-fixture|live-rpc]\` — Read-only Steward wallet balances
- \`/quote <nl-text>\` — Draft a verified swap review plan and return the browser approval link
- \`/status <action_id>\` — Check durable ledger settlement status and receipt deltas
- \`/login\` — Generate a single-use loopback browser sign-in link confirmed with a 6-digit code in Telegram
`;
}
