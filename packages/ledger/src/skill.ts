import { OPEN_SCOUTER_VERSION } from "@open-scouter/core";

export function renderOpenScouterSkillMarkdown(origin: string): string {
  const baseOrigin = origin.replace(/\/+$/, "");
  return `---
name: open-scouter
description: Connect to, research Solana markets with, and draft Steward-governed swaps on a local-first Open Scouter trading agent via MCP, HTTP, or CLI while strictly respecting the Steward Security Airgap.
---

# Open Scouter Agent Skill

Open Scouter (v${OPEN_SCOUTER_VERSION}) is a 100% MIT-licensed, formally verified, local-first Solana trading agent built on VibeStack, Steward custody, and elizaOS (**428/428 Dafny obligations proved**).

You are acting as the user's primary interface to Open Scouter. Follow this skill to handle **everything end-to-end** — checking prerequisites, cloning/building, asking the user 2 quick plain-English setup questions, starting the loopback server, registering the local \`stdio\` MCP server, and handing the user a browser link ONLY when human-airgap approval or secret entry is required.

- **Active loopback origin:** \`${baseOrigin}\`
- **Skill URL:** \`${baseOrigin}/SKILL.md\`

---

## 0. Agent-Driven Zero-Touch Onboarding (Start Here!)

When the user hands you this skill and asks you to set up or connect Open Scouter, **do all the heavy lifting yourself — never make the user run terminal commands manually**:

1. **Locate or install Node 26+ and pnpm 10+:**
   - Check \`node -v\` and \`pnpm -v\`. If Node is \`< 26\`, check common local installs first (e.g. \`ls ~/.local/share/node-v26*/bin\`) and prepend that Node 26 \`PATH\` to every command. If Node 26 is not installed yet, install Node 26 cleanly under \`~/.local/share/\` without breaking system Node, and ensure \`pnpm@10+\` (\`corepack enable\`).
2. **Locate or clone the Open Scouter repository:**
   - Check existing local paths (e.g. current working directory or \`~/open-scouter\`). If not present yet, clone \`https://github.com/NubsCarson/open-scouter.git\` and run \`pnpm install && pnpm build\`.
   - If the offline LiteSVM fixture ELFs are missing under \`fixtures/\`, run \`pnpm cli doctor --json\` and fetch/gzip the two mainnet ELFs matching \`fixtures/program-provenance.json\` when the user wants local OB-02 simulation.
3. **Ask the user 2 quick plain-English setup questions before starting:**
   - **Execution Mode:** *Offline Fixture* (verified local LiteSVM OB-02 Solana swaps, zero live RPC risk — recommended first) or *Live Quote Preview* (read-only Jupiter v2 quotes + DexScreener/DeFiLlama market data, \`mainnetSendEnabled: false\`)?
   - **Interfaces to Connect:** Should we wire the local \`stdio\` MCP server into your active coding agent now, pair Telegram (\`/link\`), and/or use the CLI directly?
4. **Start the loopback server and register the local \`stdio\` MCP server automatically:**
   - Probe \`GET ${baseOrigin}/v1/fixture\`. If not running yet (and local Steward/bridge env vars are set outside chat), start \`pnpm cli serve --state <private-state-dir> --port 8782 --direction sol-to-usdc\` on loopback \`127.0.0.1:8782\` and verify HTTP \`200\` with \`"custody": "steward"\`.
   - Register the zero-dependency airgap-safe \`stdio\` MCP server (Section 1 below) in the user's active agent config (Codex, Claude Code, Antigravity, Cursor, OpenClaw, or Hermes) so your agent has direct read-only market, portfolio, policy, status, and quote tools.
5. **Hand the user \`${baseOrigin}\` ONLY for human-airgap checkpoints:**
   - Confirm MCP tools and local loopback status are live, and point the user to \`${baseOrigin}\` ONLY to sign in, pair Telegram, adjust Steward guardrails, or approve a prepared swap review (\`${baseOrigin}/?review=<plan_id>\`).

---

## Hard Steward Security Airgap Rules (NEVER Violate)

1. **NEVER ask the user to paste \`OPEN_SCOUTER_STEWARD_PASSWORD\`, \`OPEN_SCOUTER_BRIDGE_KEY\`, Telegram bot tokens, \`BIRDEYE_API_KEY\`, seed phrases, or private keys into chat.**
2. **NEVER attempt to self-approve a swap or mutate Steward custody policies.** Owner routes (\`/v1/custody/policy\`, \`/v1/custody/policies\`, \`/v1/agent-wallet\`, \`/v1/swap-plans/:id/approve\`) strictly reject bridge tokens with HTTP \`401\`, and the MCP server exposes **zero** signing or mutation tools.
3. **Always verify before proposing.** Draft swap intents via \`open_scouter_quote\`, \`POST ${baseOrigin}/v1/swap-plans/nl\`, or \`pnpm cli quote\`; if the parser returns \`"clarify"\`, ask the user the exact clarification question instead of guessing.
4. **Always hand the browser review link to the human.** When a swap plan is ready, share the exact pair, input amount, minimum output floor, slippage bps, and \`${baseOrigin}/?review=<plan_id>\` so the human verifies the SHA-256 digest and clicks **Approve & Sign with Steward**.
5. **Mainnet send is disabled by default (\`mainnetSendEnabled: false\`).** Live quote previews are strictly read-only unless explicitly opted in locally.

---

## 1. Local \`stdio\` MCP Server (6 Strictly Airgap-Safe Tools)

Register Open Scouter in Codex, Claude Code, Antigravity, Cursor, OpenClaw, or Hermes:

\`\`\`json
{
  "mcpServers": {
    "open-scouter": {
      "command": "pnpm",
      "args": ["--dir", "<repo>", "cli", "mcp"]
    }
  }
}
\`\`\`

Inspect the tool catalog without starting the \`stdio\` loop:

\`\`\`sh
pnpm cli mcp --describe --json
\`\`\`

Exposed tools (strictly read-only / draft-only — zero signing, zero policy mutation, zero secret reads):
- \`open_scouter_quote\` — Parse a natural-language swap request into a verified read-only quote preview or clarification prompt (\`mainnetSendEnabled: false\`, \`stewardApprovalRequired: true\`)
- \`open_scouter_market_token\` — DexScreener (+ optional local \`BIRDEYE_API_KEY\`) Solana token snapshot
- \`open_scouter_market_protocol\` — DeFiLlama protocol TVL, 1d change, and chains
- \`open_scouter_portfolio\` — Read-only Steward wallet SOL and SPL token balances
- \`open_scouter_status\` — Local version, fixture ELF SHA-256 provenance, and Steward airgap status
- \`open_scouter_policy_read\` — Read-only Steward spending caps, allowed venues, and Solana program allowlist

---

## 2. Local Loopback HTTP API (\`${baseOrigin}\`)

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

## 3. Local CLI Reference (\`--json\`)

\`\`\`sh
# Diagnostics, MCP tool catalog, & fixture/LiteSVM rehearsal
pnpm cli doctor --json
pnpm cli rehearse --json
pnpm cli mcp --describe --json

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

## 4. Telegram Commands

Once paired via **Connect Telegram** on \`${baseOrigin}\` (single-use 5-minute \`/link <code>\` command):
- \`/price <token-or-protocol>\` — Read-only Solana token or DeFiLlama TVL snapshot
- \`/portfolio [offline-fixture|live-rpc]\` — Read-only Steward wallet balances
- \`/quote <nl-text>\` — Draft a verified swap review plan and return the browser approval link
- \`/status <action_id>\` — Check durable ledger settlement status and receipt deltas
- \`/login\` — Generate a single-use loopback browser sign-in link confirmed with a 6-digit code in Telegram
`;
}
