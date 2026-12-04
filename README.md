# Open Scouter

Open Scouter is a formally verified, local-first Solana trading-agent application built on [VibeStack](https://vibestack.fun), [Steward](https://github.com/Steward-Fi/steward), and [elizaOS](https://github.com/elizaOS/eliza). Released as a standalone MIT-licensed project, it embraces an **agent-first architecture**: agents (Telegram, Codex, Claude Code, Antigravity, Cursor, OpenClaw, Hermes, CLI) handle market research, portfolio lookups, and natural-language swap drafting via `/SKILL.md`, while the browser acts strictly as a minimal human-airgap checkpoint where **Steward** holds the signing keys.

## Architecture

Open Scouter runs strictly on loopback (`127.0.0.1`) with **Steward-only custody**: the trading agent never sees raw private keys or custody passwords, and swap execution requires explicit browser-owner review and WebCrypto SHA-256 verification of the compiled Solana v0 transaction message.

- `spec/` — Formal Quint specifications (`core`, `solana`, `custody`, `ledger` + `index.proof.dfy`, `auth/pairing`, `auth/login`, `agent`, `web`) proved with Quint simulation + Dafny 4.11 (**428/428 obligations**) and checked against 7 conformance drivers.
- `packages/core` (`@open-scouter/core`) — Shared branded types, Phase 1/2 DTOs (natural-language swap intents, market token/protocol snapshots, Steward portfolio snapshots), and Effect service port tags (`SolanaChainPort`, `CustodyPort`, `LedgerPort`, `AuthPort`, `AgentBridgePort`, `MarketResearchPort`).
- `packages/solana` (`@open-scouter/solana`) — Dual-tier Jupiter v2 verifier:
  - **`strict-whirlpool-route-v2` (Dafny byte-proved):** Dafny-verified Jupiter `route_v2` / Orca Whirlpool byte decoder (`src/jupiter-pure.ts`, `src/jupiter.ts`), `@solana/kit` v0 compiler, `litesvm` offline VM with SHA-256 ELF provenance checks, and replayable `chain.sqlite3` journal for offline-fixture SOL/USDC swaps.
  - **`general-jupiter-sim` (simulation balance-delta proved):** General simulation-backed Jupiter v2 verifier (`src/jupiter-general.ts`) supporting arbitrary Solana SPL / Token-2022 mints (e.g., `SOL -> BONK`, `USDC -> JUP`, raw base58 mints) and any Jupiter AMM/route (`route_v2`, `shared_accounts_route_v2`, Raydium, Meteora, Orca, PumpSwap, etc.) with fail-closed sole-owner signer/payer checks, strict outer program allowlist, exact pre-vs-post lamport & SPL delta proofs reusing Dafny-proved `computeMinimumOutputCeil`, zero unexpected 3rd-token outflow, bounded SOL fee accounting, and `mintGeneralGovernedSolanaSigningGrant`.
  - Plus deterministic natural-language swap parser (`1–500 bps`), gated read-only Jupiter Swap API v2 + Solana RPC clients (`OPEN_SCOUTER_ALLOW_MAINNET_SEND` hard-disabled `false` by default), and read-only DexScreener / DeFiLlama / optional Birdeye market research + Steward portfolio handle.
- `packages/custody` (`@open-scouter/custody`) — Steward encrypted vault (`KeyStore` + strict KDF salt validation), zero-network isolated Node 26 signer subprocess (`seed.fill(0)` + `vault.destroy()`), 3-way fail-closed policy engine (`approved` / `requires_manual_approval` / `rejected`), and Mode 2 remote Steward HTTP client.
- `packages/ledger` (`@open-scouter/ledger`) — Node 26 `node:sqlite` (`WAL` + `synchronous=FULL`) signed-before-broadcast swap ledger, strict idempotency, durable machine state, live `GET /SKILL.md` (with dynamic origin substitution), Phase 2 routes (`POST /v1/swap-plans/nl`, `GET /v1/market/{token,protocol}`, `GET /v1/portfolio`), and loopback HTTP server serving `apps/web/dist`.
- `packages/auth` (`@open-scouter/auth`) — Owner Ed25519 challenge/session auth, single-use Telegram/iMessage `/link` pairing codes with watermark replay protection, and Telegram-confirmed `/login` browser account portal (`free-local`, `fundingEnabled: false`).
- `packages/agent` (`@open-scouter/agent`) — `@elizaos/plugin-open-scouter` (Eliza v4 compatible with Steward `guardAction` in `validate` and `handler`: `OPEN_SCOUTER_QUOTE`, `OPEN_SCOUTER_STATUS`, `OPEN_SCOUTER_POLICY_READ`, `OPEN_SCOUTER_PENDING_APPROVALS`, `OPEN_SCOUTER_PROPOSE_SWAP`, `OPEN_SCOUTER_MARKET_RESEARCH`, `OPEN_SCOUTER_PORTFOLIO`), scoped PGlite (PG 17) memory store, Effect-native Telegram draft streamer, `telegraf` worker (`/price`, `/portfolio`, `/quote`, `/status`, `/link`, `/login`), loopback SmolVLM2 vision client, and Cerebras chat client.
- `apps/web` (`@open-scouter/web`) — Minimal agent-first browser airgap UI (`React 19 + Vite 8 + Tailwind v4 + agent-deeplinks`): zero dashboard tabs; centered `/SKILL.md` prompt copy + 8 agent deeplink tiles + compact **Connect Telegram** pairing + contextual checkpoints for `/?review=<planId>` Steward swap approval, `#login=<token>` 6-digit confirmation, and an owner-only **Steward Guardrails & Receipts** dialog.
- `packages/cli` (`@open-scouter/cli`) — Operational CLI (`pnpm cli`) for diagnostics, natural-language quote previews, market/portfolio lookups, read-only state migration, custody verification/rewrap, unified loopback serving, foreground local supervision (no macOS LaunchAgent), and fixture rehearsal.

### Swap Verification Tiers

Open Scouter enforces fail-closed signing grants across two complementary verification tiers (Steward never blind-signs in either tier, and `OPEN_SCOUTER_ALLOW_MAINNET_SEND` stays hard-disabled `false` by default):

| Tier | Scope | Mode | Safety Guarantee |
| --- | --- | --- | --- |
| `strict-whirlpool-route-v2` | Native SOL <-> canonical USDC via Jupiter `route_v2` + Orca Whirlpools | `offline-fixture` (default) | Dafny byte-proved instruction decoder (`packages/solana/src/jupiter-pure.ts`), onchain Whirlpool vault provenance, LiteSVM offline replay, and `mintGovernedSolanaSigningGrant`. |
| `general-jupiter-sim` | Any Solana SPL / Token-2022 mint (`SOL -> BONK`, `USDC -> JUP`, raw base58 mints) across any Jupiter AMM (`route_v2`, `shared_accounts_route_v2`, Raydium, Meteora, Orca, PumpSwap, etc.) | `live-quote` | Canonical v0 sole-owner signer/payer check, strict outer program allowlist (`JUP6...`, System, SPL Token, Token-2022, ATA, ComputeBudget, Memo), exact pre-vs-post lamport & SPL balance-delta verification with Dafny-proved `computeMinimumOutputCeil`, zero unexpected 3rd-token outflow, bounded SOL fee (`<= 0.005 SOL` default), and `mintGeneralGovernedSolanaSigningGrant`. |

## Prerequisites

- **Node.js `>=26`** (`26.13.0` pinned in `.nvmrc`; native `node:sqlite` and TypeScript execution).
- **`pnpm@10.24.0`** (`corepack enable`).
- **Dafny `4.11.0`** + **Quint** (verified via `pnpm doctor`).
- **Offline fixture executables**: Place the two gzipped Solana program ELFs in `fixtures/` named `<program-address>.elf.gz` matching the SHA-256 digests in [fixtures/program-provenance.json](fixtures/program-provenance.json):

```sh
solana program dump -u mainnet-beta JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4 fixtures/JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4.elf && gzip -f fixtures/JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4.elf
solana program dump -u mainnet-beta whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc fixtures/whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc.elf && gzip -f fixtures/whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc.elf
```

If Node 26 is installed outside your default `PATH`, prepend it before running commands:

```sh
export PATH="$HOME/.local/share/node-v26.13.0/bin:$PATH"
node -v   # v26.13.0
pnpm install
```

## Agent-First Setup & CLI

All local runtime commands are manual and foreground-only (no background LaunchAgent is installed or enabled).

```sh
# 1. Verify Node 26, fixture ELF SHA-256 provenance, LiteSVM, PGlite (PG 17), node:sqlite, and state permissions
pnpm cli doctor [--state /path/to/private/state]

# 2. Build packages and minimal browser airgap UI
pnpm build

# 3. Serve the unified loopback API, live GET /SKILL.md, and minimal browser airgap UI
export OPEN_SCOUTER_STEWARD_PASSWORD="<random-24+-char-passphrase>"
export OPEN_SCOUTER_BRIDGE_KEY="<random-32+-char-bridge-key>"
pnpm cli serve --state /path/to/private/state --port 8782 --direction sol-to-usdc
```

Open `http://127.0.0.1:8782` to copy the `/SKILL.md` onboarding prompt, launch your agent via one of the 8 deeplinks, pair Telegram, or review and approve Steward-managed swaps.

Additional CLI commands (all support `--json`):

- `pnpm cli mcp [--describe] [--offline] [--state <dir>] [--json]` — Zero-dependency JSON-RPC 2.0 `stdio` MCP server exposing 6 strictly airgap-safe tools (`open_scouter_quote`, `open_scouter_market_token`, `open_scouter_market_protocol`, `open_scouter_portfolio`, `open_scouter_status`, `open_scouter_policy_read`; zero signing or policy-mutation tools).
- `pnpm cli quote "<nl-text>" [--mode offline-fixture|live-quote] [--verify-sim --taker <pubkey>] [--json]` — Parse natural-language swaps (`1–500 bps`, ready / clarify / rejected) and compute a read-only quote preview (`offline-fixture` uses `strict-whirlpool-route-v2` SOL/USDC; `live-quote` uses `general-jupiter-sim` for arbitrary Solana SPL pairs and AMMs, resolves unknown mint decimals via RPC, and optionally runs `--verify-sim --taker <pubkey>` live read-only v0 compilation + RPC post-simulation balance-delta verification; `mainnetSendEnabled: false`, Steward browser approval required).
- `pnpm cli market [--token <query>] [--protocol <slug>] [--portfolio <wallet>] [--mode offline-fixture|live-rpc] [--offline] [--json]` — Read-only Solana token (DexScreener / optional `BIRDEYE_API_KEY`), DeFiLlama protocol TVL, and Steward wallet portfolio lookups.
- `pnpm cli migrate --source <old-state> --target <new-state> [--source-tenant <t>] [--verify-custody] [--copy-vision] [--dry-run] [--json]` — Strictly read-only, WAL-safe state migration (`browser-auth.sqlite` + `-wal` checkpointed in target only, stale PGlite locks stripped in target only, `chain.sqlite3` replayed via `litesvm`, `vision/` referenced read-only by default).
- `pnpm cli custody <verify|rewrap> --ledger <dir> [--source-tenant <t>] [--dry-run] [--json]` — Verify or atomically rewrap Steward encrypted vault records via the isolated Node 26 signer subprocess without altering Ed25519 public keys.
- `pnpm cli up --state <dir> [--dry-run] [--once] [--poll-ms <ms>] [--json]` — Manual foreground local supervisor with strict `env_keys` allowlist, dependency ordering, loopback health probes, and process-group cleanup.
- `pnpm cli status [--state <dir>] [--json]` — Inspect workspace packages, specs, fixture provenance, and local runtime status.
- `pnpm cli rehearse [--state <dir>] [--direction sol-to-usdc|usdc-to-sol] [--json]` — Non-destructive OB-02 fixture, LiteSVM compile+simulate, SQLite, and PGlite rehearsal check.
- `pnpm dev` — Start Vite web dev server alongside VibeStack Spec Studio.

### MCP Configuration (`stdio`)

Register the airgap-safe MCP server in Codex, Claude Code, Antigravity, Cursor, OpenClaw, or Hermes:

```json
{
  "mcpServers": {
    "open-scouter": {
      "command": "pnpm",
      "args": ["-s", "--dir", "<repo>", "cli", "mcp"]
    }
  }
}
```

> Use `-s` (`--silent`) so `pnpm` does not print script headers onto the JSON-RPC 2.0 `stdio` stream. If your system default `node` is older than Node 26, set `env.PATH` in your MCP client config so Node 26 precedes it (or invoke Node 26 directly with `<repo>/packages/cli/src/main.ts mcp`).

## Verification

```sh
pnpm doctor          # Verify VibeStack toolchain (Node 26, Dafny 4.11, Quint, VibeLang, Playwright)
pnpm build           # Build design tokens, all packages, and apps/web
pnpm typecheck       # Root VibeLang typecheck
pnpm -r typecheck    # All workspace package typechecks
pnpm lint            # ESLint (--max-warnings 0) + Stylelint
pnpm -r test         # All unit, UI, story, and full-stack E2E tests
pnpm check           # Full formal pipeline: model, always, sometimes, replay, types, proof, tests, traces, explore
```

`pnpm check` verifies all automated stages (428/428 Dafny obligations across `spec/**` and `packages/solana/src/jupiter-pure.ts`, all 7 conformance drivers, and Bombadil UI exploration against `apps/web`). Under VibeStack `v0.3.0`'s default `"signOff": false`, `pnpm check` automatically records reviewed rule updates in `spec/lock.json` once every stage passes; set `"signOff": true` in `vibestack.json` to require explicit `pnpm accept` gating.
