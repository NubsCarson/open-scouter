# Source and evidence provenance

Open Scouter is a standalone MIT-licensed implementation (see [LICENSE](LICENSE)). This public repository starts from a clean root commit and contains only Open Scouter's MIT-licensed implementation, formal specifications, and public test fixture metadata.

## Steward custody attribution

Open Scouter's Steward custody vault (`packages/custody`) adapts Steward's encrypted keystore, strict KDF salt validation, policy engine, and action-guard patterns from [Steward-Fi/steward](https://github.com/Steward-Fi/steward/tree/68bf677ebff88ac5c6b4431ecba30dd4a9272b4b) (commit `68bf677ebff88ac5c6b4431ecba30dd4a9272b4b`, plus the Steward Eliza action-guard pattern from PR #932). The upstream MIT license is preserved in [packages/custody/STEWARD-LICENSE](packages/custody/STEWARD-LICENSE). Open Scouter owns Solana transaction verification, browser review, signing authorization, and ledger submission.

## Waifu.fun control-plane attribution

Open Scouter's owner-only Steward custody policy control plane (`/v1/custody/policy`, `/v1/custody/policies`, `/v1/agent-wallet`, and strict separation between browser-owner authentication and agent/bridge tokens) adapts architectural patterns from [waifufun/waifu.fun](https://github.com/waifufun/waifu.fun) (MIT licensed).

## elizaOS attribution

Open Scouter's agent runtime and plugin interface (`packages/agent`, `@elizaos/plugin-open-scouter`) maintains compatibility with [elizaOS/eliza](https://github.com/elizaOS/eliza) (MIT licensed; historical local closure pinned to public commit `36323c36877d4d3144b065d22f475bee9053b507`). Upstream Eliza license terms remain intact.

## VibeStack attribution

Open Scouter's specification-first monorepo architecture, formal verification pipeline (Quint, Dafny, LemmaScript, conformance drivers, Bombadil UI exploration), and Effect 4 / VibeLang tooling are built on [VibeStack](https://github.com/lalalune/vibestack) `v0.3.0` (MIT licensed).

## agent-deeplinks attribution

Open Scouter's agent launcher and `/SKILL.md` deep-link tiles (`apps/web`) use [lalalune/agent-deeplinks](https://github.com/lalalune/agent-deeplinks) (MIT licensed).

## Offline fixtures

The offline fixture data under `fixtures/` records public Solana program addresses, public account snapshots, and captured test quotes. Supply gzipped executable copies separately matching the SHA-256 digests in [fixtures/program-provenance.json](fixtures/program-provenance.json). Those executables retain their upstream terms.
