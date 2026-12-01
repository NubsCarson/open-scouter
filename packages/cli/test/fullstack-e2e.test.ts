// spec/ledger/index.md, "Story: Persist signed-before-broadcast Steward swap actions with strict idempotency"; spec/custody/index.md, "Story: Enforce Steward-only custody, isolated secrets, and owner-only policy controls"; spec/auth/login.md, "Story: Bind Telegram-confirmed browser login to the local loopback origin"; spec/auth/pairing.md, "Story: Pair chat conversations via short-lived single-use codes"; spec/agent/index.md, "Story: Isolate agent secrets, enforce sender authorization, and require receipts for memory writes"
import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { sanitizePairingCommand } from "@open-scouter/agent";
import {
  DEFAULT_STEWARD_POLICY_CAPS,
  USDC_MINT,
  WRAPPED_SOL_MINT,
  asPolicyId,
  parseTelegramUserId,
  type AccountInfoDto,
  type ActionHistoryResponseDto,
  type AgentWalletResponseDto,
  type ChallengeResponseDto,
  type CustodyPoliciesResponseDto,
  type CustodyPolicyResponseDto,
  type FixtureConfigDto,
  type LoginBeginResponseDto,
  type LoginExchangeResponseDto,
  type MarketTokenSnapshot,
  type NlSwapPlanResponse,
  type PairingCodeResponseDto,
  type PortfolioSnapshot,
  type ProtocolTvlSnapshot,
  type SessionCreateResponseDto,
  type SwapActionDto,
  type SwapPlanReviewDto,
} from "@open-scouter/core";
import { decodeBase64Strict, encodePubkeyAddress, sha256Hex, type FetchLike } from "@open-scouter/solana";
import { Effect } from "effect";
import { describe, expect, test } from "vitest";
import { commands, runCli, startComposedStack, type CliIo } from "../src/index.ts";

const repoRoot = path.resolve(import.meta.dirname, "../../..");
const webDistDir = path.join(repoRoot, "apps", "web", "dist");
const fixturesDir = path.join(repoRoot, "fixtures");

interface OwnerIdentity {
  readonly wallet: string;
  readonly signMessageBase64: (message: string) => string;
}

function generateOwnerIdentity(): OwnerIdentity {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const rawPub = new Uint8Array(publicKey.export({ format: "der", type: "spki" }).subarray(-32));
  const wallet = encodePubkeyAddress(rawPub);
  return {
    wallet,
    signMessageBase64: (message: string) =>
      Buffer.from(crypto.sign(null, Buffer.from(message, "utf8"), privateKey)).toString("base64"),
  };
}

async function apiJson<T>(
  origin: string,
  pathname: string,
  options: {
    readonly method?: "GET" | "POST" | "PUT";
    readonly body?: unknown;
    readonly bearer?: string;
  } = {},
): Promise<{ readonly status: number; readonly text: string; readonly json: T }> {
  const method = options.method ?? (options.body !== undefined ? "POST" : "GET");
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (method === "POST" || method === "PUT") {
    headers.Origin = origin;
  }
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (options.bearer) {
    headers.Authorization = `Bearer ${options.bearer}`;
  }
  const response = await fetch(`${origin}${pathname}`, {
    method,
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
    signal: AbortSignal.timeout(15_000),
  });
  const text = await response.text();
  return {
    status: response.status,
    text,
    json: JSON.parse(text) as T,
  };
}

async function loginOwnerSession(origin: string, owner: OwnerIdentity): Promise<string> {
  const challengeRes = await apiJson<ChallengeResponseDto>(origin, "/v1/challenges", {
    method: "POST",
    body: { wallet: owner.wallet },
  });
  expect(challengeRes.status).toBe(201);
  const signature = owner.signMessageBase64(challengeRes.json.message);
  const sessionRes = await apiJson<SessionCreateResponseDto>(origin, "/v1/sessions", {
    method: "POST",
    body: { nonce: challengeRes.json.nonce, signature },
  });
  expect(sessionRes.status).toBe(201);
  expect(sessionRes.json.wallet).toBe(owner.wallet);
  return sessionRes.json.session_token;
}

describe('Open Scouter composed full-stack loopback journey (spec/ledger/index.md, "Story: Persist signed-before-broadcast Steward swap actions with strict idempotency")', () => {
  test(
    'runs Steward provisioning, Waifu owner-only policy, Telegram /link + /login + /quote, Steward browser approval, real LiteSVM settlement, restart replay, and zero secret leakage (spec/custody/index.md, "Story: Enforce Steward-only custody, isolated secrets, and owner-only policy controls")',
    async () => {
      const tmpRoot = fs.mkdtempSync(path.join(os.tmpdir(), "open-scouter-e2e-"));
      const stateDir = path.join(tmpRoot, "state");
      fs.mkdirSync(stateDir, { mode: 0o700 });
      fs.chmodSync(stateDir, 0o700);

      const stewardPassword = "e2e-steward-vault-passphrase-2026-secret-xyz";
      const bridgeKey = "e2e-bridge-key-0123456789abcdef0123456789abcdef";
      const birdeyeSecret = "e2e-birdeye-secret-key-never-leak-9999";
      const browserSecret = crypto.randomBytes(32).toString("base64url");
      const owner = generateOwnerIdentity();
      const telegramId = parseTelegramUserId("424242")!;
      const capturedApprovals: { readonly telegramId: string; readonly code: string; readonly approvalToken: string }[] = [];
      const observedPayloads: string[] = [];

      const mockExternalFetch: FetchLike = (input) => {
        const url = typeof input === "string" ? input : input.href;
        if (url.includes("dexscreener.com")) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                pairs: [
                  {
                    chainId: "solana",
                    dexId: "orca",
                    pairAddress: "pool-e2e-sol-usdc",
                    baseToken: { address: WRAPPED_SOL_MINT, symbol: "SOL", name: "Wrapped SOL" },
                    priceUsd: "92.50",
                    priceChange: { h24: 3.2 },
                    volume: { h24: 2_900_000_000 },
                    liquidity: { usd: 420_000_000 },
                    fdv: 53_000_000_000,
                  },
                ],
              }),
              { status: 200, headers: { "content-type": "application/json" } },
            ),
          );
        }
        if (url.includes("birdeye.so")) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                success: true,
                data: { price: 92.65, priceChange24hPercent: 3.3, v24hUSD: 3_000_000_000, liquidity: 425_000_000, mc: 53_200_000_000 },
              }),
              { status: 200, headers: { "content-type": "application/json" } },
            ),
          );
        }
        if (url.includes("llama.fi")) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                name: "Jupiter",
                tvl: [{ totalLiquidityUSD: 1_910_000_000 }],
                change_1d: 2.75,
                chains: ["Solana"],
              }),
              { status: 200, headers: { "content-type": "application/json" } },
            ),
          );
        }
        if (url.includes("jup.ag")) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                inputMint: WRAPPED_SOL_MINT,
                outputMint: USDC_MINT,
                inAmount: "100000000",
                outAmount: "9265000",
                otherAmountThreshold: "9218675",
                slippageBps: 50,
                swapMode: "ExactIn",
              }),
              { status: 200, headers: { "content-type": "application/json" } },
            ),
          );
        }
        return Promise.resolve(new Response("Not Found", { status: 404 }));
      };

      let stack = await startComposedStack({
        stateDir,
        port: 0,
        direction: "sol-to-usdc",
        fixturesDir,
        webDir: webDistDir,
        stewardPassword,
        bridgeKey,
        birdeyeApiKey: birdeyeSecret,
        fetchImpl: mockExternalFetch,
        sendLoginApproval: (tgId, code, approvalToken) => {
          capturedApprovals.push({ telegramId: tgId, code, approvalToken });
        },
      });

      let walletSessionToken: string;
      let pairingCode: string;
      let loginLinkToken: string;
      let accountToken: string;
      let stewardSigner: string;
      let finalizedActionId: string;
      let finalizedSignature: string;

      try {
        expect(stack.origin).toMatch(/^http:\/\/127\.0\.0\.1:\d+$/);

        if (fs.existsSync(path.join(webDistDir, "index.html"))) {
          const webRes = await fetch(`${stack.origin}/`, { signal: AbortSignal.timeout(5_000) });
          expect(webRes.status).toBe(200);
          expect(webRes.headers.get("content-type")).toContain("text/html");
          expect(webRes.headers.get("x-frame-options")).toBe("DENY");
          const html = await webRes.text();
          expect(html).toContain("<div id=\"root\">");
        }

        const fixtureRes = await apiJson<FixtureConfigDto>(stack.origin, "/v1/fixture");
        expect(fixtureRes.status).toBe(200);
        expect(fixtureRes.json.custody).toBe("steward");
        expect(fixtureRes.json.direction).toBe("sol-to-usdc");
        observedPayloads.push(fixtureRes.text);

        const skillRes = await fetch(`${stack.origin}/SKILL.md`, { signal: AbortSignal.timeout(5_000) });
        expect(skillRes.status).toBe(200);
        expect(skillRes.headers.get("content-type")).toContain("text/markdown");
        const skillText = await skillRes.text();
        expect(skillText).toContain("name: open-scouter");
        expect(skillText).toContain(stack.origin);
        expect(skillText).toContain("Hard Steward Security Airgap Rules");
        observedPayloads.push(skillText);

        walletSessionToken = await loginOwnerSession(stack.origin, owner);

        const walletRes = await apiJson<AgentWalletResponseDto>(stack.origin, "/v1/agent-wallet", {
          method: "POST",
          body: {},
          bearer: walletSessionToken,
        });
        expect(walletRes.status).toBe(200);
        expect(walletRes.json.custody).toBe("steward");
        expect(walletRes.json.owner).toBe(owner.wallet);
        expect(walletRes.json.status).toBe("provisioned");
        expect(walletRes.json.created).toBe(true);
        stewardSigner = walletRes.json.signer;
        observedPayloads.push(walletRes.text);

        const initialPolicy = await apiJson<CustodyPolicyResponseDto>(stack.origin, "/v1/custody/policy", {
          method: "GET",
          bearer: walletSessionToken,
        });
        expect(initialPolicy.status).toBe(200);
        expect(initialPolicy.json.custody).toBe("steward");
        expect(initialPolicy.json.signer).toBe(stewardSigner);

        const updatedCaps = {
          ...DEFAULT_STEWARD_POLICY_CAPS,
          dailyCapLamports: "2500000000",
          perOrderCapLamports: "500000000",
          maxSlippageBps: 100,
        };
        const policyPut = await apiJson<CustodyPolicyResponseDto>(stack.origin, "/v1/custody/policy", {
          method: "PUT",
          body: { caps: updatedCaps },
          bearer: walletSessionToken,
        });
        expect(policyPut.status).toBe(200);
        expect(policyPut.json.caps.dailyCapLamports).toBe("2500000000");
        expect(policyPut.json.caps.perOrderCapLamports).toBe("500000000");
        expect(policyPut.json.recent_events.some((ev) => ev.kind === "policy.updated")).toBe(true);
        observedPayloads.push(policyPut.text);

        const rulesPut = await apiJson<CustodyPoliciesResponseDto>(stack.origin, "/v1/custody/policies", {
          method: "PUT",
          body: {
            rules: [
              {
                id: asPolicyId("rule-spend-cap"),
                type: "spending-limit",
                enabled: true,
                requiresManualApproval: false,
                config: { dailyCapLamports: "2500000000" },
              },
            ],
          },
          bearer: walletSessionToken,
        });
        expect(rulesPut.status).toBe(200);
        expect(rulesPut.json.rules).toHaveLength(1);
        observedPayloads.push(rulesPut.text);

        const bridgePolicyGet = await apiJson<Record<string, unknown>>(stack.origin, "/v1/custody/policy", {
          method: "GET",
          bearer: bridgeKey,
        });
        expect(bridgePolicyGet.status).toBe(401);
        const bridgePolicyPut = await apiJson<Record<string, unknown>>(stack.origin, "/v1/custody/policy", {
          method: "PUT",
          body: { caps: updatedCaps },
          bearer: bridgeKey,
        });
        expect(bridgePolicyPut.status).toBe(401);
        const bridgeRulesPut = await apiJson<Record<string, unknown>>(stack.origin, "/v1/custody/policies", {
          method: "PUT",
          body: { rules: [] },
          bearer: bridgeKey,
        });
        expect(bridgeRulesPut.status).toBe(401);

        const pairCodeRes = await apiJson<PairingCodeResponseDto>(stack.origin, "/v1/pairing-codes", {
          method: "POST",
          body: { channel: "telegram" },
          bearer: walletSessionToken,
        });
        expect(pairCodeRes.status).toBe(201);
        const pairingCommand = pairCodeRes.json.command;

        const sanitized = sanitizePairingCommand(pairingCommand);
        expect(sanitized.isPairingCmd).toBe(true);
        expect(sanitized.sanitizedText).toBe("/start");
        expect(sanitized.code).toBeTruthy();
        pairingCode = sanitized.code ?? "";
        expect(sanitized.sanitizedText).not.toContain(pairingCode);

        const linkReply = await stack.bridgeClient.sendBridgeEvent({
          channel: "telegram",
          conversation: "90001:424242",
          eventId: "1001",
          text: pairingCommand,
        });
        expect(linkReply.text).toContain("Paired");

        const loginUrl = await Effect.runPromise(
          stack.auth.issueTelegramLoginLink(telegramId, "2001", "Owner", "owner_tg"),
        );
        expect(loginUrl).toBeTruthy();
        loginLinkToken = (loginUrl ?? "").split("#")[1] ?? "";
        expect(loginLinkToken.length).toBe(43);

        const loginBegin = await apiJson<LoginBeginResponseDto>(stack.origin, "/api/login/begin", {
          method: "POST",
          body: { linkToken: loginLinkToken, browserSecret },
        });
        expect(loginBegin.status).toBe(200);
        expect(loginBegin.json.code).toMatch(/^\d{6}$/);
        expect(capturedApprovals).toHaveLength(1);
        expect(capturedApprovals[0]?.code).toBe(loginBegin.json.code);

        const pendingExchange = await apiJson<LoginExchangeResponseDto>(stack.origin, "/api/login/exchange", {
          method: "POST",
          body: { browserSecret },
        });
        expect(pendingExchange.status).toBe(202);
        expect("pending" in pendingExchange.json && pendingExchange.json.pending).toBe(true);

        const confirmed = await Effect.runPromise(
          stack.auth.confirmTelegramLogin(telegramId, capturedApprovals[0].approvalToken, true),
        );
        expect(confirmed).toBe(true);

        const completeExchange = await apiJson<LoginExchangeResponseDto>(stack.origin, "/api/login/exchange", {
          method: "POST",
          body: { browserSecret },
        });
        expect(completeExchange.status).toBe(200);
        expect("token" in completeExchange.json).toBe(true);
        accountToken = "token" in completeExchange.json ? completeExchange.json.token : "";

        const accountRes = await apiJson<AccountInfoDto>(stack.origin, "/api/account", {
          method: "GET",
          bearer: accountToken,
        });
        expect(accountRes.status).toBe(200);
        expect(accountRes.json.telegramId).toBe("424242");
        expect(accountRes.json.mode).toBe("free-local");
        expect(accountRes.json.fundingEnabled).toBe(false);
        observedPayloads.push(accountRes.text);

        const logoutRes = await apiJson<{ readonly ok: boolean }>(stack.origin, "/api/logout", {
          method: "POST",
          body: {},
          bearer: accountToken,
        });
        expect(logoutRes.status).toBe(200);
        expect(logoutRes.json.ok).toBe(true);

        const afterLogout = await apiJson<Record<string, unknown>>(stack.origin, "/api/account", {
          method: "GET",
          bearer: accountToken,
        });
        expect(afterLogout.status).toBe(401);

        const quoteReply = await stack.bridgeClient.sendBridgeEvent({
          channel: "telegram",
          conversation: "90001:424242",
          eventId: "1002",
          text: "/quote",
        });
        expect(quoteReply.plan_id).toBeTruthy();
        const planId = quoteReply.plan_id!;

        const bridgeApproveAttempt = await apiJson<Record<string, unknown>>(
          stack.origin,
          `/v1/swap-plans/${planId}/approve`,
          {
            method: "POST",
            body: { idempotency_key: "bridge-attempt", message_sha256: "0".repeat(64) },
            bearer: bridgeKey,
          },
        );
        expect(bridgeApproveAttempt.status).toBe(401);

        const planRes = await apiJson<SwapPlanReviewDto>(stack.origin, `/v1/swap-plans/${planId}`, {
          method: "GET",
          bearer: walletSessionToken,
        });
        expect(planRes.status).toBe(200);
        expect(planRes.json.custody).toBe("steward");
        expect(planRes.json.signer).toBe(stewardSigner);
        const computedDigest = sha256Hex(decodeBase64Strict(planRes.json.message_bytes));
        expect(computedDigest).toBe(planRes.json.message_sha256);
        observedPayloads.push(planRes.text);

        const approveRes = await apiJson<SwapActionDto>(
          stack.origin,
          `/v1/swap-plans/${planId}/approve`,
          {
            method: "POST",
            body: {
              idempotency_key: "e2e-approve-001",
              message_sha256: computedDigest,
            },
            bearer: walletSessionToken,
          },
        );
        expect(approveRes.status).toBe(202);
        expect(approveRes.json.state).toBe("finalized");
        expect(approveRes.json.receipt).not.toBeNull();
        expect(approveRes.json.receipt?.execution_result).toBe("success");
        expect(BigInt(approveRes.json.receipt?.wallet_usdc_delta ?? "0")).toBeGreaterThanOrEqual(
          BigInt(planRes.json.minimum_output),
        );
        expect(BigInt(approveRes.json.receipt?.wallet_sol_delta ?? "0")).toBeLessThan(0n);
        finalizedActionId = approveRes.json.action_id;
        finalizedSignature = approveRes.json.signature;
        observedPayloads.push(approveRes.text);

        const historyRes = await apiJson<ActionHistoryResponseDto>(stack.origin, "/v1/actions", {
          method: "GET",
          bearer: walletSessionToken,
        });
        expect(historyRes.status).toBe(200);
        expect(historyRes.json.actions).toHaveLength(1);
        expect(historyRes.json.actions[0]?.action_id).toBe(finalizedActionId);
        observedPayloads.push(historyRes.text);

        const marketTokenRes = await apiJson<MarketTokenSnapshot>(
          stack.origin,
          "/v1/market/token?query=SOL",
          { method: "GET", bearer: bridgeKey },
        );
        expect(marketTokenRes.status).toBe(200);
        expect(marketTokenRes.json.symbol).toBe("SOL");
        expect(marketTokenRes.json.priceUsd).toBeGreaterThan(0);
        observedPayloads.push(marketTokenRes.text);

        const marketProtocolRes = await apiJson<ProtocolTvlSnapshot>(
          stack.origin,
          "/v1/market/protocol?slug=jupiter",
          { method: "GET", bearer: bridgeKey },
        );
        expect(marketProtocolRes.status).toBe(200);
        expect(marketProtocolRes.json.slug).toBe("jupiter");
        expect(marketProtocolRes.json.tvlUsd).toBe(1_910_000_000);
        observedPayloads.push(marketProtocolRes.text);

        const portfolioRes = await apiJson<PortfolioSnapshot>(
          stack.origin,
          "/v1/portfolio?mode=offline-fixture",
          { method: "GET", bearer: walletSessionToken },
        );
        expect(portfolioRes.status).toBe(200);
        expect(portfolioRes.json.wallet).toBe(stewardSigner);
        expect(portfolioRes.json.mode).toBe("offline-fixture");
        observedPayloads.push(portfolioRes.text);

        const nlClarifyRes = await apiJson<NlSwapPlanResponse>(stack.origin, "/v1/swap-plans/nl", {
          method: "POST",
          body: { text: ".1", channel: "telegram", conversation: "90001:424242" },
          bearer: bridgeKey,
        });
        expect(nlClarifyRes.status).toBe(200);
        expect(nlClarifyRes.json.parse.status).toBe("clarify");
        observedPayloads.push(nlClarifyRes.text);

        const nlRejectedRes = await apiJson<NlSwapPlanResponse>(stack.origin, "/v1/swap-plans/nl", {
          method: "POST",
          body: { text: "swap 0.1 SOL to USDC max 900 bps", channel: "telegram", conversation: "90001:424242" },
          bearer: bridgeKey,
        });
        expect(nlRejectedRes.status).toBe(200);
        expect(nlRejectedRes.json.parse.status).toBe("rejected");
        observedPayloads.push(nlRejectedRes.text);

        const nlLiveQuoteRes = await apiJson<NlSwapPlanResponse>(stack.origin, "/v1/swap-plans/nl", {
          method: "POST",
          body: {
            text: "swap 0.1 SOL to USDC max 50 bps",
            mode: "live-quote",
            channel: "telegram",
            conversation: "90001:424242",
          },
          bearer: bridgeKey,
        });
        expect(nlLiveQuoteRes.status).toBe(200);
        expect(nlLiveQuoteRes.json.parse.status).toBe("ready");
        expect(nlLiveQuoteRes.json.liveQuote?.mainnetSendEnabled).toBe(false);
        observedPayloads.push(nlLiveQuoteRes.text);

        const nlFixturePlanRes = await apiJson<NlSwapPlanResponse>(stack.origin, "/v1/swap-plans/nl", {
          method: "POST",
          body: {
            text: "swap 0.1 SOL to USDC max 50 bps",
            mode: "offline-fixture",
            channel: "telegram",
            conversation: "90001:424242",
          },
          bearer: bridgeKey,
        });
        expect(nlFixturePlanRes.status).toBe(201);
        expect(nlFixturePlanRes.json.parse.status).toBe("ready");
        expect(nlFixturePlanRes.json.plan?.custody).toBe("steward");
        observedPayloads.push(nlFixturePlanRes.text);

        const nlApproveRes = await apiJson<SwapActionDto>(
          stack.origin,
          `/v1/swap-plans/${nlFixturePlanRes.json.plan!.plan_id}/approve`,
          {
            method: "POST",
            body: {
              idempotency_key: "e2e-nl-approve-001",
              message_sha256: nlFixturePlanRes.json.plan!.message_sha256,
            },
            bearer: walletSessionToken,
          },
        );
        expect(nlApproveRes.status).toBe(202);
        expect(nlApproveRes.json.state).toBe("finalized");
        expect(nlApproveRes.json.receipt?.execution_result).toBe("success");
        observedPayloads.push(nlApproveRes.text);

        const freezePut = await apiJson<CustodyPolicyResponseDto>(stack.origin, "/v1/custody/policy", {
          method: "PUT",
          body: { caps: { ...updatedCaps, frozen: true } },
          bearer: walletSessionToken,
        });
        expect(freezePut.status).toBe(200);
        expect(freezePut.json.caps.frozen).toBe(true);

        const secondQuote = await stack.bridgeClient.sendBridgeEvent({
          channel: "telegram",
          conversation: "90001:424242",
          eventId: "1003",
          text: "/quote",
        });
        expect(secondQuote.plan_id).toBeTruthy();
        const frozenPlan = await apiJson<SwapPlanReviewDto>(
          stack.origin,
          `/v1/swap-plans/${secondQuote.plan_id!}`,
          { method: "GET", bearer: walletSessionToken },
        );
        const frozenApprove = await apiJson<Record<string, unknown>>(
          stack.origin,
          `/v1/swap-plans/${secondQuote.plan_id!}/approve`,
          {
            method: "POST",
            body: {
              idempotency_key: "e2e-approve-frozen",
              message_sha256: frozenPlan.json.message_sha256,
            },
            bearer: walletSessionToken,
          },
        );
        expect(frozenApprove.status).toBe(403);
        observedPayloads.push(frozenApprove.text);

        const unfreezePut = await apiJson<CustodyPolicyResponseDto>(stack.origin, "/v1/custody/policy", {
          method: "PUT",
          body: { caps: { ...updatedCaps, frozen: false } },
          bearer: walletSessionToken,
        });
        expect(unfreezePut.status).toBe(200);
        expect(unfreezePut.json.recent_events.some((ev) => ev.kind === "policy.denied")).toBe(true);
        observedPayloads.push(unfreezePut.text);

        await stack.close();

        stack = await startComposedStack({
          stateDir,
          port: 0,
          direction: "sol-to-usdc",
          fixturesDir,
          webDir: webDistDir,
          stewardPassword,
          bridgeKey,
        });

        const replayedSession = await loginOwnerSession(stack.origin, owner);
        const replayedWallet = await apiJson<AgentWalletResponseDto>(stack.origin, "/v1/agent-wallet", {
          method: "GET",
          bearer: replayedSession,
        });
        expect(replayedWallet.status).toBe(200);
        expect(replayedWallet.json.signer).toBe(stewardSigner);

        const replayedAction = await apiJson<SwapActionDto>(
          stack.origin,
          `/v1/actions/${finalizedActionId}`,
          { method: "GET", bearer: replayedSession },
        );
        expect(replayedAction.status).toBe(200);
        expect(replayedAction.json.state).toBe("finalized");
        expect(replayedAction.json.signature).toBe(finalizedSignature);
        expect(replayedAction.json.receipt?.execution_result).toBe("success");
        observedPayloads.push(replayedAction.text);

        const replayedPolicy = await apiJson<CustodyPolicyResponseDto>(stack.origin, "/v1/custody/policy", {
          method: "GET",
          bearer: replayedSession,
        });
        expect(replayedPolicy.status).toBe(200);
        expect(replayedPolicy.json.caps.dailyCapLamports).toBe("2500000000");
        observedPayloads.push(replayedPolicy.text);

        await stack.close();

        const stdout: string[] = [];
        const io: CliIo = {
          writeOut: (t) => stdout.push(t),
          writeErr: () => undefined,
        };
        const serveOnceCode = await runCli({
          argv: ["serve", "--state", stateDir, "--once", "--json"],
          commands,
          rootDir: repoRoot,
          cwd: repoRoot,
          io,
          env: {
            ...process.env,
            OPEN_SCOUTER_STEWARD_PASSWORD: stewardPassword,
            OPEN_SCOUTER_BRIDGE_KEY: bridgeKey,
          },
        });
        expect(serveOnceCode).toBe(0);
        const serveOnceRaw = stdout.join("");
        observedPayloads.push(serveOnceRaw);
        const serveOnceJson = JSON.parse(serveOnceRaw) as {
          readonly ok: boolean;
          readonly data: { readonly custody: string; readonly launchAgent: boolean };
        };
        expect(serveOnceJson.ok).toBe(true);
        expect(serveOnceJson.data.custody).toBe("steward");
        expect(serveOnceJson.data.launchAgent).toBe(false);

        const forbiddenSecrets = [
          stewardPassword,
          bridgeKey,
          birdeyeSecret,
          pairingCode,
          walletSessionToken,
          loginLinkToken,
          accountToken,
          browserSecret,
        ];
        for (const payload of observedPayloads) {
          for (const secret of forbiddenSecrets) {
            expect(payload).not.toContain(secret);
          }
        }
      } finally {
        await stack.close().catch(() => undefined);
        fs.rmSync(tmpRoot, { recursive: true, force: true });
      }
    },
    30_000,
  );
});
