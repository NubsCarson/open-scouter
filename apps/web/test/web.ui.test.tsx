// @vitest-environment happy-dom
// spec/web/index.md, "Story: Connect an agent and enforce human-airgap Steward checkpoints in one quiet surface"; spec/web/index.md, "Contextual surfaces and transitions"; spec/web/index.md, "Airgap invariants and journeys"
import { POLICY_VERSION, type PlanId, type SwapActionDto, type SwapPlanReviewDto } from "@open-scouter/core";
import { act } from "react";
import { createRoot, type Root } from "react-dom/client";
import { afterEach, beforeAll, describe, expect, test, vi } from "vitest";
import { App } from "../src/App.tsx";
import { createLocalSwapReview, LOCAL_OWNER_WALLET, LOCAL_STEWARD_SIGNER } from "../src/fixtures.ts";
import { ACCOUNT_PENDING_KEY, ACCOUNT_SESSION_KEY } from "../src/storage.ts";
import { createWorkspaceController, type WorkspaceController } from "../src/workspace-controller.ts";
import { driver } from "./drivers/web.ts";

function findButton(root: ParentNode, label: string): HTMLButtonElement {
  const buttons = Array.from(root.querySelectorAll("button"));
  const found = buttons.find((button) => button.textContent?.includes(label));
  if (!found) {
    throw new Error(`Button not found: ${label}`);
  }
  return found;
}

async function flushAsync(): Promise<void> {
  await act(async () => {
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
    await Promise.resolve();
  });
}

async function waitForUi(assertion: () => void): Promise<void> {
  await act(async () => {
    await vi.waitFor(() => {
      assertion();
    });
  });
}

describe('Open Scouter minimal agent-first browser airgap (spec/web/index.md, "Story: Connect an agent and enforce human-airgap Steward checkpoints in one quiet surface")', () => {
  const cleanups: (() => void)[] = [];

  beforeAll(() => {
    Object.assign(globalThis, { IS_REACT_ACT_ENVIRONMENT: true });
  });

  afterEach(async () => {
    while (cleanups.length > 0) {
      cleanups.pop()?.();
    }
    vi.restoreAllMocks();
    window.sessionStorage.clear();
    window.history.replaceState(null, "", "/");
    document.documentElement.classList.remove("light");
    document.documentElement.classList.add("dark");
    await driver.reset();
  });

  function mountApp(controller: WorkspaceController): { readonly container: HTMLElement; readonly root: Root } {
    const container = document.createElement("div");
    document.body.appendChild(container);
    const root = createRoot(container);
    cleanups.push(() => {
      act(() => {
        root.unmount();
      });
      container.remove();
      void controller.dispose();
    });
    act(() => {
      root.render(<App controller={controller} />);
    });
    return { container, root };
  }

  test('renders minimal agent-first connect surface with /SKILL.md prompt copy, 8 agent deeplinks, and inline Telegram pairing (spec/web/index.md, "Contextual surfaces and transitions")', async () => {
    const writeText = vi.fn<(text: string) => Promise<void>>(() => Promise.resolve());
    Object.defineProperty(navigator, "clipboard", {
      value: { writeText },
      configurable: true,
    });

    const controller = createWorkspaceController({ enableLiveProbe: false, captureBrowserUrl: false });
    const { container } = mountApp(controller);
    await flushAsync();

    expect(container.querySelector('[role="tablist"]')).toBeNull();
    expect(container.textContent).toContain("Your agent trades.");
    expect(container.textContent).toContain("Steward");
    expect(container.textContent).toContain("/SKILL.md");
    expect(container.textContent).not.toContain("Send local event");
    expect(container.querySelector('output[aria-label="Custody mode"]')?.textContent).toContain("Steward-Only");

    const agentLinks = Array.from(container.querySelectorAll('div[aria-label="Launch an agent"] a'));
    expect(agentLinks).toHaveLength(8);
    const labels = agentLinks.map((link) => link.textContent?.trim());
    expect(labels).toEqual([
      "Antigravity",
      "Codex",
      "Claude Code",
      "ChatGPT",
      "Claude",
      "Cursor",
      "OpenClaw",
      "Hermes",
    ]);

    const hermesHref = agentLinks[7]?.getAttribute("href") ?? "";
    expect(hermesHref.length).toBeGreaterThan(0);

    await act(async () => {
      findButton(container, "Copy").click();
      await Promise.resolve();
    });
    await flushAsync();

    expect(writeText).toHaveBeenCalledTimes(1);
    expect(writeText.mock.calls[0]?.[0]).toContain("/SKILL.md and connect to my local Open Scouter trading agent.");
    expect((await controller.observeSpecState()).skillCopied).toBe(true);
    expect(container.textContent).toContain("Copied");

    await act(async () => {
      findButton(container, "Connect Telegram").click();
      await Promise.resolve();
    });
    await flushAsync();
    expect((await controller.observeSpecState()).telegramPanelOpen).toBe(true);

    await act(async () => {
      findButton(container, "Generate /link code").click();
      await Promise.resolve();
    });
    await waitForUi(() => {
      expect(container.textContent).toContain("Confirm linked");
    });

    await act(async () => {
      findButton(container, "Confirm linked").click();
      await Promise.resolve();
    });
    await waitForUi(() => {
      expect(container.textContent).toContain("Telegram Connected");
    });

    const specState = await controller.observeSpecState();
    expect(specState.telegramPaired).toBe(true);
    expect(specState.pairingCodeActive).toBe(false);
    expect(document.cookie).toBe("");
  });

  test('auto-surfaces #login=<token> checkpoint, strips hash immediately, recovers 6-digit code across reload, and preserves Steward wallet on sign out (spec/web/index.md, "Airgap invariants and journeys")', async () => {
    const token = "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789_-AbCdE";
    window.history.replaceState(null, "", `/#login=${token}`);

    const controller = createWorkspaceController({ enableLiveProbe: false, captureBrowserUrl: true });
    expect(window.location.hash).toBe("");
    expect(window.location.pathname).toBe("/");

    const { container } = mountApp(controller);
    await flushAsync();

    expect(container.textContent).toContain("Telegram /login Link Ready");
    expect(container.textContent).not.toContain(token);
    expect(document.cookie).toBe("");

    await act(async () => {
      findButton(container, "Send 6-digit code to Telegram").click();
      await Promise.resolve();
    });
    await flushAsync();

    const codeElement = container.querySelector('[aria-label="Telegram confirmation code"]');
    const code = codeElement?.textContent?.trim() ?? "";
    expect(code).toMatch(/^\d{6}$/);
    expect(window.sessionStorage.getItem(ACCOUNT_PENDING_KEY)).toContain(code);

    const reloadedController = createWorkspaceController({ enableLiveProbe: false, captureBrowserUrl: true });
    const reloaded = mountApp(reloadedController);
    await flushAsync();
    expect(reloaded.container.querySelector('[aria-label="Telegram confirmation code"]')?.textContent?.trim()).toBe(code);

    await act(async () => {
      findButton(reloaded.container, "Check Telegram approval").click();
      await Promise.resolve();
    });
    await flushAsync();

    expect(reloaded.container.textContent).toContain("Free local mode");
    expect(reloaded.container.textContent).toContain("Funding disabled");
    expect(window.sessionStorage.getItem(ACCOUNT_SESSION_KEY)).toBeTruthy();

    await act(async () => {
      await reloadedController.connectOwnerAndSteward();
    });
    await flushAsync();

    await act(async () => {
      findButton(reloaded.container, "Sign out of this browser").click();
      await Promise.resolve();
    });
    await flushAsync();

    const finalState = await reloadedController.observeSpecState();
    expect(finalState.accountStatus).toBe("AccountSignedOut");
    expect(finalState.activeSurface).toBe("SurfaceConnect");
    expect(finalState.walletProvisioned).toBe(true);
    expect(window.sessionStorage.getItem(ACCOUNT_SESSION_KEY)).toBeNull();
    expect(document.cookie).toBe("");
  });

  test('auto-surfaces /?review=<planId>, verifies WebCrypto SHA-256, blocks tampered digest, retries unresolved approval idempotently, and enforces Steward guardrails dialog (spec/web/index.md, "Airgap invariants and journeys")', async () => {
    const planId = "0123456789abcdef0123456789abcdef" as PlanId;
    window.history.replaceState(null, "", `/?review=${planId}`);

    const controller = createWorkspaceController({ enableLiveProbe: false, captureBrowserUrl: true });
    const { container } = mountApp(controller);
    await flushAsync();

    expect(container.textContent).toContain("Pending Swap Review");

    await act(async () => {
      findButton(container, "Connect & Verify Review").click();
      await Promise.resolve();
    });
    await waitForUi(() => {
      expect(container.textContent).toContain("Approve Steward Swap");
    });

    expect(container.textContent).toContain("SHA-256 Verified");
    expect(container.textContent).toContain("0.1 SOL");
    expect(container.textContent).toContain("8.968977 USDC");

    const initialKey = controller.getDetails().lastSubmissionKey;
    expect(initialKey).toBe(planId);

    await act(async () => {
      await controller.approveStewardSwap({ simulateUnresolved: true });
    });
    await flushAsync();

    expect((await controller.observeSpecState()).retryReady).toBe(true);
    expect(container.textContent).toContain("Retry exact local approval");

    await act(async () => {
      findButton(container, "Retry exact local approval").click();
      await Promise.resolve();
    });
    await waitForUi(() => {
      expect(container.textContent).toContain("Steward Guardrails & Receipts (1)");
    });

    const afterFinalize = await controller.observeSpecState();
    expect(afterFinalize.receiptCount).toBe(1);
    expect(afterFinalize.activeSurface).toBe("SurfaceConnect");
    expect(controller.getDetails().lastSubmissionKey).toBe(initialKey);

    await act(async () => {
      await controller.loadFixtureReview({ tamperDigest: true });
    });
    await flushAsync();

    expect(container.textContent).toContain("Digest Mismatch");
    expect(findButton(container, "Approve & Sign with Steward").disabled).toBe(true);

    await act(async () => {
      findButton(container, "Reject").click();
      await Promise.resolve();
    });
    await flushAsync();

    await act(async () => {
      findButton(container, "Steward Guardrails & Receipts").click();
      await Promise.resolve();
    });
    await flushAsync();

    expect((await controller.observeSpecState()).guardrailsOpen).toBe(true);
    expect(document.body.textContent).toContain("Steward Guardrails & Receipts");
    expect(document.body.textContent).toContain("Recent Swap Receipts");

    await act(async () => {
      await controller.saveStewardPolicy({
        perOrderCapLamports: "50",
        dailyCapLamports: "150",
        autoApproveThresholdLamports: "0",
        maxSlippageBps: 25,
        allowedPrograms: controller.getDetails().policy.caps.allowedPrograms,
        frozen: true,
      });
    });
    await flushAsync();

    const frozenState = await controller.observeSpecState();
    expect(frozenState.walletFrozen).toBe(true);
    expect(frozenState.policyVersion).toBe(2);

    await act(async () => {
      await controller.loadFixtureReview({ tamperDigest: false });
    });
    await flushAsync();
    expect(container.textContent).toContain("Vault Frozen");
    expect(findButton(container, "Approve & Sign with Steward").disabled).toBe(true);
  });

  test('executes live loopback HTTP contracts using Steward-only /approve with credentials omit and cache no-store (spec/web/index.md, "Contextual surfaces and transitions")', async () => {
    const planId = "fedcba9876543210fedcba9876543210" as PlanId;
    const preparedReview: SwapPlanReviewDto = await createLocalSwapReview({
      direction: "sol-to-usdc",
      owner: LOCAL_OWNER_WALLET,
      signer: LOCAL_STEWARD_SIGNER,
      policyVersion: POLICY_VERSION,
      planId,
    });
    const finalizedAction: SwapActionDto = {
      id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" as SwapActionDto["id"],
      action_id: "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa" as SwapActionDto["action_id"],
      plan_id: preparedReview.plan_id,
      wallet: LOCAL_OWNER_WALLET,
      signature: "5LiveStewardSig1111111111111111111111111111111",
      state: "finalized",
      updated_at: new Date().toISOString(),
      receipt: {
        output: preparedReview.quoted_output,
        wallet_usdc_delta: preparedReview.simulation.wallet_usdc_delta,
        wallet_sol_delta: preparedReview.simulation.wallet_sol_delta,
        signature: "5LiveStewardSig1111111111111111111111111111111",
        network: "offline-fixture",
        slot: 466240744,
        commitment: "finalized",
        execution_result: "success",
        fee_lamports: preparedReview.fee_lamports,
        observed_at: new Date().toISOString(),
        transaction_evidence: preparedReview.message_sha256,
        observed_wallet_deltas: { SOL: "-100006000", USDC: "9014047" },
        network_fee: { asset: "SOL", lamports: preparedReview.fee_lamports },
      },
    };

    const requests: { readonly url: string; readonly method: string; readonly init: RequestInit }[] = [];
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation((input, init) => {
      const url = typeof input === "string" ? input : input instanceof URL ? input.toString() : input.url;
      const method = init?.method ?? "GET";
      requests.push({ url, method, init: init ?? {} });
      const json = (body: unknown, status = 200) =>
        Promise.resolve(
          new Response(JSON.stringify(body), { status, headers: { "Content-Type": "application/json" } }),
        );

      if (url === "/v1/fixture") {
        return json({
          input_asset: preparedReview.input_asset,
          output_asset: preparedReview.output_asset,
          input_amount: preparedReview.input_amount,
          slippage_bps: 50,
          direction: "sol-to-usdc",
          browser_identity_namespace: "open-scouter-local-v0",
          custody: "steward",
        });
      }
      if (url === "/v1/challenges") {
        return json({ nonce: "nonce-live-1", message: "Sign in to Open Scouter", expires_at: new Date().toISOString() }, 201);
      }
      if (url === "/v1/sessions") {
        return json({
          session_token: "live-owner-session-token",
          wallet: LOCAL_OWNER_WALLET,
          expires_at: new Date().toISOString(),
        }, 201);
      }
      if (url === "/v1/agent-wallet") {
        return json({
          signer: LOCAL_STEWARD_SIGNER,
          owner: LOCAL_OWNER_WALLET,
          custody: "steward",
          status: "provisioned",
          created: true,
        });
      }
      if (url === "/v1/custody/policy") {
        return json({
          owner: LOCAL_OWNER_WALLET,
          signer: LOCAL_STEWARD_SIGNER,
          custody: "steward",
          policy_version: POLICY_VERSION,
          caps: {
            perOrderCapLamports: "1000000000",
            dailyCapLamports: "5000000000",
            autoApproveThresholdLamports: "0",
            maxSlippageBps: 50,
            allowedPrograms: [],
            requireBrowserApproval: true,
            frozen: false,
          },
          recent_events: [],
        });
      }
      if (url === "/v1/custody/policies") {
        return json({ rules: [] });
      }
      if (url === `/v1/swap-plans/${planId}`) {
        return json(preparedReview);
      }
      if (url === `/v1/swap-plans/${planId}/approve`) {
        return json(finalizedAction, 202);
      }
      if (url === "/v1/actions") {
        return json({ actions: [finalizedAction] });
      }
      if (url === "/v1/pairing-codes") {
        return json({ command: "/link LIVE9999", expires_at: new Date(Date.now() + 300_000).toISOString() }, 201);
      }
      return json({ code: "not_found", message: `Unhandled ${url}` }, 404);
    });

    window.history.replaceState(null, "", `/?review=${planId}`);
    const controller = createWorkspaceController({ enableLiveProbe: true, captureBrowserUrl: true });
    mountApp(controller);
    await flushAsync();

    expect(controller.getDetails().connectionMode).toBe("live");
    await act(async () => {
      await controller.connectOwnerAndSteward();
    });
    await flushAsync();

    expect(controller.getDetails().activeReview?.plan_id).toBe(planId);

    await act(async () => {
      await controller.approveStewardSwap();
      await controller.generatePairingCode();
    });
    await flushAsync();

    expect(fetchSpy).toHaveBeenCalled();
    expect(requests.some((req) => req.url.endsWith("/submit"))).toBe(false);
    expect(requests.some((req) => req.url === `/v1/swap-plans/${planId}/approve` && req.method === "POST")).toBe(true);
    expect(requests.some((req) => req.url === "/v1/pairing-codes" && req.method === "POST")).toBe(true);
    for (const req of requests) {
      expect(req.init.credentials).toBe("omit");
      expect(req.init.cache).toBe("no-store");
    }
  });

  test('conformance driver accepts valid spec transitions and rejects malformed untrusted inputs (spec/web/index.md, "Contextual surfaces and transitions")', async () => {
    const initialObserved = await driver.observe("journey-1");
    expect(initialObserved.activeSurface).toBe("SurfaceConnect");
    expect(initialObserved.reviewCustody).toBe("StewardOnly");

    expect(await driver.dispatch("journey-1", { type: "copySkillPrompt" })).toBe("accepted");
    expect(await driver.dispatch("journey-1", { type: "authenticateOwner" })).toBe("accepted");
    expect(await driver.dispatch("journey-1", { type: "provisionStewardWallet" })).toBe("accepted");
    expect(await driver.dispatch("journey-1", { type: "loadApprovalReview", digestMatches: true })).toBe("accepted");
    expect(await driver.dispatch("journey-1", { type: "beginStewardApproval" })).toBe("accepted");
    expect(await driver.dispatch("journey-1", { type: "completeApprovalFinalized" })).toBe("accepted");

    expect(await driver.receive?.("journey-1", { type: "loadApprovalReview", digestMatches: "yes" })).toBe("refused");
    expect(await driver.receive?.("journey-1", { type: "unknownEvent" })).toBe("refused");

    const finalObserved = await driver.observe("journey-1");
    expect(finalObserved.receiptCount).toBe(1);
    expect(finalObserved.activeSurface).toBe("SurfaceConnect");
  });
});
