import {
  POLICY_VERSION,
  asPolicyId,
  isPlanId,
  type AgentWalletResponseDto,
  type MessageDigest,
  type PairingCodeResponseDto,
  type PlanId,
  type StewardPolicyCaps,
  type StewardPolicyRule,
  type SwapActionDto,
  type SwapPlanReviewDto,
} from "@open-scouter/core";
import { enabled, type Event, type WorkspaceState } from "../gen/web.effect.vibe";
import { ApiClientError, type OpenScouterApiClient } from "./api.ts";
import {
  createBrowserOwnerIdentity,
  randomBase64Url32,
  randomHex,
  sha256Hex,
  verifyBase64MessageDigest,
} from "./crypto.ts";
import {
  LOCAL_OWNER_WALLET,
  LOCAL_STEWARD_SIGNER,
  createAuditEvent,
  createDefaultPolicyRules,
  createInitialPolicyResponse,
  createLocalAccountInfo,
  createLocalFinalizedAction,
  createLocalSwapReview,
} from "./fixtures.ts";
import {
  ACCOUNT_SESSION_KEY,
  OWNER_SESSION_KEY,
  clearPendingLogin,
  isValidLoginLinkToken,
  readPendingLogin,
  removeSessionValue,
  writePendingLogin,
  writeSessionValue,
  type StoredPendingLogin,
} from "./storage.ts";
import type { PolicyUpdateInput, WorkspaceDetails } from "./workspace-controller.ts";

const ZERO_DIGEST = "0".repeat(64) as MessageDigest;

export interface ControllerVault {
  capturedLinkToken: string | null;
  ownerBearerToken: string | null;
  accountBearerToken: string | null;
  submissionKey: string | null;
  pendingLogin: StoredPendingLogin | null;
}

export interface ActionDeps {
  readonly apiClient: OpenScouterApiClient;
  readonly vault: ControllerVault;
  readonly getDetails: () => WorkspaceDetails;
  readonly emitDetails: (updater: (prev: WorkspaceDetails) => WorkspaceDetails) => void;
  readonly sendEvent: (event: Event) => Promise<"accepted" | "refused">;
  readonly observeSpecState: () => Promise<WorkspaceState>;
  readonly withBusy: (work: () => Promise<void>) => Promise<void>;
}

export function resolveSiteOrigin(): string {
  if (typeof window !== "undefined" && window.location?.origin && window.location.origin !== "null") {
    return window.location.origin;
  }
  return "http://127.0.0.1:8782";
}

export function buildSkillPrompt(origin: string): string {
  const normalized = origin.replace(/\/+$/, "");
  return `Read ${normalized}/SKILL.md and connect to my local Open Scouter trading agent.`;
}

function generateSixDigitCode(): number {
  const values = new Uint32Array(1);
  globalThis.crypto.getRandomValues(values);
  return 100000 + (values[0] % 900000);
}

function toSafeCapNumber(raw: string): number | null {
  if (!/^\d+$/.test(raw.trim())) return null;
  const big = BigInt(raw.trim());
  if (big <= 0n) return null;
  return big <= BigInt(Number.MAX_SAFE_INTEGER) ? Number(big) : Number.MAX_SAFE_INTEGER;
}

function isReviewExpired(expiresAt: string): boolean {
  const parsed = Date.parse(expiresAt);
  return Number.isFinite(parsed) && parsed <= Date.now();
}

async function computePolicyAuditHash(caps: StewardPolicyCaps): Promise<MessageDigest> {
  const bytes = new TextEncoder().encode(JSON.stringify(caps));
  const buffer = new ArrayBuffer(bytes.byteLength);
  new Uint8Array(buffer).set(bytes);
  return sha256Hex(new Uint8Array(buffer));
}

export async function syncLiveAccountSession(deps: ActionDeps, token: string): Promise<boolean> {
  try {
    const account = await deps.apiClient.getAccount(token);
    const specState = await deps.observeSpecState();
    if (specState.accountStatus === "AccountSignedOut") {
      await deps.sendEvent({ type: "startTelegramLogin", code: 123456 });
    }
    await deps.sendEvent({ type: "completeTelegramLogin" });
    deps.emitDetails((prev) => ({
      ...prev,
      account,
      accountCode: null,
      accountCodeExpiresAt: null,
      hasPendingLinkToken: false,
    }));
    return true;
  } catch (error: unknown) {
    if (error instanceof ApiClientError && error.status === 401) {
      deps.vault.accountBearerToken = null;
      removeSessionValue(ACCOUNT_SESSION_KEY);
    }
    return false;
  }
}

export async function performAuthenticateOwner(deps: ActionDeps): Promise<void> {
  const state = await deps.observeSpecState();
  if (state.ownerAuthenticated) return;
  const current = deps.getDetails();
  const identity = await createBrowserOwnerIdentity(current.fixture.browser_identity_namespace, {
    allowLocalFallback: current.connectionMode !== "live",
  });
  if (current.connectionMode === "live") {
    const challenge = await deps.apiClient.createChallenge({ wallet: identity.wallet });
    const signature = await identity.signChallengeMessage(challenge.message);
    const session = await deps.apiClient.createSession({ nonce: challenge.nonce, signature });
    deps.vault.ownerBearerToken = session.session_token;
    writeSessionValue(OWNER_SESSION_KEY, session.session_token);
    await deps.sendEvent({ type: "authenticateOwner" });
    const actions = await deps.apiClient
      .listActions(session.session_token)
      .catch(() => [] as readonly SwapActionDto[]);
    const policy = await deps.apiClient
      .getCustodyPolicy(session.session_token)
      .catch(() => createInitialPolicyResponse(session.wallet, null));
    const policyRules = await deps.apiClient
      .getCustodyPolicies(session.session_token)
      .then((res) => res.rules)
      .catch(() => createDefaultPolicyRules());
    deps.emitDetails((prev) => ({
      ...prev,
      ownerWallet: session.wallet,
      policy,
      policyRules,
      actions,
      notice: { kind: "ok", message: "Owner session connected. Swaps remain Steward-only." },
    }));
    return;
  }
  const wallet = identity.wallet || LOCAL_OWNER_WALLET;
  deps.vault.ownerBearerToken = `local-owner-${randomBase64Url32()}`;
  writeSessionValue(OWNER_SESSION_KEY, deps.vault.ownerBearerToken);
  await deps.sendEvent({ type: "authenticateOwner" });
  deps.emitDetails((prev) => ({
    ...prev,
    ownerWallet: wallet,
    policy: { ...prev.policy, owner: wallet },
    notice: { kind: "ok", message: "Local owner session connected. Swap signing remains Steward-only." },
  }));
}

export async function performProvisionStewardWallet(deps: ActionDeps): Promise<void> {
  const state = await deps.observeSpecState();
  if (!state.ownerAuthenticated) {
    throw new Error("Connect your owner session before provisioning Steward custody.");
  }
  if (state.walletProvisioned) return;
  const current = deps.getDetails();
  if (current.connectionMode === "live" && deps.vault.ownerBearerToken) {
    const wallet = await deps.apiClient.provisionAgentWallet(deps.vault.ownerBearerToken);
    if (wallet.custody !== "steward") {
      throw new Error("Unsupported custody backend rejected.");
    }
    await deps.sendEvent({ type: "provisionStewardWallet" });
    const policy = await deps.apiClient
      .getCustodyPolicy(deps.vault.ownerBearerToken)
      .catch(() => ({ ...current.policy, signer: wallet.signer }));
    deps.emitDetails((prev) => ({
      ...prev,
      stewardWallet: wallet,
      policy,
      notice: { kind: "ok", message: `Steward wallet ready: ${wallet.signer}` },
    }));
    return;
  }
  const owner = current.ownerWallet ?? LOCAL_OWNER_WALLET;
  const outcome = await deps.sendEvent({ type: "provisionStewardWallet" });
  if (outcome === "refused") {
    throw new Error("Steward wallet is already provisioned.");
  }
  const wallet: AgentWalletResponseDto = {
    signer: LOCAL_STEWARD_SIGNER,
    owner,
    custody: "steward",
    status: "provisioned",
    created: true,
  };
  const auditEvent = createAuditEvent({
    kind: "custody.provisioned",
    owner,
    signer: LOCAL_STEWARD_SIGNER,
    policyVersion: POLICY_VERSION,
    requestHash: ZERO_DIGEST,
    outcome: "approved",
  });
  deps.emitDetails((prev) => ({
    ...prev,
    stewardWallet: wallet,
    policy: {
      ...prev.policy,
      owner,
      signer: LOCAL_STEWARD_SIGNER,
      recent_events: [auditEvent, ...prev.policy.recent_events],
    },
    notice: { kind: "ok", message: "Steward custody wallet ready. Keys never touch the browser." },
  }));
}

export async function ingestSwapReview(deps: ActionDeps, review: SwapPlanReviewDto): Promise<void> {
  if (review.custody !== "steward") {
    throw new Error("Non-Steward custody review rejected by client policy.");
  }
  if (!review.fee_breakdown) {
    throw new Error("This review uses an older policy. Ask your agent for a fresh quote.");
  }
  const verification = await verifyBase64MessageDigest(review.message_bytes, review.message_sha256);
  const outcome = await deps.sendEvent({ type: "loadApprovalReview", digestMatches: verification.matches });
  if (outcome === "refused") {
    throw new Error("Connect and provision your Steward wallet before loading a swap review.");
  }
  const expired = isReviewExpired(review.expires_at);
  if (expired) {
    await deps.sendEvent({ type: "expireLoadedReview" });
  }
  deps.vault.submissionKey = review.plan_id;
  deps.emitDetails((prev) => ({
    ...prev,
    requestedReviewId: null,
    activeReview: review,
    digestVerification: {
      status: verification.matches ? "verified" : "mismatch",
      computedSha256: verification.computedSha256,
    },
    lastSubmissionKey: deps.vault.submissionKey,
    notice: expired
      ? { kind: "warn", message: "Swap review expired. Request a fresh quote from your agent." }
      : verification.matches
        ? { kind: "ok", message: "SHA-256 digest verified. Ready for Steward approval." }
        : { kind: "destructive", message: "Review message digest mismatch. Steward approval is blocked." },
  }));
}

export async function performLoadReviewById(deps: ActionDeps, planId: PlanId): Promise<void> {
  const current = deps.getDetails();
  if (current.connectionMode === "live" && deps.vault.ownerBearerToken) {
    const plan = await deps.apiClient.getSwapPlan(deps.vault.ownerBearerToken, planId);
    await ingestSwapReview(deps, plan);
    return;
  }
  const review = await createLocalSwapReview({
    direction: current.fixture.direction,
    owner: current.ownerWallet ?? LOCAL_OWNER_WALLET,
    signer: current.stewardWallet?.signer ?? LOCAL_STEWARD_SIGNER,
    policyVersion: current.policy.policy_version,
    planId,
  });
  await ingestSwapReview(deps, review);
}

export function createAccountActions(deps: ActionDeps) {
  const authenticateOwner = async (): Promise<void> => {
    await deps.withBusy(async () => {
      await performAuthenticateOwner(deps);
    });
  };

  const stageLocalLoginLink = (): void => {
    deps.vault.capturedLinkToken = randomBase64Url32();
    clearPendingLogin();
    deps.vault.pendingLogin = null;
    deps.emitDetails((prev) => ({
      ...prev,
      hasPendingLinkToken: true,
      notice: { kind: "info", message: "Telegram /login link captured and stripped from the URL bar." },
    }));
  };

  const beginTelegramLogin = async (explicitCode?: number): Promise<void> => {
    await deps.withBusy(async () => {
      if (deps.getDetails().connectionMode === "live") {
        if (!deps.vault.capturedLinkToken || !isValidLoginLinkToken(deps.vault.capturedLinkToken)) {
          throw new Error("Open a fresh /login link from Telegram to start sign-in.");
        }
        const browserSecret = randomBase64Url32();
        const linkToken = deps.vault.capturedLinkToken;
        deps.vault.capturedLinkToken = null;
        const result = await deps.apiClient.beginAccountLogin({ linkToken, browserSecret });
        deps.vault.pendingLogin = { secret: browserSecret, code: result.code, expiresAt: result.expiresAt };
        writePendingLogin(deps.vault.pendingLogin);
        await deps.sendEvent({ type: "startTelegramLogin", code: Number(result.code) });
        deps.emitDetails((prev) => ({
          ...prev,
          hasPendingLinkToken: false,
          accountCode: result.code,
          accountCodeExpiresAt: result.expiresAt,
          notice: { kind: "info", message: "Confirmation sent to Telegram. Verify the 6-digit code matches." },
        }));
        return;
      }
      const codeNum = explicitCode ?? generateSixDigitCode();
      const codeStr = String(codeNum).padStart(6, "0");
      const expiresAt = Date.now() + 300_000;
      deps.vault.capturedLinkToken = null;
      deps.vault.pendingLogin = { secret: randomBase64Url32(), code: codeStr, expiresAt };
      writePendingLogin(deps.vault.pendingLogin);
      const outcome = await deps.sendEvent({ type: "startTelegramLogin", code: codeNum });
      if (outcome === "refused") {
        throw new Error("A Telegram sign-in confirmation is already active or signed in.");
      }
      deps.emitDetails((prev) => ({
        ...prev,
        hasPendingLinkToken: false,
        accountCode: codeStr,
        accountCodeExpiresAt: expiresAt,
        notice: { kind: "info", message: "Confirm this 6-digit code in Telegram to finish sign-in." },
      }));
    });
  };

  const checkTelegramApproval = async (): Promise<void> => {
    await deps.withBusy(async () => {
      const currentPending = deps.vault.pendingLogin ?? readPendingLogin();
      if (!currentPending) {
        throw new Error("No pending Telegram sign-in confirmation found.");
      }
      if (deps.getDetails().connectionMode === "live") {
        const result = await deps.apiClient.exchangeAccountLogin({ browserSecret: currentPending.secret });
        if ("pending" in result) {
          deps.emitDetails((prev) => ({
            ...prev,
            notice: { kind: "info", message: "Waiting for your approval in Telegram." },
          }));
          return;
        }
        deps.vault.accountBearerToken = result.token;
        writeSessionValue(ACCOUNT_SESSION_KEY, result.token);
        clearPendingLogin();
        deps.vault.pendingLogin = null;
        await syncLiveAccountSession(deps, result.token);
        deps.emitDetails((prev) => ({
          ...prev,
          notice: { kind: "ok", message: "Telegram account signed in for this browser origin." },
        }));
        return;
      }
      const outcome = await deps.sendEvent({ type: "completeTelegramLogin" });
      if (outcome === "refused") {
        throw new Error("Account approval is not awaiting confirmation.");
      }
      deps.vault.accountBearerToken = `local-account-${randomBase64Url32()}`;
      writeSessionValue(ACCOUNT_SESSION_KEY, deps.vault.accountBearerToken);
      clearPendingLogin();
      deps.vault.pendingLogin = null;
      deps.emitDetails((prev) => ({
        ...prev,
        account: createLocalAccountInfo(),
        accountCode: null,
        accountCodeExpiresAt: null,
        notice: { kind: "ok", message: "Signed in via Telegram approval. Zero auth cookies set." },
      }));
    });
  };

  const signOutAccount = async (): Promise<void> => {
    await deps.withBusy(async () => {
      if (deps.getDetails().connectionMode === "live" && deps.vault.accountBearerToken) {
        try {
          await deps.apiClient.logoutAccount(deps.vault.accountBearerToken);
        } catch (error: unknown) {
          if (!(error instanceof ApiClientError && error.status === 401)) {
            throw error;
          }
        }
      }
      deps.vault.accountBearerToken = null;
      deps.vault.pendingLogin = null;
      deps.vault.capturedLinkToken = null;
      removeSessionValue(ACCOUNT_SESSION_KEY);
      clearPendingLogin();
      await deps.sendEvent({ type: "signOutAccount" });
      deps.emitDetails((prev) => ({
        ...prev,
        account: null,
        accountCode: null,
        accountCodeExpiresAt: null,
        hasPendingLinkToken: false,
        notice: {
          kind: "info",
          message: "Signed out of this browser. Telegram chat, Steward wallet, and receipts stay intact.",
        },
      }));
    });
  };

  return { authenticateOwner, stageLocalLoginLink, beginTelegramLogin, checkTelegramApproval, signOutAccount };
}

export function createCustodyActions(deps: ActionDeps) {
  const provisionStewardWallet = async (): Promise<void> => {
    await deps.withBusy(async () => {
      await performProvisionStewardWallet(deps);
    });
  };

  const connectOwnerAndSteward = async (): Promise<void> => {
    await deps.withBusy(async () => {
      await performAuthenticateOwner(deps);
      await performProvisionStewardWallet(deps);
      const pendingPlanId = deps.getDetails().requestedReviewId;
      if (pendingPlanId) {
        await performLoadReviewById(deps, pendingPlanId);
      }
    });
  };

  const toggleGuardrailsDialog = async (): Promise<void> => {
    await deps.withBusy(async () => {
      const outcome = await deps.sendEvent({ type: "toggleGuardrailsDialog" });
      if (outcome === "refused") {
        throw new Error("Connect your owner session before opening Steward guardrails.");
      }
    });
  };

  const openGuardrailsDialog = async (): Promise<void> => {
    await deps.withBusy(async () => {
      await performAuthenticateOwner(deps);
      const state = await deps.observeSpecState();
      if (!state.guardrailsOpen) {
        await deps.sendEvent({ type: "toggleGuardrailsDialog" });
      }
    });
  };

  const saveStewardPolicy = async (input: PolicyUpdateInput): Promise<void> => {
    await deps.withBusy(async () => {
      const perOrderNum = toSafeCapNumber(input.perOrderCapLamports);
      const dailyNum = toSafeCapNumber(input.dailyCapLamports);
      if (perOrderNum === null || dailyNum === null || dailyNum < perOrderNum) {
        throw new Error("Daily cap must be a positive integer greater than or equal to the per-order cap.");
      }
      if (!/^\d+$/.test(input.autoApproveThresholdLamports.trim())) {
        throw new Error("Auto-approve threshold must be a non-negative integer in lamports.");
      }
      if (!Number.isSafeInteger(input.maxSlippageBps) || input.maxSlippageBps < 0 || input.maxSlippageBps >= 10000) {
        throw new Error("Max slippage must be between 0 and 9999 bps.");
      }
      const policyEvent: Event = {
        type: "saveStewardPolicy",
        perOrder: perOrderNum,
        daily: dailyNum,
        slippage: input.maxSlippageBps,
        frozen: input.frozen,
      };
      const currentSpec = await deps.observeSpecState();
      if (!enabled(currentSpec, policyEvent)) {
        throw new Error("Open guardrails with a provisioned Steward wallet before saving limits.");
      }
      const current = deps.getDetails();
      const nextCaps: StewardPolicyCaps = {
        ...current.policy.caps,
        perOrderCapLamports: input.perOrderCapLamports.trim(),
        dailyCapLamports: input.dailyCapLamports.trim(),
        autoApproveThresholdLamports: input.autoApproveThresholdLamports.trim(),
        maxSlippageBps: input.maxSlippageBps,
        allowedPrograms: [...input.allowedPrograms],
        requireBrowserApproval: true,
        frozen: input.frozen,
      };
      const nextRules: readonly StewardPolicyRule[] = [
        {
          id: asPolicyId("rule-spending-limit"),
          type: "spending-limit",
          enabled: true,
          requiresManualApproval: true,
          config: { maxPerTx: nextCaps.perOrderCapLamports, maxPerDay: nextCaps.dailyCapLamports },
        },
        {
          id: asPolicyId("rule-auto-approve"),
          type: "auto-approve-threshold",
          enabled: true,
          requiresManualApproval: true,
          config: { thresholdLamports: nextCaps.autoApproveThresholdLamports },
        },
        {
          id: asPolicyId("rule-program-allowlist"),
          type: "contract-allowlist",
          enabled: true,
          requiresManualApproval: false,
          config: { programs: [...nextCaps.allowedPrograms] },
        },
      ];
      if (current.connectionMode === "live" && deps.vault.ownerBearerToken) {
        const updatedPolicy = await deps.apiClient.updateCustodyPolicy(deps.vault.ownerBearerToken, { caps: nextCaps });
        const updatedRules = await deps.apiClient.updateCustodyPolicies(deps.vault.ownerBearerToken, { rules: nextRules });
        const outcome = await deps.sendEvent(policyEvent);
        if (outcome === "refused") {
          throw new Error("Open guardrails with a provisioned Steward wallet before saving limits.");
        }
        deps.emitDetails((prev) => ({
          ...prev,
          stewardWallet: prev.stewardWallet ? { ...prev.stewardWallet, status: input.frozen ? "frozen" : "provisioned" } : null,
          policy: updatedPolicy,
          policyRules: updatedRules.rules,
          notice: {
            kind: input.frozen ? "warn" : "ok",
            message: input.frozen ? "Steward vault frozen. All swap approvals are blocked." : "Owner-only Steward guardrails saved.",
          },
        }));
        return;
      }
      const outcome = await deps.sendEvent(policyEvent);
      if (outcome === "refused") {
        throw new Error("Open guardrails with a provisioned Steward wallet before saving limits.");
      }
      const specState = await deps.observeSpecState();
      const nextVersion = `${POLICY_VERSION}#v${specState.policyVersion}`;
      const requestHash = await computePolicyAuditHash(nextCaps);
      const owner = current.ownerWallet ?? LOCAL_OWNER_WALLET;
      const signer = current.stewardWallet?.signer ?? LOCAL_STEWARD_SIGNER;
      const auditEvent = createAuditEvent({
        kind: "policy.updated",
        owner,
        signer,
        policyVersion: nextVersion,
        requestHash,
        outcome: input.frozen ? "rejected" : "approved",
      });
      deps.emitDetails((prev) => ({
        ...prev,
        stewardWallet: prev.stewardWallet ? { ...prev.stewardWallet, status: input.frozen ? "frozen" : "provisioned" } : null,
        policy: {
          ...prev.policy,
          policy_version: nextVersion,
          caps: nextCaps,
          recent_events: [auditEvent, ...prev.policy.recent_events],
        },
        policyRules: nextRules,
        notice: {
          kind: input.frozen ? "warn" : "ok",
          message: input.frozen
            ? `Steward vault frozen (${nextVersion}). Swap approvals are disabled.`
            : `Steward guardrails saved (${nextVersion}).`,
        },
      }));
    });
  };

  return {
    provisionStewardWallet,
    connectOwnerAndSteward,
    toggleGuardrailsDialog,
    openGuardrailsDialog,
    saveStewardPolicy,
  };
}

export function createSwapActions(deps: ActionDeps) {
  const loadReviewById = async (planId: string): Promise<void> => {
    await deps.withBusy(async () => {
      const trimmed = planId.trim();
      if (!isPlanId(trimmed)) {
        throw new Error("Review ID must be a 32-character lowercase hex identifier.");
      }
      await performLoadReviewById(deps, trimmed);
    });
  };

  const loadFixtureReview = async (opts?: { readonly tamperDigest?: boolean }): Promise<void> => {
    await deps.withBusy(async () => {
      const current = deps.getDetails();
      const review = await createLocalSwapReview({
        direction: current.fixture.direction,
        owner: current.ownerWallet ?? LOCAL_OWNER_WALLET,
        signer: current.stewardWallet?.signer ?? LOCAL_STEWARD_SIGNER,
        policyVersion: current.policy.policy_version,
        tamperDigest: opts?.tamperDigest,
      });
      await ingestSwapReview(deps, review);
    });
  };

  const expireActiveReview = async (): Promise<void> => {
    await deps.withBusy(async () => {
      const outcome = await deps.sendEvent({ type: "expireLoadedReview" });
      if (outcome === "refused") {
        throw new Error("No active review available to expire.");
      }
      deps.emitDetails((prev) => ({
        ...prev,
        notice: { kind: "warn", message: "Swap review expired. Request a fresh quote from your agent." },
      }));
    });
  };

  const approveStewardSwap = async (opts?: { readonly simulateUnresolved?: boolean }): Promise<void> => {
    await deps.withBusy(async () => {
      const current = deps.getDetails();
      const review = current.activeReview;
      if (!review) throw new Error("Load a swap review before approving.");
      if (review.custody !== "steward") throw new Error("Only Steward custody approvals are supported.");
      if (current.policy.caps.frozen) {
        throw new Error("Steward vault is frozen. Unfreeze the vault in Steward Guardrails first.");
      }
      if (isReviewExpired(review.expires_at)) {
        await deps.sendEvent({ type: "expireLoadedReview" });
        throw new Error("Swap review expired. Request a fresh quote from your agent.");
      }
      const verification = await verifyBase64MessageDigest(review.message_bytes, review.message_sha256);
      if (!verification.matches || !verification.computedSha256) {
        deps.emitDetails((prev) => ({
          ...prev,
          digestVerification: { status: "mismatch", computedSha256: verification.computedSha256 },
        }));
        throw new Error("Review message digest mismatch");
      }
      const currentKey = deps.vault.submissionKey ?? review.plan_id;
      deps.vault.submissionKey = currentKey;
      const beginOutcome = await deps.sendEvent({ type: "beginStewardApproval" });
      if (beginOutcome === "refused") {
        throw new Error("Swap approval blocked by Steward guardrails (check vault freeze, expiry, and digest).");
      }
      deps.emitDetails((prev) => ({ ...prev, lastSubmissionKey: currentKey }));
      if (current.connectionMode === "live" && deps.vault.ownerBearerToken) {
        try {
          const action = await deps.apiClient.approveSwapPlan(deps.vault.ownerBearerToken, review.plan_id, {
            idempotency_key: currentKey,
            message_sha256: verification.computedSha256,
          });
          const refreshed = await deps.apiClient
            .listActions(deps.vault.ownerBearerToken)
            .catch(() => [action, ...current.actions]);
          if (action.state === "finalized") {
            await deps.sendEvent({ type: "completeApprovalFinalized" });
            deps.vault.submissionKey = null;
            deps.emitDetails((prev) => ({
              ...prev,
              activeReview: null,
              digestVerification: { status: "idle", computedSha256: null },
              actions: refreshed,
              notice: { kind: "ok", message: "Swap signed by Steward and finalized." },
            }));
          } else {
            await deps.sendEvent({ type: "failApprovalUnresolved" });
            deps.emitDetails((prev) => ({
              ...prev,
              actions: refreshed,
              notice: {
                kind: "warn",
                message: `Swap ${action.state}. Use Retry exact local approval with the same idempotency key.`,
              },
            }));
          }
        } catch (error: unknown) {
          await deps.sendEvent({ type: "failApprovalUnresolved" });
          const message = error instanceof Error ? error.message : "Approval outcome unresolved.";
          deps.emitDetails((prev) => ({
            ...prev,
            notice: { kind: "warn", message: `${message} Retry exact local approval to reuse the same key.` },
          }));
        }
        return;
      }
      if (opts?.simulateUnresolved) {
        await deps.sendEvent({ type: "failApprovalUnresolved" });
        deps.emitDetails((prev) => ({
          ...prev,
          notice: {
            kind: "warn",
            message: "Swap broadcast outcome unresolved. Retry exact local approval with the same idempotency key.",
          },
        }));
        return;
      }
      const finalizedAction = createLocalFinalizedAction(review);
      const signedAudit = createAuditEvent({
        kind: "custody.signed",
        owner: review.wallet,
        signer: review.signer,
        policyVersion: review.policy_version,
        requestHash: verification.computedSha256,
        outcome: "approved",
      });
      await deps.sendEvent({ type: "completeApprovalFinalized" });
      deps.vault.submissionKey = null;
      deps.emitDetails((prev) => ({
        ...prev,
        activeReview: null,
        digestVerification: { status: "idle", computedSha256: null },
        actions: [finalizedAction, ...prev.actions],
        policy: { ...prev.policy, recent_events: [signedAudit, ...prev.policy.recent_events] },
        notice: { kind: "ok", message: "Swap signed by Steward and finalized." },
      }));
    });
  };

  const cancelReview = async (): Promise<void> => {
    await deps.withBusy(async () => {
      const outcome = await deps.sendEvent({ type: "cancelReview" });
      if (outcome === "refused") {
        throw new Error("Review cannot be rejected while Steward approval is in flight.");
      }
      deps.vault.submissionKey = null;
      deps.emitDetails((prev) => ({
        ...prev,
        activeReview: null,
        digestVerification: { status: "idle", computedSha256: null },
        lastSubmissionKey: null,
        notice: { kind: "info", message: "Swap review rejected." },
      }));
    });
  };

  const refreshHistory = async (): Promise<void> => {
    await deps.withBusy(async () => {
      if (deps.getDetails().connectionMode === "live" && deps.vault.ownerBearerToken) {
        const actions = await deps.apiClient.listActions(deps.vault.ownerBearerToken);
        deps.emitDetails((prev) => ({ ...prev, actions }));
      }
    });
  };

  return { loadReviewById, loadFixtureReview, expireActiveReview, approveStewardSwap, cancelReview, refreshHistory };
}

export function createConnectActions(deps: ActionDeps) {
  const copySkillPrompt = async (origin?: string): Promise<void> => {
    const prompt = buildSkillPrompt(origin ?? resolveSiteOrigin());
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      await navigator.clipboard.writeText(prompt).catch(() => undefined);
    }
    const state = await deps.observeSpecState();
    if (!state.skillCopied) {
      await deps.sendEvent({ type: "copySkillPrompt" });
    }
    deps.emitDetails((prev) => ({
      ...prev,
      notice: { kind: "ok", message: "Copied /SKILL.md prompt to clipboard." },
    }));
  };

  const toggleTelegramPanel = async (): Promise<void> => {
    await deps.withBusy(async () => {
      const outcome = await deps.sendEvent({ type: "toggleTelegramPanel" });
      if (outcome === "refused") {
        throw new Error("Wait for the active Steward approval to complete first.");
      }
    });
  };

  const generatePairingCode = async (): Promise<void> => {
    await deps.withBusy(async () => {
      await performAuthenticateOwner(deps);
      const state = await deps.observeSpecState();
      if (!state.telegramPanelOpen) {
        await deps.sendEvent({ type: "toggleTelegramPanel" });
      }
      const current = deps.getDetails();
      if (current.connectionMode === "live" && deps.vault.ownerBearerToken) {
        const pairing = await deps.apiClient.createPairingCode(deps.vault.ownerBearerToken, {
          channel: "telegram",
        });
        await deps.sendEvent({ type: "generatePairingCode" });
        deps.emitDetails((prev) => ({
          ...prev,
          pairingCode: pairing,
          notice: { kind: "info", message: "5-minute single-use Telegram /link command ready." },
        }));
        return;
      }
      const outcome = await deps.sendEvent({ type: "generatePairingCode" });
      if (outcome === "refused") {
        throw new Error("A Telegram pairing code is already active. Confirm it or wait for expiry.");
      }
      const pairing: PairingCodeResponseDto = {
        command: `/link ${randomHex(4).toUpperCase()}`,
        expires_at: new Date(Date.now() + 300_000).toISOString(),
      };
      deps.emitDetails((prev) => ({
        ...prev,
        pairingCode: pairing,
        notice: { kind: "info", message: "5-minute single-use Telegram /link command ready." },
      }));
    });
  };

  const copyPairingCommand = async (): Promise<void> => {
    const command = deps.getDetails().pairingCode?.command;
    if (!command) return;
    if (typeof navigator !== "undefined" && navigator.clipboard) {
      await navigator.clipboard.writeText(command).catch(() => undefined);
    }
    deps.emitDetails((prev) => ({
      ...prev,
      notice: { kind: "ok", message: `Copied ${command} — paste it to your Telegram bot.` },
    }));
  };

  const confirmTelegramPaired = async (): Promise<void> => {
    await deps.withBusy(async () => {
      const outcome = await deps.sendEvent({ type: "confirmTelegramPaired" });
      if (outcome === "refused") {
        throw new Error("Generate a pairing code before confirming the Telegram link.");
      }
      deps.emitDetails((prev) => ({
        ...prev,
        pairingCode: null,
        notice: { kind: "ok", message: "Telegram linked to your Steward wallet." },
      }));
    });
  };

  return {
    copySkillPrompt,
    toggleTelegramPanel,
    generatePairingCode,
    copyPairingCommand,
    confirmTelegramPaired,
  };
}
