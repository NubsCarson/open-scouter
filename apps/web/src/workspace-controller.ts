import {
  DEFAULT_STEWARD_POLICY_CAPS,
  type AccountInfoDto,
  type AgentWalletResponseDto,
  type CustodyPolicyResponseDto,
  type FixtureConfigDto,
  type MessageDigest,
  type PairingCodeResponseDto,
  type PlanId,
  type StewardPolicyRule,
  type SwapActionDto,
  type SwapDirectionName,
  type SwapPlanReviewDto,
  type WalletAddress,
} from "@open-scouter/core";
import { Effect, Exit, ManagedRuntime } from "effect";
import { Machine, machine, type Event, type WorkspaceState } from "../gen/web.effect.vibe";
import { createApiClient, type OpenScouterApiClient } from "./api.ts";
import {
  LOCAL_OWNER_WALLET,
  LOCAL_STEWARD_SIGNER,
  createDefaultPolicyRules,
  createFixtureConfig,
  createInitialPolicyResponse,
  createLocalAccountInfo,
} from "./fixtures.ts";
import {
  ACCOUNT_SESSION_KEY,
  OWNER_SESSION_KEY,
  captureAndStripBrowserEntry,
  clearPendingLogin,
  readPendingLogin,
  readSessionValue,
  removeSessionValue,
} from "./storage.ts";
import {
  createAccountActions,
  createConnectActions,
  createCustodyActions,
  createSwapActions,
  performLoadReviewById,
  syncLiveAccountSession,
  type ActionDeps,
  type ControllerVault,
} from "./workspace-actions.ts";

const FIXTURE_PROBE_TIMEOUT_MS = 2_000;

export type ConnectionMode = "local" | "live";

export interface DigestVerificationState {
  readonly status: "idle" | "verified" | "mismatch";
  readonly computedSha256: MessageDigest | null;
}

export interface WorkspaceNotice {
  readonly kind: "info" | "ok" | "warn" | "destructive";
  readonly message: string;
}

export interface WorkspaceDetails {
  readonly connectionMode: ConnectionMode;
  readonly fixture: FixtureConfigDto;
  readonly ownerWallet: WalletAddress | null;
  readonly hasPendingLinkToken: boolean;
  readonly requestedReviewId: PlanId | null;
  readonly accountCode: string | null;
  readonly accountCodeExpiresAt: number | null;
  readonly account: AccountInfoDto | null;
  readonly stewardWallet: AgentWalletResponseDto | null;
  readonly policy: CustodyPolicyResponseDto;
  readonly policyRules: readonly StewardPolicyRule[];
  readonly pairingCode: PairingCodeResponseDto | null;
  readonly activeReview: SwapPlanReviewDto | null;
  readonly digestVerification: DigestVerificationState;
  readonly lastSubmissionKey: string | null;
  readonly actions: readonly SwapActionDto[];
  readonly notice: WorkspaceNotice | null;
  readonly busy: boolean;
}

export interface PolicyUpdateInput {
  readonly perOrderCapLamports: string;
  readonly dailyCapLamports: string;
  readonly autoApproveThresholdLamports: string;
  readonly maxSlippageBps: number;
  readonly allowedPrograms: readonly string[];
  readonly frozen: boolean;
}

export interface WorkspaceControllerOptions {
  readonly apiClient?: OpenScouterApiClient;
  readonly enableLiveProbe?: boolean;
  readonly captureBrowserUrl?: boolean;
  readonly initialDirection?: SwapDirectionName;
}

export interface WorkspaceController {
  readonly runtime: ManagedRuntime.ManagedRuntime<Machine, never>;
  readonly getDetails: () => WorkspaceDetails;
  readonly subscribeDetails: (listener: () => void) => () => void;
  readonly observeSpecState: () => Promise<WorkspaceState>;
  readonly dispatchSpecEvent: (event: Event) => Promise<"accepted" | "refused">;
  readonly receiveUntrustedEvent: (raw: unknown) => Promise<"accepted" | "refused">;
  readonly authenticateOwner: () => Promise<void>;
  readonly connectOwnerAndSteward: () => Promise<void>;
  readonly copySkillPrompt: (origin?: string) => Promise<void>;
  readonly toggleTelegramPanel: () => Promise<void>;
  readonly generatePairingCode: () => Promise<void>;
  readonly copyPairingCommand: () => Promise<void>;
  readonly confirmTelegramPaired: () => Promise<void>;
  readonly provisionStewardWallet: () => Promise<void>;
  readonly toggleGuardrailsDialog: () => Promise<void>;
  readonly openGuardrailsDialog: () => Promise<void>;
  readonly saveStewardPolicy: (input: PolicyUpdateInput) => Promise<void>;
  readonly stageLocalLoginLink: () => void;
  readonly beginTelegramLogin: (explicitCode?: number) => Promise<void>;
  readonly checkTelegramApproval: () => Promise<void>;
  readonly signOutAccount: () => Promise<void>;
  readonly loadReviewById: (planId: string) => Promise<void>;
  readonly loadFixtureReview: (options?: { readonly tamperDigest?: boolean }) => Promise<void>;
  readonly expireActiveReview: () => Promise<void>;
  readonly approveStewardSwap: (options?: { readonly simulateUnresolved?: boolean }) => Promise<void>;
  readonly cancelReview: () => Promise<void>;
  readonly refreshHistory: () => Promise<void>;
  readonly announceStatus: (kind: WorkspaceNotice["kind"], message: string) => void;
  readonly dispose: () => Promise<void>;
}

function isLiveFixtureCandidate(value: unknown): value is FixtureConfigDto {
  if (typeof value !== "object" || value === null) return false;
  const record = value as Record<string, unknown>;
  return (
    typeof record.input_asset === "string" &&
    typeof record.output_asset === "string" &&
    typeof record.input_amount === "string" &&
    typeof record.slippage_bps === "number" &&
    record.custody === "steward"
  );
}

function canRunBrowserNetworkProbe(): boolean {
  if (typeof fetch !== "function" || typeof window === "undefined") return false;
  const protocol = window.location?.protocol;
  return protocol === "http:" || protocol === "https:";
}

function createInitialDetails(
  direction: SwapDirectionName,
  hasPendingLinkToken: boolean,
  requestedReviewId: PlanId | null,
  pendingCode: string | null,
  pendingExpiresAt: number | null,
): WorkspaceDetails {
  return {
    connectionMode: "local",
    fixture: createFixtureConfig(direction),
    ownerWallet: null,
    hasPendingLinkToken,
    requestedReviewId,
    accountCode: pendingCode,
    accountCodeExpiresAt: pendingExpiresAt,
    account: null,
    stewardWallet: null,
    policy: createInitialPolicyResponse(),
    policyRules: createDefaultPolicyRules(),
    pairingCode: null,
    activeReview: null,
    digestVerification: { status: "idle", computedSha256: null },
    lastSubmissionKey: null,
    actions: [],
    notice: null,
    busy: false,
  };
}

function syncDetailsForSpecEvent(
  event: Event,
  emitDetails: (updater: (prev: WorkspaceDetails) => WorkspaceDetails) => void,
): void {
  if (event.type === "authenticateOwner") {
    emitDetails((prev) => ({ ...prev, ownerWallet: prev.ownerWallet ?? LOCAL_OWNER_WALLET }));
  } else if (event.type === "startTelegramLogin") {
    emitDetails((prev) => ({ ...prev, accountCode: String(event.code).padStart(6, "0") }));
  } else if (event.type === "completeTelegramLogin") {
    emitDetails((prev) => ({ ...prev, account: prev.account ?? createLocalAccountInfo(), accountCode: null }));
  } else if (event.type === "signOutAccount") {
    emitDetails((prev) => ({ ...prev, account: null, accountCode: null }));
  } else if (event.type === "confirmTelegramPaired") {
    emitDetails((prev) => ({ ...prev, pairingCode: null }));
  } else if (event.type === "provisionStewardWallet") {
    emitDetails((prev) => ({
      ...prev,
      stewardWallet: {
        signer: LOCAL_STEWARD_SIGNER,
        owner: prev.ownerWallet ?? LOCAL_OWNER_WALLET,
        custody: "steward",
        status: "provisioned",
        created: true,
      },
    }));
  } else if (event.type === "saveStewardPolicy") {
    emitDetails((prev) => ({
      ...prev,
      stewardWallet: prev.stewardWallet
        ? { ...prev.stewardWallet, status: event.frozen ? "frozen" : "provisioned" }
        : null,
      policy: {
        ...prev.policy,
        caps: {
          ...prev.policy.caps,
          perOrderCapLamports: String(event.perOrder),
          dailyCapLamports: String(event.daily),
          maxSlippageBps: event.slippage,
          frozen: event.frozen,
        },
      },
    }));
  } else if (event.type === "completeApprovalFinalized" || event.type === "cancelReview") {
    emitDetails((prev) => ({
      ...prev,
      activeReview: null,
      digestVerification: { status: "idle", computedSha256: null },
      lastSubmissionKey: event.type === "cancelReview" ? null : prev.lastSubmissionKey,
    }));
  }
}

export function createWorkspaceController(options: WorkspaceControllerOptions = {}): WorkspaceController {
  const apiClient = options.apiClient ?? createApiClient();
  const enableLiveProbe = options.enableLiveProbe ?? true;
  const captureBrowserUrl = options.captureBrowserUrl ?? true;
  const runtime = ManagedRuntime.make(machine());

  const captured = captureBrowserUrl
    ? captureAndStripBrowserEntry()
    : { linkToken: null, isLoginRoute: false, reviewPlanId: null };
  const pendingOnLoad = captured.linkToken ? null : readPendingLogin();
  if (captured.linkToken) {
    clearPendingLogin();
  }
  const vault: ControllerVault = {
    capturedLinkToken: captured.linkToken,
    ownerBearerToken: readSessionValue(OWNER_SESSION_KEY),
    accountBearerToken: readSessionValue(ACCOUNT_SESSION_KEY),
    submissionKey: null,
    pendingLogin: pendingOnLoad,
  };

  let details = createInitialDetails(
    options.initialDirection ?? "sol-to-usdc",
    vault.capturedLinkToken !== null,
    captured.reviewPlanId,
    vault.pendingLogin?.code ?? null,
    vault.pendingLogin?.expiresAt ?? null,
  );
  const listeners = new Set<() => void>();
  let bootstrapPromise: Promise<void> | null = null;

  const emitDetails = (updater: (prev: WorkspaceDetails) => WorkspaceDetails) => {
    const next = updater(details);
    if (Object.is(next, details)) return;
    details = next;
    for (const listener of listeners) listener();
  };

  const sendEvent = async (event: Event): Promise<"accepted" | "refused"> => {
    const exit = await runtime.runPromiseExit(Machine.use((m) => m.send(event)));
    return Exit.isSuccess(exit) ? "accepted" : "refused";
  };

  const observeSpecState = (): Promise<WorkspaceState> => runtime.runPromise(Machine.use((m) => m.get()));

  const receiveUntrustedEvent = async (raw: unknown): Promise<"accepted" | "refused"> => {
    const exit = await runtime.runPromiseExit(Machine.use((m) => m.receive(raw)));
    return Exit.isSuccess(exit) ? "accepted" : "refused";
  };

  const bootstrapLiveAndSession = async (): Promise<void> => {
    let isLive = false;
    if (enableLiveProbe && canRunBrowserNetworkProbe()) {
      try {
        const fixture = await apiClient.getFixture(FIXTURE_PROBE_TIMEOUT_MS);
        if (isLiveFixtureCandidate(fixture)) {
          isLive = true;
          emitDetails((prev) => ({ ...prev, connectionMode: "live", fixture }));
        }
      } catch {
        isLive = false;
      }
    }
    if (isLive && vault.ownerBearerToken) {
      try {
        const policy = await apiClient.getCustodyPolicy(vault.ownerBearerToken);
        const actions = await apiClient
          .listActions(vault.ownerBearerToken)
          .catch(() => [] as readonly SwapActionDto[]);
        const policyRules = await apiClient
          .getCustodyPolicies(vault.ownerBearerToken)
          .then((res) => res.rules)
          .catch(() => createDefaultPolicyRules());
        await sendEvent({ type: "authenticateOwner" });
        if (policy.signer) {
          await sendEvent({ type: "provisionStewardWallet" });
        }
        emitDetails((prev) => ({
          ...prev,
          ownerWallet: policy.owner,
          stewardWallet: policy.signer
            ? {
                signer: policy.signer,
                owner: policy.owner,
                custody: "steward",
                status: policy.caps.frozen ? "frozen" : "provisioned",
                created: false,
              }
            : null,
          policy,
          policyRules,
          actions,
        }));
        if (policy.signer && details.requestedReviewId) {
          await performLoadReviewById(deps, details.requestedReviewId).catch(() => undefined);
        }
      } catch {
        vault.ownerBearerToken = null;
        removeSessionValue(OWNER_SESSION_KEY);
      }
    }
    if (vault.accountBearerToken) {
      if (isLive) {
        await syncLiveAccountSession(deps, vault.accountBearerToken);
      } else {
        const specState = await observeSpecState();
        if (specState.accountStatus === "AccountSignedOut") {
          await sendEvent({ type: "startTelegramLogin", code: 123456 });
        }
        await sendEvent({ type: "completeTelegramLogin" });
        emitDetails((prev) => ({ ...prev, account: createLocalAccountInfo() }));
      }
    }
  };

  const ensureBootstrapped = (): Promise<void> => {
    if (!bootstrapPromise) {
      bootstrapPromise = bootstrapLiveAndSession();
    }
    return bootstrapPromise;
  };

  const withBusy = async (work: () => Promise<void>): Promise<void> => {
    if (details.busy) return;
    emitDetails((prev) => ({ ...prev, busy: true }));
    try {
      await ensureBootstrapped();
      await work();
    } catch (error: unknown) {
      const message = error instanceof Error ? error.message : "Operation failed.";
      emitDetails((prev) => ({ ...prev, notice: { kind: "destructive", message } }));
    } finally {
      emitDetails((prev) => ({ ...prev, busy: false }));
    }
  };

  if (vault.pendingLogin) {
    void sendEvent({ type: "startTelegramLogin", code: Number(vault.pendingLogin.code) });
  }

  const deps: ActionDeps = {
    apiClient,
    vault,
    getDetails: () => details,
    emitDetails,
    sendEvent,
    observeSpecState,
    withBusy,
  };

  const accountActions = createAccountActions(deps);
  const custodyActions = createCustodyActions(deps);
  const swapActions = createSwapActions(deps);
  const connectActions = createConnectActions(deps);

  const onHashChange = () => {
    const updated = captureAndStripBrowserEntry();
    if (!updated.linkToken) return;
    const token = updated.linkToken;
    runtime.runFork(
      Effect.promise(async () => {
        const currentSpec = await observeSpecState();
        if (currentSpec.accountStatus === "AccountAwaitingApproval") {
          await sendEvent({ type: "signOutAccount" });
        }
        vault.capturedLinkToken = token;
        clearPendingLogin();
        vault.pendingLogin = null;
        emitDetails((prev) => ({
          ...prev,
          accountCode: null,
          accountCodeExpiresAt: null,
          hasPendingLinkToken: true,
          notice: { kind: "info", message: "Telegram /login link captured and stripped from the URL bar." },
        }));
      }),
    );
  };

  return {
    runtime,
    getDetails: () => details,
    subscribeDetails: (listener: () => void) => {
      const wasEmpty = listeners.size === 0;
      listeners.add(listener);
      if (wasEmpty && captureBrowserUrl && typeof window !== "undefined") {
        window.addEventListener("hashchange", onHashChange);
      }
      if (!bootstrapPromise) {
        runtime.runFork(Effect.promise(() => ensureBootstrapped()));
      }
      return () => {
        listeners.delete(listener);
        if (listeners.size === 0 && captureBrowserUrl && typeof window !== "undefined") {
          window.removeEventListener("hashchange", onHashChange);
        }
      };
    },
    observeSpecState,
    dispatchSpecEvent: async (event: Event) => {
      const result = await sendEvent(event);
      if (result === "accepted") syncDetailsForSpecEvent(event, emitDetails);
      return result;
    },
    receiveUntrustedEvent,
    ...accountActions,
    ...custodyActions,
    ...swapActions,
    ...connectActions,
    announceStatus: (kind: WorkspaceNotice["kind"], message: string) => {
      emitDetails((prev) => ({ ...prev, notice: { kind, message } }));
    },
    dispose: () => runtime.dispose(),
  };
}

export const DEFAULT_ALLOWED_PROGRAMS = DEFAULT_STEWARD_POLICY_CAPS.allowedPrograms;
