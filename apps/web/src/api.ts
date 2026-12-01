import type {
  AccountInfoDto,
  ActionHistoryResponseDto,
  AgentWalletResponseDto,
  ApiErrorDto,
  ChallengeRequestDto,
  ChallengeResponseDto,
  CustodyPoliciesResponseDto,
  CustodyPoliciesUpdateRequestDto,
  CustodyPolicyResponseDto,
  CustodyPolicyUpdateRequestDto,
  FixtureConfigDto,
  LoginBeginRequestDto,
  LoginBeginResponseDto,
  LoginExchangeRequestDto,
  LoginExchangeResponseDto,
  LogoutResponseDto,
  PairingCodeRequestDto,
  PairingCodeResponseDto,
  SessionCreateRequestDto,
  SessionCreateResponseDto,
  SwapActionDto,
  SwapPlanApproveRequestDto,
  SwapPlanReviewDto,
} from "@open-scouter/core";

export class ApiClientError extends Error {
  readonly status: number;
  readonly code: string;

  constructor(status: number, code: string, message: string) {
    super(message);
    this.name = "ApiClientError";
    this.status = status;
    this.code = code;
  }
}

export interface ApiRequestOptions {
  readonly method?: "GET" | "POST" | "PUT";
  readonly body?: unknown;
  readonly bearerToken?: string | null;
}

async function requestJson<T>(path: string, options: ApiRequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = {
    Accept: "application/json",
  };
  if (options.body !== undefined) {
    headers["Content-Type"] = "application/json";
  }
  if (options.bearerToken) {
    headers.Authorization = `Bearer ${options.bearerToken}`;
  }
  const response = await fetch(path, {
    method: options.method ?? (options.body === undefined ? "GET" : "POST"),
    headers,
    body: options.body === undefined ? undefined : JSON.stringify(options.body),
    credentials: "omit",
    cache: "no-store",
  });
  let payload: unknown;
  try {
    payload = (await response.json()) as unknown;
  } catch {
    payload = null;
  }
  if (!response.ok) {
    const errObj = payload as (Partial<ApiErrorDto> & { readonly error?: string }) | null;
    const message = errObj?.message ?? errObj?.error ?? `Request failed (${response.status})`;
    const code = errObj?.code ?? `http_${response.status}`;
    throw new ApiClientError(response.status, code, message);
  }
  return payload as T;
}

export interface OpenScouterApiClient {
  readonly getFixture: () => Promise<FixtureConfigDto>;
  readonly createChallenge: (body: ChallengeRequestDto) => Promise<ChallengeResponseDto>;
  readonly createSession: (body: SessionCreateRequestDto) => Promise<SessionCreateResponseDto>;
  readonly provisionAgentWallet: (token: string) => Promise<AgentWalletResponseDto>;
  readonly getCustodyPolicy: (token: string) => Promise<CustodyPolicyResponseDto>;
  readonly updateCustodyPolicy: (token: string, body: CustodyPolicyUpdateRequestDto) => Promise<CustodyPolicyResponseDto>;
  readonly getCustodyPolicies: (token: string) => Promise<CustodyPoliciesResponseDto>;
  readonly updateCustodyPolicies: (token: string, body: CustodyPoliciesUpdateRequestDto) => Promise<CustodyPoliciesResponseDto>;
  readonly createPairingCode: (token: string, body: PairingCodeRequestDto) => Promise<PairingCodeResponseDto>;
  readonly getSwapPlan: (token: string, planId: string) => Promise<SwapPlanReviewDto>;
  readonly approveSwapPlan: (token: string, planId: string, body: SwapPlanApproveRequestDto) => Promise<SwapActionDto>;
  readonly listActions: (token: string) => Promise<readonly SwapActionDto[]>;
  readonly getAccount: (accountToken: string) => Promise<AccountInfoDto>;
  readonly beginAccountLogin: (body: LoginBeginRequestDto) => Promise<LoginBeginResponseDto>;
  readonly exchangeAccountLogin: (body: LoginExchangeRequestDto) => Promise<LoginExchangeResponseDto>;
  readonly logoutAccount: (accountToken: string) => Promise<LogoutResponseDto>;
}

export function createApiClient(basePath = ""): OpenScouterApiClient {
  const url = (suffix: string) => `${basePath}${suffix}`;
  return {
    getFixture: () => requestJson<FixtureConfigDto>(url("/v1/fixture")),
    createChallenge: (body) => requestJson<ChallengeResponseDto>(url("/v1/challenges"), { method: "POST", body }),
    createSession: (body) => requestJson<SessionCreateResponseDto>(url("/v1/sessions"), { method: "POST", body }),
    provisionAgentWallet: (token) =>
      requestJson<AgentWalletResponseDto>(url("/v1/agent-wallet"), { method: "POST", body: {}, bearerToken: token }),
    getCustodyPolicy: (token) =>
      requestJson<CustodyPolicyResponseDto>(url("/v1/custody/policy"), { method: "GET", bearerToken: token }),
    updateCustodyPolicy: (token, body) =>
      requestJson<CustodyPolicyResponseDto>(url("/v1/custody/policy"), { method: "PUT", body, bearerToken: token }),
    getCustodyPolicies: (token) =>
      requestJson<CustodyPoliciesResponseDto>(url("/v1/custody/policies"), { method: "GET", bearerToken: token }),
    updateCustodyPolicies: (token, body) =>
      requestJson<CustodyPoliciesResponseDto>(url("/v1/custody/policies"), { method: "PUT", body, bearerToken: token }),
    createPairingCode: (token, body) =>
      requestJson<PairingCodeResponseDto>(url("/v1/pairing-codes"), { method: "POST", body, bearerToken: token }),
    getSwapPlan: (token, planId) =>
      requestJson<SwapPlanReviewDto>(url(`/v1/swap-plans/${encodeURIComponent(planId)}`), { method: "GET", bearerToken: token }),
    approveSwapPlan: (token, planId, body) =>
      requestJson<SwapActionDto>(url(`/v1/swap-plans/${encodeURIComponent(planId)}/approve`), {
        method: "POST",
        body,
        bearerToken: token,
      }),
    listActions: async (token) => {
      const result = await requestJson<ActionHistoryResponseDto | readonly SwapActionDto[]>(url("/v1/actions"), {
        method: "GET",
        bearerToken: token,
      });
      return Array.isArray(result) ? result : (result as ActionHistoryResponseDto).actions;
    },
    getAccount: (accountToken) =>
      requestJson<AccountInfoDto>(url("/api/account"), { method: "GET", bearerToken: accountToken }),
    beginAccountLogin: (body) =>
      requestJson<LoginBeginResponseDto>(url("/api/login/begin"), { method: "POST", body }),
    exchangeAccountLogin: (body) =>
      requestJson<LoginExchangeResponseDto>(url("/api/login/exchange"), { method: "POST", body }),
    logoutAccount: (accountToken) =>
      requestJson<LogoutResponseDto>(url("/api/logout"), { method: "POST", body: {}, bearerToken: accountToken }),
  };
}
