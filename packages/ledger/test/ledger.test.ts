import crypto from "node:crypto";
import fs from "node:fs";
import http from "node:http";
import os from "node:os";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import {
  AuthError,
  CustodyError,
  DEFAULT_STEWARD_POLICY_CAPS,
  GOVERNED_SOLANA_SIGNING_GRANT_BRAND,
  JUPITER_PROGRAM,
  POLICY_VERSION,
  STEWARD_DEFAULT_TENANT_ID,
  USDC_MINT,
  WRAPPED_SOL_MINT,
  asAgentId,
  asPolicyId,
  asTenantId,
  parseIdempotencyKey,
  parseMessageDigest,
  type AccountInfoDto,
  type ActionHistoryResponseDto,
  type AgentWalletResponseDto,
  type AuthHandle,
  type BridgeEventResponseDto,
  type BridgePolicySummaryDto,
  type CustodyHandle,
  type CustodyPoliciesResponseDto,
  type CustodyPolicyResponseDto,
  type MarketTokenSnapshot,
  type NlSwapPlanResponse,
  type PendingApprovalsResponseDto,
  type PolicyAuditEvent,
  type PortfolioSnapshot,
  type ProtocolTvlSnapshot,
  type StewardPolicyCaps,
  type StewardPolicyRule,
  type SwapActionDto,
  type SwapIntentDto,
  type SwapPlanReviewDto,
  type WalletAddress,
} from "@open-scouter/core";
import {
  LiveJupiterClient,
  LiveSolanaRpcClient,
  LocalChain,
  decodeBase64Strict,
  decodeCanonicalMessage,
  encodeCompiledMessage,
  encodePubkeyAddress,
  encodeSignedTransactionWire,
  makeMarketResearchHandle,
  makeSolanaChainHandle,
  resolveDefaultFixturesDir,
  sha256Hex,
  verifyEd25519Signature,
} from "@open-scouter/solana";
import { Effect } from "effect";
import { describe, expect, it } from "vitest";
import {
  LedgerDatabase,
  chainJournalFromLocalChain,
  createLoopbackHttpServer,
  encodeBase64,
  inSqliteTransaction,
  makeLedgerHandle,
  type ChainJournalAdapter,
} from "../src/index.vibe";

interface TestKeypair {
  readonly wallet: WalletAddress;
  readonly signBytes: (message: Uint8Array) => Uint8Array;
  readonly signTransactionWire: (messageBytes: Uint8Array) => Uint8Array;
}

function generateKeypair(): TestKeypair {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const rawPub = new Uint8Array(publicKey.export({ format: "der", type: "spki" }).subarray(-32));
  const wallet = encodePubkeyAddress(rawPub);
  const signBytes = (message: Uint8Array) => new Uint8Array(crypto.sign(null, message, privateKey));
  const signTransactionWire = (messageBytes: Uint8Array) =>
    encodeSignedTransactionWire(messageBytes, wallet, signBytes(messageBytes));
  return { wallet, signBytes, signTransactionWire };
}

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

function makeTestCustody(options: {
  readonly overrideSigner?: TestKeypair;
  readonly rejectSign?: boolean;
} = {}): {
  readonly handle: CustodyHandle;
  readonly signCalls: () => number;
  readonly signerKeypairFor: (owner: WalletAddress) => TestKeypair;
} {
  const wallets = new Map<WalletAddress, TestKeypair>();
  const policies = new Map<WalletAddress, StewardPolicyCaps>();
  const rulesMap = new Map<WalletAddress, readonly StewardPolicyRule[]>();
  const audits = new Map<WalletAddress, PolicyAuditEvent[]>();
  let signCount = 0;

  const ensureSigner = (owner: WalletAddress): { kp: TestKeypair; created: boolean } => {
    const existing = wallets.get(owner);
    if (existing) return { kp: existing, created: false };
    const created = generateKeypair();
    wallets.set(owner, created);
    return { kp: created, created: true };
  };

  const handle: CustodyHandle = {
    provision(owner) {
      return Effect.sync(() => {
        const { kp, created } = ensureSigner(owner);
        return {
          owner,
          stewardAgentId: asAgentId(owner),
          tenantId: asTenantId(STEWARD_DEFAULT_TENANT_ID),
          signer: kp.wallet,
          status: "provisioned" as const,
          custody: "steward" as const,
          created,
        };
      });
    },
    getSummary(owner) {
      return Effect.sync(() => {
        const existing = wallets.get(owner);
        if (!existing) return null;
        return {
          owner,
          stewardAgentId: asAgentId(owner),
          tenantId: asTenantId(STEWARD_DEFAULT_TENANT_ID),
          signer: existing.wallet,
          status: "provisioned" as const,
          custody: "steward" as const,
          created: false,
        };
      });
    },
    getPolicy(owner) {
      return Effect.sync(() => policies.get(owner) ?? DEFAULT_STEWARD_POLICY_CAPS);
    },
    setPolicy(owner, caps) {
      return Effect.sync(() => {
        policies.set(owner, caps);
        const list = audits.get(owner) ?? [];
        const signer = wallets.get(owner)?.wallet ?? owner;
        list.push({
          id: crypto.randomBytes(8).toString("hex"),
          kind: "policy.updated",
          owner,
          signer,
          policyVersion: POLICY_VERSION,
          requestHash: sha256Hex(JSON.stringify(caps)),
          outcome: "approved",
          timestamp: new Date().toISOString(),
        });
        audits.set(owner, list);
        return caps;
      });
    },
    getRules(owner) {
      return Effect.sync(() => rulesMap.get(owner) ?? []);
    },
    setRules(owner, rules) {
      return Effect.sync(() => {
        rulesMap.set(owner, [...rules]);
        return [...rules];
      });
    },
    listAuditEvents(owner, limit = 20) {
      return Effect.sync(() => (audits.get(owner) ?? []).slice(-limit));
    },
    evaluatePolicy(_owner, _grant) {
      return Effect.succeed({
        kind: "approved" as const,
        policyVersion: POLICY_VERSION,
        reasons: [],
      });
    },
    signApprovedMessage(owner, messageBytes, grant) {
      return Effect.try({
        try: () => {
          signCount += 1;
          if (!grant[GOVERNED_SOLANA_SIGNING_GRANT_BRAND]) {
            throw new CustodyError({ code: "policy_rejected", message: "Missing governed grant" });
          }
          if (options.rejectSign) {
            return {
              kind: "policy_rejected" as const,
              messageDigest: grant.messageDigest,
              reasons: [],
            };
          }
          const signerKp = options.overrideSigner ?? ensureSigner(owner).kp;
          const wire = signerKp.signTransactionWire(messageBytes);
          const sigBytes = signerKp.signBytes(messageBytes);
          return {
            kind: "signed_raw" as const,
            signedTransactionBase64: encodeBase64(wire),
            signature: encodeBase64(sigBytes),
            messageDigest: grant.messageDigest,
          };
        },
        catch: (error) =>
          error instanceof CustodyError
            ? error
            : new CustodyError({ code: "signer_failed", message: String(error) }),
      });
    },
    verifyRecord(_owner, _record) {
      return Effect.fail(new CustodyError({ code: "disabled", message: "Not used in ledger tests" }));
    },
    rewrapRecord(_owner, _record, _sourceTenant) {
      return Effect.fail(new CustodyError({ code: "disabled", message: "Not used in ledger tests" }));
    },
  };

  return {
    handle,
    signCalls: () => signCount,
    signerKeypairFor: (owner) => ensureSigner(owner).kp,
  };
}

function makeTestAuth(): {
  readonly handle: AuthHandle;
  readonly approveLogin: (browserSecret: string) => void;
} {
  const challenges = new Map<string, { wallet: WalletAddress; message: string; origin: string }>();
  const sessions = new Map<string, { wallet: WalletAddress; origin: string }>();
  const pairingCodes = new Map<string, { wallet: WalletAddress; channel: string }>();
  const chatLinks = new Map<string, WalletAddress>();
  const logins = new Map<string, { approved: boolean; token?: string }>();
  const accountSessions = new Map<string, AccountInfoDto>();

  const handle: AuthHandle = {
    issueChallenge(wallet, origin) {
      return Effect.sync(() => {
        const nonce = crypto.randomBytes(18).toString("base64url");
        const message = `Open Scouter local wallet sign-in\nOrigin: ${origin}\nWallet: ${wallet}\nNonce: ${nonce}`;
        challenges.set(nonce, { wallet, message, origin });
        return { nonce, message };
      });
    },
    createSession(nonce, signatureBase64, origin) {
      return Effect.try({
        try: () => {
          const item = challenges.get(nonce);
          if (!item || item.origin !== origin) {
            throw new AuthError({ code: "unauthenticated", message: "Challenge expired or already used" });
          }
          const sigBytes = decodeBase64Strict(signatureBase64);
          if (!verifyEd25519Signature(item.wallet, Buffer.from(item.message, "utf8"), sigBytes)) {
            throw new AuthError({ code: "unauthenticated", message: "Invalid signature" });
          }
          challenges.delete(nonce);
          const token = `ob2_${crypto.randomBytes(32).toString("base64url")}`;
          sessions.set(token, { wallet: item.wallet, origin });
          return { wallet: item.wallet, session_token: token };
        },
        catch: (error) =>
          error instanceof AuthError
            ? error
            : new AuthError({ code: "unauthenticated", message: "Invalid signature" }),
      });
    },
    authenticateBearer(authorizationHeader, origin) {
      return Effect.try({
        try: () => {
          if (!authorizationHeader.startsWith("Bearer ob2_")) {
            throw new AuthError({ code: "unauthenticated", message: "Wallet login required" });
          }
          const token = authorizationHeader.slice("Bearer ".length);
          const sess = sessions.get(token);
          if (!sess || sess.origin !== origin) {
            throw new AuthError({ code: "unauthenticated", message: "Wallet login expired" });
          }
          return sess.wallet;
        },
        catch: (error) =>
          error instanceof AuthError
            ? error
            : new AuthError({ code: "unauthenticated", message: "Wallet login required" }),
      });
    },
    createPairingCode(wallet, channel) {
      return Effect.sync(() => {
        const code = crypto.randomBytes(12).toString("base64url");
        pairingCodes.set(code, { wallet, channel });
        return { command: `/link ${code}`, expires_at: new Date(Date.now() + 300_000).toISOString() };
      });
    },
    consumePairingCommand(channel, conversation, _eventId, command) {
      return Effect.sync(() => {
        const code = command.slice("/link ".length).trim();
        const entry = pairingCodes.get(code);
        if (!entry || entry.channel !== channel) {
          return { paired: false, text: null };
        }
        const key = `${channel}:${conversation}`;
        const existing = chatLinks.get(key);
        if (existing && existing !== entry.wallet) {
          return { paired: false, text: null };
        }
        chatLinks.set(key, entry.wallet);
        pairingCodes.delete(code);
        return { paired: true, text: "Paired with the local Open Scouter review app." };
      });
    },
    resolveLinkedWallet(channel, conversation) {
      return Effect.sync(() => chatLinks.get(`${channel}:${conversation}`) ?? null);
    },
    issueTelegramLoginLink() {
      return Effect.succeed("link-token-1");
    },
    beginBrowserLogin(linkToken, browserSecret) {
      return Effect.try({
        try: () => {
          if (linkToken !== "link-token-1" || browserSecret.length < 16) {
            throw new AuthError({ code: "invalid_request", message: "Invalid login token" });
          }
          logins.set(browserSecret, { approved: false });
          return { code: "123456", expiresAt: Date.now() + 120_000 };
        },
        catch: (error) =>
          error instanceof AuthError
            ? error
            : new AuthError({ code: "invalid_request", message: "Invalid login" }),
      });
    },
    confirmTelegramLogin() {
      return Effect.succeed(true);
    },
    exchangeBrowserLogin(browserSecret) {
      return Effect.try({
        try: () => {
          const entry = logins.get(browserSecret);
          if (!entry) {
            throw new AuthError({ code: "unauthenticated", message: "Unknown login session" });
          }
          if (!entry.approved || !entry.token) {
            return { pending: true as const };
          }
          logins.delete(browserSecret);
          return { token: entry.token };
        },
        catch: (error) =>
          error instanceof AuthError
            ? error
            : new AuthError({ code: "unauthenticated", message: "Login exchange failed" }),
      });
    },
    authenticateAccountSession(authorizationHeader) {
      return Effect.try({
        try: () => {
          if (!authorizationHeader.startsWith("Bearer ")) {
            throw new AuthError({ code: "unauthenticated", message: "Account login required" });
          }
          const token = authorizationHeader.slice("Bearer ".length);
          const info = accountSessions.get(token);
          if (!info) {
            throw new AuthError({ code: "unauthenticated", message: "Account session expired" });
          }
          return info;
        },
        catch: (error) =>
          error instanceof AuthError
            ? error
            : new AuthError({ code: "unauthenticated", message: "Account login required" }),
      });
    },
    revokeAccountSession(authorizationHeader) {
      return Effect.sync(() => {
        if (authorizationHeader.startsWith("Bearer ")) {
          accountSessions.delete(authorizationHeader.slice("Bearer ".length));
        }
      });
    },
  };

  return {
    handle,
    approveLogin(browserSecret: string) {
      const token = `acct_${crypto.randomBytes(24).toString("base64url")}`;
      logins.set(browserSecret, { approved: true, token });
      accountSessions.set(token, {
        userId: "user-1",
        organizationId: "org-1",
        telegramId: "111",
        username: "trader",
        name: "Local Trader",
        mode: "free-local",
        fundingEnabled: false,
      });
    },
  };
}

interface RawHttpResult {
  readonly status: number;
  readonly headers: http.IncomingHttpHeaders;
  readonly json: unknown;
}

function sendHttpRequest(params: {
  readonly port: number;
  readonly method: "GET" | "POST" | "PUT";
  readonly path: string;
  readonly host?: string;
  readonly origin?: string | null;
  readonly token?: string;
  readonly body?: unknown;
  readonly rawBody?: string;
  readonly contentType?: string;
  readonly extraHeaders?: Record<string, string>;
}): Promise<RawHttpResult> {
  return new Promise((resolve, reject) => {
    const defaultHost = `127.0.0.1:${params.port}`;
    const bodyStr =
      params.rawBody !== undefined
        ? params.rawBody
        : params.body !== undefined
          ? JSON.stringify(params.body)
          : undefined;
    const headers: Record<string, string> = {
      Host: params.host ?? defaultHost,
      ...(params.extraHeaders ?? {}),
    };
    if (params.origin !== null && (params.method === "POST" || params.method === "PUT")) {
      headers.Origin = params.origin ?? `http://${defaultHost}`;
    }
    if (params.token) {
      headers.Authorization = `Bearer ${params.token}`;
    }
    if (bodyStr !== undefined) {
      headers["Content-Type"] = params.contentType ?? "application/json";
      headers["Content-Length"] = String(Buffer.byteLength(bodyStr, "utf8"));
    }
    const req = http.request(
      {
        hostname: "127.0.0.1",
        port: params.port,
        method: params.method,
        path: params.path,
        headers,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          const text = Buffer.concat(chunks).toString("utf8");
          let json: unknown;
          try {
            json = JSON.parse(text) as unknown;
          } catch {
            json = text;
          }
          resolve({
            status: res.statusCode ?? 0,
            headers: res.headers,
            json,
          });
        });
      },
    );
    req.on("error", reject);
    if (bodyStr !== undefined) {
      req.write(bodyStr);
    }
    req.end();
  });
}

const SOL_TO_USDC_INTENT: SwapIntentDto = {
  input_asset: WRAPPED_SOL_MINT,
  output_asset: USDC_MINT,
  input_amount: "100000000",
  slippage_bps: 50,
};

const defaultFixturesDir = resolveDefaultFixturesDir();
const hasElfFixtures =
  fs.existsSync(path.join(defaultFixturesDir, "JUP6LkbZbjS1jKKwapdHNy74zcZ3tLUZoi5QNyVTaV4.elf.gz")) &&
  fs.existsSync(path.join(defaultFixturesDir, "whirLbMiicVdio4qvUfM5KAg6Ct8VwpYzGff3uctyCc.elf.gz"));

describe.skipIf(!hasElfFixtures)('Durable SQLite swap ledger and loopback API T01-T08 (spec/ledger/index.md, "Story: Persist signed transactions before broadcast and enforce Steward-only approval")', () => {
  const fixturesDir = defaultFixturesDir;

  it('T01: initializes Nov 6 + policy SQLite tables with WAL/FULL and completes Steward-only swaps in both directions (spec/ledger/index.md, "Ledger state and constants")', async () => {
    for (const direction of ["sol-to-usdc", "usdc-to-sol"] as const) {
      const dir = makeTempDir(`open-scouter-t01-${direction}-`);
      const db = new LedgerDatabase(dir);
      const chain = await LocalChain.create(direction, {
        fixturesDir,
        journalPath: path.join(dir, "chain.sqlite3"),
      });
      try {
        const mode = (db.db.prepare("PRAGMA journal_mode").get() as { journal_mode: string }).journal_mode;
        const syncMode = (db.db.prepare("PRAGMA synchronous").get() as { synchronous: number }).synchronous;
        expect(mode.toLowerCase()).toBe("wal");
        expect(syncMode).toBe(2);

        const tables = (
          db.db.prepare("SELECT name FROM sqlite_master WHERE type='table'").all() as Array<{ name: string }>
        ).map((row) => row.name);
        for (const required of [
          "plans",
          "actions",
          "steward_wallets",
          "challenges",
          "sessions",
          "chat_events",
          "pairing_codes",
          "chat_links",
          "telegram_pairing_events",
          "custody_policies",
          "policy_audit_events",
        ]) {
          expect(tables).toContain(required);
        }

        const custody = makeTestCustody();
        const ledger = makeLedgerHandle(makeSolanaChainHandle(chain), custody.handle, {
          db,
          journal: chainJournalFromLocalChain(chain),
        });
        const owner = generateKeypair().wallet;

        const chatReply = await Effect.runPromise(
          ledger.handleChatEvent(owner, {
            channel: "telegram",
            conversation: "1001:2002",
            event_id: "evt-1",
            text: "/quote",
          }),
        );
        expect(chatReply.plan_id).toBeDefined();
        expect(custody.signCalls()).toBe(0);

        const plan = await Effect.runPromise(ledger.getPlan(owner, chatReply.plan_id!));
        expect(plan.custody).toBe("steward");
        expect(plan.signer).not.toBe(owner);

        const action = await Effect.runPromise(
          ledger.approveStewardPlan(
            owner,
            plan.plan_id,
            parseIdempotencyKey("approve-1")!,
            plan.message_sha256,
          ),
        );
        expect(action.state).toBe("finalized");
        expect(action.receipt?.execution_result).toBe("success");
        expect(action.receipt?.fee_lamports).toBe("6000");
        expect(BigInt(action.receipt!.output)).toBeGreaterThanOrEqual(BigInt(plan.minimum_output));
        expect(custody.signCalls()).toBe(1);
      } finally {
        chain.close();
        db.close();
        fs.rmSync(dir, { recursive: true, force: true });
      }
    }
  });

  it('T02: rejects tampered digest, wrong signer, stale policy version, and expired plan with zero admitted actions (spec/ledger/index.md, "Plan creation, Steward approval, broadcast attempts, and settlement transitions")', async () => {
    const dir = makeTempDir("open-scouter-t02-");
    const db = new LedgerDatabase(dir);
    const chain = await LocalChain.create("sol-to-usdc", {
      fixturesDir,
      journalPath: path.join(dir, "chain.sqlite3"),
    });
    try {
      const owner = generateKeypair().wallet;
      const otherOwner = generateKeypair().wallet;
      const wrongSigner = generateKeypair();
      const badCustody = makeTestCustody({ overrideSigner: wrongSigner });
      const ledger = makeLedgerHandle(makeSolanaChainHandle(chain), badCustody.handle, {
        db,
        journal: chainJournalFromLocalChain(chain),
      });
      const summary = await Effect.runPromise(badCustody.handle.provision(owner));
      const plan = await Effect.runPromise(
        ledger.createPlan(owner, parseIdempotencyKey("review-t02")!, SOL_TO_USDC_INTENT, summary.signer),
      );

      await expect(
        Effect.runPromise(
          ledger.approveStewardPlan(
            owner,
            plan.plan_id,
            parseIdempotencyKey("bad-digest")!,
            parseMessageDigest("0".repeat(64))!,
          ),
        ),
      ).rejects.toThrow(/does not match/);

      await expect(
        Effect.runPromise(
          ledger.approveStewardPlan(
            otherOwner,
            plan.plan_id,
            parseIdempotencyKey("wrong-owner")!,
            plan.message_sha256,
          ),
        ),
      ).rejects.toThrow(/not found/i);

      await expect(
        Effect.runPromise(
          ledger.approveStewardPlan(
            owner,
            plan.plan_id,
            parseIdempotencyKey("wrong-signer")!,
            plan.message_sha256,
          ),
        ),
      ).rejects.toThrow(/Invalid signed transaction|differs/);

      const goodCustody = makeTestCustody();
      const goodSummary = await Effect.runPromise(goodCustody.handle.provision(owner));
      const goodLedger = makeLedgerHandle(makeSolanaChainHandle(chain), goodCustody.handle, {
        db,
        journal: chainJournalFromLocalChain(chain),
      });
      const plan2 = await Effect.runPromise(
        goodLedger.createPlan(owner, parseIdempotencyKey("review-t02-stale")!, SOL_TO_USDC_INTENT, goodSummary.signer),
      );
      db.db
        .prepare("UPDATE plans SET review = json_set(review, '$.policy_version', 'retired') WHERE id = ?")
        .run(plan2.plan_id);
      await expect(
        Effect.runPromise(
          goodLedger.approveStewardPlan(
            owner,
            plan2.plan_id,
            parseIdempotencyKey("stale-pol")!,
            plan2.message_sha256,
          ),
        ),
      ).rejects.toThrow(/older policy/);

      db.db.prepare("UPDATE plans SET expires_at = 0 WHERE id = ?").run(plan2.plan_id);
      await expect(
        Effect.runPromise(
          goodLedger.approveStewardPlan(
            owner,
            plan2.plan_id,
            parseIdempotencyKey("expired-plan")!,
            plan2.message_sha256,
          ),
        ),
      ).rejects.toThrow(/expired/i);

      expect(await Effect.runPromise(goodLedger.listHistory(owner))).toEqual([]);
      expect(chain.finalizedHeight()).toBe(0);
    } finally {
      chain.close();
      db.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('T03: enforces idempotent approval retries and rejects conflicting submission keys (spec/ledger/index.md, "Plan creation, Steward approval, broadcast attempts, and settlement transitions")', async () => {
    const dir = makeTempDir("open-scouter-t03-");
    const db = new LedgerDatabase(dir);
    const chain = await LocalChain.create("sol-to-usdc", {
      fixturesDir,
      journalPath: path.join(dir, "chain.sqlite3"),
    });
    try {
      const owner = generateKeypair().wallet;
      const custody = makeTestCustody();
      const ledger = makeLedgerHandle(makeSolanaChainHandle(chain), custody.handle, {
        db,
        journal: chainJournalFromLocalChain(chain),
      });
      const summary = await Effect.runPromise(custody.handle.provision(owner));
      const plan1 = await Effect.runPromise(
        ledger.createPlan(owner, parseIdempotencyKey("plan-req-1")!, SOL_TO_USDC_INTENT, summary.signer),
      );
      const plan1Repeat = await Effect.runPromise(
        ledger.createPlan(owner, parseIdempotencyKey("plan-req-1")!, SOL_TO_USDC_INTENT, summary.signer),
      );
      expect(plan1Repeat).toEqual(plan1);

      const first = await Effect.runPromise(
        ledger.approveStewardPlan(
          owner,
          plan1.plan_id,
          parseIdempotencyKey("sub-key-1")!,
          plan1.message_sha256,
        ),
      );
      const retry = await Effect.runPromise(
        ledger.approveStewardPlan(
          owner,
          plan1.plan_id,
          parseIdempotencyKey("sub-key-1")!,
          plan1.message_sha256,
        ),
      );
      expect(retry).toEqual(first);
      expect(custody.signCalls()).toBe(1);

      await expect(
        Effect.runPromise(
          ledger.approveStewardPlan(
            owner,
            plan1.plan_id,
            parseIdempotencyKey("different-sub-key")!,
            plan1.message_sha256,
          ),
        ),
      ).rejects.toThrow(/admitted transaction/);

      const plan2 = await Effect.runPromise(
        ledger.createPlan(owner, parseIdempotencyKey("plan-req-2")!, SOL_TO_USDC_INTENT, summary.signer),
      );
      await expect(
        Effect.runPromise(
          ledger.approveStewardPlan(
            owner,
            plan2.plan_id,
            parseIdempotencyKey("sub-key-1")!,
            plan2.message_sha256,
          ),
        ),
      ).rejects.toThrow(/already used/);
    } finally {
      chain.close();
      db.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('T04: persists signed tx before broadcast, bounds send attempts to MAX_SEND_ATTEMPTS=3, and recovers original signature after crash/restart (spec/ledger/index.md, "Ledger safety invariants, step properties, and witnesses")', async () => {
    const dir = makeTempDir("open-scouter-t04-");
    const journalPath = path.join(dir, "chain.sqlite3");
    const db1 = new LedgerDatabase(dir);
    const chain1 = await LocalChain.create("sol-to-usdc", { fixturesDir, journalPath });
    try {
      const owner = generateKeypair().wallet;
      const custody = makeTestCustody();
      const summary = await Effect.runPromise(custody.handle.provision(owner));
      const baseChain = makeSolanaChainHandle(chain1);
      let failBroadcast = true;
      let crashAfterCommit = false;
      const flakyChain = {
        ...baseChain,
        broadcastSignedTransaction(signedBytes: Uint8Array, signer: WalletAddress) {
          if (failBroadcast) {
            return Effect.fail(
              new CustodyError({ code: "signer_failed", message: "network drop" }) as never,
            );
          }
          return Effect.gen(function* () {
            const receipt = yield* baseChain.broadcastSignedTransaction(signedBytes, signer);
            if (crashAfterCommit) {
              return yield* Effect.fail(
                new CustodyError({ code: "signer_failed", message: "crash after commit" }) as never,
              );
            }
            return receipt;
          });
        },
      };
      const ledger1 = makeLedgerHandle(flakyChain, custody.handle, {
        db: db1,
        journal: chainJournalFromLocalChain(chain1),
      });
      const plan = await Effect.runPromise(
        ledger1.createPlan(owner, parseIdempotencyKey("t04-bounded")!, SOL_TO_USDC_INTENT, summary.signer),
      );
      const key = parseIdempotencyKey("t04-sub")!;
      const act1 = await Effect.runPromise(
        ledger1.approveStewardPlan(owner, plan.plan_id, key, plan.message_sha256),
      );
      expect(act1.state).toBe("unknown");
      for (let i = 0; i < 4; i++) {
        const next = await Effect.runPromise(
          ledger1.approveStewardPlan(owner, plan.plan_id, key, plan.message_sha256),
        );
        expect(next.action_id).toBe(act1.action_id);
        expect(next.signature).toBe(act1.signature);
      }
      const attemptsRow = db1.db
        .prepare("SELECT attempts FROM actions WHERE id = ?")
        .get(act1.action_id) as { attempts: number };
      expect(attemptsRow.attempts).toBe(3);
      expect(custody.signCalls()).toBe(1);

      failBroadcast = false;
      crashAfterCommit = true;
      const crashOwner = generateKeypair().wallet;
      const crashSummary = await Effect.runPromise(custody.handle.provision(crashOwner));
      const plan2 = await Effect.runPromise(
        ledger1.createPlan(
          crashOwner,
          parseIdempotencyKey("t04-crash")!,
          SOL_TO_USDC_INTENT,
          crashSummary.signer,
        ),
      );
      const act2 = await Effect.runPromise(
        ledger1.approveStewardPlan(
          crashOwner,
          plan2.plan_id,
          parseIdempotencyKey("t04-crash-sub")!,
          plan2.message_sha256,
        ),
      );
      expect(act2.state).toBe("finalized");
      const originalSig = act2.signature;
      chain1.close();
      db1.close();

      const db2 = new LedgerDatabase(dir);
      const chain2 = await LocalChain.create("sol-to-usdc", { fixturesDir, journalPath });
      try {
        const ledger2 = makeLedgerHandle(makeSolanaChainHandle(chain2), custody.handle, {
          db: db2,
          journal: chainJournalFromLocalChain(chain2),
        });
        const recovered = await Effect.runPromise(
          ledger2.approveStewardPlan(
            crashOwner,
            plan2.plan_id,
            parseIdempotencyKey("t04-crash-sub")!,
            plan2.message_sha256,
          ),
        );
        expect(recovered.state).toBe("finalized");
        expect(recovered.signature).toBe(originalSig);
        expect(chain2.journalTransactionCount()).toBe(1);
      } finally {
        chain2.close();
        db2.close();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('T05: handles finality arriving before receipt metadata and populates receipt on later observation (spec/ledger/index.md, "Ledger safety invariants, step properties, and witnesses")', async () => {
    const dir = makeTempDir("open-scouter-t05-");
    const db = new LedgerDatabase(dir);
    const chain = await LocalChain.create("sol-to-usdc", {
      fixturesDir,
      journalPath: path.join(dir, "chain.sqlite3"),
    });
    try {
      const owner = generateKeypair().wallet;
      const custody = makeTestCustody();
      const summary = await Effect.runPromise(custody.handle.provision(owner));
      const baseJournal = chainJournalFromLocalChain(chain);
      let hideReceipt = true;
      const delayedJournal: ChainJournalAdapter = {
        ...baseJournal,
        getReceiptMetadata: (sig) => (hideReceipt ? null : baseJournal.getReceiptMetadata(sig)),
      };
      const ledger = makeLedgerHandle(makeSolanaChainHandle(chain), custody.handle, {
        db,
        journal: delayedJournal,
      });
      const plan = await Effect.runPromise(
        ledger.createPlan(owner, parseIdempotencyKey("t05-plan")!, SOL_TO_USDC_INTENT, summary.signer),
      );
      const first = await Effect.runPromise(
        ledger.approveStewardPlan(
          owner,
          plan.plan_id,
          parseIdempotencyKey("t05-sub")!,
          plan.message_sha256,
        ),
      );
      expect(first.state).toBe("finalized");
      expect(first.receipt).toBeNull();

      hideReceipt = false;
      const settled = await Effect.runPromise(ledger.getAction(owner, first.action_id));
      expect(settled.state).toBe("finalized");
      expect(settled.signature).toBe(first.signature);
      expect(settled.receipt?.execution_result).toBe("success");
    } finally {
      chain.close();
      db.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('T06: expires unlanded actions only when finalized height advances, blockhash rotates, journal is healthy, and VM lacks the tx (spec/ledger/index.md, "Plan creation, Steward approval, broadcast attempts, and settlement transitions")', async () => {
    const dir = makeTempDir("open-scouter-t06-");
    const db = new LedgerDatabase(dir);
    const chain = await LocalChain.create("sol-to-usdc", {
      fixturesDir,
      journalPath: path.join(dir, "chain.sqlite3"),
    });
    try {
      const owner = generateKeypair().wallet;
      const custody = makeTestCustody();
      const summary = await Effect.runPromise(custody.handle.provision(owner));
      const baseChain = makeSolanaChainHandle(chain);
      let dropSend = true;
      let forceVmPresent = false;
      const controlledChain = {
        ...baseChain,
        hasTransaction(sig: string) {
          return forceVmPresent ? Effect.succeed(true) : baseChain.hasTransaction(sig);
        },
        broadcastSignedTransaction(signedBytes: Uint8Array, signer: WalletAddress) {
          if (dropSend) {
            return Effect.fail(new CustodyError({ code: "signer_failed", message: "dropped" }) as never);
          }
          return baseChain.broadcastSignedTransaction(signedBytes, signer);
        },
      };
      const ledger = makeLedgerHandle(controlledChain, custody.handle, {
        db,
        journal: chainJournalFromLocalChain(chain),
      });
      const plan = await Effect.runPromise(
        ledger.createPlan(owner, parseIdempotencyKey("t06-pending")!, SOL_TO_USDC_INTENT, summary.signer),
      );
      const pending = await Effect.runPromise(
        ledger.approveStewardPlan(
          owner,
          plan.plan_id,
          parseIdempotencyKey("t06-sub")!,
          plan.message_sha256,
        ),
      );
      expect(pending.state).toBe("unknown");

      db.db.prepare("UPDATE plans SET expires_at = 0 WHERE id = ?").run(plan.plan_id);
      expect((await Effect.runPromise(ledger.getAction(owner, pending.action_id))).state).toBe("unknown");

      dropSend = false;
      const otherOwner = generateKeypair().wallet;
      const otherSummary = await Effect.runPromise(custody.handle.provision(otherOwner));
      const otherPlan = await Effect.runPromise(
        ledger.createPlan(otherOwner, parseIdempotencyKey("t06-advance")!, SOL_TO_USDC_INTENT, otherSummary.signer),
      );
      const landed = await Effect.runPromise(
        ledger.approveStewardPlan(
          otherOwner,
          otherPlan.plan_id,
          parseIdempotencyKey("t06-advance-sub")!,
          otherPlan.message_sha256,
        ),
      );
      expect(landed.state).toBe("finalized");
      expect(chain.finalizedHeight()).toBeGreaterThan(plan.last_valid_block_height);

      chain.journalUnavailable = true;
      expect((await Effect.runPromise(ledger.getAction(owner, pending.action_id))).state).toBe("unknown");
      chain.journalUnavailable = false;

      forceVmPresent = true;
      expect((await Effect.runPromise(ledger.getAction(owner, pending.action_id))).state).toBe("unknown");
      forceVmPresent = false;

      const expired = await Effect.runPromise(ledger.getAction(owner, pending.action_id));
      expect(expired.state).toBe("expired_unlanded");
      expect(expired.receipt).toBeNull();
      const retryAfterExpired = await Effect.runPromise(
        ledger.approveStewardPlan(
          owner,
          plan.plan_id,
          parseIdempotencyKey("t06-sub")!,
          plan.message_sha256,
        ),
      );
      expect(retryAfterExpired.state).toBe("expired_unlanded");
      expect(chain.journalTransactionCount()).toBe(1);
    } finally {
      chain.close();
      db.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('T07: records on-chain execution failure with actual fee, zero swap output, and deterministic journal replay (spec/ledger/index.md, "Ledger safety invariants, step properties, and witnesses")', async () => {
    const dir = makeTempDir("open-scouter-t07-");
    const journalPath = path.join(dir, "chain.sqlite3");
    const chain1 = await LocalChain.create("sol-to-usdc", { fixturesDir, journalPath });
    try {
      const signer = generateKeypair();
      await chain1.fundFixtureWallet(signer.wallet);
      const originalMsg = await chain1.compileMessage(signer.wallet);
      const decoded = decodeCanonicalMessage(originalMsg);
      if (decoded.version !== 0) throw new Error("Expected v0 message");

      const alteredInstructions = decoded.instructions.map((ix) => {
        if (decoded.staticAccounts[ix.programAddressIndex] !== JUPITER_PROGRAM || !ix.data) {
          return ix;
        }
        const mutated = new Uint8Array(ix.data);
        const view = new DataView(mutated.buffer, mutated.byteOffset, mutated.byteLength);
        view.setBigUint64(16, 99_999_999n, true);
        view.setUint16(24, 0, true);
        return { ...ix, data: mutated };
      });
      const failingMsg = encodeCompiledMessage({
        ...decoded,
        instructions: alteredInstructions,
      });
      const failingWire = signer.signTransactionWire(failingMsg);
      const receipt = await chain1.broadcastSignedTransaction(failingWire, signer.wallet, {
        skipPreflight: true,
      });
      expect(receipt.executionResult).toBe("failed");
      expect(receipt.output).toBe("0");
      expect(receipt.walletUsdcDelta).toBe("0");
      expect(BigInt(receipt.feeLamports)).toBeGreaterThan(0n);
      expect(BigInt(receipt.walletSolDelta)).toBe(-BigInt(receipt.feeLamports));
      chain1.close();

      const chain2 = await LocalChain.create("sol-to-usdc", { fixturesDir, journalPath });
      try {
        expect(chain2.journalTransactionCount()).toBe(1);
        expect(chain2.getJournalTransaction(receipt.signature)?.outcome).toBe("failed");
      } finally {
        chain2.close();
      }
    } finally {
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('T08: enforces loopback Host/Origin/CSP/no-store headers, BrowserOwner-only swap approval and Waifu policy routes, and /api/* account routes (spec/ledger/index.md, "Story: Persist signed transactions before broadcast and enforce Steward-only approval")', async () => {
    const dir = makeTempDir("open-scouter-t08-");
    const db = new LedgerDatabase(dir);
    const chain = await LocalChain.create("sol-to-usdc", {
      fixturesDir,
      journalPath: path.join(dir, "chain.sqlite3"),
    });
    const custody = makeTestCustody();
    const auth = makeTestAuth();
    const chainHandle = makeSolanaChainHandle(chain);
    const ledgerHandle = makeLedgerHandle(chainHandle, custody.handle, {
      db,
      journal: chainJournalFromLocalChain(chain),
    });
    const bridgeKey = `bridge-${"b".repeat(32)}`;
    const server = await createLoopbackHttpServer({
      port: 0,
      bridgeKey,
      db,
      ports: {
        chain: chainHandle,
        custody: custody.handle,
        ledger: ledgerHandle,
        auth: auth.handle,
      },
    });
    try {
      const fixtureRes = await sendHttpRequest({ port: server.port, method: "GET", path: "/v1/fixture" });
      expect(fixtureRes.status).toBe(200);
      expect(fixtureRes.headers["cache-control"]).toBe("no-store");
      expect(fixtureRes.headers["x-content-type-options"]).toBe("nosniff");
      expect(fixtureRes.headers["referrer-policy"]).toBe("no-referrer");
      expect(fixtureRes.headers["content-security-policy"]).toContain("frame-ancestors 'none'");

      const badHost = await sendHttpRequest({
        port: server.port,
        method: "GET",
        path: "/v1/fixture",
        host: "evil.local:8782",
      });
      expect(badHost.status).toBe(401);

      const ownerKp = generateKeypair();
      const otherKp = generateKeypair();
      const connectWallet = async (kp: TestKeypair): Promise<string> => {
        const ch = await sendHttpRequest({
          port: server.port,
          method: "POST",
          path: "/v1/challenges",
          body: { wallet: kp.wallet },
        });
        expect(ch.status).toBe(201);
        const challenge = ch.json as { nonce: string; message: string };
        const sig = encodeBase64(kp.signBytes(Buffer.from(challenge.message, "utf8")));
        const sess = await sendHttpRequest({
          port: server.port,
          method: "POST",
          path: "/v1/sessions",
          body: { nonce: challenge.nonce, signature: sig },
        });
        expect(sess.status).toBe(201);
        return (sess.json as { session_token: string }).session_token;
      };

      const badOrigin = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/challenges",
        origin: "https://attacker.example",
        body: { wallet: ownerKp.wallet },
      });
      expect(badOrigin.status).toBe(401);

      const ownerToken = await connectWallet(ownerKp);
      const otherToken = await connectWallet(otherKp);

      const cookieOnly = await sendHttpRequest({
        port: server.port,
        method: "GET",
        path: "/v1/actions",
        extraHeaders: { Cookie: `open_scouter=${ownerToken}` },
      });
      expect(cookieOnly.status).toBe(401);

      const walletProvision = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/agent-wallet",
        token: ownerToken,
        body: {},
      });
      expect(walletProvision.status).toBe(200);
      const provisioned = walletProvision.json as AgentWalletResponseDto;
      expect(provisioned.custody).toBe("steward");
      expect(provisioned.signer).not.toBe(ownerKp.wallet);

      expect(
        (await sendHttpRequest({ port: server.port, method: "GET", path: "/v1/custody/policy", token: bridgeKey })).status,
      ).toBe(401);
      expect(
        (
          await sendHttpRequest({
            port: server.port,
            method: "PUT",
            path: "/v1/custody/policy",
            token: bridgeKey,
            body: { caps: DEFAULT_STEWARD_POLICY_CAPS },
          })
        ).status,
      ).toBe(401);
      expect(
        (await sendHttpRequest({ port: server.port, method: "GET", path: "/v1/custody/policies", token: bridgeKey })).status,
      ).toBe(401);
      expect(
        (
          await sendHttpRequest({
            port: server.port,
            method: "PUT",
            path: "/v1/custody/policies",
            token: bridgeKey,
            body: { rules: [] },
          })
        ).status,
      ).toBe(401);

      const updatedCaps: StewardPolicyCaps = {
        ...DEFAULT_STEWARD_POLICY_CAPS,
        perOrderCapLamports: "500000000",
        maxSlippageBps: 75,
      };
      const putPolicy = await sendHttpRequest({
        port: server.port,
        method: "PUT",
        path: "/v1/custody/policy",
        token: ownerToken,
        body: { caps: updatedCaps },
      });
      expect(putPolicy.status).toBe(200);
      expect((putPolicy.json as CustodyPolicyResponseDto).caps.maxSlippageBps).toBe(75);
      expect((putPolicy.json as CustodyPolicyResponseDto).recent_events.length).toBeGreaterThanOrEqual(1);

      const newRule: StewardPolicyRule = {
        id: asPolicyId("rule-whirlpool"),
        type: "approved-addresses",
        enabled: true,
        requiresManualApproval: true,
        config: { allow: [JUPITER_PROGRAM] },
      };
      const putRules = await sendHttpRequest({
        port: server.port,
        method: "PUT",
        path: "/v1/custody/policies",
        token: ownerToken,
        body: { rules: [newRule] },
      });
      expect(putRules.status).toBe(200);
      expect((putRules.json as CustodyPoliciesResponseDto).rules).toHaveLength(1);

      const pairCode = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/pairing-codes",
        token: ownerToken,
        body: { channel: "telegram" },
      });
      expect(pairCode.status).toBe(201);
      const command = (pairCode.json as { command: string }).command;

      expect(
        (
          await sendHttpRequest({
            port: server.port,
            method: "POST",
            path: "/v1/bridge",
            token: ownerToken,
            body: { channel: "telegram", conversation: "99:1", event_id: "1", text: "/quote" },
          })
        ).status,
      ).toBe(401);

      const paired = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/bridge",
        token: bridgeKey,
        body: { channel: "telegram", conversation: "99:1", event_id: "1", text: command },
      });
      expect(paired.status).toBe(200);
      expect((paired.json as BridgeEventResponseDto).text).toContain("Paired");

      const chatQuote = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/bridge",
        token: bridgeKey,
        body: { channel: "telegram", conversation: "99:1", event_id: "2", text: "/quote" },
      });
      expect(chatQuote.status).toBe(200);
      const planId = (chatQuote.json as BridgeEventResponseDto).plan_id!;

      expect(
        (await sendHttpRequest({ port: server.port, method: "GET", path: `/v1/swap-plans/${planId}`, token: bridgeKey })).status,
      ).toBe(401);
      expect(
        (await sendHttpRequest({ port: server.port, method: "GET", path: `/v1/swap-plans/${planId}`, token: otherToken })).status,
      ).toBe(404);

      const planRes = await sendHttpRequest({
        port: server.port,
        method: "GET",
        path: `/v1/swap-plans/${planId}`,
        token: ownerToken,
      });
      expect(planRes.status).toBe(200);
      const plan = planRes.json as SwapPlanReviewDto;

      const approvalBody = { idempotency_key: "http-approve-1", message_sha256: plan.message_sha256 };
      expect(
        (
          await sendHttpRequest({
            port: server.port,
            method: "POST",
            path: `/v1/swap-plans/${planId}/approve`,
            token: bridgeKey,
            body: approvalBody,
          })
        ).status,
      ).toBe(401);

      const [r1, r2] = await Promise.all([
        sendHttpRequest({
          port: server.port,
          method: "POST",
          path: `/v1/swap-plans/${planId}/approve`,
          token: ownerToken,
          body: approvalBody,
        }),
        sendHttpRequest({
          port: server.port,
          method: "POST",
          path: `/v1/swap-plans/${planId}/approve`,
          token: ownerToken,
          body: approvalBody,
        }),
      ]);
      expect(r1.status).toBe(202);
      expect(r2.status).toBe(202);
      const action1 = r1.json as SwapActionDto;
      expect(action1.state).toBe("finalized");
      expect((r2.json as SwapActionDto).action_id).toBe(action1.action_id);

      const historyRes = await sendHttpRequest({
        port: server.port,
        method: "GET",
        path: "/v1/actions",
        token: ownerToken,
      });
      expect(historyRes.status).toBe(200);
      expect((historyRes.json as ActionHistoryResponseDto).actions).toHaveLength(1);

      const statusReply = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/bridge",
        token: bridgeKey,
        body: {
          channel: "telegram",
          conversation: "99:1",
          event_id: "3",
          text: `/status ${action1.action_id}`,
        },
      });
      expect((statusReply.json as BridgeEventResponseDto).text).toBe("Local swap state: finalized.");

      const browserSecret = `secret-${"s".repeat(24)}`;
      const beginRes = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/api/login/begin",
        body: { linkToken: "link-token-1", browserSecret },
      });
      expect(beginRes.status).toBe(200);
      expect((beginRes.json as { code: string }).code).toBe("123456");

      const pendingExchange = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/api/login/exchange",
        body: { browserSecret },
      });
      expect(pendingExchange.json).toEqual({ pending: true });

      auth.approveLogin(browserSecret);
      const doneExchange = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/api/login/exchange",
        body: { browserSecret },
      });
      const acctToken = (doneExchange.json as { token: string }).token;

      const acctRes = await sendHttpRequest({
        port: server.port,
        method: "GET",
        path: "/api/account",
        token: acctToken,
      });
      expect(acctRes.status).toBe(200);
      expect((acctRes.json as AccountInfoDto).mode).toBe("free-local");

      const logoutRes = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/api/logout",
        token: acctToken,
      });
      expect(logoutRes.status).toBe(200);
      expect(logoutRes.json).toEqual({ ok: true });

      const afterLogout = await sendHttpRequest({
        port: server.port,
        method: "GET",
        path: "/api/account",
        token: acctToken,
      });
      expect(afterLogout.status).toBe(401);
    } finally {
      await server.close();
      chain.close();
      db.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('T09: serves NL swap plans, market token/protocol snapshots, and Steward portfolio while enforcing bridge-token auth boundaries (spec/ledger/index.md, "Story: Persist signed transactions before broadcast and enforce Steward-only approval")', async () => {
    const dir = makeTempDir("open-scouter-t09-");
    const db = new LedgerDatabase(dir);
    const chain = await LocalChain.create("sol-to-usdc", {
      fixturesDir,
      journalPath: path.join(dir, "chain.sqlite3"),
    });
    const custody = makeTestCustody();
    const auth = makeTestAuth();
    const chainHandle = makeSolanaChainHandle(chain);
    const ledgerHandle = makeLedgerHandle(chainHandle, custody.handle, {
      db,
      journal: chainJournalFromLocalChain(chain),
    });

    const marketFetch = (input: string | URL): Promise<Response> => {
      const url = String(input);
      if (url.includes("api.dexscreener.com")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              pairs: [
                {
                  chainId: "solana",
                  dexId: "orca",
                  pairAddress: "whirlpool-sol-usdc",
                  baseToken: { address: WRAPPED_SOL_MINT, symbol: "SOL", name: "Solana" },
                  priceUsd: "190.25",
                  priceChange: { h24: 2.5 },
                  volume: { h24: 8_000_000 },
                  liquidity: { usd: 6_500_000 },
                  fdv: 90_000_000_000,
                },
              ],
            }),
            { status: 200 },
          ),
        );
      }
      if (url.includes("api.llama.fi/protocol/orca")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              name: "Orca",
              tvl: [{ totalLiquidityUSD: 410_000_000 }],
              change_1d: 3.1,
              chains: ["Solana"],
            }),
            { status: 200 },
          ),
        );
      }
      return Promise.resolve(new Response("not found", { status: 404 }));
    };

    const liveJupiter = new LiveJupiterClient({
      fetchImpl: (input) => {
        const url = new URL(String(input));
        const inputMint = url.searchParams.get("inputMint") ?? USDC_MINT;
        const outputMint = url.searchParams.get("outputMint") ?? WRAPPED_SOL_MINT;
        const amount = url.searchParams.get("amount") ?? "50000000";
        const slippageBps = Number(url.searchParams.get("slippageBps") ?? "50");
        if (inputMint === WRAPPED_SOL_MINT && outputMint !== USDC_MINT) {
          return Promise.resolve(
            new Response(
              JSON.stringify({
                inputMint,
                outputMint,
                inAmount: amount,
                outAmount: "50000000000",
                otherAmountThreshold: "49750000000",
                slippageBps,
                swapMode: "ExactIn",
                routePlan: [{ swapInfo: { label: "Raydium CLMM" } }],
              }),
              { status: 200 },
            ),
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({
              inputMint,
              outputMint,
              inAmount: amount,
              outAmount: "554556020",
              otherAmountThreshold: "551783240",
              slippageBps,
              swapMode: "ExactIn",
            }),
            { status: 200 },
          ),
        );
      },
    });
    const liveRpc = new LiveSolanaRpcClient({
      fetchImpl: () =>
        Promise.resolve(
          new Response(
            JSON.stringify({
              jsonrpc: "2.0",
              id: 1,
              result: {
                value: {
                  owner: "TokenkegQfeZyiNwAJbNbGKPFXCWuBvf9Ss623VQ5DA",
                  data: { parsed: { type: "mint", info: { decimals: 5 } } },
                },
              },
            }),
            { status: 200 },
          ),
        ),
    });
    const market = makeMarketResearchHandle({
      fetchImpl: marketFetch,
      birdeyeApiKey: "",
      localChain: chain,
    });
    const bridgeKey = `bridge-${"c".repeat(32)}`;
    const server = await createLoopbackHttpServer({
      port: 0,
      bridgeKey,
      db,
      market,
      liveJupiter,
      liveRpc,
      ports: {
        chain: chainHandle,
        custody: custody.handle,
        ledger: ledgerHandle,
        auth: auth.handle,
      },
    });
    try {
      expect(
        (await sendHttpRequest({ port: server.port, method: "GET", path: "/v1/market/token?query=SOL" })).status,
      ).toBe(401);
      expect(
        (await sendHttpRequest({ port: server.port, method: "GET", path: "/v1/market/protocol?slug=orca" })).status,
      ).toBe(401);
      expect(
        (await sendHttpRequest({ port: server.port, method: "GET", path: "/v1/portfolio" })).status,
      ).toBe(401);
      expect(
        (
          await sendHttpRequest({
            port: server.port,
            method: "POST",
            path: "/v1/swap-plans/nl",
            body: { text: "swap 0.1 SOL to USDC" },
          })
        ).status,
      ).toBe(401);

      expect(
        (await sendHttpRequest({ port: server.port, method: "GET", path: "/v1/portfolio", token: bridgeKey })).status,
      ).toBe(401);
      expect(
        (
          await sendHttpRequest({
            port: server.port,
            method: "POST",
            path: "/v1/swap-plans/nl",
            token: bridgeKey,
            body: { text: "swap 0.1 SOL to USDC" },
          })
        ).status,
      ).toBe(401);

      const bridgeTokenRes = await sendHttpRequest({
        port: server.port,
        method: "GET",
        path: "/v1/market/token?query=SOL",
        token: bridgeKey,
      });
      expect(bridgeTokenRes.status).toBe(200);
      expect(bridgeTokenRes.headers["cache-control"]).toBe("no-store");
      expect(bridgeTokenRes.headers["referrer-policy"]).toBe("no-referrer");
      expect((bridgeTokenRes.json as MarketTokenSnapshot).priceUsd).toBe(190.25);

      const bridgeProtocolRes = await sendHttpRequest({
        port: server.port,
        method: "GET",
        path: "/v1/market/protocol?slug=orca",
        token: bridgeKey,
      });
      expect(bridgeProtocolRes.status).toBe(200);
      expect((bridgeProtocolRes.json as ProtocolTvlSnapshot).tvlUsd).toBe(410_000_000);

      const ownerKp = generateKeypair();
      const ch = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/challenges",
        body: { wallet: ownerKp.wallet },
      });
      const challenge = ch.json as { nonce: string; message: string };
      const sig = encodeBase64(ownerKp.signBytes(Buffer.from(challenge.message, "utf8")));
      const sess = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/sessions",
        body: { nonce: challenge.nonce, signature: sig },
      });
      const ownerToken = (sess.json as { session_token: string }).session_token;

      const provRes = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/agent-wallet",
        token: ownerToken,
        body: {},
      });
      const stewardSigner = (provRes.json as AgentWalletResponseDto).signer;

      const clarifyRes = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/swap-plans/nl",
        token: ownerToken,
        body: { text: ".1" },
      });
      expect(clarifyRes.status).toBe(200);
      const clarifyBody = clarifyRes.json as NlSwapPlanResponse;
      expect(clarifyBody.parse.status).toBe("clarify");
      expect(clarifyBody.plan).toBeUndefined();

      const liveQuoteRes = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/swap-plans/nl",
        token: ownerToken,
        body: { text: "buy 50 usdc of sol", mode: "live-quote" },
      });
      expect(liveQuoteRes.status).toBe(200);
      const liveQuoteBody = liveQuoteRes.json as NlSwapPlanResponse;
      expect(liveQuoteBody.parse.status).toBe("ready");
      if (liveQuoteBody.parse.status === "ready") {
        expect(liveQuoteBody.parse.intent.venue).toBe(liveQuoteBody.liveQuote?.venue);
      }
      expect(liveQuoteBody.liveQuote?.mainnetSendEnabled).toBe(false);
      expect(liveQuoteBody.liveQuote?.minimumOutputAtomic).toBe("551783240");
      expect(liveQuoteBody.liveQuote?.verificationTier).toBe("general-jupiter-sim");

      const bonkLiveQuoteRes = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/swap-plans/nl",
        token: ownerToken,
        body: { text: "swap 0.1 SOL to BONK max 50 bps", mode: "live-quote" },
      });
      expect(bonkLiveQuoteRes.status).toBe(200);
      const bonkLiveQuoteBody = bonkLiveQuoteRes.json as NlSwapPlanResponse;
      expect(bonkLiveQuoteBody.parse.status).toBe("ready");
      expect(bonkLiveQuoteBody.liveQuote?.verificationTier).toBe("general-jupiter-sim");
      expect(bonkLiveQuoteBody.liveQuote?.venue).toBe("jupiter-v2-general");
      expect(bonkLiveQuoteBody.liveQuote?.routeLabels).toEqual(["Raydium CLMM"]);
      expect(bonkLiveQuoteBody.liveQuote?.minimumOutputAtomic).toBe("49750000000");
      expect(bonkLiveQuoteBody.liveQuote?.mainnetSendEnabled).toBe(false);

      const unknownInputMint = "MEW1gQWJ3nEXg2qgERiKu7FAFj79PHvQVREQUzScPP5";
      const unknownOfflineRes = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/swap-plans/nl",
        token: ownerToken,
        body: { text: `swap 10 ${unknownInputMint} to SOL`, mode: "offline-fixture" },
      });
      expect(unknownOfflineRes.status).toBe(200);
      expect((unknownOfflineRes.json as NlSwapPlanResponse).parse.status).toBe("clarify");

      const unknownLiveRes = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/swap-plans/nl",
        token: ownerToken,
        body: { text: `swap 10 ${unknownInputMint} to SOL`, mode: "live-quote" },
      });
      expect(unknownLiveRes.status).toBe(200);
      const unknownLiveBody = unknownLiveRes.json as NlSwapPlanResponse;
      expect(unknownLiveBody.parse.status).toBe("ready");
      if (unknownLiveBody.parse.status === "ready") {
        expect(unknownLiveBody.parse.intent.inputAmountAtomic).toBe("1000000");
      }

      const nlPlanRes = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/swap-plans/nl",
        token: ownerToken,
        body: { text: "swap 0.1 SOL to USDC", mode: "offline-fixture" },
      });
      expect(nlPlanRes.status).toBe(201);
      const nlPlanBody = nlPlanRes.json as NlSwapPlanResponse;
      expect(nlPlanBody.parse.status).toBe("ready");
      expect(nlPlanBody.plan?.custody).toBe("steward");
      expect(nlPlanBody.plan?.signer).toBe(stewardSigner);

      expect(
        (
          await sendHttpRequest({
            port: server.port,
            method: "POST",
            path: `/v1/swap-plans/${nlPlanBody.plan!.plan_id}/approve`,
            token: bridgeKey,
            body: {
              idempotency_key: "bridge-blocked",
              message_sha256: nlPlanBody.plan!.message_sha256,
            },
          })
        ).status,
      ).toBe(401);

      const approved = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: `/v1/swap-plans/${nlPlanBody.plan!.plan_id}/approve`,
        token: ownerToken,
        body: {
          idempotency_key: "nl-owner-approve-1",
          message_sha256: nlPlanBody.plan!.message_sha256,
        },
      });
      expect(approved.status).toBe(202);
      expect((approved.json as SwapActionDto).state).toBe("finalized");

      const portfolioRes = await sendHttpRequest({
        port: server.port,
        method: "GET",
        path: "/v1/portfolio",
        token: ownerToken,
      });
      expect(portfolioRes.status).toBe(200);
      const portfolio = portfolioRes.json as PortfolioSnapshot;
      expect(portfolio.wallet).toBe(stewardSigner);
      expect(portfolio.mode).toBe("offline-fixture");
      expect(BigInt(portfolio.solBalanceLamports)).toBeGreaterThan(0n);

      const pairCode = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/pairing-codes",
        token: ownerToken,
        body: { channel: "telegram" },
      });
      const cmd = (pairCode.json as { command: string }).command;
      await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/bridge",
        token: bridgeKey,
        body: { channel: "telegram", conversation: "77:1", event_id: "1", text: cmd },
      });

      const pairedPortfolio = await sendHttpRequest({
        port: server.port,
        method: "GET",
        path: "/v1/portfolio?channel=telegram&conversation=77:1",
        token: bridgeKey,
      });
      expect(pairedPortfolio.status).toBe(200);
      expect((pairedPortfolio.json as PortfolioSnapshot).wallet).toBe(stewardSigner);

      const chatNlClarify = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/bridge",
        token: bridgeKey,
        body: { channel: "telegram", conversation: "77:1", event_id: "2", text: "/quote .1" },
      });
      expect(chatNlClarify.status).toBe(200);
      expect((chatNlClarify.json as BridgeEventResponseDto).plan_id).toBeUndefined();

      const chatNlQuote = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/bridge",
        token: bridgeKey,
        body: {
          channel: "telegram",
          conversation: "77:1",
          event_id: "3",
          text: "/quote sell 0.1 sol",
        },
      });
      expect(chatNlQuote.status).toBe(200);
      expect((chatNlQuote.json as BridgeEventResponseDto).plan_id).toBeDefined();
    } finally {
      await server.close();
      chain.close();
      db.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });

  it('T10: enforces rollback error preservation, expired_unlanded immutability, symlink/CSP/chunked hardening, and read-only /v1/policy + pending_approval bridge routes (spec/ledger/index.md, "Ledger safety invariants, step properties, and witnesses")', async () => {
    const memDb = new DatabaseSync(":memory:");
    expect(() =>
      inSqliteTransaction(memDb, () => {
        memDb.close();
        throw new Error("primary-sqlite-failure");
      }),
    ).toThrow("primary-sqlite-failure");

    const dir = makeTempDir("open-scouter-t10-");
    const staticDir = path.join(dir, "public");
    fs.mkdirSync(staticDir, { recursive: true });
    fs.writeFileSync(path.join(staticDir, "hello.txt"), "safe-static-asset", "utf8");
    const outsideSecret = path.join(dir, "secret.txt");
    fs.writeFileSync(outsideSecret, "must-never-leak", "utf8");
    fs.symlinkSync(outsideSecret, path.join(staticDir, "escape.txt"));

    const db = new LedgerDatabase(dir);
    const chain = await LocalChain.create("sol-to-usdc", {
      fixturesDir,
      journalPath: path.join(dir, "chain.sqlite3"),
    });
    const custody = makeTestCustody();
    const bridgeKey = "t10-bridge-key-0123456789abcdef0123456789";

    let fakeHeight = 0;
    let fakeOutcome: "success" | "failed" | null = null;
    const baseJournal = chainJournalFromLocalChain(chain);
    const customJournal: ChainJournalAdapter = {
      lookupTables: baseJournal.lookupTables,
      finalizedHeight: () => fakeHeight,
      getTransactionOutcome: () => fakeOutcome,
      getReceiptMetadata: () => null,
      isJournalUnavailable: () => false,
    };

    const ownerKp = generateKeypair();
    const baseChainHandle = makeSolanaChainHandle(chain);
    const failOnceChainHandle = {
      ...baseChainHandle,
      broadcastSignedTransaction: () => Effect.fail(new Error("simulated network drop") as never),
    };
    const ledgerForExpiry = makeLedgerHandle(failOnceChainHandle, custody.handle, {
      db,
      journal: customJournal,
    });
    const summary = await Effect.runPromise(custody.handle.provision(ownerKp.wallet));
    const expiryPlan = await Effect.runPromise(
      ledgerForExpiry.createPlan(
        ownerKp.wallet,
        parseIdempotencyKey("t10-expiry-plan")!,
        SOL_TO_USDC_INTENT,
        summary.signer,
      ),
    );
    const stuckAction = await Effect.runPromise(
      ledgerForExpiry.approveStewardPlan(
        ownerKp.wallet,
        expiryPlan.plan_id,
        parseIdempotencyKey("t10-expiry-approve")!,
        expiryPlan.message_sha256,
      ),
    );
    expect(stuckAction.state).toBe("unknown");

    chain.expireBlockhash();
    fakeHeight = expiryPlan.last_valid_block_height + 1;
    const expired = await Effect.runPromise(ledgerForExpiry.getAction(ownerKp.wallet, stuckAction.action_id));
    expect(expired.state).toBe("expired_unlanded");

    fakeOutcome = "success";
    const stillExpired = await Effect.runPromise(ledgerForExpiry.getAction(ownerKp.wallet, stuckAction.action_id));
    expect(stillExpired.state).toBe("expired_unlanded");
    expect(db.claimBroadcastAttempt(stuckAction.action_id, Math.floor(Date.now() / 1000), 10)).toBe(false);

    const liveLedger = makeLedgerHandle(baseChainHandle, custody.handle, {
      db,
      journal: baseJournal,
    });
    const auth = makeTestAuth();
    const server = await createLoopbackHttpServer({
      port: 0,
      bridgeKey,
      db,
      staticDir,
      ports: {
        chain: baseChainHandle,
        custody: custody.handle,
        ledger: liveLedger,
        auth: auth.handle,
      },
    });

    try {
      const safeAsset = await sendHttpRequest({ port: server.port, method: "GET", path: "/hello.txt" });
      expect(safeAsset.status).toBe(200);
      expect(safeAsset.json).toBe("safe-static-asset");

      const symlinkEscape = await sendHttpRequest({ port: server.port, method: "GET", path: "/escape.txt" });
      expect(symlinkEscape.status).toBe(401);
      expect(JSON.stringify(symlinkEscape.json)).not.toContain("must-never-leak");

      const skillRes = await sendHttpRequest({ port: server.port, method: "GET", path: "/SKILL.md" });
      expect(skillRes.status).toBe(200);
      expect(skillRes.headers["content-security-policy"]).toBe("default-src 'none'; frame-ancestors 'none'");
      const skillText = String(skillRes.json);
      expect(skillText).toContain('"-s"');
      expect(skillText).toContain("/?review=");
      expect(skillText).toContain("general-jupiter-sim");

      const ch = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/challenges",
        body: { wallet: ownerKp.wallet },
      });
      const challenge = ch.json as { nonce: string; message: string };
      const sig = encodeBase64(ownerKp.signBytes(Buffer.from(challenge.message, "utf8")));
      const sess = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/sessions",
        body: { nonce: challenge.nonce, signature: sig },
      });
      const ownerToken = (sess.json as { session_token: string }).session_token;

      const pendingPlanRes = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/swap-plans",
        token: ownerToken,
        body: {
          wallet: ownerKp.wallet,
          network: "offline-fixture",
          idempotency_key: "t10-pending-plan",
          ...SOL_TO_USDC_INTENT,
        },
      });
      expect(pendingPlanRes.status).toBe(201);
      const pendingPlan = pendingPlanRes.json as SwapPlanReviewDto;

      const ownerPolicyRes = await sendHttpRequest({
        port: server.port,
        method: "GET",
        path: "/v1/policy",
        token: ownerToken,
      });
      expect(ownerPolicyRes.status).toBe(200);
      const ownerPolicy = ownerPolicyRes.json as BridgePolicySummaryDto;
      expect(ownerPolicy.owner).toBe(ownerKp.wallet);
      expect(ownerPolicy.custody).toBe("steward");
      expect(ownerPolicy.caps.maxSlippageBps).toBe(DEFAULT_STEWARD_POLICY_CAPS.maxSlippageBps);

      const ownerPendingRes = await sendHttpRequest({
        port: server.port,
        method: "GET",
        path: "/v1/actions?state=pending_approval",
        token: ownerToken,
      });
      expect(ownerPendingRes.status).toBe(200);
      const ownerPending = ownerPendingRes.json as PendingApprovalsResponseDto;
      expect(ownerPending.pending.map((item) => item.plan_id)).toEqual([pendingPlan.plan_id]);
      expect(ownerPending.pending[0]?.status).toBe("pending_approval");

      expect(
        (await sendHttpRequest({ port: server.port, method: "GET", path: "/v1/policy", token: bridgeKey })).status,
      ).toBe(401);
      expect(
        (
          await sendHttpRequest({
            port: server.port,
            method: "GET",
            path: "/v1/actions?state=pending_approval",
            token: bridgeKey,
          })
        ).status,
      ).toBe(401);

      const pairCode = await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/pairing-codes",
        token: ownerToken,
        body: { channel: "telegram" },
      });
      const cmd = (pairCode.json as { command: string }).command;
      await sendHttpRequest({
        port: server.port,
        method: "POST",
        path: "/v1/bridge",
        token: bridgeKey,
        body: { channel: "telegram", conversation: "88:1", event_id: "1", text: cmd },
      });

      const bridgePolicyRes = await sendHttpRequest({
        port: server.port,
        method: "GET",
        path: "/v1/policy?channel=telegram&conversation=88:1",
        token: bridgeKey,
      });
      expect(bridgePolicyRes.status).toBe(200);
      expect((bridgePolicyRes.json as BridgePolicySummaryDto).owner).toBe(ownerKp.wallet);

      const bridgePendingRes = await sendHttpRequest({
        port: server.port,
        method: "GET",
        path: "/v1/actions?state=pending_approval&channel=telegram&conversation=88:1",
        token: bridgeKey,
      });
      expect(bridgePendingRes.status).toBe(200);
      expect((bridgePendingRes.json as PendingApprovalsResponseDto).pending.map((p) => p.plan_id)).toEqual([
        pendingPlan.plan_id,
      ]);

      expect(
        (await sendHttpRequest({ port: server.port, method: "GET", path: "/v1/actions", token: bridgeKey })).status,
      ).toBe(401);
      expect(
        (
          await sendHttpRequest({
            port: server.port,
            method: "PUT",
            path: "/v1/custody/policy",
            token: bridgeKey,
            body: { caps: DEFAULT_STEWARD_POLICY_CAPS },
          })
        ).status,
      ).toBe(401);

      const chunked422 = await new Promise<number>((resolve, reject) => {
        const req = http.request(
          {
            hostname: "127.0.0.1",
            port: server.port,
            path: "/v1/challenges",
            method: "POST",
            headers: {
              Host: `127.0.0.1:${server.port}`,
              Origin: server.origin,
              "Content-Type": "application/json",
              "Transfer-Encoding": "chunked",
            },
          },
          (res) => {
            res.resume();
            res.on("end", () => resolve(res.statusCode ?? 0));
          },
        );
        req.on("error", reject);
        req.write(Buffer.alloc(20_000, 0x61));
        req.end();
      });
      expect(chunked422).toBe(422);
    } finally {
      await server.close();
      chain.close();
      db.close();
      fs.rmSync(dir, { recursive: true, force: true });
    }
  });
});
