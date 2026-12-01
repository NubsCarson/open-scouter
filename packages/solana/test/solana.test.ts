import crypto from "node:crypto";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import zlib from "node:zlib";
import {
  ATA_PROGRAM,
  COMPUTE_BUDGET_PROGRAM,
  GOVERNED_SOLANA_SIGNING_GRANT_BRAND,
  JUPITER_PROGRAM,
  MEMO_PROGRAM,
  MarketResearchPort,
  SYSTEM_PROGRAM,
  SolanaChainPort,
  TOKEN_2022_PROGRAM,
  TOKEN_PROGRAM,
  USDC_MINT,
  WRAPPED_SOL_MINT,
  parseWalletAddress,
  type WalletAddress,
} from "@open-scouter/core";
import {
  address,
  getAddressDecoder,
  getCompiledTransactionMessageEncoder,
  getTransactionEncoder,
  type Transaction,
} from "@solana/kit";
import { Effect } from "effect";
import { describe, expect, it } from "vitest";
import {
  BONK_MINT,
  DEFAULT_MAX_SWAP_FEE_LAMPORTS,
  GENERAL_OUTER_PROGRAM_ALLOWLIST,
  JUP_MINT,
  JUPITER_ROUTE_DISCRIMINATORS,
  LiveJupiterClient,
  LiveSolanaRpcClient,
  LocalChain,
  classifyGeneralJupiterRoute,
  computeMinimumOutputCeil,
  decodeBase64Strict,
  decodeCanonicalMessage,
  decodeExactInput,
  decodeSplTokenAccountState,
  encodeSplTokenAccountData,
  inspectGeneralSwapMessage,
  isMainnetSendEnabled,
  makeMarketResearchHandle,
  marketResearchLive,
  mintGeneralGovernedSolanaSigningGrant,
  mintGovernedSolanaSigningGrant,
  normalizedSolanaMessageDigest,
  parseNlSwapIntent,
  resolveDefaultFixturesDir,
  solanaChainScopedLive,
  verifyBuildQuote,
  verifyGeneralBuildQuote,
  verifyGeneralSwapSimulationDeltas,
  verifyProgramProvenance,
  verifyQualifiedRouteBytes,
  verifyWhirlpools,
  type CompiledMessageWithLifetime,
  type FixtureBuild,
  type SimulationAccountState,
  type SnapshotAccountEntry,
} from "../src/index.vibe";

function generateEd25519Wallet(): {
  readonly wallet: WalletAddress;
  readonly signMessage: (messageBytes: Uint8Array) => Uint8Array;
  readonly signTransactionWire: (messageBytes: Uint8Array) => Uint8Array;
} {
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  const rawPub = new Uint8Array(publicKey.export({ format: "der", type: "spki" }).subarray(-32));
  const addr = getAddressDecoder().decode(rawPub);
  const wallet = parseWalletAddress(addr);
  if (!wallet) {
    throw new Error("Generated keypair failed wallet address parse");
  }
  const signMessage = (messageBytes: Uint8Array) =>
    new Uint8Array(crypto.sign(null, messageBytes, privateKey));
  const signTransactionWire = (messageBytes: Uint8Array) => {
    const sigBytes = signMessage(messageBytes);
    const tx = {
      messageBytes,
      signatures: { [addr]: sigBytes },
    } as unknown as Transaction;
    return new Uint8Array(getTransactionEncoder().encode(tx));
  };
  return { wallet, signMessage, signTransactionWire };
}

function makeTempDir(prefix: string): string {
  return fs.mkdtempSync(path.join(os.tmpdir(), prefix));
}

describe('Solana route verification and LiteSVM offline chain (spec/solana/index.md, "Story: Qualify only verified Jupiter route_v2 Orca Whirlpool swaps")', () => {
  const fixturesDir = resolveDefaultFixturesDir();

  it('verifies captured sol-to-usdc and usdc-to-sol quotes and enforces 1-atom OB-02 slippage boundary (spec/solana/index.md, "Route qualification vocabulary and ceiling minimum output")', () => {
    const cases = [
      {
        direction: "sol-to-usdc",
        inputMint: WRAPPED_SOL_MINT,
        outputMint: USDC_MINT,
        amount: 100_000_000n,
        minimum: 8_968_977n,
      },
      {
        direction: "usdc-to-sol",
        inputMint: USDC_MINT,
        outputMint: WRAPPED_SOL_MINT,
        amount: 10_000_000n,
        minimum: 110_356_648n,
      },
    ] as const;

    for (const item of cases) {
      const file = JSON.parse(
        fs.readFileSync(path.join(fixturesDir, `${item.direction}-local-result.json`), "utf8"),
      ) as { request: { taker: string }; build: Omit<FixtureBuild, "taker"> };
      const build: FixtureBuild = { ...file.build, taker: file.request.taker };
      const decoded = verifyBuildQuote(build, item.inputMint, item.outputMint, item.amount, 50);
      expect(decoded.minimumOutput).toBe(item.minimum);
      expect(computeMinimumOutputCeil(Number(decoded.quotedOutput), 50)).toBe(Number(item.minimum));
      expect(decoded.legs.reduce((sum, leg) => sum + leg.bps, 0)).toBe(10_000);
      expect(
        verifyQualifiedRouteBytes(
          Array.from(decodeBase64Strict(build.swapInstruction.data)),
          Number(decoded.inputAmount),
          Number(decoded.quotedOutput),
          true,
          false,
        ),
      ).toBe(true);

      const understated: FixtureBuild = {
        ...build,
        otherAmountThreshold: (item.minimum - 1n).toString(),
      };
      expect(() =>
        verifyBuildQuote(understated, item.inputMint, item.outputMint, item.amount, 50),
      ).toThrow(/differs/);
    }
  });

  it('rejects malformed route_v2 discriminators, fees, truncated payloads, trailing bytes, and substituted CPI accounts (spec/solana/index.md, "Pure qualification laws hold for all inputs")', async () => {
    const file = JSON.parse(
      fs.readFileSync(path.join(fixturesDir, "sol-to-usdc-local-result.json"), "utf8"),
    ) as { request: { taker: string }; build: Omit<FixtureBuild, "taker"> };
    const build: FixtureBuild = { ...file.build, taker: file.request.taker };
    const payload = decodeBase64Strict(build.swapInstruction.data);

    const wrongDisc = new Uint8Array(payload);
    wrongDisc.set([0xd1, 0x98, 0x53, 0x93, 0x7c, 0xfe, 0xd8, 0xe9], 0);

    const nonZeroPlatformFee = new Uint8Array(payload);
    nonZeroPlatformFee.set([0x01, 0x00], 26);

    const truncated = payload.subarray(0, payload.length - 1);

    const trailing = new Uint8Array(payload.length + 1);
    trailing.set(payload, 0);

    const splitMismatch = new Uint8Array(payload);
    splitMismatch[splitMismatch.length - 1] = 0x03;

    for (const mutated of [wrongDisc, nonZeroPlatformFee, truncated, trailing, splitMismatch]) {
      expect(() => decodeExactInput(mutated)).toThrow();
    }

    const chain = await LocalChain.create("sol-to-usdc", { fixturesDir });
    const snapshot = JSON.parse(
      zlib.gunzipSync(fs.readFileSync(path.join(fixturesDir, "sol-to-usdc-accounts.json.gz"))).toString("utf8"),
    ) as { accounts: Record<string, SnapshotAccountEntry | null> };
    const fakeWallet = generateEd25519Wallet().wallet;

    const mutations: Array<{ position: number; field: "pubkey" | "isWritable"; value: string | boolean }> = [
      { position: 2, field: "pubkey", value: fakeWallet },
      { position: 7, field: "isWritable", value: true },
      { position: 10, field: "pubkey", value: fakeWallet },
      { position: 15, field: "pubkey", value: fakeWallet },
    ];
    for (const mutation of mutations) {
      const cloned: FixtureBuild = {
        ...chain.build,
        swapInstruction: {
          ...chain.build.swapInstruction,
          accounts: chain.build.swapInstruction.accounts.map((meta, idx) =>
            idx === mutation.position ? { ...meta, [mutation.field]: mutation.value } : meta,
          ),
        },
      };
      await expect(verifyWhirlpools(cloned, snapshot.accounts, chain.quote.legs)).rejects.toThrow();
    }
  });

  it('derives blockhash-invariant normalizedSolanaMessageDigest and governed signing grants strictly from transaction bytes (spec/solana/index.md, "Route qualification vocabulary and ceiling minimum output")', async () => {
    const chain = await LocalChain.create("sol-to-usdc", { fixturesDir });
    const signer = generateEd25519Wallet();
    await chain.fundFixtureWallet(signer.wallet);
    const firstMsg = await chain.compileMessage(signer.wallet);
    const firstDigest = normalizedSolanaMessageDigest(firstMsg);
    const firstGrant = await mintGovernedSolanaSigningGrant({
      messageBytes: firstMsg,
      lookupTables: chain.lookupTables,
    });

    expect(firstGrant[GOVERNED_SOLANA_SIGNING_GRANT_BRAND]).toBe(true);
    expect(firstGrant.broadcast).toBe(false);
    expect(firstGrant.signer).toBe(signer.wallet);
    expect(firstGrant.decodedInputMint).toBe(WRAPPED_SOL_MINT);
    expect(firstGrant.decodedOutputMint).toBe(USDC_MINT);
    expect(firstGrant.decodedInputAmount).toBe("100000000");
    expect(firstGrant.decodedMinimumOutput).toBe("8968977");
    expect(firstGrant.decodedSlippageBps).toBe(50);
    expect(firstGrant.messageDigest).toBe(firstDigest);

    chain.expireBlockhash();
    const refreshedMsg = await chain.compileMessage(signer.wallet);
    const refreshedDigest = normalizedSolanaMessageDigest(refreshedMsg);
    const refreshedGrant = await mintGovernedSolanaSigningGrant({
      messageBytes: refreshedMsg,
      lookupTables: chain.lookupTables,
    });
    expect(refreshedDigest).toBe(firstDigest);
    expect(refreshedGrant.messageDigest).toBe(firstGrant.messageDigest);
    expect(refreshedGrant.executionPayloadDigest).not.toBe(firstGrant.executionPayloadDigest);

    const decoded = decodeCanonicalMessage(firstMsg);
    if (decoded.version !== 0) {
      throw new Error("Expected v0 transaction message");
    }
    const tamperedInstructions = decoded.instructions.map((ix, idx) => {
      if (idx !== 0 || !ix.data) return ix;
      const copy = new Uint8Array(ix.data);
      copy[copy.length - 1] = copy[copy.length - 1] ^ 1;
      return { ...ix, data: copy };
    });
    const tamperedBytes = new Uint8Array(
      getCompiledTransactionMessageEncoder().encode({
        ...decoded,
        instructions: tamperedInstructions,
      }),
    );
    expect(normalizedSolanaMessageDigest(tamperedBytes)).not.toBe(firstDigest);

    const withoutClose = new Uint8Array(
      getCompiledTransactionMessageEncoder().encode({
        ...decoded,
        instructions: decoded.instructions.slice(0, -1),
      }),
    );
    await expect(
      mintGovernedSolanaSigningGrant({
        messageBytes: withoutClose,
        lookupTables: chain.lookupTables,
      }),
    ).rejects.toThrow(/close/i);
  });

  it('executes both sol-to-usdc and usdc-to-sol swaps with exact fee/rent deltas via Effect SolanaChainPort and rejects replays (spec/solana/index.md, "Story: Gate local fixture verification on SHA-256 program provenance")', async () => {
    for (const direction of ["sol-to-usdc", "usdc-to-sol"] as const) {
      const signer = generateEd25519Wallet();
      const layer = solanaChainScopedLive(direction, { fixturesDir });
      const program = Effect.scoped(
        Effect.gen(function* () {
          const port = yield* SolanaChainPort;
          const compiled = yield* port.compileAndSimulate(signer.wallet);
          expect(compiled.simulation.fee_lamports).toBe("6000");
          expect(compiled.simulation.fee_breakdown.base_lamports).toBe("5000");
          expect(compiled.simulation.fee_breakdown.priority_lamports).toBe("1000");
          expect(compiled.simulation.fee_breakdown.wrapped_sol_rent_refund_lamports).toBe("2039280");
          const minOut = direction === "sol-to-usdc" ? 8_968_977n : 110_356_648n;
          expect(BigInt(compiled.simulation.output)).toBeGreaterThanOrEqual(minOut);

          const wire = signer.signTransactionWire(compiled.messageBytes);
          const receipt = yield* port.broadcastSignedTransaction(wire, signer.wallet);
          expect(receipt.executionResult).toBe("success");
          expect(receipt.feeLamports).toBe("6000");
          expect(receipt.walletSolDelta).toBe(compiled.simulation.wallet_sol_delta);
          expect(receipt.walletUsdcDelta).toBe(compiled.simulation.wallet_usdc_delta);
          expect(yield* port.hasTransaction(receipt.signature)).toBe(true);

          const replayExit = yield* Effect.exit(
            port.broadcastSignedTransaction(wire, signer.wallet),
          );
          expect(replayExit._tag).toBe("Failure");
        }).pipe(Effect.provide(layer)),
      );
      await Effect.runPromise(program);
    }
  });

  it('rejects tampered ELF provenance hashes and deterministically replays chain.sqlite3 after restart (spec/solana/index.md, "Provenance gate state machine")', async () => {
    const tempDir = makeTempDir("open-scouter-solana-");
    try {
      const badFixtures = path.join(tempDir, "bad-fixtures");
      fs.mkdirSync(badFixtures, { recursive: true });
      for (const entry of fs.readdirSync(fixturesDir)) {
        fs.copyFileSync(path.join(fixturesDir, entry), path.join(badFixtures, entry));
      }
      const manifestPath = path.join(badFixtures, "program-provenance.json");
      const manifest = JSON.parse(fs.readFileSync(manifestPath, "utf8")) as Array<{
        address: string;
        elf_sha256: string;
      }>;
      manifest[0].elf_sha256 = "0".repeat(64);
      fs.writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));

      expect(() => verifyProgramProvenance(badFixtures)).toThrow(/hash mismatch/i);
      await expect(LocalChain.create("sol-to-usdc", { fixturesDir: badFixtures })).rejects.toThrow(
        /hash mismatch/i,
      );

      const journalPath = path.join(tempDir, "chain.sqlite3");
      const chain1 = await LocalChain.create("sol-to-usdc", { fixturesDir, journalPath });
      const signer = generateEd25519Wallet();
      const compiled1 = await chain1.compileAndSimulate(signer.wallet);
      const wire1 = signer.signTransactionWire(compiled1.messageBytes);
      const receipt1 = await chain1.broadcastSignedTransaction(wire1, signer.wallet);
      expect(chain1.finalizedHeight()).toBe(1);
      chain1.close();

      await expect(
        LocalChain.create("usdc-to-sol", { fixturesDir, journalPath }),
      ).rejects.toThrow(/another local fixture/i);

      const chain2 = await LocalChain.create("sol-to-usdc", { fixturesDir, journalPath });
      try {
        expect(chain2.finalizedHeight()).toBe(1);
        expect(chain2.hasTransaction(receipt1.signature)).toBe(true);
        const compiled2 = await chain2.compileAndSimulate(signer.wallet);
        expect(compiled2.recentBlockhash).not.toBe(compiled1.recentBlockhash);
        const wire2 = signer.signTransactionWire(compiled2.messageBytes);
        const receipt2 = await chain2.broadcastSignedTransaction(wire2, signer.wallet);
        expect(receipt2.executionResult).toBe("success");
        expect(chain2.finalizedHeight()).toBe(2);
      } finally {
        chain2.close();
      }
    } finally {
      fs.rmSync(tempDir, { recursive: true, force: true });
    }
  });

  it('qualifies natural-language swap intents into ready, clarify, and rejected outcomes (spec/solana/index.md, "Natural-language swap intent qualification")', () => {
    const solToUsdc = parseNlSwapIntent("swap 0.1 SOL to USDC");
    expect(solToUsdc).toEqual({
      status: "ready",
      intent: {
        direction: "sol-to-usdc",
        inputMint: WRAPPED_SOL_MINT,
        outputMint: USDC_MINT,
        inputAmountAtomic: "100000000",
        inputDisplay: "0.1 SOL",
        slippageBps: 50,
        venue: "jupiter-orca-whirlpool",
      },
    });

    const usdcToSol = parseNlSwapIntent("quote 10 usdc for sol max 50 bps");
    expect(usdcToSol.status).toBe("ready");
    if (usdcToSol.status === "ready") {
      expect(usdcToSol.intent.direction).toBe("usdc-to-sol");
      expect(usdcToSol.intent.inputMint).toBe(USDC_MINT);
      expect(usdcToSol.intent.outputMint).toBe(WRAPPED_SOL_MINT);
      expect(usdcToSol.intent.inputAmountAtomic).toBe("10000000");
      expect(usdcToSol.intent.slippageBps).toBe(50);
    }

    const buySol = parseNlSwapIntent("buy 50 usdc of sol");
    expect(buySol.status).toBe("ready");
    if (buySol.status === "ready") {
      expect(buySol.intent.direction).toBe("usdc-to-sol");
      expect(buySol.intent.inputMint).toBe(USDC_MINT);
      expect(buySol.intent.outputMint).toBe(WRAPPED_SOL_MINT);
      expect(buySol.intent.inputAmountAtomic).toBe("50000000");
    }

    const sellSol = parseNlSwapIntent("sell 0.1 sol");
    expect(sellSol.status).toBe("ready");
    if (sellSol.status === "ready") {
      expect(sellSol.intent.direction).toBe("sol-to-usdc");
      expect(sellSol.intent.inputMint).toBe(WRAPPED_SOL_MINT);
      expect(sellSol.intent.outputMint).toBe(USDC_MINT);
      expect(sellSol.intent.inputAmountAtomic).toBe("100000000");
    }

    const bonkToJup = parseNlSwapIntent("swap 1000 BONK to JUP max 25 bps");
    expect(bonkToJup.status).toBe("ready");
    if (bonkToJup.status === "ready") {
      expect(bonkToJup.intent.direction).toBe("bonk-to-jup");
      expect(bonkToJup.intent.inputMint).toBe(BONK_MINT);
      expect(bonkToJup.intent.outputMint).toBe(JUP_MINT);
      expect(bonkToJup.intent.inputAmountAtomic).toBe("100000000");
      expect(bonkToJup.intent.slippageBps).toBe(25);
    }

    const rawMint = generateEd25519Wallet().wallet;
    const rawMintSwap = parseNlSwapIntent(`swap 1 SOL to ${rawMint} 0.5%`);
    expect(rawMintSwap.status).toBe("ready");
    if (rawMintSwap.status === "ready") {
      expect(rawMintSwap.intent.direction).toBe(`sol-to-${rawMint.slice(0, 6).toLowerCase()}`);
      expect(rawMintSwap.intent.outputMint).toBe(rawMint);
      expect(rawMintSwap.intent.slippageBps).toBe(50);
    }
    expect(parseNlSwapIntent(`swap 10 ${rawMint} to SOL`).status).toBe("clarify");

    for (const ambiguous of [".1", "swap sol", "swap 0.1", "buy 1 SOL", ""]) {
      const res = parseNlSwapIntent(ambiguous);
      expect(res.status).toBe("clarify");
      if (res.status === "clarify") {
        expect(res.missingFields.length).toBeGreaterThan(0);
      }
    }

    for (const rejected of [
      "swap 0.1 SOL to USDC max 0 bps",
      "swap 0.1 SOL to USDC max 501 bps",
      "swap 1 SOL to SOL",
      "swap 0 SOL to USDC",
      "swap -1 SOL to USDC",
      "swap 1 FAKECOIN to USDC",
      "broadcast mainnet swap 0.1 SOL to USDC",
    ]) {
      expect(parseNlSwapIntent(rejected).status).toBe("rejected");
    }
    expect(parseNlSwapIntent("swap 0.1 SOL to USDC", { mainnetSendEnabled: true }).status).toBe(
      "rejected",
    );
  });

  it('verifies gated Jupiter v2 quote/build and refuses mainnet RPC send by default (spec/solana/index.md, "Natural-language swap intent qualification")', async () => {
    expect(isMainnetSendEnabled({})).toBe(false);
    expect(isMainnetSendEnabled({ OPEN_SCOUTER_ALLOW_MAINNET_SEND: "false" })).toBe(false);
    expect(isMainnetSendEnabled({ OPEN_SCOUTER_ALLOW_MAINNET_SEND: "true" })).toBe(true);

    const fixture = JSON.parse(
      fs.readFileSync(path.join(fixturesDir, "sol-to-usdc-local-result.json"), "utf8"),
    ) as { request: { taker: string }; build: Omit<FixtureBuild, "taker"> };

    let badThreshold = false;
    const jupFetch = (input: string | URL): Promise<Response> => {
      const url = String(input);
      if (url.includes("/swap/v2/quote")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              inputMint: WRAPPED_SOL_MINT,
              outputMint: USDC_MINT,
              inAmount: "100000000",
              outAmount: "9014047",
              otherAmountThreshold: badThreshold ? "8968976" : "8968977",
              slippageBps: 50,
              swapMode: "ExactIn",
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.includes("/swap/v2/build")) {
        return Promise.resolve(
          new Response(JSON.stringify({ ...fixture.build, taker: fixture.request.taker }), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        );
      }
      return Promise.resolve(new Response("not found", { status: 404 }));
    };

    const jup = new LiveJupiterClient({ fetchImpl: jupFetch });
    const quote = await jup.getQuote({
      inputMint: WRAPPED_SOL_MINT,
      outputMint: USDC_MINT,
      amountAtomic: "100000000",
      slippageBps: 50,
    });
    expect(quote.minimumOutputAtomic).toBe("8968977");
    expect(quote.mainnetSendEnabled).toBe(false);

    const verifiedBuild = await jup.getBuild({
      inputMint: WRAPPED_SOL_MINT,
      outputMint: USDC_MINT,
      amountAtomic: "100000000",
      slippageBps: 50,
      taker: fixture.request.taker,
    });
    expect(verifiedBuild.decoded.minimumOutput).toBe(8_968_977n);
    expect(verifiedBuild.preview.mainnetSendEnabled).toBe(false);

    badThreshold = true;
    await expect(
      jup.getQuote({
        inputMint: WRAPPED_SOL_MINT,
        outputMint: USDC_MINT,
        amountAtomic: "100000000",
        slippageBps: 50,
      }),
    ).rejects.toThrow(/understates/i);

    let rpcSendCalls = 0;
    const rpcFetch = (_input: string | URL, init?: RequestInit): Promise<Response> => {
      const rawBody = typeof init?.body === "string" ? init.body : "{}";
      const body = JSON.parse(rawBody) as { method: string };
      if (body.method === "sendTransaction") {
        rpcSendCalls += 1;
        return Promise.resolve(
          new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: "sig-live" }), { status: 200 }),
        );
      }
      if (body.method === "getLatestBlockhash") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              jsonrpc: "2.0",
              id: 1,
              result: { value: { blockhash: "BH11111111111111111111111111111111111111111", lastValidBlockHeight: 99 } },
            }),
            { status: 200 },
          ),
        );
      }
      if (body.method === "getBlockHeight") {
        return Promise.resolve(
          new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: 88 }), { status: 200 }),
        );
      }
      if (body.method === "getBalance") {
        return Promise.resolve(
          new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: 2_500_000_000 } }), {
            status: 200,
          }),
        );
      }
      if (body.method === "getTokenAccountsByOwner") {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              jsonrpc: "2.0",
              id: 1,
              result: {
                value: [
                  {
                    account: {
                      data: {
                        parsed: {
                          info: {
                            mint: USDC_MINT,
                            tokenAmount: { amount: "45000000", decimals: 6, uiAmountString: "45" },
                          },
                        },
                      },
                    },
                  },
                ],
              },
            }),
            { status: 200 },
          ),
        );
      }
      if (body.method === "simulateTransaction") {
        return Promise.resolve(
          new Response(
            JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: { err: null, logs: ["ok"], unitsConsumed: 50_000 } } }),
            { status: 200 },
          ),
        );
      }
      return Promise.resolve(
        new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: [null] } }), { status: 200 }),
      );
    };

    const wallet = generateEd25519Wallet().wallet;
    const rpcDefault = new LiveSolanaRpcClient({ fetchImpl: rpcFetch });
    expect(rpcDefault.mainnetSendEnabled).toBe(false);
    expect((await rpcDefault.getLatestBlockhash()).lastValidBlockHeight).toBe(99);
    expect(await rpcDefault.getBlockHeight()).toBe(88);
    expect(await rpcDefault.getBalance(wallet)).toBe(2_500_000_000n);
    expect((await rpcDefault.getTokenAccountsByOwner(wallet))[0]?.mint).toBe(USDC_MINT);
    expect((await rpcDefault.simulateTransaction("AQ==")).unitsConsumed).toBe(50_000);
    await expect(rpcDefault.sendTransaction("AQ==")).rejects.toThrow(/disabled/i);
    expect(rpcSendCalls).toBe(0);

    const rpcOptIn = new LiveSolanaRpcClient({ fetchImpl: rpcFetch, allowMainnetSend: true });
    expect(await rpcOptIn.sendTransaction("AQ==")).toBe("sig-live");
    expect(rpcSendCalls).toBe(1);
  });

  it('serves DexScreener, DeFiLlama, optional Birdeye enrichment, and offline/live PortfolioSnapshot via MarketResearchPort (spec/solana/index.md, "Route qualification vocabulary and ceiling minimum output")', async () => {
    const chain = await LocalChain.create("sol-to-usdc", { fixturesDir });
    const signer = generateEd25519Wallet();
    await chain.fundFixtureWallet(signer.wallet);

    let dexCalls = 0;
    let llamaCalls = 0;
    let birdeyeCalls = 0;
    let clockMs = 1_700_000_000_000;

    const marketFetch = (input: string | URL, init?: RequestInit): Promise<Response> => {
      const url = String(input);
      if (url.includes("api.dexscreener.com")) {
        dexCalls += 1;
        return Promise.resolve(
          new Response(
            JSON.stringify({
              pairs: [
                {
                  chainId: "solana",
                  dexId: "orca",
                  pairAddress: "pool-low",
                  baseToken: { address: WRAPPED_SOL_MINT, symbol: "SOL", name: "Solana" },
                  priceUsd: "180.0",
                  liquidity: { usd: 1_000 },
                },
                {
                  chainId: "solana",
                  dexId: "orca",
                  pairAddress: "pool-deep",
                  baseToken: { address: WRAPPED_SOL_MINT, symbol: "SOL", name: "Solana" },
                  priceUsd: "185.5",
                  priceChange: { h24: 4.2 },
                  volume: { h24: 12_000_000 },
                  liquidity: { usd: 9_500_000 },
                  fdv: 85_000_000_000,
                },
              ],
            }),
            { status: 200 },
          ),
        );
      }
      if (url.includes("api.llama.fi/protocol/orca")) {
        llamaCalls += 1;
        return Promise.resolve(
          new Response(
            JSON.stringify({
              name: "Orca",
              tvl: [{ totalLiquidityUSD: 320_000_000 }],
              change_1d: 1.8,
              chains: ["Solana", "Eclipse"],
            }),
            { status: 200 },
          ),
        );
      }
      if (url.includes("public-api.birdeye.so")) {
        birdeyeCalls += 1;
        const headers = init?.headers as Record<string, string> | undefined;
        expect(headers?.["X-API-KEY"]).toBe("secret-birdeye-key-test");
        return Promise.resolve(
          new Response(
            JSON.stringify({
              success: true,
              data: { price: 186.25, priceChange24hPercent: 4.5, v24hUSD: 15_000_000, liquidity: 10_000_000, mc: 86_000_000_000 },
            }),
            { status: 200 },
          ),
        );
      }
      return Promise.resolve(new Response("not found", { status: 404 }));
    };

    const unconfigured = makeMarketResearchHandle({
      fetchImpl: marketFetch,
      birdeyeApiKey: "",
      localChain: chain,
      nowMs: () => clockMs,
    });
    const solSnap = await Effect.runPromise(unconfigured.getTokenSnapshot("SOL"));
    expect(solSnap.source).toBe("dexscreener");
    expect(solSnap.priceUsd).toBe(185.5);
    expect(solSnap.topPool).toBe("orca:pool-deep");
    expect(solSnap.coverageLimit).toContain("unconfigured");

    const cachedSol = await Effect.runPromise(unconfigured.getTokenSnapshot("SOL"));
    expect(cachedSol).toEqual(solSnap);
    expect(dexCalls).toBe(1);

    const orcaTvl = await Effect.runPromise(unconfigured.getProtocolTvl("orca"));
    expect(orcaTvl.name).toBe("Orca");
    expect(orcaTvl.tvlUsd).toBe(320_000_000);
    expect(orcaTvl.source).toBe("defillama");
    await Effect.runPromise(unconfigured.getProtocolTvl("orca"));
    expect(llamaCalls).toBe(1);

    const offlinePortfolio = await Effect.runPromise(
      unconfigured.getPortfolioSnapshot(signer.wallet, "offline-fixture"),
    );
    expect(offlinePortfolio.mode).toBe("offline-fixture");
    expect(offlinePortfolio.solBalanceLamports).toBe("10000000000");
    expect(offlinePortfolio.tokens.find((t) => t.symbol === "USDC")?.uiAmount).toBe("200");

    clockMs += 60_000;
    const rpcForPortfolio = new LiveSolanaRpcClient({
      fetchImpl: (_u, init) => {
        const rawBody = typeof init?.body === "string" ? init.body : "{}";
        const body = JSON.parse(rawBody) as { method: string };
        if (body.method === "getBalance") {
          return Promise.resolve(
            new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: 2_000_000_000 } }), { status: 200 }),
          );
        }
        return Promise.resolve(
          new Response(
            JSON.stringify({
              jsonrpc: "2.0",
              id: 1,
              result: {
                value: [
                  {
                    account: {
                      data: {
                        parsed: {
                          info: {
                            mint: USDC_MINT,
                            tokenAmount: { amount: "50000000", decimals: 6, uiAmountString: "50" },
                          },
                        },
                      },
                    },
                  },
                ],
              },
            }),
            { status: 200 },
          ),
        );
      },
    });
    const enrichedLayer = marketResearchLive({
      fetchImpl: marketFetch,
      birdeyeApiKey: "secret-birdeye-key-test",
      rpc: rpcForPortfolio,
      nowMs: () => clockMs,
    });
    const livePortfolio = await Effect.runPromise(
      Effect.gen(function* () {
        const port = yield* MarketResearchPort;
        const enrichedToken = yield* port.getTokenSnapshot("SOL");
        expect(enrichedToken.source).toBe("birdeye");
        expect(enrichedToken.priceUsd).toBe(186.25);
        expect(JSON.stringify(enrichedToken)).not.toContain("secret-birdeye-key-test");
        return yield* port.getPortfolioSnapshot(signer.wallet, "live-rpc");
      }).pipe(Effect.provide(enrichedLayer)),
    );
    expect(birdeyeCalls).toBe(1);
    expect(livePortfolio.mode).toBe("live-rpc");
    expect(livePortfolio.totalValueUsd).toBeCloseTo(2 * 186.25 + 50, 2);
  });

  it('verifies general-jupiter-sim multi-AMM shared_accounts_route_v2 swaps for arbitrary SPL/Token-2022 mints and rejects adversarial drains, under-minOut, rogue programs, excessive fees, and non-owner signers (spec/solana/index.md, "Natural-language swap intent qualification")', async () => {
    const owner = generateEd25519Wallet().wallet;
    const otherSigner = generateEd25519Wallet().wallet;
    const rogueProgram = generateEd25519Wallet().wallet;
    const customToken2022Mint = generateEd25519Wallet().wallet;
    const bonkAta = generateEd25519Wallet().wallet;
    const usdcAta = generateEd25519Wallet().wallet;
    const jupAta = generateEd25519Wallet().wallet;
    const wsolAta = generateEd25519Wallet().wallet;
    const token2022Ata = generateEd25519Wallet().wallet;

    const sharedAccountsRouteV2Data = new Uint8Array(24);
    sharedAccountsRouteV2Data.set(JUPITER_ROUTE_DISCRIMINATORS.shared_accounts_route_v2, 0);
    sharedAccountsRouteV2Data[8] = 1;
    expect(classifyGeneralJupiterRoute(sharedAccountsRouteV2Data)).toBe("shared_accounts_route_v2");
    expect(GENERAL_OUTER_PROGRAM_ALLOWLIST.has(JUPITER_PROGRAM)).toBe(true);
    expect(GENERAL_OUTER_PROGRAM_ALLOWLIST.has(TOKEN_2022_PROGRAM)).toBe(true);
    expect(GENERAL_OUTER_PROGRAM_ALLOWLIST.has(rogueProgram)).toBe(false);

    function buildGeneralV0Message(params: {
      readonly signer: WalletAddress;
      readonly programs: readonly string[];
      readonly jupiterData?: Uint8Array;
      readonly extraSigner?: WalletAddress;
      readonly numReadonlySigners?: number;
      readonly blockhash?: string;
    }): Uint8Array {
      const staticAccounts: string[] = [params.signer];
      if (params.extraSigner) {
        staticAccounts.push(params.extraSigner);
      }
      const indexOf = (addr: string): number => {
        const existing = staticAccounts.indexOf(addr);
        if (existing !== -1) return existing;
        staticAccounts.push(addr);
        return staticAccounts.length - 1;
      };
      const instructions = params.programs.map((prog) => {
        const programAddressIndex = indexOf(prog);
        const data =
          prog === JUPITER_PROGRAM
            ? (params.jupiterData ?? sharedAccountsRouteV2Data)
            : new Uint8Array([2, 0, 0, 0, 1]);
        return {
          programAddressIndex,
          accountIndices: [0],
          data,
        };
      });
      const compiled: CompiledMessageWithLifetime = {
        version: 0,
        header: {
          numSignerAccounts: params.extraSigner ? 2 : 1,
          numReadonlySignerAccounts: params.numReadonlySigners ?? 0,
          numReadonlyNonSignerAccounts: staticAccounts.length - (params.extraSigner ? 2 : 1),
        },
        staticAccounts: staticAccounts.map((key) => address(key)),
        lifetimeToken: params.blockhash ?? "BH11111111111111111111111111111111111111111",
        instructions,
      };
      return new Uint8Array(getCompiledTransactionMessageEncoder().encode(compiled));
    }

    const validMsg = buildGeneralV0Message({
      signer: owner,
      programs: [
        COMPUTE_BUDGET_PROGRAM,
        ATA_PROGRAM,
        SYSTEM_PROGRAM,
        TOKEN_PROGRAM,
        JUPITER_PROGRAM,
        MEMO_PROGRAM,
      ],
    });
    const inspected = inspectGeneralSwapMessage({
      messageBytes: validMsg,
      expectedOwner: owner,
    });
    expect(inspected.signer).toBe(owner);
    expect(inspected.routeKinds).toEqual(["shared_accounts_route_v2"]);
    expect(inspected.outerProgramIds).toContain(JUPITER_PROGRAM);

    const quotedBonk = 50_000_000_000n;
    const minBonk = BigInt(computeMinimumOutputCeil(Number(quotedBonk), 50));
    expect(minBonk).toBe(49_750_000_000n);
    const ataRent = 2_039_280n;
    const txFee = 25_000n;

    const preSolToBonk: SimulationAccountState[] = [
      { pubkey: owner, lamports: 5_000_000_000n, owner: SYSTEM_PROGRAM },
      {
        pubkey: wsolAta,
        lamports: ataRent,
        owner: TOKEN_PROGRAM,
        data: encodeSplTokenAccountData(WRAPPED_SOL_MINT, owner, 0n),
      },
      {
        pubkey: usdcAta,
        lamports: ataRent,
        owner: TOKEN_PROGRAM,
        data: encodeSplTokenAccountData(USDC_MINT, owner, 250_000_000n),
      },
      {
        pubkey: jupAta,
        lamports: ataRent,
        owner: TOKEN_PROGRAM,
        data: encodeSplTokenAccountData(JUP_MINT, owner, 100_000_000n),
      },
    ];
    const postSolToBonk: SimulationAccountState[] = [
      {
        pubkey: owner,
        lamports: 5_000_000_000n - 100_000_000n - txFee - ataRent + ataRent,
        owner: SYSTEM_PROGRAM,
      },
      {
        pubkey: bonkAta,
        lamports: ataRent,
        owner: TOKEN_PROGRAM,
        data: encodeSplTokenAccountData(BONK_MINT, owner, minBonk),
      },
      {
        pubkey: usdcAta,
        lamports: ataRent,
        owner: TOKEN_PROGRAM,
        data: encodeSplTokenAccountData(USDC_MINT, owner, 250_000_000n),
      },
      {
        pubkey: jupAta,
        lamports: ataRent,
        owner: TOKEN_PROGRAM,
        data: encodeSplTokenAccountData(JUP_MINT, owner, 100_000_000n),
      },
    ];
    expect(decodeSplTokenAccountState(postSolToBonk[1].data as Uint8Array).amount).toBe(minBonk);

    const solToBonkProof = verifyGeneralSwapSimulationDeltas(preSolToBonk, postSolToBonk, {
      owner,
      inputMint: WRAPPED_SOL_MINT,
      outputMint: BONK_MINT,
      maxInputAmountAtomic: 100_000_000n,
      quotedOutputAtomic: quotedBonk,
      slippageBps: 50,
      feeLamports: txFee,
    });
    expect(solToBonkProof.verificationTier).toBe("general-jupiter-sim");
    expect(solToBonkProof.inputSpentAtomic).toBe(100_000_000n);
    expect(solToBonkProof.outputReceivedAtomic).toBe(minBonk);
    expect(solToBonkProof.minimumOutputAtomic).toBe(minBonk);
    expect(solToBonkProof.effectiveFeeLamports).toBe(txFee);
    expect(solToBonkProof.rentLockedDeltaLamports).toBe(0n);

    const generalGrant = mintGeneralGovernedSolanaSigningGrant({
      messageBytes: validMsg,
      preAccounts: preSolToBonk,
      postAccounts: postSolToBonk,
      expected: {
        owner,
        inputMint: WRAPPED_SOL_MINT,
        outputMint: BONK_MINT,
        maxInputAmountAtomic: 100_000_000n,
        quotedOutputAtomic: quotedBonk,
        slippageBps: 50,
        feeLamports: txFee,
      },
    });
    expect(generalGrant[GOVERNED_SOLANA_SIGNING_GRANT_BRAND]).toBe(true);
    expect(generalGrant.broadcast).toBe(false);
    expect(generalGrant.verificationTier).toBe("general-jupiter-sim");
    expect(generalGrant.signer).toBe(owner);
    expect(generalGrant.decodedInputMint).toBe(WRAPPED_SOL_MINT);
    expect(generalGrant.decodedOutputMint).toBe(BONK_MINT);
    expect(generalGrant.decodedInputAmount).toBe("100000000");
    expect(generalGrant.decodedMinimumOutput).toBe(minBonk.toString());
    expect(generalGrant.decodedSlippageBps).toBe(50);

    const refreshedValidMsg = buildGeneralV0Message({
      signer: owner,
      programs: [
        COMPUTE_BUDGET_PROGRAM,
        ATA_PROGRAM,
        SYSTEM_PROGRAM,
        TOKEN_PROGRAM,
        JUPITER_PROGRAM,
        MEMO_PROGRAM,
      ],
      blockhash: "BH22222222222222222222222222222222222222222",
    });
    const refreshedGrant = mintGeneralGovernedSolanaSigningGrant({
      messageBytes: refreshedValidMsg,
      preAccounts: preSolToBonk,
      postAccounts: postSolToBonk,
      expected: {
        owner,
        inputMint: WRAPPED_SOL_MINT,
        outputMint: BONK_MINT,
        maxInputAmountAtomic: 100_000_000n,
        quotedOutputAtomic: quotedBonk,
        slippageBps: 50,
        feeLamports: txFee,
      },
    });
    expect(refreshedGrant.messageDigest).toBe(generalGrant.messageDigest);
    expect(refreshedGrant.executionPayloadDigest).not.toBe(generalGrant.executionPayloadDigest);

    const token2022Msg = buildGeneralV0Message({
      signer: owner,
      programs: [COMPUTE_BUDGET_PROGRAM, TOKEN_2022_PROGRAM, JUPITER_PROGRAM],
    });
    const preSplToToken2022: SimulationAccountState[] = [
      { pubkey: owner, lamports: 1_000_000_000n, owner: SYSTEM_PROGRAM },
      {
        pubkey: usdcAta,
        lamports: ataRent,
        owner: TOKEN_PROGRAM,
        data: encodeSplTokenAccountData(USDC_MINT, owner, 50_000_000n),
      },
      {
        pubkey: token2022Ata,
        lamports: ataRent,
        owner: TOKEN_2022_PROGRAM,
        data: encodeSplTokenAccountData(customToken2022Mint, owner, 0n, 170),
      },
    ];
    const postSplToToken2022: SimulationAccountState[] = [
      { pubkey: owner, lamports: 1_000_000_000n - 15_000n, owner: SYSTEM_PROGRAM },
      {
        pubkey: usdcAta,
        lamports: ataRent,
        owner: TOKEN_PROGRAM,
        data: encodeSplTokenAccountData(USDC_MINT, owner, 40_000_000n),
      },
      {
        pubkey: token2022Ata,
        lamports: ataRent,
        owner: TOKEN_2022_PROGRAM,
        data: encodeSplTokenAccountData(customToken2022Mint, owner, 9_950_000n, 170),
      },
    ];
    const token2022Grant = mintGeneralGovernedSolanaSigningGrant({
      messageBytes: token2022Msg,
      preAccounts: preSplToToken2022,
      postAccounts: postSplToToken2022,
      expected: {
        owner,
        inputMint: USDC_MINT,
        outputMint: customToken2022Mint,
        maxInputAmountAtomic: 10_000_000n,
        quotedOutputAtomic: 10_000_000n,
        slippageBps: 50,
      },
    });
    expect(token2022Grant.verificationTier).toBe("general-jupiter-sim");
    expect(token2022Grant.decodedOutputMint).toBe(customToken2022Mint);
    expect(token2022Grant.decodedMinimumOutput).toBe("9950000");

    const drainedThirdTokenPost: SimulationAccountState[] = postSolToBonk.map((acct) =>
      acct.pubkey === usdcAta
        ? { ...acct, data: encodeSplTokenAccountData(USDC_MINT, owner, 249_999_999n) }
        : acct,
    );
    expect(() =>
      verifyGeneralSwapSimulationDeltas(preSolToBonk, drainedThirdTokenPost, {
        owner,
        inputMint: WRAPPED_SOL_MINT,
        outputMint: BONK_MINT,
        maxInputAmountAtomic: 100_000_000n,
        quotedOutputAtomic: quotedBonk,
        slippageBps: 50,
        feeLamports: txFee,
      }),
    ).toThrow(/unrelated owner token account/i);

    const hijackedThirdTokenOwnerPost: SimulationAccountState[] = postSolToBonk.map((acct) =>
      acct.pubkey === jupAta
        ? { ...acct, data: encodeSplTokenAccountData(JUP_MINT, otherSigner, 100_000_000n) }
        : acct,
    );
    expect(() =>
      verifyGeneralSwapSimulationDeltas(preSolToBonk, hijackedThirdTokenOwnerPost, {
        owner,
        inputMint: WRAPPED_SOL_MINT,
        outputMint: BONK_MINT,
        maxInputAmountAtomic: 100_000_000n,
        quotedOutputAtomic: quotedBonk,
        slippageBps: 50,
        feeLamports: txFee,
      }),
    ).toThrow(/ownership was mutated/i);

    const oneAtomBelowMinPost: SimulationAccountState[] = postSolToBonk.map((acct) =>
      acct.pubkey === bonkAta
        ? { ...acct, data: encodeSplTokenAccountData(BONK_MINT, owner, minBonk - 1n) }
        : acct,
    );
    expect(() =>
      verifyGeneralSwapSimulationDeltas(preSolToBonk, oneAtomBelowMinPost, {
        owner,
        inputMint: WRAPPED_SOL_MINT,
        outputMint: BONK_MINT,
        maxInputAmountAtomic: 100_000_000n,
        quotedOutputAtomic: quotedBonk,
        slippageBps: 50,
        feeLamports: txFee,
      }),
    ).toThrow(/below ceiling minimum/i);

    const excessiveFeePost: SimulationAccountState[] = postSolToBonk.map((acct) =>
      acct.pubkey === owner
        ? {
            ...acct,
            lamports: 5_000_000_000n - 100_000_000n - (DEFAULT_MAX_SWAP_FEE_LAMPORTS + 1n),
          }
        : acct,
    );
    expect(() =>
      verifyGeneralSwapSimulationDeltas(preSolToBonk, excessiveFeePost, {
        owner,
        inputMint: WRAPPED_SOL_MINT,
        outputMint: BONK_MINT,
        maxInputAmountAtomic: 100_000_000n,
        quotedOutputAtomic: quotedBonk,
        slippageBps: 50,
      }),
    ).toThrow(/exceeds input plus max fee/i);

    const excessiveSplFeePost: SimulationAccountState[] = postSplToToken2022.map((acct) =>
      acct.pubkey === owner
        ? { ...acct, lamports: 1_000_000_000n - (DEFAULT_MAX_SWAP_FEE_LAMPORTS + 1n) }
        : acct,
    );
    expect(() =>
      verifyGeneralSwapSimulationDeltas(preSplToToken2022, excessiveSplFeePost, {
        owner,
        inputMint: USDC_MINT,
        outputMint: customToken2022Mint,
        maxInputAmountAtomic: 10_000_000n,
        quotedOutputAtomic: 10_000_000n,
        slippageBps: 50,
      }),
    ).toThrow(/exceeds maximum allowed fee/i);

    const rogueProgramMsg = buildGeneralV0Message({
      signer: owner,
      programs: [COMPUTE_BUDGET_PROGRAM, JUPITER_PROGRAM, rogueProgram],
    });
    expect(() =>
      inspectGeneralSwapMessage({ messageBytes: rogueProgramMsg, expectedOwner: owner }),
    ).toThrow(/outer program allowlist/i);

    const nonOwnerMsg = buildGeneralV0Message({
      signer: otherSigner,
      programs: [COMPUTE_BUDGET_PROGRAM, JUPITER_PROGRAM],
    });
    expect(() =>
      inspectGeneralSwapMessage({ messageBytes: nonOwnerMsg, expectedOwner: owner }),
    ).toThrow(/does not match owner Steward wallet/i);

    const multiSignerMsg = buildGeneralV0Message({
      signer: owner,
      extraSigner: otherSigner,
      programs: [COMPUTE_BUDGET_PROGRAM, JUPITER_PROGRAM],
    });
    expect(() =>
      inspectGeneralSwapMessage({ messageBytes: multiSignerMsg, expectedOwner: owner }),
    ).toThrow(/sole writable signer/i);

    const badJupDiscMsg = buildGeneralV0Message({
      signer: owner,
      programs: [COMPUTE_BUDGET_PROGRAM, JUPITER_PROGRAM],
      jupiterData: new Uint8Array([0, 1, 2, 3, 4, 5, 6, 7, 8]),
    });
    expect(() =>
      inspectGeneralSwapMessage({ messageBytes: badJupDiscMsg, expectedOwner: owner }),
    ).toThrow(/Unrecognized Jupiter instruction discriminator/i);

    let lastQuoteUrl = "";
    const generalJupFetch = (input: string | URL): Promise<Response> => {
      const url = String(input);
      if (url.includes("/swap/v2/quote")) {
        lastQuoteUrl = url;
        return Promise.resolve(
          new Response(
            JSON.stringify({
              inputMint: WRAPPED_SOL_MINT,
              outputMint: BONK_MINT,
              inAmount: "100000000",
              outAmount: "50000000000",
              otherAmountThreshold: "49750000000",
              slippageBps: 50,
              swapMode: "ExactIn",
              routePlan: [
                { swapInfo: { label: "Raydium CLMM" } },
                { swapInfo: { label: "Meteora DLMM" } },
              ],
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      if (url.includes("/swap/v2/build")) {
        return Promise.resolve(
          new Response(
            JSON.stringify({
              taker: owner,
              inputMint: WRAPPED_SOL_MINT,
              outputMint: BONK_MINT,
              inAmount: "100000000",
              outAmount: "50000000000",
              otherAmountThreshold: "49750000000",
              swapMode: "ExactIn",
              slippageBps: 50,
              routePlan: [
                {
                  bps: 6000,
                  swapInfo: {
                    ammKey: otherSigner,
                    label: "Raydium CLMM",
                    inputMint: WRAPPED_SOL_MINT,
                    outputMint: BONK_MINT,
                    inAmount: "60000000",
                    outAmount: "30000000000",
                  },
                },
                {
                  bps: 4000,
                  swapInfo: {
                    ammKey: rogueProgram,
                    label: "PumpSwap",
                    inputMint: WRAPPED_SOL_MINT,
                    outputMint: BONK_MINT,
                    inAmount: "40000000",
                    outAmount: "20000000000",
                  },
                },
              ],
              swapInstruction: {
                programId: JUPITER_PROGRAM,
                accounts: [{ pubkey: owner, isSigner: true, isWritable: true }],
                data: Buffer.from(sharedAccountsRouteV2Data).toString("base64"),
              },
              addressesByLookupTableAddress: {},
            }),
            { status: 200, headers: { "Content-Type": "application/json" } },
          ),
        );
      }
      return Promise.resolve(new Response("not found", { status: 404 }));
    };

    const generalClient = new LiveJupiterClient({ fetchImpl: generalJupFetch });
    const bonkQuote = await generalClient.getQuote({
      inputMint: WRAPPED_SOL_MINT,
      outputMint: BONK_MINT,
      amountAtomic: "100000000",
      slippageBps: 50,
    });
    expect(lastQuoteUrl).not.toContain("dexes=Whirlpool");
    expect(bonkQuote.verificationTier).toBe("general-jupiter-sim");
    expect(bonkQuote.venue).toBe("jupiter-v2-general");
    expect(bonkQuote.routeLabels).toEqual(["Raydium CLMM", "Meteora DLMM"]);
    expect(bonkQuote.minimumOutputAtomic).toBe("49750000000");
    expect(bonkQuote.mainnetSendEnabled).toBe(false);

    const generalBuild = await generalClient.getGeneralBuild({
      inputMint: WRAPPED_SOL_MINT,
      outputMint: BONK_MINT,
      amountAtomic: "100000000",
      slippageBps: 50,
      taker: owner,
    });
    expect(generalBuild.verificationTier).toBe("general-jupiter-sim");
    expect(generalBuild.decoded.routeKind).toBe("shared_accounts_route_v2");
    expect(generalBuild.decoded.routeLabels).toEqual(["Raydium CLMM", "PumpSwap"]);
    expect(generalBuild.preview.mainnetSendEnabled).toBe(false);

    const badThresholdBuild: FixtureBuild = {
      ...generalBuild.build,
      otherAmountThreshold: (minBonk - 1n).toString(),
    };
    expect(() =>
      verifyGeneralBuildQuote(badThresholdBuild, WRAPPED_SOL_MINT, BONK_MINT, 100_000_000n, 50),
    ).toThrow(/understates ceiling minimum/i);
  });
});
