import crypto from "node:crypto";
import {
  ATA_PROGRAM,
  COMPUTE_BUDGET_PROGRAM,
  GOVERNED_SOLANA_SIGNING_GRANT_BRAND,
  JUPITER_PROGRAM,
  SYSTEM_PROGRAM,
  TOKEN_2022_PROGRAM,
  TOKEN_PROGRAM,
  USDC_MINT,
  WRAPPED_SOL_MINT,
  parseWalletAddress,
  type WalletAddress,
} from "@open-scouter/core";
import { getAddressDecoder } from "@solana/kit";
import { describe, expect, it } from "vitest";
import {
  BONK_MINT,
  BSOL_MINT,
  JITOSOL_MINT,
  JUP_MINT,
  JUPITER_ROUTE_DISCRIMINATORS,
  KNOWN_TOKEN_REGISTRY,
  LiveJupiterClient,
  LiveSolanaRpcClient,
  MSOL_MINT,
  ORCA_MINT,
  PYTH_MINT,
  RAY_MINT,
  USDT_MINT,
  WIF_MINT,
  compileJupiterBuildToV0Message,
  computeMinimumOutputCeil,
  decodeBuildBlockhash,
  decodeCanonicalMessage,
  encodeSplTokenAccountData,
  extractUnknownInputMint,
  inspectGeneralSwapMessage,
  parseNlSwapIntent,
  resolveTokenMint,
  verifyGeneralSwapSimulationDeltas,
  verifyLiveGeneralJupiterSwap,
  type FixtureBuild,
  type RpcAccountInfo,
} from "../src/index.vibe";

function randomWallet(): WalletAddress {
  const { publicKey } = crypto.generateKeyPairSync("ed25519");
  const rawPub = new Uint8Array(publicKey.export({ format: "der", type: "spki" }).subarray(-32));
  const addr = getAddressDecoder().decode(rawPub);
  const wallet = parseWalletAddress(addr);
  if (!wallet) {
    throw new Error("Failed to generate wallet address");
  }
  return wallet;
}

describe('General Solana Jupiter v2 compilation, live RPC simulation deltas, and multi-token NL intent parsing (spec/solana/index.md, "Natural-language swap intent qualification")', () => {
  it("expands canonical token registry, derives accurate non-SOL/USDC directions, and requires decimals for unknown input mints offline", () => {
    expect(KNOWN_TOKEN_REGISTRY.USDT.mint).toBe(USDT_MINT);
    expect(KNOWN_TOKEN_REGISTRY.USDT.decimals).toBe(6);
    expect(KNOWN_TOKEN_REGISTRY.RAY.mint).toBe(RAY_MINT);
    expect(KNOWN_TOKEN_REGISTRY.ORCA.mint).toBe(ORCA_MINT);
    expect(KNOWN_TOKEN_REGISTRY.WIF.mint).toBe(WIF_MINT);
    expect(KNOWN_TOKEN_REGISTRY.JITOSOL.mint).toBe(JITOSOL_MINT);
    expect(KNOWN_TOKEN_REGISTRY.JITOSOL.decimals).toBe(9);
    expect(KNOWN_TOKEN_REGISTRY.MSOL.mint).toBe(MSOL_MINT);
    expect(KNOWN_TOKEN_REGISTRY.BSOL.mint).toBe(BSOL_MINT);
    expect(KNOWN_TOKEN_REGISTRY.PYTH.mint).toBe(PYTH_MINT);

    const solToBonk = parseNlSwapIntent("swap 0.01 SOL to BONK max 50 bps");
    expect(solToBonk.status).toBe("ready");
    if (solToBonk.status === "ready") {
      expect(solToBonk.intent.direction).toBe("sol-to-bonk");
      expect(solToBonk.intent.venue).toBe("jupiter-v2-general");
      expect(solToBonk.intent.inputAmountAtomic).toBe("10000000");
    }

    const solToJup = parseNlSwapIntent("swap 0.01 SOL to JUP max 50 bps");
    expect(solToJup.status).toBe("ready");
    if (solToJup.status === "ready") {
      expect(solToJup.intent.direction).toBe("sol-to-jup");
      expect(solToJup.intent.venue).toBe("jupiter-v2-general");
    }

    const jitosolToUsdt = parseNlSwapIntent("swap 1.5 JitoSOL to USDT max 30 bps");
    expect(jitosolToUsdt.status).toBe("ready");
    if (jitosolToUsdt.status === "ready") {
      expect(jitosolToUsdt.intent.direction).toBe("jitosol-to-usdt");
      expect(jitosolToUsdt.intent.inputMint).toBe(JITOSOL_MINT);
      expect(jitosolToUsdt.intent.outputMint).toBe(USDT_MINT);
      expect(jitosolToUsdt.intent.inputAmountAtomic).toBe("1500000000");
    }

    const unknownMint = randomWallet();
    expect(resolveTokenMint(unknownMint)?.decimals).toBeNull();
    expect(extractUnknownInputMint(`swap 10 ${unknownMint} to SOL`)).toBe(unknownMint);
    expect(extractUnknownInputMint("swap 0.1 SOL to BONK")).toBeNull();

    const offlineClarify = parseNlSwapIntent(`swap 10 ${unknownMint} to SOL max 50 bps`);
    expect(offlineClarify.status).toBe("clarify");
    if (offlineClarify.status === "clarify") {
      expect(offlineClarify.missingFields).toEqual(["inputMintDecimals"]);
    }

    const withOverride = parseNlSwapIntent(`swap 10 ${unknownMint} to SOL max 50 bps`, {
      tokenDecimals: { [unknownMint]: 5 },
    });
    expect(withOverride.status).toBe("ready");
    if (withOverride.status === "ready") {
      expect(withOverride.intent.inputMint).toBe(unknownMint);
      expect(withOverride.intent.inputAmountAtomic).toBe("1000000");
      expect(withOverride.intent.direction).toBe(`${unknownMint.slice(0, 6).toLowerCase()}-to-sol`);
    }
  });

  it("compiles live-shaped Jupiter v2 builds with ALT lookups into canonical v0 messages and verifies full read-only RPC simulation deltas", async () => {
    const taker = randomWallet();
    const lookupTableAddr = randomWallet();
    const poolAddr = randomWallet();
    const vaultA = randomWallet();
    const vaultB = randomWallet();
    const wsolAta = randomWallet();
    const bonkAta = randomWallet();
    const usdcAta = randomWallet();
    const blockhashBytes = Array.from({ length: 32 }, (_, idx) => (idx + 7) % 256);

    const sharedRouteData = new Uint8Array(24);
    sharedRouteData.set(JUPITER_ROUTE_DISCRIMINATORS.shared_accounts_route_v2, 0);
    sharedRouteData[8] = 2;

    const build: FixtureBuild = {
      taker,
      inputMint: WRAPPED_SOL_MINT,
      outputMint: BONK_MINT,
      inAmount: "10000000",
      outAmount: "33510000000",
      otherAmountThreshold: "33342450000",
      swapMode: "ExactIn",
      slippageBps: 50,
      routePlan: [
        {
          bps: 10000,
          swapInfo: {
            ammKey: poolAddr,
            label: "Raydium CLMM",
            inputMint: WRAPPED_SOL_MINT,
            outputMint: BONK_MINT,
            inAmount: "10000000",
            outAmount: "33510000000",
          },
        },
      ],
      computeBudgetInstructions: [
        {
          programId: COMPUTE_BUDGET_PROGRAM,
          accounts: [],
          data: Buffer.from([2, 0x40, 0x0d, 0x03, 0x00]).toString("base64"),
        },
      ],
      setupInstructions: [
        {
          programId: ATA_PROGRAM,
          accounts: [
            { pubkey: taker, isSigner: true, isWritable: true },
            { pubkey: wsolAta, isSigner: false, isWritable: true },
            { pubkey: taker, isSigner: false, isWritable: false },
            { pubkey: WRAPPED_SOL_MINT, isSigner: false, isWritable: false },
            { pubkey: SYSTEM_PROGRAM, isSigner: false, isWritable: false },
            { pubkey: TOKEN_PROGRAM, isSigner: false, isWritable: false },
          ],
          data: Buffer.from([1]).toString("base64"),
        },
        {
          programId: SYSTEM_PROGRAM,
          accounts: [
            { pubkey: taker, isSigner: true, isWritable: true },
            { pubkey: wsolAta, isSigner: false, isWritable: true },
          ],
          data: Buffer.from([2, 0, 0, 0, 0x80, 0x96, 0x98, 0x00, 0, 0, 0, 0]).toString("base64"),
        },
        {
          programId: ATA_PROGRAM,
          accounts: [
            { pubkey: taker, isSigner: true, isWritable: true },
            { pubkey: bonkAta, isSigner: false, isWritable: true },
            { pubkey: taker, isSigner: false, isWritable: false },
            { pubkey: BONK_MINT, isSigner: false, isWritable: false },
            { pubkey: SYSTEM_PROGRAM, isSigner: false, isWritable: false },
            { pubkey: TOKEN_PROGRAM, isSigner: false, isWritable: false },
          ],
          data: Buffer.from([1]).toString("base64"),
        },
      ],
      swapInstruction: {
        programId: JUPITER_PROGRAM,
        accounts: [
          { pubkey: taker, isSigner: true, isWritable: true },
          { pubkey: wsolAta, isSigner: false, isWritable: true },
          { pubkey: bonkAta, isSigner: false, isWritable: true },
          { pubkey: poolAddr, isSigner: false, isWritable: true },
          { pubkey: vaultA, isSigner: false, isWritable: true },
          { pubkey: vaultB, isSigner: false, isWritable: true },
        ],
        data: Buffer.from(sharedRouteData).toString("base64"),
      },
      cleanupInstruction: {
        programId: TOKEN_PROGRAM,
        accounts: [
          { pubkey: wsolAta, isSigner: false, isWritable: true },
          { pubkey: taker, isSigner: false, isWritable: true },
          { pubkey: taker, isSigner: true, isWritable: false },
        ],
        data: Buffer.from([0x09]).toString("base64"),
      },
      addressesByLookupTableAddress: {
        [lookupTableAddr]: [poolAddr, vaultA, vaultB],
      },
      blockhashWithMetadata: {
        blockhash: blockhashBytes,
        lastValidBlockHeight: 450_000_000,
      },
    };

    const decodedBlockhash = decodeBuildBlockhash(build);
    expect(decodedBlockhash).not.toBeNull();
    const compiled = compileJupiterBuildToV0Message(build, taker, decodedBlockhash!);
    const decodedMsg = decodeCanonicalMessage(compiled.messageBytes);
    expect(decodedMsg.version).toBe(0);
    if (decodedMsg.version === 0) {
      expect(decodedMsg.addressTableLookups?.length).toBe(1);
    }
    expect(compiled.resolvedAccounts).toContain(poolAddr);

    const inspected = inspectGeneralSwapMessage({
      messageBytes: compiled.messageBytes,
      lookupTables: compiled.lookupTables,
      expectedOwner: taker,
    });
    expect(inspected.signer).toBe(taker);
    expect(inspected.routeKinds).toEqual(["shared_accounts_route_v2"]);

    const ataRent = 1_488_440n;
    const fee = 15_060n;
    const minBonk = BigInt(computeMinimumOutputCeil(33_510_000_000, 50));
    expect(minBonk).toBe(33_342_450_000n);
    const usdcDataBase64 = Buffer.from(
      encodeSplTokenAccountData(USDC_MINT, taker, 50_000_000n),
    ).toString("base64");
    const bonkPostDataBase64 = Buffer.from(
      encodeSplTokenAccountData(BONK_MINT, taker, 33_510_000_000n),
    ).toString("base64");

    let drainUsdcInSim = false;
    const jupClient = new LiveJupiterClient({
      fetchImpl: () =>
        Promise.resolve(
          new Response(JSON.stringify(build), {
            status: 200,
            headers: { "Content-Type": "application/json" },
          }),
        ),
    });
    const rpcClient = new LiveSolanaRpcClient({
      fetchImpl: (_input, init) => {
        const body = JSON.parse(typeof init?.body === "string" ? init.body : "{}") as {
          readonly method: string;
          readonly params: readonly unknown[];
        };
        if (body.method === "getBalance") {
          return Promise.resolve(
            new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: 40_000_000 } }), {
              status: 200,
            }),
          );
        }
        if (body.method === "getTokenAccountsByOwner") {
          const filter = body.params[1] as { readonly programId?: string };
          if (filter.programId === TOKEN_PROGRAM) {
            return Promise.resolve(
              new Response(
                JSON.stringify({
                  jsonrpc: "2.0",
                  id: 1,
                  result: {
                    value: [
                      {
                        pubkey: usdcAta,
                        account: {
                          lamports: Number(ataRent),
                          owner: TOKEN_PROGRAM,
                          executable: false,
                          data: [usdcDataBase64, "base64"],
                        },
                      },
                    ],
                  },
                }),
                { status: 200 },
              ),
            );
          }
          return Promise.resolve(
            new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: { value: [] } }), {
              status: 200,
            }),
          );
        }
        if (body.method === "simulateTransaction") {
          const config = body.params[1] as {
            readonly sigVerify?: boolean;
            readonly replaceRecentBlockhash?: boolean;
            readonly accounts?: { readonly addresses: readonly string[] };
          };
          expect(config.sigVerify).toBe(false);
          expect(config.replaceRecentBlockhash).toBe(true);
          const requested = config.accounts?.addresses ?? [];
          const accounts = requested.map((addr) => {
            if (addr === taker) {
              return {
                lamports: Number(40_000_000n - 10_000_000n - fee - ataRent),
                owner: SYSTEM_PROGRAM,
                executable: false,
                data: ["", "base64"],
              };
            }
            if (addr === bonkAta) {
              return {
                lamports: Number(ataRent),
                owner: TOKEN_PROGRAM,
                executable: false,
                data: [bonkPostDataBase64, "base64"],
              };
            }
            if (addr === usdcAta) {
              const amount = drainUsdcInSim ? 49_999_999n : 50_000_000n;
              return {
                lamports: Number(ataRent),
                owner: TOKEN_PROGRAM,
                executable: false,
                data: [
                  Buffer.from(encodeSplTokenAccountData(USDC_MINT, taker, amount)).toString("base64"),
                  "base64",
                ],
              };
            }
            return null;
          });
          return Promise.resolve(
            new Response(
              JSON.stringify({
                jsonrpc: "2.0",
                id: 1,
                result: {
                  value: {
                    err: null,
                    logs: ["Program JUP6... success"],
                    unitsConsumed: 120_000,
                    accounts,
                  },
                },
              }),
              { status: 200 },
            ),
          );
        }
        if (body.method === "getAccountInfo") {
          const mint = String(body.params[0]);
          const isT22 = mint === JUP_MINT;
          return Promise.resolve(
            new Response(
              JSON.stringify({
                jsonrpc: "2.0",
                id: 1,
                result: {
                  value: {
                    owner: isT22 ? TOKEN_2022_PROGRAM : TOKEN_PROGRAM,
                    data: { parsed: { type: "mint", info: { decimals: isT22 ? 8 : 5 } } },
                  },
                },
              }),
              { status: 200 },
            ),
          );
        }
        if (body.method === "getMultipleAccounts") {
          const addrs = body.params[0] as readonly string[];
          return Promise.resolve(
            new Response(
              JSON.stringify({
                jsonrpc: "2.0",
                id: 1,
                result: {
                  value: addrs.map((addr) =>
                    addr === taker
                      ? { lamports: 40_000_000, owner: SYSTEM_PROGRAM, executable: false, data: ["", "base64"] }
                      : null,
                  ),
                },
              }),
              { status: 200 },
            ),
          );
        }
        return Promise.resolve(new Response(JSON.stringify({ jsonrpc: "2.0", id: 1, result: null }), { status: 200 }));
      },
    });

    expect(await rpcClient.getMintDecimals(BONK_MINT)).toBe(5);
    expect(await rpcClient.getMintDecimals(JUP_MINT)).toBe(8);
    const multi = await rpcClient.getMultipleAccounts([taker, bonkAta]);
    expect(multi[taker]?.lamports).toBe(40_000_000n);
    expect(multi[bonkAta]).toBeNull();
    const allOwned: readonly RpcAccountInfo[] = await rpcClient.getAllTokenAccountsByOwner(taker);
    expect(allOwned).toHaveLength(1);
    expect(allOwned[0]?.pubkey).toBe(usdcAta);

    const verified = await verifyLiveGeneralJupiterSwap({
      jupiter: jupClient,
      rpc: rpcClient,
      taker,
      inputMint: WRAPPED_SOL_MINT,
      outputMint: BONK_MINT,
      amountAtomic: "10000000",
      slippageBps: 50,
    });
    expect(verified.mainnetSendEnabled).toBe(false);
    expect(verified.grant[GOVERNED_SOLANA_SIGNING_GRANT_BRAND]).toBe(true);
    expect(verified.grant.broadcast).toBe(false);
    expect(verified.grant.verificationTier).toBe("general-jupiter-sim");
    expect(verified.simulationProof.inputSpentAtomic).toBe(10_000_000n);
    expect(verified.simulationProof.outputReceivedAtomic).toBe(33_510_000_000n);
    expect(verified.simulationProof.effectiveFeeLamports).toBe(fee);
    expect(verified.simulationProof.rentLockedDeltaLamports).toBe(ataRent);
    expect(verified.unitsConsumed).toBe(120_000);

    drainUsdcInSim = true;
    await expect(
      verifyLiveGeneralJupiterSwap({
        jupiter: jupClient,
        rpc: rpcClient,
        taker,
        inputMint: WRAPPED_SOL_MINT,
        outputMint: BONK_MINT,
        amountAtomic: "10000000",
        slippageBps: 50,
      }),
    ).rejects.toThrow(/unrelated owner token account/i);

    const badSimVerify = () =>
      verifyGeneralSwapSimulationDeltas(
        [{ pubkey: taker, lamports: 40_000_000n, owner: SYSTEM_PROGRAM }],
        [
          { pubkey: taker, lamports: 29_984_940n, owner: SYSTEM_PROGRAM },
          {
            pubkey: bonkAta,
            lamports: ataRent,
            owner: TOKEN_PROGRAM,
            data: encodeSplTokenAccountData(BONK_MINT, taker, minBonk - 1n),
          },
        ],
        {
          owner: taker,
          inputMint: WRAPPED_SOL_MINT,
          outputMint: BONK_MINT,
          maxInputAmountAtomic: 10_000_000n,
          quotedOutputAtomic: 33_510_000_000n,
          slippageBps: 50,
        },
      );
    expect(badSimVerify).toThrow(/below ceiling minimum/i);
  });
});
