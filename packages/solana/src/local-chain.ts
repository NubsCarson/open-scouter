import fs from "node:fs";
import path from "node:path";
import { DatabaseSync } from "node:sqlite";
import zlib from "node:zlib";
import {
  ADDRESS_LOOKUP_TABLE_PROGRAM,
  ATA_PROGRAM,
  CLOCK_SYSVAR,
  COMPUTE_BUDGET_PROGRAM,
  FIXTURE_COMPUTE_LIMIT,
  FIXTURE_COMPUTE_PRICE_MICROLAMPORTS,
  FIXTURE_RENT_LAMPORTS,
  JUPITER_PROGRAM,
  ORCA_WHIRLPOOL_PROGRAM,
  SYSTEM_PROGRAM,
  TOKEN_PROGRAM,
  USDC_MINT,
  WRAPPED_SOL_MINT,
  parseWalletAddress,
  type BroadcastReceipt,
  type CompiledSwapMessage,
  type DecodedExactInput,
  type FixtureConfigDto,
  type SimulationSummaryDto,
  type SwapDirectionName,
  type WalletAddress,
} from "@open-scouter/core";
import {
  AccountRole,
  address,
  appendTransactionMessageInstructions,
  compileTransactionMessage,
  compressTransactionMessageUsingAddressLookupTables,
  createTransactionMessage,
  getAddressDecoder,
  getAddressEncoder,
  getCompiledTransactionMessageEncoder,
  lamports,
  setTransactionMessageFeePayer,
  setTransactionMessageLifetimeUsingBlockhash,
  signature as asSolanaSignature,
  type Address,
  type AddressesByLookupTableAddress,
  type Instruction,
  type Transaction,
} from "@solana/kit";
import { Clock, FailedTransactionMetadata, LiteSVM, Rent } from "litesvm";
import { verifySimulationAccounting } from "./jupiter-pure.ts";
import {
  decodeBase64Strict,
  decodeCanonicalMessage,
  decodeTokenAccountAmount,
  deriveAta,
  mintGovernedSolanaSigningGrant,
  sha256Hex,
  unpackSignedTransaction,
  verifyBuildQuote,
  verifyWhirlpools,
  type FixtureBuild,
  type SnapshotAccountEntry,
} from "./jupiter.ts";

export interface ProgramProvenanceEntry {
  readonly address: string;
  readonly programdata: string;
  readonly deployment_slot: number;
  readonly observation_slot: number;
  readonly elf_sha256: string;
}

export interface VerifiedProgramBinary {
  readonly address: string;
  readonly elf: Uint8Array;
  readonly elfSha256: string;
}

interface FixtureLocalResultFile {
  readonly request: {
    readonly inputMint: string;
    readonly outputMint: string;
    readonly amount: string;
    readonly taker: string;
    readonly slippageBps: string;
  };
  readonly build: Omit<FixtureBuild, "taker">;
}

interface SnapshotFile {
  readonly slot: number;
  readonly accounts: Readonly<Record<string, SnapshotAccountEntry | null>>;
}

interface ChainJournalRow {
  readonly sequence: number;
  readonly signature: string;
  readonly signed: Uint8Array;
  readonly receipt: string;
  readonly outcome: string | null;
}

export interface LocalChainOptions {
  readonly fixturesDir?: string;
  readonly journalPath?: string;
  readonly nowSeconds?: () => number;
}

export interface JournalTransactionRecord {
  readonly signature: string;
  readonly outcome: "success" | "failed";
  readonly receiptJson: string;
}

const BASE_FEE_LAMPORTS = 5_000n;
const PRIORITY_FEE_LAMPORTS =
  (BigInt(FIXTURE_COMPUTE_LIMIT) * BigInt(FIXTURE_COMPUTE_PRICE_MICROLAMPORTS) + 999_999n) /
  1_000_000n;
const EXPECTED_FEE_LAMPORTS = BASE_FEE_LAMPORTS + PRIORITY_FEE_LAMPORTS;
const INITIAL_SOL_LAMPORTS = 10_000_000_000n;
const INITIAL_USDC_ATOMS = 200_000_000n;

export function resolveDefaultFixturesDir(startDir: string = import.meta.dirname): string {
  let current = path.resolve(startDir);
  for (let i = 0; i < 8; i++) {
    const candidate = path.join(current, "fixtures", "program-provenance.json");
    if (fs.existsSync(candidate)) {
      return path.join(current, "fixtures");
    }
    const parent = path.dirname(current);
    if (parent === current) break;
    current = parent;
  }
  throw new Error("Unable to locate Open Scouter fixtures directory");
}

export function decodeClockSysvar(data: Uint8Array): Clock {
  if (data.length !== 40) {
    throw new Error(`Expected 40-byte SysvarC1ock account, got ${data.length}`);
  }
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  const slot = view.getBigUint64(0, true);
  const epochStartTimestamp = view.getBigInt64(8, true);
  const epoch = view.getBigUint64(16, true);
  const leaderScheduleEpoch = view.getBigUint64(24, true);
  const unixTimestamp = view.getBigInt64(32, true);
  return new Clock(slot, epochStartTimestamp, epoch, leaderScheduleEpoch, unixTimestamp);
}

export function decodeAddressLookupTable(data: Uint8Array): readonly Address[] {
  if (data.length < 56 || (data.length - 56) % 32 !== 0) {
    throw new Error("Invalid AddressLookupTable account size");
  }
  const view = new DataView(data.buffer, data.byteOffset, data.byteLength);
  if (view.getUint32(0, true) !== 1) {
    throw new Error("Unexpected AddressLookupTable discriminator");
  }
  const decoder = getAddressDecoder();
  const addresses: Address[] = [];
  for (let offset = 56; offset < data.length; offset += 32) {
    addresses.push(decoder.decode(data.subarray(offset, offset + 32)));
  }
  return addresses;
}

export function verifyProgramProvenance(fixturesDir: string): readonly VerifiedProgramBinary[] {
  const provenancePath = path.join(fixturesDir, "program-provenance.json");
  const raw = JSON.parse(fs.readFileSync(provenancePath, "utf8")) as unknown;
  if (!Array.isArray(raw) || raw.length === 0) {
    throw new Error("Fixture program provenance manifest is empty or invalid");
  }
  const verified: VerifiedProgramBinary[] = [];
  const seen = new Set<string>();
  for (const item of raw) {
    const entry = item as ProgramProvenanceEntry;
    if (typeof entry.address !== "string" || typeof entry.elf_sha256 !== "string") {
      throw new Error("Malformed program provenance entry");
    }
    const elfGzPath = path.join(fixturesDir, `${entry.address}.elf.gz`);
    const elf = new Uint8Array(zlib.gunzipSync(fs.readFileSync(elfGzPath)));
    const actualHash = sha256Hex(elf);
    if (actualHash !== entry.elf_sha256) {
      throw new Error(`Fixture executable hash mismatch for ${entry.address}`);
    }
    seen.add(entry.address);
    verified.push({
      address: entry.address,
      elf,
      elfSha256: actualHash,
    });
  }
  if (!seen.has(JUPITER_PROGRAM) || !seen.has(ORCA_WHIRLPOOL_PROGRAM)) {
    throw new Error("Fixture provenance manifest missing Jupiter or Orca Whirlpool program");
  }
  return verified;
}

function accountRole(isSigner: boolean, isWritable: boolean): AccountRole {
  if (isSigner && isWritable) return AccountRole.WRITABLE_SIGNER;
  if (isSigner) return AccountRole.READONLY_SIGNER;
  if (isWritable) return AccountRole.WRITABLE;
  return AccountRole.READONLY;
}

function encodeComputeLimitData(units: number): Uint8Array {
  const buf = new Uint8Array(5);
  buf[0] = 2;
  new DataView(buf.buffer).setUint32(1, units, true);
  return buf;
}

function encodeComputePriceData(microLamports: number): Uint8Array {
  const buf = new Uint8Array(9);
  buf[0] = 3;
  new DataView(buf.buffer).setBigUint64(1, BigInt(microLamports), true);
  return buf;
}

function encodeSystemTransferData(lamportAmount: bigint): Uint8Array {
  const buf = new Uint8Array(12);
  const view = new DataView(buf.buffer);
  view.setUint32(0, 2, true);
  view.setBigUint64(4, lamportAmount, true);
  return buf;
}

function encodeInitialTokenAccount(mint: string, owner: string, amount: bigint, isNative: boolean): Uint8Array {
  const encoder = getAddressEncoder();
  const data = new Uint8Array(165);
  data.set(encoder.encode(address(mint)), 0);
  data.set(encoder.encode(address(owner)), 32);
  const view = new DataView(data.buffer);
  view.setBigUint64(64, amount, true);
  data[108] = 1;
  if (isNative) {
    view.setUint32(109, 1, true);
    view.setBigUint64(113, FIXTURE_RENT_LAMPORTS, true);
  }
  return data;
}

function runJournalTx<T>(db: DatabaseSync, fn: () => T): T {
  db.exec("BEGIN IMMEDIATE");
  try {
    const result = fn();
    db.exec("COMMIT");
    return result;
  } catch (error) {
    try {
      db.exec("ROLLBACK");
    } catch {
      return error as never;
    }
    throw error;
  }
}

export class LocalChain {
  readonly direction: SwapDirectionName;
  readonly inputMint: string;
  readonly outputMint: string;
  readonly quote: DecodedExactInput;
  readonly build: FixtureBuild;
  readonly svm: LiteSVM;
  readonly lookupTables: ReadonlyMap<string, readonly string[]>;
  private readonly lookupTableAddresses: AddressesByLookupTableAddress;
  private readonly journalDb: DatabaseSync | null;
  private readonly nowSeconds: () => number;
  journalUnavailable = false;

  private constructor(params: {
    direction: SwapDirectionName;
    inputMint: string;
    outputMint: string;
    quote: DecodedExactInput;
    build: FixtureBuild;
    svm: LiteSVM;
    lookupTables: Map<string, readonly string[]>;
    lookupTableAddresses: AddressesByLookupTableAddress;
    journalDb: DatabaseSync | null;
    nowSeconds: () => number;
  }) {
    this.direction = params.direction;
    this.inputMint = params.inputMint;
    this.outputMint = params.outputMint;
    this.quote = params.quote;
    this.build = params.build;
    this.svm = params.svm;
    this.lookupTables = params.lookupTables;
    this.lookupTableAddresses = params.lookupTableAddresses;
    this.journalDb = params.journalDb;
    this.nowSeconds = params.nowSeconds;
  }

  static async create(
    direction: SwapDirectionName,
    options: LocalChainOptions = {},
  ): Promise<LocalChain> {
    if (direction !== "sol-to-usdc" && direction !== "usdc-to-sol") {
      throw new Error("Unknown local fixture");
    }
    const fixturesDir = options.fixturesDir ?? resolveDefaultFixturesDir();
    const localResultPath = path.join(fixturesDir, `${direction}-local-result.json`);
    const accountsPath = path.join(fixturesDir, `${direction}-accounts.json.gz`);
    const localResult = JSON.parse(fs.readFileSync(localResultPath, "utf8")) as FixtureLocalResultFile;
    const snapshot = JSON.parse(
      zlib.gunzipSync(fs.readFileSync(accountsPath)).toString("utf8"),
    ) as SnapshotFile;

    const build: FixtureBuild = {
      ...localResult.build,
      taker: localResult.request.taker,
    };
    const inputMint = localResult.request.inputMint;
    const outputMint = localResult.request.outputMint;
    const quote = verifyBuildQuote(
      build,
      inputMint,
      outputMint,
      BigInt(localResult.request.amount),
      50,
    );
    if (build.tipInstruction || (build.otherInstructions && build.otherInstructions.length > 0)) {
      throw new Error("Unexpected extra fixture instructions");
    }
    await verifyWhirlpools(build, snapshot.accounts, quote.legs);
    const verifiedPrograms = verifyProgramProvenance(fixturesDir);

    const svm = new LiteSVM();
    svm.setRent(new Rent(3480n, 2.0, 50));
    if (svm.minimumBalanceForRentExemption(165n) !== FIXTURE_RENT_LAMPORTS) {
      throw new Error("LiteSVM rent calibration mismatch");
    }
    svm.warpToSlot(BigInt(snapshot.slot));

    const clockEntry = snapshot.accounts[CLOCK_SYSVAR];
    if (!clockEntry) {
      throw new Error("Missing SysvarC1ock snapshot account");
    }
    svm.setClock(decodeClockSysvar(decodeBase64Strict(clockEntry.data[0])));

    for (const [key, value] of Object.entries(snapshot.accounts)) {
      if (!value || value.executable) continue;
      const addr = address(key);
      if (svm.getAccount(addr).exists) continue;
      const bytes = decodeBase64Strict(value.data[0]);
      svm.setAccount({
        address: addr,
        lamports: lamports(BigInt(value.lamports)),
        data: bytes,
        programAddress: address(value.owner),
        executable: false,
        space: BigInt(bytes.length),
      });
    }

    for (const program of verifiedPrograms) {
      svm.addProgram(address(program.address), program.elf);
    }

    const lookupTables = new Map<string, readonly string[]>();
    const lookupTableAddresses: AddressesByLookupTableAddress = {};
    for (const key of Object.keys(build.addressesByLookupTableAddress)) {
      const altAccount = snapshot.accounts[key];
      if (!altAccount || altAccount.owner !== ADDRESS_LOOKUP_TABLE_PROGRAM) {
        throw new Error("Fixture lookup table has unexpected owner");
      }
      const addrs = decodeAddressLookupTable(decodeBase64Strict(altAccount.data[0]));
      lookupTables.set(key, addrs);
      lookupTableAddresses[address(key)] = [...addrs];
    }

    let journalDb: DatabaseSync | null = null;
    if (options.journalPath) {
      fs.mkdirSync(path.dirname(options.journalPath), { recursive: true, mode: 0o700 });
      journalDb = new DatabaseSync(options.journalPath);
      journalDb.exec(`
        PRAGMA journal_mode=WAL;
        PRAGMA synchronous=FULL;
        CREATE TABLE IF NOT EXISTS fixture(direction TEXT NOT NULL);
        CREATE TABLE IF NOT EXISTS transactions(
          sequence INTEGER PRIMARY KEY,
          signature TEXT NOT NULL UNIQUE,
          signed BLOB NOT NULL,
          receipt TEXT NOT NULL
        );
      `);
      const columns = journalDb.prepare("PRAGMA table_info(transactions)").all() as Array<{ name: string }>;
      if (!columns.some((col) => col.name === "outcome")) {
        runJournalTx(journalDb, () => {
          journalDb!.exec("ALTER TABLE transactions ADD COLUMN outcome TEXT");
          journalDb!.exec(
            "UPDATE transactions SET outcome = json_extract(receipt, '$.execution_result')",
          );
        });
      }
      const fixtureRow = journalDb.prepare("SELECT direction FROM fixture").get() as
        | { direction: string }
        | undefined;
      if (!fixtureRow) {
        runJournalTx(journalDb, () => {
          journalDb!.prepare("INSERT INTO fixture VALUES(?)").run(direction);
        });
      } else if (fixtureRow.direction !== direction) {
        journalDb.close();
        throw new Error("Data directory is bound to another local fixture");
      }
    }

    const chain = new LocalChain({
      direction,
      inputMint,
      outputMint,
      quote,
      build,
      svm,
      lookupTables,
      lookupTableAddresses,
      journalDb,
      nowSeconds: options.nowSeconds ?? (() => Math.floor(Date.now() / 1000)),
    });

    if (journalDb) {
      try {
        await chain.replayJournal();
      } catch (error) {
        journalDb.close();
        throw error;
      }
    }

    return chain;
  }

  private async replayJournal(): Promise<void> {
    if (!this.journalDb) return;
    const rows = this.journalDb
      .prepare("SELECT sequence, signature, signed, receipt, outcome FROM transactions ORDER BY sequence")
      .all() as unknown as ChainJournalRow[];
    for (const row of rows) {
      const rawBytes = new Uint8Array(row.signed);
      const unpacked = unpackSignedTransaction(rawBytes);
      await this.fundFixtureWallet(unpacked.signer);
      const outcome = this.svm.sendTransaction(unpacked.transaction);
      const failed = outcome instanceof FailedTransactionMetadata;
      const expectedFailure = row.outcome === "failed";
      const observed = this.svm.getTransaction(asSolanaSignature(unpacked.signatureBase58));
      if (failed !== expectedFailure || unpacked.signatureBase58 !== row.signature || observed === null) {
        throw new Error("Offline chain journal failed to replay");
      }
      this.svm.expireBlockhash();
    }
  }

  close(): void {
    if (this.journalDb) {
      this.journalDb.close();
    }
  }

  fixtureConfig(browserIdentityNamespace: string): FixtureConfigDto {
    return {
      input_asset: this.inputMint,
      output_asset: this.outputMint,
      input_amount: this.quote.inputAmount.toString(),
      slippage_bps: this.quote.slippageBps,
      direction: this.direction,
      browser_identity_namespace: browserIdentityNamespace,
      custody: "steward",
    };
  }

  latestBlockhash(): string {
    return String(this.svm.latestBlockhash());
  }

  finalizedHeight(): number {
    if (!this.journalDb) return 0;
    const row = this.journalDb
      .prepare("SELECT COALESCE(MAX(sequence), 0) AS height FROM transactions")
      .get() as { height: number };
    return Number(row.height);
  }

  journalTransactionCount(): number {
    if (!this.journalDb) return 0;
    const row = this.journalDb.prepare("SELECT COUNT(*) AS count FROM transactions").get() as {
      count: number;
    };
    return Number(row.count);
  }

  getJournalTransaction(sig: string): JournalTransactionRecord | null {
    if (!this.journalDb) return null;
    const row = this.journalDb
      .prepare("SELECT signature, outcome, receipt FROM transactions WHERE signature = ?")
      .get(sig) as { signature: string; outcome: string | null; receipt: string } | undefined;
    if (!row || (row.outcome !== "success" && row.outcome !== "failed")) {
      return null;
    }
    return {
      signature: row.signature,
      outcome: row.outcome,
      receiptJson: row.receipt,
    };
  }

  hasTransaction(sig: string): boolean {
    try {
      return this.svm.getTransaction(asSolanaSignature(sig)) !== null;
    } catch {
      return false;
    }
  }

  expireBlockhash(): void {
    this.svm.expireBlockhash();
  }

  async fundFixtureWallet(wallet: WalletAddress): Promise<void> {
    const walletAddr = address(wallet);
    if (this.svm.getAccount(walletAddr).exists) {
      return;
    }
    this.svm.setAccount({
      address: walletAddr,
      lamports: lamports(INITIAL_SOL_LAMPORTS),
      data: new Uint8Array(0),
      programAddress: address(SYSTEM_PROGRAM),
      executable: false,
      space: 0n,
    });
    for (const mint of [WRAPPED_SOL_MINT, USDC_MINT] as const) {
      const ataAddr = await deriveAta(wallet, mint);
      const isNative = mint === WRAPPED_SOL_MINT;
      const data = encodeInitialTokenAccount(
        mint,
        wallet,
        isNative ? 0n : INITIAL_USDC_ATOMS,
        isNative,
      );
      this.svm.setAccount({
        address: ataAddr,
        lamports: lamports(FIXTURE_RENT_LAMPORTS),
        data,
        programAddress: address(TOKEN_PROGRAM),
        executable: false,
        space: BigInt(data.length),
      });
    }
  }

  async compileMessage(wallet: WalletAddress): Promise<Uint8Array> {
    const taker = this.build.taker;
    const takerUsdc = await deriveAta(taker, USDC_MINT);
    const takerWsol = await deriveAta(taker, WRAPPED_SOL_MINT);
    const walletUsdc = await deriveAta(wallet, USDC_MINT);
    const walletWsol = await deriveAta(wallet, WRAPPED_SOL_MINT);
    const mapped = new Map<string, Address>([
      [taker, address(wallet)],
      [takerUsdc, walletUsdc],
      [takerWsol, walletWsol],
    ]);

    const instructions: Instruction[] = [
      {
        programAddress: address(COMPUTE_BUDGET_PROGRAM),
        accounts: [],
        data: encodeComputeLimitData(FIXTURE_COMPUTE_LIMIT),
      },
      {
        programAddress: address(COMPUTE_BUDGET_PROGRAM),
        accounts: [],
        data: encodeComputePriceData(FIXTURE_COMPUTE_PRICE_MICROLAMPORTS),
      },
    ];

    if (!this.svm.getAccount(walletWsol).exists) {
      instructions.push({
        programAddress: address(ATA_PROGRAM),
        accounts: [
          { address: address(wallet), role: AccountRole.WRITABLE_SIGNER },
          { address: walletWsol, role: AccountRole.WRITABLE },
          { address: address(wallet), role: AccountRole.READONLY },
          { address: address(WRAPPED_SOL_MINT), role: AccountRole.READONLY },
          { address: address(SYSTEM_PROGRAM), role: AccountRole.READONLY },
          { address: address(TOKEN_PROGRAM), role: AccountRole.READONLY },
        ],
        data: new Uint8Array([1]),
      });
    }

    if (this.inputMint === WRAPPED_SOL_MINT) {
      instructions.push(
        {
          programAddress: address(SYSTEM_PROGRAM),
          accounts: [
            { address: address(wallet), role: AccountRole.WRITABLE_SIGNER },
            { address: walletWsol, role: AccountRole.WRITABLE },
          ],
          data: encodeSystemTransferData(this.quote.inputAmount),
        },
        {
          programAddress: address(TOKEN_PROGRAM),
          accounts: [{ address: walletWsol, role: AccountRole.WRITABLE }],
          data: new Uint8Array([0x11]),
        },
      );
    }

    const swapRaw = this.build.swapInstruction;
    instructions.push({
      programAddress: address(JUPITER_PROGRAM),
      accounts: swapRaw.accounts.map((meta) => ({
        address: mapped.get(meta.pubkey) ?? address(meta.pubkey),
        role: accountRole(meta.isSigner, meta.isWritable),
      })),
      data: decodeBase64Strict(swapRaw.data),
    });

    instructions.push({
      programAddress: address(TOKEN_PROGRAM),
      accounts: [
        { address: walletWsol, role: AccountRole.WRITABLE },
        { address: address(wallet), role: AccountRole.WRITABLE },
        { address: address(wallet), role: AccountRole.READONLY_SIGNER },
      ],
      data: new Uint8Array([0x09]),
    });

    const baseMessage = setTransactionMessageLifetimeUsingBlockhash(
      {
        blockhash: this.svm.latestBlockhash(),
        lastValidBlockHeight: 0n,
      },
      setTransactionMessageFeePayer(
        address(wallet),
        appendTransactionMessageInstructions(instructions, createTransactionMessage({ version: 0 })),
      ),
    );
    const compressed = compressTransactionMessageUsingAddressLookupTables(
      baseMessage,
      this.lookupTableAddresses,
    );
    const compiled = compileTransactionMessage(compressed);
    return new Uint8Array(getCompiledTransactionMessageEncoder().encode(compiled));
  }

  async simulateMessage(messageBytes: Uint8Array): Promise<SimulationSummaryDto> {
    const compiled = decodeCanonicalMessage(messageBytes);
    if (compiled.version !== 0 || compiled.staticAccounts.length === 0) {
      throw new Error("Expected a v0 Solana transaction message");
    }
    const wallet = compiled.staticAccounts[0];
    const walletAddr = address(wallet);
    const unsignedTx = {
      messageBytes,
      signatures: {
        [walletAddr]: new Uint8Array(64),
      },
    } as unknown as Transaction;

    this.svm.withSigverify(false);
    let simResult;
    try {
      simResult = this.svm.simulateTransaction(unsignedTx);
    } finally {
      this.svm.withSigverify(true);
    }
    if (simResult instanceof FailedTransactionMetadata) {
      throw new Error(`Local simulation failed: ${simResult.toString()}`);
    }

    const postMap = new Map(simResult.postAccounts().map((acc) => [acc.address, acc]));
    const usdcAddr = await deriveAta(wallet, USDC_MINT);
    const wsolAddr = await deriveAta(wallet, WRAPPED_SOL_MINT);

    const usdcBeforeAcc = this.svm.getAccount(usdcAddr);
    const usdcAfterAcc = postMap.get(usdcAddr);
    if (!usdcBeforeAcc.exists || !usdcAfterAcc) {
      throw new Error("Missing wallet USDC token account in simulation");
    }
    const tokenBefore = decodeTokenAccountAmount(new Uint8Array(usdcBeforeAcc.data));
    const tokenAfter = decodeTokenAccountAmount(new Uint8Array(usdcAfterAcc.data));
    const usdcDelta = tokenAfter - tokenBefore;

    const walletBefore = this.svm.getBalance(walletAddr);
    const walletAfterAcc = postMap.get(walletAddr);
    if (walletBefore === null || !walletAfterAcc) {
      throw new Error("Missing wallet account in simulation");
    }
    const solDelta = BigInt(walletAfterAcc.lamports) - BigInt(walletBefore);

    const existingWsol = this.svm.getAccount(wsolAddr);
    if (existingWsol.exists) {
      const existingToken = decodeTokenAccountAmount(new Uint8Array(existingWsol.data));
      if (existingToken !== 0n || BigInt(existingWsol.lamports) !== FIXTURE_RENT_LAMPORTS) {
        throw new Error("Fixture would close a wrapped SOL account with an unexpected balance");
      }
    }
    const postWsol = postMap.get(wsolAddr);
    if (postWsol && BigInt(postWsol.lamports) > 0n) {
      throw new Error("Expected the temporary wrapped SOL account to close");
    }

    const rentRefund = existingWsol.exists ? BigInt(existingWsol.lamports) : 0n;
    const fee = EXPECTED_FEE_LAMPORTS;
    let grossOutput: bigint;
    if (this.outputMint === USDC_MINT) {
      grossOutput = usdcDelta;
      if (solDelta + fee - rentRefund !== -this.quote.inputAmount) {
        throw new Error("Simulated SOL debit differs from the exact input");
      }
    } else {
      grossOutput = solDelta + fee - rentRefund;
      if (usdcDelta !== -this.quote.inputAmount) {
        throw new Error("Simulated USDC debit differs from the exact input");
      }
    }
    if (grossOutput < this.quote.minimumOutput) {
      throw new Error("Simulated output below the decoded minimum");
    }
    if (
      !verifySimulationAccounting(
        this.direction === "sol-to-usdc",
        Number(this.quote.inputAmount),
        Number(this.quote.minimumOutput),
        Number(PRIORITY_FEE_LAMPORTS),
        Number(rentRefund),
        Number(solDelta),
        Number(usdcDelta),
        true,
      )
    ) {
      throw new Error("Simulation accounting failed verified invariant");
    }

    return {
      slot: Number(this.svm.getClock().slot),
      result: "passed",
      output: grossOutput.toString(),
      wallet_sol_delta: solDelta.toString(),
      wallet_usdc_delta: usdcDelta.toString(),
      fee_lamports: fee.toString(),
      fee_breakdown: {
        base_lamports: BASE_FEE_LAMPORTS.toString(),
        priority_lamports: PRIORITY_FEE_LAMPORTS.toString(),
        venue_surcharge_lamports: "0",
        wrapped_sol_rent_locked_lamports: (existingWsol.exists ? 0n : FIXTURE_RENT_LAMPORTS).toString(),
        wrapped_sol_rent_refund_lamports: FIXTURE_RENT_LAMPORTS.toString(),
      },
      account_changes: [
        {
          address: String(wsolAddr),
          change: "close",
          refund_wallet: wallet,
        },
      ],
      message_sha256: sha256Hex(messageBytes),
    };
  }

  async compileAndSimulate(signer: WalletAddress): Promise<CompiledSwapMessage> {
    await this.fundFixtureWallet(signer);
    const messageBytes = await this.compileMessage(signer);
    const simulation = await this.simulateMessage(messageBytes);
    const compiled = decodeCanonicalMessage(messageBytes);
    return {
      messageBytes,
      recentBlockhash: String(compiled.lifetimeToken),
      messageSha256: simulation.message_sha256,
      simulation,
    };
  }

  async mintSigningGrant(messageBytes: Uint8Array) {
    return mintGovernedSolanaSigningGrant({
      messageBytes,
      lookupTables: this.lookupTables,
    });
  }

  async broadcastSignedTransaction(
    signedBytes: Uint8Array,
    signer: WalletAddress,
    options: { readonly skipPreflight?: boolean } = {},
  ): Promise<BroadcastReceipt> {
    if (this.journalUnavailable) {
      throw new Error("Offline chain journal requires a worker restart");
    }
    const unpacked = unpackSignedTransaction(signedBytes);
    if (unpacked.signer !== signer) {
      throw new Error("Signed transaction signer differs from expected wallet");
    }
    const existing = this.getJournalTransaction(unpacked.signatureBase58);
    if (existing) {
      const parsed = JSON.parse(existing.receiptJson) as {
        signature: string;
        slot: number;
        execution_result: "success" | "failed";
        output: string;
        wallet_sol_delta: string;
        wallet_usdc_delta: string;
        fee_lamports: string;
        observed_at: number;
        chain_error?: string;
      };
      return {
        signature: parsed.signature,
        slot: parsed.slot,
        executionResult: parsed.execution_result,
        output: parsed.output,
        walletSolDelta: parsed.wallet_sol_delta,
        walletUsdcDelta: parsed.wallet_usdc_delta,
        feeLamports: parsed.fee_lamports,
        observedAt: parsed.observed_at,
        ...(parsed.chain_error ? { chainError: parsed.chain_error } : {}),
      };
    }
    if (this.hasTransaction(unpacked.signatureBase58)) {
      throw new Error("VM observed the signature without a durable chain record");
    }
    if (!options.skipPreflight) {
      await this.simulateMessage(unpacked.messageBytes);
    }

    const ownerAddr = address(signer);
    const usdcAddr = await deriveAta(signer, USDC_MINT);
    const wsolAddr = await deriveAta(signer, WRAPPED_SOL_MINT);
    const wrappedBefore = this.svm.getAccount(wsolAddr);
    const balanceBefore = this.svm.getBalance(ownerAddr);
    const usdcBeforeAcc = this.svm.getAccount(usdcAddr);
    if (balanceBefore === null || !usdcBeforeAcc.exists) {
      throw new Error("Signer wallet is not funded in local chain");
    }
    const tokenBefore = decodeTokenAccountAmount(new Uint8Array(usdcBeforeAcc.data));

    const sendResult = this.svm.sendTransaction(unpacked.transaction);
    const failed = sendResult instanceof FailedTransactionMetadata;
    if (failed && !this.hasTransaction(unpacked.signatureBase58)) {
      throw new Error(`Offline chain returned an unresolved send result: ${sendResult.toString()}`);
    }

    const balanceAfter = this.svm.getBalance(ownerAddr);
    const usdcAfterAcc = this.svm.getAccount(usdcAddr);
    if (balanceAfter === null || !usdcAfterAcc.exists) {
      throw new Error("Post-execution signer accounts missing");
    }
    const solDelta = BigInt(balanceAfter) - BigInt(balanceBefore);
    const usdcDelta = decodeTokenAccountAmount(new Uint8Array(usdcAfterAcc.data)) - tokenBefore;
    const rentRefund = wrappedBefore.exists ? BigInt(wrappedBefore.lamports) : 0n;
    const feeLamports = failed
      ? solDelta < 0n
        ? -solDelta
        : EXPECTED_FEE_LAMPORTS
      : EXPECTED_FEE_LAMPORTS;
    const output = failed
      ? 0n
      : this.outputMint === USDC_MINT
        ? usdcDelta
        : solDelta + feeLamports - rentRefund;
    const observedAt = this.nowSeconds();
    const slot = Number(this.svm.getClock().slot);
    const executionResult: "success" | "failed" = failed ? "failed" : "success";
    const chainError = failed ? sendResult.toString() : undefined;

    const storedReceipt: Record<string, unknown> = {
      output: output.toString(),
      wallet_usdc_delta: usdcDelta.toString(),
      signature: unpacked.signatureBase58,
      network: "offline-fixture",
      slot,
      commitment: "finalized",
      execution_result: executionResult,
      wallet_sol_delta: solDelta.toString(),
      fee_lamports: feeLamports.toString(),
      observed_at: observedAt,
      transaction_evidence: "LiteSVM execution and durable local chain journal",
    };
    if (chainError) {
      storedReceipt.chain_error = chainError;
    }

    if (this.journalDb) {
      try {
        runJournalTx(this.journalDb, () => {
          this.journalDb!
            .prepare(
              "INSERT INTO transactions(signature, signed, receipt, outcome) VALUES(?, ?, ?, ?)",
            )
            .run(
              unpacked.signatureBase58,
              unpacked.rawBytes,
              JSON.stringify(storedReceipt),
              executionResult,
            );
        });
      } catch (error) {
        this.journalUnavailable = true;
        throw error;
      }
    }

    this.svm.expireBlockhash();

    return {
      signature: unpacked.signatureBase58,
      slot,
      executionResult,
      output: output.toString(),
      walletSolDelta: solDelta.toString(),
      walletUsdcDelta: usdcDelta.toString(),
      feeLamports: feeLamports.toString(),
      observedAt,
      ...(chainError ? { chainError } : {}),
    };
  }
}

export function walletFromAddress(raw: string): WalletAddress {
  const parsed = parseWalletAddress(raw);
  if (!parsed) {
    throw new Error(`Invalid Solana wallet address: ${raw}`);
  }
  return parsed;
}
