import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { Effect } from "effect";
import type { Driver, Options } from "../../gen/ledger.conformance.ts";
import {
  LedgerDatabase,
  makeSqliteLedgerMachineSession,
  type DurableLedgerMachineSession,
} from "../../src/index.vibe";

let tempDir: string | null = null;
let database: LedgerDatabase | null = null;
let cleanupRegistered = false;
const sessions = new Map<string, DurableLedgerMachineSession>();

function cleanupTempDatabase(): void {
  if (database) {
    try {
      database.close();
    } catch {
      database = null;
    }
    database = null;
  }
  if (tempDir) {
    try {
      fs.rmSync(tempDir, { recursive: true, force: true });
    } catch {
      tempDir = null;
    }
    tempDir = null;
  }
}

function ensureDb(): LedgerDatabase {
  if (!database) {
    tempDir = fs.mkdtempSync(path.join(os.tmpdir(), "open-scouter-ledger-conformance-"));
    database = new LedgerDatabase(tempDir);
    if (!cleanupRegistered) {
      cleanupRegistered = true;
      process.once("exit", cleanupTempDatabase);
    }
  }
  return database;
}

async function sessionFor(key: string): Promise<DurableLedgerMachineSession> {
  const existing = sessions.get(key);
  if (existing) return existing;
  const created = await Effect.runPromise(makeSqliteLedgerMachineSession(ensureDb(), key));
  sessions.set(key, created);
  return created;
}

export const driver: Driver = {
  reset() {
    sessions.clear();
    if (database) {
      database.clearMachineStates();
    } else {
      ensureDb();
    }
  },
  async dispatch(key, event, by) {
    const session = await sessionFor(key);
    return Effect.runPromise(
      session.dispatch(event, by as Parameters<DurableLedgerMachineSession["dispatch"]>[1]),
    );
  },
  async receive(key, raw, by) {
    const session = await sessionFor(key);
    return Effect.runPromise(session.receive(raw, by));
  },
  async observe(key) {
    const session = await sessionFor(key);
    return Effect.runPromise(session.observe());
  },
};

export const options: Options = {
  keys: ["wallet-a", "wallet-b"],
  walks: 2,
  steps: 25,
  seed: 1,
};
