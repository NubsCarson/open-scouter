import { Effect } from "effect";
import type { Driver, Options } from "../../gen/solana.conformance.ts";
import { makeVerifierSession, type VerifierSession } from "../../src/index.vibe";

const sessions = new Map<string, VerifierSession>();

async function sessionFor(key: string): Promise<VerifierSession> {
  const existing = sessions.get(key);
  if (existing) return existing;
  const created = await Effect.runPromise(makeVerifierSession());
  sessions.set(key, created);
  return created;
}

export const driver: Driver = {
  reset() {
    sessions.clear();
  },
  async dispatch(key, event) {
    const session = await sessionFor(key);
    return Effect.runPromise(session.dispatch(event));
  },
  async receive(key, raw) {
    const session = await sessionFor(key);
    return Effect.runPromise(session.receive(raw));
  },
  async observe(key) {
    const session = await sessionFor(key);
    return Effect.runPromise(session.observe());
  },
};

export const options: Options = {
  keys: ["sol-to-usdc", "usdc-to-sol"],
  walks: 2,
  steps: 20,
  seed: 1,
};
