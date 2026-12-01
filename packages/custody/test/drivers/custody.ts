import type { CoreSpec } from "@open-scouter/core"
import { Effect } from "effect"
import type { Driver, Options } from "../../gen/custody.conformance.ts"
import { createCustodyConformanceController, type CustodySpec } from "../../src/index.vibe"

let controller = Effect.runSync(createCustodyConformanceController())

export const options: Options<CustodySpec.PublicCustodyView> = {
  view: (state) => ({
    custody: state.custody,
    status: state.status,
    pubkey: state.pubkey,
    policyVersion: state.policyVersion,
    perOrderCap: state.perOrderCap,
    dailyCap: state.dailyCap,
    dailySpent: state.dailySpent,
    maxSlippageBps: state.maxSlippageBps,
    autoApproveThreshold: state.autoApproveThreshold,
    requireBrowserApproval: state.requireBrowserApproval,
    signedCount: state.signedCount,
    lastSignedDigest: state.lastSignedDigest,
  }),
  keys: ["vault-a", "vault-b"],
  walks: 8,
  steps: 20,
}

export const driver: Driver<CustodySpec.PublicCustodyView> = {
  async reset() {
    controller = Effect.runSync(createCustodyConformanceController())
    await Effect.runPromise(controller.reset())
  },
  dispatch(key, event, by) {
    return Effect.runPromise(controller.dispatch(key, event, by as CoreSpec.Actor))
  },
  receive(key, raw, by) {
    return Effect.runPromise(controller.receive(key, raw, by))
  },
  observe(key) {
    return Effect.runPromise(controller.observe(key))
  },
  observeOutput(key) {
    return Effect.runPromise(controller.observeOutput(key))
  },
}
