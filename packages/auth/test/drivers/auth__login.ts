import type { CoreSpec } from "@open-scouter/core"
import { Effect } from "effect"
import type { Driver, Options } from "../../gen/auth__login.conformance.ts"
import { createLoginConformanceController, type LoginSpec } from "../../src/index.vibe"

let controller = Effect.runSync(createLoginConformanceController())

export const options: Options<LoginSpec.PublicLoginView> = {
  view: (state) => ({
    now: state.now,
    accountActive: state.accountActive,
    linkStatus: state.linkStatus,
    confirmationCode: state.confirmationCode,
    sessionActive: state.sessionActive,
    sessionRevoked: state.sessionRevoked,
    sessionsIssued: state.sessionsIssued,
  }),
  keys: ["acct-a", "acct-b"],
  walks: 8,
  steps: 20,
}

export const driver: Driver<LoginSpec.PublicLoginView> = {
  async reset() {
    controller = Effect.runSync(createLoginConformanceController())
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
}
