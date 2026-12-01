import type { CoreSpec } from "@open-scouter/core"
import { Effect } from "effect"
import type { Driver, Options } from "../../gen/auth__pairing.conformance.ts"
import { createPairingConformanceController, type PairingSpec } from "../../src/index.vibe"

let controller = Effect.runSync(createPairingConformanceController())

export const options: Options<PairingSpec.PublicPairingView> = {
  view: (state) => ({
    now: state.now,
    hasActiveCode: state.hasActiveCode,
    paired: state.paired,
    pairedBotId: state.pairedBotId,
    pairedChatId: state.pairedChatId,
    firstPairedMessageId: state.firstPairedMessageId,
    admittedMessages: state.admittedMessages,
  }),
  keys: ["bot-a", "bot-b"],
  walks: 8,
  steps: 20,
}

export const driver: Driver<PairingSpec.PublicPairingView> = {
  async reset() {
    controller = Effect.runSync(createPairingConformanceController())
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
