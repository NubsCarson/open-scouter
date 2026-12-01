// spec/agent/index.md, "Bounded turn lifecycle, sender authorization, receipt gating, and crash recovery"; spec/agent/index.md, "Agent invariants, step rules, and witnesses"
import { Effect } from "effect"
import { effectDriver } from "vibestack/testing"
import type { Driver, Options } from "../../gen/agent.conformance.ts"
import {
  OpenScouterAgentRuntime,
  makeOpenScouterAgentRuntimeLayer,
  type AgentRuntimeHandle,
} from "../../src/index.vibe"

type AgentActor = Parameters<AgentRuntimeHandle["dispatch"]>[2]

export const driver: Driver = effectDriver(makeOpenScouterAgentRuntimeLayer(), {
  dispatch: (key, event, by) =>
    Effect.flatMap(OpenScouterAgentRuntime, (runtime) =>
      Effect.map(runtime.dispatch(key, event, by as AgentActor), (res) => res.outcome),
    ),
  observe: (key) =>
    Effect.flatMap(OpenScouterAgentRuntime, (runtime) => runtime.getState(key)),
  observeOutput: (key) =>
    Effect.flatMap(OpenScouterAgentRuntime, (runtime) => runtime.getLastOutput(key)),
  receive: (key, raw, by) =>
    Effect.flatMap(OpenScouterAgentRuntime, (runtime) =>
      Effect.map(runtime.receive(key, raw, by), (res) => res.outcome),
    ),
})

export const options: Options = {
  keys: ["chat-owner-dm", "chat-guest-dm", "chat-research-reader"],
}
