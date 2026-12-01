// spec/agent/index.md, "Bounded turn lifecycle, sender authorization, receipt gating, and crash recovery"

export type MemoryWriteOperation = "none" | "create" | "update"

export interface MemoryWrite {
  readonly operation: MemoryWriteOperation
  readonly target: string
  readonly text: string
}

export interface MemoryEffectReceipt {
  readonly operation: "memory.create" | "memory.update"
  readonly outcome: "applied" | "rejected" | "unresolved"
  readonly resource: {
    readonly kind: "memory.fact"
    readonly id?: string
  }
  readonly commit: {
    readonly kind: "durable" | "none"
  }
  readonly factId?: string
  readonly text?: string
}

export interface MemoryTurn {
  writeRequested: boolean
  proposed?: MemoryWrite
  receiptReply?: string
  receipt?: MemoryEffectReceipt
  delivered?: boolean
}

export interface MemoryWriteFieldEvaluator {
  readonly name: "pairedMemoryWrite"
  readonly priority: number
  readonly description: string
  readonly schema: Readonly<Record<string, unknown>>
  readonly handle: (input: { readonly value?: Partial<MemoryWrite> | null }) => void
}

export interface MemoryWriteRouteEvaluation {
  readonly processMessage: "RESPOND"
  readonly setContexts: readonly ["memory"]
  readonly clearReply: true
  readonly requiresTool: true
  readonly addCandidateActions: readonly ["MEMORY"]
  readonly deterministicToolCall?: {
    readonly name: "MEMORY"
    readonly params: {
      readonly action: "create" | "update"
      readonly text: string
      readonly query?: string
      readonly confirm?: true
    }
  }
}

export interface MemoryWriteRouteEvaluator {
  readonly name: "open-scouter.memory-write"
  readonly deterministicActions: readonly ["MEMORY"]
  readonly shouldRun: () => boolean
  readonly evaluate: () => MemoryWriteRouteEvaluation
}

const EXPLICIT_MEMORY_WRITE_RE =
  /^(?:please\s+)?(?:remember\s+(?:that|this)\b|(?:save|update|correct|change|replace)\b[^.!?]*\b(?:saved|stored|fact|memory|preference)\b)/iu

const STREAM_PROMPT_PREFIX_RE = /^(?:please\s+)?(?:write|tell|describe|explain|give)\b/i

const NON_STREAM_KEYWORDS_RE =
  /\b(?:remember|save|update|correct|replace|stored|memory|fact|preference|trade|swap)\b/i

export function detectExplicitMemoryWriteRequest(text: string): boolean {
  return EXPLICIT_MEMORY_WRITE_RE.test(text.trim())
}

export function isReadOnlyStreamEligible(text: string, isPhotoTurn: boolean): boolean {
  if (isPhotoTurn) return false
  const trimmed = text.trim()
  if (trimmed.length === 0 || trimmed.startsWith("/")) return false
  if (detectExplicitMemoryWriteRequest(trimmed)) return false
  return STREAM_PROMPT_PREFIX_RE.test(trimmed) && !NON_STREAM_KEYWORDS_RE.test(trimmed)
}

export function hasDurableMemoryReceipt(
  receipts: readonly MemoryEffectReceipt[] | undefined,
  expectedOperation?: "create" | "update",
): MemoryEffectReceipt | undefined {
  if (!receipts) return undefined
  return receipts.find(
    (item) =>
      (expectedOperation === undefined
        ? item.operation === "memory.create" || item.operation === "memory.update"
        : item.operation === `memory.${expectedOperation}`) &&
      item.outcome === "applied" &&
      item.resource.kind === "memory.fact" &&
      item.commit.kind === "durable",
  )
}

export function createMemoryIntentEvaluator(current: () => MemoryTurn | undefined): {
  readonly memoryWriteField: MemoryWriteFieldEvaluator
  readonly routeMemoryWrite: MemoryWriteRouteEvaluator
} {
  const memoryWriteField: MemoryWriteFieldEvaluator = {
    name: "pairedMemoryWrite",
    priority: 22,
    description:
      "For an explicit request to save or correct a fact in this chat, select create or update. " +
      "For update, target is the old fact or its unique subject, and text is the complete replacement fact. " +
      "For create, text is the complete fact and target is empty. For recall, questions and other requests, return none and empty strings.",
    schema: {
      type: "object",
      properties: {
        operation: { type: "string", enum: ["none", "create", "update"] },
        target: { type: "string" },
        text: { type: "string" },
      },
      required: ["operation", "target", "text"],
      additionalProperties: false,
    },
    handle({ value }) {
      const turn = current()
      if (!turn || (value?.operation !== "create" && value?.operation !== "update")) {
        return
      }
      turn.writeRequested = true
      if (
        typeof value.text !== "string" ||
        !value.text.trim() ||
        typeof value.target !== "string" ||
        (value.operation === "update" && !value.target.trim())
      ) {
        return
      }
      turn.proposed = {
        operation: value.operation,
        target: value.target.trim(),
        text: value.text.trim(),
      }
    },
  }

  const routeMemoryWrite: MemoryWriteRouteEvaluator = {
    name: "open-scouter.memory-write",
    deterministicActions: ["MEMORY"],
    shouldRun: () => current()?.writeRequested === true,
    evaluate() {
      const proposed = current()?.proposed
      return {
        processMessage: "RESPOND",
        setContexts: ["memory"],
        clearReply: true,
        requiresTool: true,
        addCandidateActions: ["MEMORY"],
        ...(proposed && (proposed.operation === "create" || proposed.operation === "update")
          ? {
              deterministicToolCall: {
                name: "MEMORY",
                params: {
                  action: proposed.operation,
                  text: proposed.text,
                  ...(proposed.operation === "update"
                    ? { query: proposed.target, confirm: true as const }
                    : {}),
                },
              },
            }
          : {}),
      }
    },
  }

  return { memoryWriteField, routeMemoryWrite }
}
