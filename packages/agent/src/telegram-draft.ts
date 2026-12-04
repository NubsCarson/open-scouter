// spec/agent/index.md, "Bounded turn lifecycle, sender authorization, receipt gating, and crash recovery"
import { Duration, Effect, Fiber } from "effect"
import { truncateWellFormed } from "./secrets.ts"

export interface SentMessage {
  readonly message_id: number
  readonly text?: string
}

export interface DraftTransport {
  send(text: string): Promise<SentMessage>
  edit(id: number, text: string): Promise<SentMessage | true>
}

export interface TelegramDraftOptions {
  readonly throttleMs?: number
  readonly maxLength?: number
  readonly disposeTimeoutMs?: number
  readonly onPreviewEmitted?: (snapshotCount: number) => void | Promise<void>
}

export interface TelegramDraftController {
  update(text: string): void
  readonly streamedSnapshots: number
  readonly hasUncertainState: boolean
  finish(text: string): Promise<SentMessage | true>
  dispose(text: string): Promise<void>
}

export function createTelegramDraft(
  transport: DraftTransport,
  signal: AbortSignal,
  options?: TelegramDraftOptions,
): TelegramDraftController {
  const throttleMs = options?.throttleMs ?? 450
  const maxLength = options?.maxLength ?? 3600
  const disposeTimeoutMs = options?.disposeTimeoutMs ?? 5_000

  let preview: SentMessage | undefined
  let activeFiber: Fiber.Fiber<void, never> | undefined
  let inFlightOperation: Promise<void> | undefined
  let nextText = ""
  let lastText = ""
  let modelSnapshots = 0
  let closed = false
  let finalized = false
  let finalAttempted = false
  let previewFailure: unknown
  let attempted = false

  function schedule(): void {
    if (closed || signal.aborted || activeFiber || inFlightOperation || !nextText || nextText === lastText) {
      return
    }
    const delayMs = preview ? throttleMs : 0
    const fiber = Effect.runFork(
      Effect.gen(function* () {
        if (delayMs > 0) {
          yield* Effect.sleep(Duration.millis(delayMs))
        }
        if (closed || signal.aborted) {
          return
        }
        const text = nextText
        const operation = (async () => {
          if (preview) {
            const edited = await transport.edit(preview.message_id, text)
            preview = edited === true ? { ...preview, text } : edited
          } else if (!attempted) {
            attempted = true
            preview = await transport.send(text)
          }
          if (preview) {
            lastText = text
            modelSnapshots += 1
            if (options?.onPreviewEmitted) {
              await options.onPreviewEmitted(modelSnapshots)
            }
          }
        })()
          .catch((error: unknown) => {
            previewFailure = error
          })
          .finally(() => {
            inFlightOperation = undefined
          })
        inFlightOperation = operation
        yield* Effect.promise(() => operation)
      }).pipe(
        Effect.ensuring(
          Effect.sync(() => {
            if (activeFiber === fiber) {
              activeFiber = undefined
            }
            if (!closed && !signal.aborted && nextText !== lastText && (!attempted || preview !== undefined)) {
              schedule()
            }
          }),
        ),
      ),
    )
    activeFiber = fiber
  }

  async function close(): Promise<void> {
    closed = true
    const fiber = activeFiber
    activeFiber = undefined
    if (fiber) {
      await Effect.runPromise(Fiber.interrupt(fiber))
    }
    if (inFlightOperation) {
      await inFlightOperation
    }
  }

  return {
    update(text: string): void {
      nextText = truncateWellFormed(text.trim(), maxLength)
      schedule()
    },
    get streamedSnapshots(): number {
      return modelSnapshots
    },
    get hasUncertainState(): boolean {
      return (attempted && preview === undefined) || (finalAttempted && !finalized)
    },
    async finish(text: string): Promise<SentMessage | true> {
      await close()
      signal.throwIfAborted()
      if (attempted && !preview) {
        if (previewFailure instanceof Error) {
          throw previewFailure
        }
        throw new Error(
          typeof previewFailure === "string" ? previewFailure : "Preview delivery is unresolved",
        )
      }
      finalAttempted = true
      const result = !preview
        ? await transport.send(text)
        : lastText === text
          ? preview
          : await transport.edit(preview.message_id, text)
      finalized = true
      return result
    },
    async dispose(text: string): Promise<void> {
      if (finalized || finalAttempted) return
      await close()
      if (preview) {
        const messageId = preview.message_id
        await Effect.runPromise(
          Effect.race(
            Effect.tryPromise({
              try: () => transport.edit(messageId, text),
              catch: () => undefined,
            }).pipe(Effect.asVoid),
            Effect.sleep(Duration.millis(disposeTimeoutMs)),
          ),
        )
      }
    },
  }
}
