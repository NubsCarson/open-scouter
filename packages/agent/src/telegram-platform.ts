// spec/agent/index.md, "Bounded turn lifecycle, sender authorization, receipt gating, and crash recovery"
import { createHash } from "node:crypto"
import { mkdir, open, readFile, unlink, writeFile } from "node:fs/promises"
import { dirname, join } from "node:path"
import { Telegraf, Telegram } from "telegraf"
import type { SentMessage } from "./telegram-draft.ts"

export interface StateLockHandle {
  readonly lockPath: string
  readonly pid: number
  release(): Promise<void>
}

export interface TelegramReplyOptions {
  readonly replyToMessageId?: number
  readonly disableLinkPreview?: boolean
}

export interface TelegramTransportAdapter {
  sendMessage(
    chatId: number,
    text: string,
    options?: TelegramReplyOptions,
  ): Promise<SentMessage>
  editMessageText(
    chatId: number,
    messageId: number,
    text: string,
  ): Promise<SentMessage | true>
  answerCallbackQuery(callbackQueryId: string, text?: string): Promise<void>
  clearInlineKeyboard(chatId: number, messageId: number): Promise<void>
  downloadFile(
    fileId: string,
    signal?: AbortSignal,
  ): Promise<{ readonly bytes: Uint8Array; readonly mimeType: string }>
}

function isProcessAlive(pid: number): boolean {
  if (!Number.isInteger(pid) || pid <= 0) return false
  try {
    process.kill(pid, 0)
    return true
  } catch (err) {
    const code = (err as NodeJS.ErrnoException).code
    return code === "EPERM"
  }
}

export function sha256Hex(value: string): string {
  return createHash("sha256").update(value, "utf8").digest("hex")
}

export function joinStatePath(stateDir: string, fileName: string): string {
  return join(stateDir, fileName)
}

export function parseBotIdOrThrow(botToken: string): string {
  const colon = botToken.indexOf(":")
  if (colon <= 0) {
    throw new Error("Invalid Telegram bot token format")
  }
  const botId = botToken.slice(0, colon)
  if (!/^[0-9]+$/.test(botId)) {
    throw new Error("Invalid Telegram bot token numeric prefix")
  }
  return botId
}

export async function acquireStateLock(lockPath: string): Promise<StateLockHandle> {
  await mkdir(dirname(lockPath), { recursive: true, mode: 0o700 })
  for (let attempt = 0; attempt < 2; attempt += 1) {
    try {
      const handle = await open(lockPath, "wx", 0o600)
      try {
        await handle.writeFile(
          JSON.stringify({ pid: process.pid, acquiredAt: new Date().toISOString() }),
          "utf8",
        )
      } finally {
        await handle.close()
      }
      let released = false
      return {
        lockPath,
        pid: process.pid,
        async release(): Promise<void> {
          if (released) return
          released = true
          await unlink(lockPath).catch(() => {})
        },
      }
    } catch (err) {
      if ((err as NodeJS.ErrnoException).code !== "EEXIST") {
        throw err
      }
      let holderPid = -1
      try {
        const raw = await readFile(lockPath, "utf8")
        const parsed = JSON.parse(raw) as { readonly pid?: unknown }
        if (typeof parsed.pid === "number") {
          holderPid = parsed.pid
        }
      } catch {
        holderPid = -1
      }
      if (holderPid > 0 && isProcessAlive(holderPid)) {
        throw new Error(`Telegram poller lock is already held by pid ${String(holderPid)}`, {
          cause: err,
        })
      }
      await unlink(lockPath).catch(() => {})
    }
  }
  throw new Error("Unable to acquire exclusive Telegram state lock")
}

export async function loadOrInitActivationWatermark(
  stateDir: string,
  overrideSeconds?: number,
): Promise<number> {
  await mkdir(stateDir, { recursive: true, mode: 0o700 })
  const watermarkPath = join(stateDir, "telegram-activation")
  try {
    const raw = (await readFile(watermarkPath, "utf8")).trim()
    const parsed = Number(raw)
    if (Number.isSafeInteger(parsed) && parsed > 0) {
      return parsed
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException).code !== "ENOENT") {
      throw err
    }
  }
  const initial =
    overrideSeconds !== undefined && Number.isSafeInteger(overrideSeconds) && overrideSeconds > 0
      ? overrideSeconds
      : Math.floor(Date.now() / 1000)
  await writeFile(watermarkPath, `${String(initial)}\n`, { encoding: "utf8", mode: 0o600 })
  return initial
}

const MAX_TELEGRAM_DOWNLOAD_BYTES = 4 * 1024 * 1024

async function readBoundedResponseBytes(
  response: Response,
  maxBytes: number,
): Promise<Uint8Array> {
  const declared = Number(response.headers.get("content-length") ?? "")
  if (Number.isFinite(declared) && declared > maxBytes) {
    throw new Error("Photo size exceeds allowed bounds")
  }
  if (!response.body) {
    const bytes = new Uint8Array(await response.arrayBuffer())
    if (bytes.byteLength > maxBytes) {
      throw new Error("Photo size exceeds allowed bounds")
    }
    return bytes
  }
  const reader = response.body.getReader()
  const chunks: Uint8Array[] = []
  let total = 0
  try {
    while (true) {
      const readResult = await reader.read()
      if (readResult.done) break
      const chunk: unknown = readResult.value
      if (!(chunk instanceof Uint8Array)) continue
      total += chunk.byteLength
      if (total > maxBytes) {
        await reader.cancel().catch(() => {})
        throw new Error("Photo size exceeds allowed bounds")
      }
      chunks.push(chunk)
    }
  } finally {
    reader.releaseLock()
  }
  const merged = new Uint8Array(total)
  let offset = 0
  for (const chunk of chunks) {
    merged.set(chunk, offset)
    offset += chunk.byteLength
  }
  return merged
}

export function createTelegrafTransport(options: {
  readonly botToken: string
  readonly apiRoot?: string
  readonly fetchImpl?: (input: string | URL, init?: RequestInit) => Promise<Response>
}): TelegramTransportAdapter {
  const apiRoot = options.apiRoot ?? "https://api.telegram.org"
  const telegram = new Telegram(options.botToken, { apiRoot })
  const fetchImpl = options.fetchImpl ?? fetch

  return {
    async sendMessage(chatId, text, replyOptions): Promise<SentMessage> {
      const sent = await telegram.sendMessage(chatId, text, {
        ...(replyOptions?.replyToMessageId !== undefined
          ? {
              reply_parameters: {
                message_id: replyOptions.replyToMessageId,
                allow_sending_without_reply: true,
              },
            }
          : {}),
        ...(replyOptions?.disableLinkPreview
          ? { link_preview_options: { is_disabled: true } }
          : {}),
      })
      return { message_id: sent.message_id, text }
    },
    async editMessageText(chatId, messageId, text): Promise<SentMessage | true> {
      const edited = await telegram.editMessageText(chatId, messageId, undefined, text)
      if (edited === true) return true
      return { message_id: edited.message_id, text }
    },
    async answerCallbackQuery(callbackQueryId, text): Promise<void> {
      await telegram.answerCbQuery(callbackQueryId, text)
    },
    async clearInlineKeyboard(chatId, messageId): Promise<void> {
      await telegram.editMessageReplyMarkup(chatId, messageId, undefined, {
        inline_keyboard: [],
      })
    },
    async downloadFile(
      fileId,
      signal,
    ): Promise<{ readonly bytes: Uint8Array; readonly mimeType: string }> {
      const fileLink = await telegram.getFileLink(fileId)
      const response = await fetchImpl(fileLink.toString(), {
        method: "GET",
        redirect: "error",
        signal: signal ?? AbortSignal.timeout(15_000),
      })
      if (!response.ok) {
        throw new Error(`Photo download failed with HTTP ${String(response.status)}`)
      }
      const mimeType =
        (response.headers.get("content-type") ?? "application/octet-stream").split(";")[0] ?? ""
      const bytes = await readBoundedResponseBytes(response, MAX_TELEGRAM_DOWNLOAD_BYTES)
      return { bytes, mimeType }
    },
  }
}

export interface TelegrafBotHandle {
  launch(): Promise<void>
  stop(reason?: string): void
  handleUpdate(update: unknown): Promise<void>
}

export function createTelegrafBot<TUpdate>(options: {
  readonly botToken: string
  readonly apiRoot?: string
  readonly onUpdate: (update: TUpdate) => Promise<unknown>
}): TelegrafBotHandle {
  const bot = new Telegraf(options.botToken, {
    telegram: { apiRoot: options.apiRoot ?? "https://api.telegram.org" },
  })
  bot.use(async (ctx) => {
    await options.onUpdate(ctx.update as unknown as TUpdate)
  })
  return {
    launch: () => bot.launch(),
    stop: (reason?: string) => bot.stop(reason),
    handleUpdate: async (update: unknown) => {
      await bot.handleUpdate(update as Parameters<Telegraf["handleUpdate"]>[0])
    },
  }
}
