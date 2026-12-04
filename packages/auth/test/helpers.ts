import { mkdtempSync, rmSync, statSync, symlinkSync } from "node:fs"
import { tmpdir } from "node:os"
import { join } from "node:path"
import { DatabaseSync } from "node:sqlite"
import * as loginOracle from "../gen/auth__login.ts"
import * as pairingOracle from "../gen/auth__pairing.ts"
import { check as checkConformance, type Found } from "../gen/_conformance.ts"
import { driver as loginDriver, options as loginOptions } from "./drivers/auth__login.ts"
import { driver as pairingDriver, options as pairingOptions } from "./drivers/auth__pairing.ts"

export async function withTempStateDir<T>(fn: (dir: string) => Promise<T>): Promise<T> {
  const dir = mkdtempSync(join(tmpdir(), "open-scouter-auth-"))
  try {
    return await fn(dir)
  } finally {
    rmSync(dir, { recursive: true, force: true })
  }
}

export function fileModeOctal(filePath: string): number {
  return statSync(filePath).mode & 0o777
}

export function createSymlinkForTest(target: string, linkPath: string): void {
  symlinkSync(target, linkPath)
}

export function dumpAuthSqliteTablesForTest(dbPath: string): readonly string[] {
  const db = new DatabaseSync(dbPath, { open: true, readOnly: true })
  try {
    const queries = [
      "SELECT * FROM login_links",
      "SELECT * FROM browser_sessions",
      "SELECT * FROM challenges",
      "SELECT * FROM sessions",
      "SELECT * FROM pairing_codes",
      "SELECT * FROM chat_links",
      "SELECT * FROM telegram_pairing_events",
    ]
    const out: string[] = []
    for (const sql of queries) {
      const rows = db.prepare(sql).all()
      for (const row of rows) {
        out.push(JSON.stringify(row))
      }
    }
    return out
  } finally {
    db.close()
  }
}

export async function portalFetch(
  origin: string,
  path: string,
  body?: unknown,
  token?: string,
  originHeader = origin,
): Promise<{
  readonly status: number
  readonly headers: Headers
  readonly text: string
  readonly json: () => unknown
}> {
  const response = await fetch(`${origin}${path}`, {
    method: body === undefined ? "GET" : "POST",
    headers: {
      Connection: "close",
      Origin: originHeader,
      ...(body === undefined ? {} : { "Content-Type": "application/json" }),
      ...(token ? { Authorization: `Bearer ${token}` } : {}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  })
  const text = await response.text()
  return {
    status: response.status,
    headers: response.headers,
    text,
    json: () => JSON.parse(text) as unknown,
  }
}

export async function rawGetFetch(url: string): Promise<{
  readonly status: number
  readonly headers: Headers
  readonly text: string
}> {
  const response = await fetch(url)
  const text = await response.text()
  return {
    status: response.status,
    headers: response.headers,
    text,
  }
}

export function extractHashToken(linkUrl: string): string {
  return new URL(linkUrl).hash.slice(1)
}

export async function rawPostFetch(
  url: string,
  headers: Readonly<Record<string, string>>,
  body: string,
): Promise<{ readonly status: number; readonly headers: Headers; readonly text: string }> {
  const response = await fetch(url, {
    method: "POST",
    headers: { Connection: "close", ...headers },
    body,
  })
  const text = await response.text()
  return { status: response.status, headers: response.headers, text }
}

function parsedEvent<E>(event: E | undefined): E {
  if (event === undefined) throw new Error("expected valid spec event")
  return event
}

export async function runPairingConformanceCheck() {
  const found: Found<Parameters<typeof pairingOracle.step>[1]> = {
    spec: "auth__pairing",
    source: "spec/auth/pairing.md",
    sender: true,
    shape: "scalar",
    transitions: [
      "issuePairingCode",
      "consumePairingLink",
      "admitPairedMessage",
      "advancePairingTime",
    ],
    events: [
      { ...parsedEvent(pairingOracle.parseEvent({ type: "issuePairingCode", code: "code-a" })), by: "BrowserOwner" },
      { ...parsedEvent(pairingOracle.parseEvent({ type: "issuePairingCode", code: "code-b" })), by: "ChatAgent" },
      {
        type: "consumePairingLink",
        botId: 1,
        chatId: 101,
        senderId: 101,
        messageId: 10,
        codeMatched: true,
        forwarded: false,
        fromBot: false,
        by: "ChatAgent",
      },
      {
        type: "consumePairingLink",
        botId: 1,
        chatId: 202,
        senderId: 202,
        messageId: 12,
        codeMatched: true,
        forwarded: false,
        fromBot: false,
        by: "ChatAgent",
      },
      {
        type: "admitPairedMessage",
        botId: 1,
        chatId: 101,
        senderId: 101,
        messageId: 15,
        fromBot: false,
        by: "ChatAgent",
      },
      {
        type: "admitPairedMessage",
        botId: 1,
        chatId: 101,
        senderId: 101,
        messageId: 5,
        fromBot: false,
        by: "ChatAgent",
      },
      { type: "advancePairingTime", delta: 300, by: "ChainWorld" },
    ],
    journeys: [
      {
        story: "Story: Pair one private Telegram chat per bot with replay protection",
        rule: "sometimesPairedAndAdmitted",
        events: [
          { ...parsedEvent(pairingOracle.parseEvent({ type: "issuePairingCode", code: "code-a" })), by: "BrowserOwner" },
          {
            type: "consumePairingLink",
            botId: 1,
            chatId: 101,
            senderId: 101,
            messageId: 10,
            codeMatched: true,
            forwarded: false,
            fromBot: false,
            by: "ChatAgent",
          },
          {
            type: "admitPairedMessage",
            botId: 1,
            chatId: 101,
            senderId: 101,
            messageId: 15,
            fromBot: false,
            by: "ChatAgent",
          },
        ],
      },
    ],
  }
  return await checkConformance(pairingOracle, found, pairingDriver, {
    ...pairingOptions,
    walks: 4,
    steps: 20,
    seed: 42,
  })
}

export async function runLoginConformanceCheck() {
  const found: Found<Parameters<typeof loginOracle.step>[1]> = {
    spec: "auth__login",
    source: "spec/auth/login.md",
    sender: true,
    shape: { fields: { usedEventIds: { set: "scalar" } } },
    transitions: [
      "issueLoginLink",
      "beginBrowserLogin",
      "failApprovalDelivery",
      "confirmTelegramLogin",
      "exchangeBrowserLogin",
      "revokeBrowserSession",
      "suspendAccount",
      "reactivateAccount",
      "advanceLoginTime",
    ],
    events: [
      { ...parsedEvent(loginOracle.parseEvent({ type: "issueLoginLink", tgId: 101, eventId: 1, token: "link-1" })), by: "ChatAgent" },
      { ...parsedEvent(loginOracle.parseEvent({ type: "issueLoginLink", tgId: 101, eventId: 2, token: "link-2" })), by: "ChatAgent" },
      { ...parsedEvent(loginOracle.parseEvent({ type: "beginBrowserLogin", bSecret: "bsec-1", code: 123456, tokenMatches: true })), by: "BrowserOwner" },
      { type: "failApprovalDelivery", by: "ChainWorld" },
      { type: "confirmTelegramLogin", tgId: 101, allow: true, by: "ChatAgent" },
      { type: "confirmTelegramLogin", tgId: 101, allow: false, by: "ChatAgent" },
      { type: "confirmTelegramLogin", tgId: 202, allow: true, by: "ChatAgent" },
      { ...parsedEvent(loginOracle.parseEvent({ type: "exchangeBrowserLogin", sToken: "sess-1", secretMatches: true })), by: "BrowserOwner" },
      { type: "revokeBrowserSession", by: "BrowserOwner" },
      { type: "suspendAccount", by: "ChainWorld" },
      { type: "reactivateAccount", by: "ChainWorld" },
      { type: "advanceLoginTime", delta: 300, by: "ChainWorld" },
    ],
    journeys: [
      {
        story: "Story: Confirm browser sign-in in Telegram and enforce permanent session revocation",
        rule: "sometimesSessionRevokedAfterSuspend",
        events: [
          { ...parsedEvent(loginOracle.parseEvent({ type: "issueLoginLink", tgId: 101, eventId: 1, token: "link-1" })), by: "ChatAgent" },
          { ...parsedEvent(loginOracle.parseEvent({ type: "beginBrowserLogin", bSecret: "bsec-1", code: 123456, tokenMatches: true })), by: "BrowserOwner" },
          { type: "confirmTelegramLogin", tgId: 101, allow: true, by: "ChatAgent" },
          { ...parsedEvent(loginOracle.parseEvent({ type: "exchangeBrowserLogin", sToken: "sess-1", secretMatches: true })), by: "BrowserOwner" },
          { type: "suspendAccount", by: "ChainWorld" },
          { type: "revokeBrowserSession", by: "BrowserOwner" },
          { type: "reactivateAccount", by: "ChainWorld" },
        ],
      },
    ],
  }
  return await checkConformance(loginOracle, found, loginDriver, {
    ...loginOptions,
    walks: 4,
    steps: 20,
    seed: 42,
  })
}
