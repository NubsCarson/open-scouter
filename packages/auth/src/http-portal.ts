import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http"
import type {
  AccountInfoDto,
  LoginBeginResponseDto,
  LoginExchangeResponseDto,
  LogoutResponseDto,
} from "@open-scouter/core"
import {
  ACCOUNT_SECURITY_HEADERS,
  validateJsonRequestBody,
  validateLoopbackRequest,
} from "./http-guard.ts"

export interface AccountPortalOperations {
  readonly origin: string
  getAccount(authorizationHeader: string): Promise<AccountInfoDto | null>
  beginLogin(
    linkToken: string,
    browserSecret: string,
  ): Promise<
    | { readonly ok: true; readonly data: LoginBeginResponseDto }
    | { readonly ok: false; readonly status: 400 | 403 | 409 | 503; readonly error: string }
  >
  exchangeLogin(
    browserSecret: string,
  ): Promise<
    | { readonly ok: true; readonly status: 200 | 202; readonly data: LoginExchangeResponseDto }
    | { readonly ok: false; readonly status: 400 | 403 | 409 | 410; readonly error: string }
  >
  logout(
    authorizationHeader: string,
  ): Promise<
    | { readonly ok: true; readonly data: LogoutResponseDto }
    | { readonly ok: false; readonly status: 401; readonly error: string }
  >
}

export interface LoopbackHttpResult {
  readonly status: number
  readonly headers: Readonly<Record<string, string>>
  readonly body: string
}

function jsonReply(data: unknown, status = 200): LoopbackHttpResult {
  return {
    status,
    headers: {
      ...ACCOUNT_SECURITY_HEADERS,
      "Content-Type": "application/json",
    },
    body: JSON.stringify(data),
  }
}

function htmlReply(html: string, status = 200): LoopbackHttpResult {
  return {
    status,
    headers: {
      ...ACCOUNT_SECURITY_HEADERS,
      "Content-Type": "text/html; charset=utf-8",
    },
    body: html,
  }
}

export async function handleAccountPortalRequest(
  ops: AccountPortalOperations,
  req: {
    readonly method: string
    readonly url: string
    readonly headers: Readonly<Record<string, string | undefined>>
    readonly rawBody?: string
  },
): Promise<LoopbackHttpResult> {
  try {
    const guard = validateLoopbackRequest({
      requestUrl: req.url,
      method: req.method,
      hostHeader: req.headers.host,
      originHeader: req.headers.origin,
      expectedOrigin: ops.origin,
    })
    if (!guard.ok) {
      return jsonReply({ error: guard.error }, guard.status)
    }

    const { pathname } = guard.url
    const method = req.method.toUpperCase()
    const authHeader = req.headers.authorization ?? ""

    if (method === "GET" && (pathname === "/" || pathname === "/account")) {
      return htmlReply("<!doctype html><title>Open Scouter Account</title>")
    }

    if (method === "GET" && pathname === "/api/account") {
      const account = await ops.getAccount(authHeader)
      if (!account) {
        return jsonReply({ error: "Sign in with a new /login link from Telegram." }, 401)
      }
      return jsonReply(account, 200)
    }

    if (
      method !== "POST" ||
      (pathname !== "/api/login/begin" && pathname !== "/api/login/exchange" && pathname !== "/api/logout")
    ) {
      return jsonReply({ error: "Not found" }, 404)
    }

    const parsed = validateJsonRequestBody({
      contentType: req.headers["content-type"],
      contentLengthHeader: req.headers["content-length"],
      rawBody: req.rawBody ?? "",
      maxBytes: 4096,
    })
    if (!parsed.ok) {
      return jsonReply({ error: parsed.error }, parsed.status)
    }

    if (pathname === "/api/logout") {
      const result = await ops.logout(authHeader)
      if (!result.ok) {
        return jsonReply({ error: result.error }, result.status)
      }
      return jsonReply(result.data, 200)
    }

    const browserSecret = typeof parsed.body.browserSecret === "string" ? parsed.body.browserSecret : ""
    if (pathname === "/api/login/begin") {
      const linkToken = typeof parsed.body.linkToken === "string" ? parsed.body.linkToken : ""
      const result = await ops.beginLogin(linkToken, browserSecret)
      if (!result.ok) {
        return jsonReply({ error: result.error }, result.status)
      }
      return jsonReply(result.data, 200)
    }

    const exchanged = await ops.exchangeLogin(browserSecret)
    if (!exchanged.ok) {
      return jsonReply({ error: exchanged.error }, exchanged.status)
    }
    return jsonReply(exchanged.data, exchanged.status)
  } catch {
    return jsonReply({ error: "Account service unavailable. Try again." }, 503)
  }
}

function readNodeRequestBody(req: IncomingMessage, maxBytes: number): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = []
    let total = 0
    let settled = false
    req.on("data", (chunk: Buffer) => {
      if (settled) return
      total += chunk.length
      if (total > maxBytes) {
        settled = true
        req.pause()
        reject(new Error("Request too large"))
        return
      }
      chunks.push(chunk)
    })
    req.on("end", () => {
      if (settled) return
      settled = true
      resolve(Buffer.concat(chunks).toString("utf8"))
    })
    req.on("error", (err) => {
      if (settled) return
      settled = true
      reject(err)
    })
  })
}

export async function startLoopbackAccountHttpServer(
  opsFactory: (origin: string) => AccountPortalOperations,
  port = 0,
): Promise<{ readonly origin: string; readonly port: number; readonly close: () => Promise<void> }> {
  let ops: AccountPortalOperations | null = null
  const server: Server = createServer((req: IncomingMessage, res: ServerResponse) => {
    const headers: Record<string, string | undefined> = {}
    for (const [key, value] of Object.entries(req.headers)) {
      headers[key.toLowerCase()] = Array.isArray(value) ? value.join(", ") : value
    }
    const currentOps = ops
    if (!currentOps) {
      res.writeHead(503, { ...ACCOUNT_SECURITY_HEADERS, "Content-Type": "application/json" })
      res.end(JSON.stringify({ error: "Account service starting" }))
      return
    }
    const url = `http://${headers.host ?? "127.0.0.1"}${req.url ?? "/"}`
    const run = async () => {
      let rawBody = ""
      if (req.method === "POST" || req.method === "PUT" || req.method === "PATCH") {
        const declaredLength = headers["content-length"]
        if (declaredLength !== undefined) {
          const parsedLength = Number(declaredLength)
          if (!Number.isFinite(parsedLength) || parsedLength > 4096) {
            res.writeHead(413, {
              ...ACCOUNT_SECURITY_HEADERS,
              "Content-Type": "application/json",
              Connection: "close",
            })
            res.end(JSON.stringify({ error: "Request too large" }))
            return
          }
        }
        try {
          rawBody = await readNodeRequestBody(req, 4096)
        } catch {
          res.writeHead(413, {
            ...ACCOUNT_SECURITY_HEADERS,
            "Content-Type": "application/json",
            Connection: "close",
          })
          res.end(JSON.stringify({ error: "Request too large" }))
          return
        }
      }
      const reply = await handleAccountPortalRequest(currentOps, {
        method: req.method ?? "GET",
        url,
        headers,
        rawBody,
      })
      res.writeHead(reply.status, reply.headers)
      res.end(reply.body)
    }
    void run()
  })

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject)
    server.listen(port, "127.0.0.1", () => resolve())
  })
  const address = server.address()
  if (!address || typeof address === "string") {
    throw new Error("Failed to bind loopback account server")
  }
  const boundPort = address.port
  const origin = `http://127.0.0.1:${boundPort}`
  ops = opsFactory(origin)
  return {
    origin,
    port: boundPort,
    close: () =>
      new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()))
        server.closeAllConnections()
      }),
  }
}
