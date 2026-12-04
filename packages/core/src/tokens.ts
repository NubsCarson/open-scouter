import { USDC_MINT, WRAPPED_SOL_MINT } from "./brand.vibe"

export interface KnownSolanaToken {
  readonly symbol: string
  readonly name: string
  readonly mint: string
  readonly decimals: number
}

export const USDT_MINT = "Es9vMFrzaCERmJfrF4H2FYD4KCoNkY11McCe8BenwNYB" as const
export const BONK_MINT = "DezXAZ8z7PnrnRJjz3wXBoRgixCa6xjnB7YaB1pPB263" as const
export const JUP_MINT = "JUPyiwrYJFskUPiHa7hkeR8VUtAeFoSYbKedZNsDvCN" as const
export const RAY_MINT = "4k3Dyjzvzp8eMZWUXbBCjEvwSkkk59S5iCNLY3QrkX6R" as const
export const ORCA_MINT = "orcaEKTdK7LKz57vaAYr9QeNsVEPfiu6QeMU1kektZE" as const
export const WIF_MINT = "EKpQGSJtjMFqKZ9KQanSqYXRcF8fBopzLHYxdM65zcjm" as const
export const JITOSOL_MINT = "J1toso1uCk3RLmjorhTtrVwY9HJ7X8V9yYac6Y7kGCPn" as const
export const MSOL_MINT = "mSoLzYCxHdYgdzU16g5QSh3i5K3z3KZK7ytfqcJm7So" as const
export const BSOL_MINT = "bSo13r4TkiE4KumL71LsHTPpL2euBYLFx6h9HP3piy1" as const
export const PYTH_MINT = "HZ1JovNiVvGrGNiiYvEozEVgZ58xaU3RKwX8eACQBCt3" as const

const SOL_TOKEN: KnownSolanaToken = {
  symbol: "SOL",
  name: "Wrapped SOL",
  mint: WRAPPED_SOL_MINT,
  decimals: 9,
}

const USDC_TOKEN: KnownSolanaToken = {
  symbol: "USDC",
  name: "USD Coin",
  mint: USDC_MINT,
  decimals: 6,
}

const USDT_TOKEN: KnownSolanaToken = {
  symbol: "USDT",
  name: "Tether USD",
  mint: USDT_MINT,
  decimals: 6,
}

const BONK_TOKEN: KnownSolanaToken = {
  symbol: "BONK",
  name: "Bonk",
  mint: BONK_MINT,
  decimals: 5,
}

const JUP_TOKEN: KnownSolanaToken = {
  symbol: "JUP",
  name: "Jupiter",
  mint: JUP_MINT,
  decimals: 6,
}

const RAY_TOKEN: KnownSolanaToken = {
  symbol: "RAY",
  name: "Raydium",
  mint: RAY_MINT,
  decimals: 6,
}

const ORCA_TOKEN: KnownSolanaToken = {
  symbol: "ORCA",
  name: "Orca",
  mint: ORCA_MINT,
  decimals: 6,
}

const WIF_TOKEN: KnownSolanaToken = {
  symbol: "WIF",
  name: "dogwifhat",
  mint: WIF_MINT,
  decimals: 6,
}

const JITOSOL_TOKEN: KnownSolanaToken = {
  symbol: "JitoSOL",
  name: "Jito Staked SOL",
  mint: JITOSOL_MINT,
  decimals: 9,
}

const MSOL_TOKEN: KnownSolanaToken = {
  symbol: "mSOL",
  name: "Marinade Staked SOL",
  mint: MSOL_MINT,
  decimals: 9,
}

const BSOL_TOKEN: KnownSolanaToken = {
  symbol: "bSOL",
  name: "BlazeStake Staked SOL",
  mint: BSOL_MINT,
  decimals: 9,
}

const PYTH_TOKEN: KnownSolanaToken = {
  symbol: "PYTH",
  name: "Pyth Network",
  mint: PYTH_MINT,
  decimals: 6,
}

export const KNOWN_SOLANA_TOKENS: Readonly<Record<string, KnownSolanaToken>> = {
  SOL: SOL_TOKEN,
  WSOL: SOL_TOKEN,
  USDC: USDC_TOKEN,
  USDT: USDT_TOKEN,
  BONK: BONK_TOKEN,
  JUP: JUP_TOKEN,
  RAY: RAY_TOKEN,
  ORCA: ORCA_TOKEN,
  WIF: WIF_TOKEN,
  JITOSOL: JITOSOL_TOKEN,
  MSOL: MSOL_TOKEN,
  BSOL: BSOL_TOKEN,
  PYTH: PYTH_TOKEN,
}

export const KNOWN_SOLANA_TOKENS_BY_MINT: Readonly<Record<string, KnownSolanaToken>> = {
  [WRAPPED_SOL_MINT]: SOL_TOKEN,
  [USDC_MINT]: USDC_TOKEN,
  [USDT_MINT]: USDT_TOKEN,
  [BONK_MINT]: BONK_TOKEN,
  [JUP_MINT]: JUP_TOKEN,
  [RAY_MINT]: RAY_TOKEN,
  [ORCA_MINT]: ORCA_TOKEN,
  [WIF_MINT]: WIF_TOKEN,
  [JITOSOL_MINT]: JITOSOL_TOKEN,
  [MSOL_MINT]: MSOL_TOKEN,
  [BSOL_MINT]: BSOL_TOKEN,
  [PYTH_MINT]: PYTH_TOKEN,
}

export function findKnownSolanaToken(queryOrMint: string): KnownSolanaToken | undefined {
  const cleaned = queryOrMint.trim().replace(/^[$@]+/, "")
  if (cleaned.length === 0) return undefined
  const upper = cleaned.toUpperCase()
  if (Object.hasOwn(KNOWN_SOLANA_TOKENS, upper)) {
    return KNOWN_SOLANA_TOKENS[upper]
  }
  if (Object.hasOwn(KNOWN_SOLANA_TOKENS_BY_MINT, cleaned)) {
    return KNOWN_SOLANA_TOKENS_BY_MINT[cleaned]
  }
  const lower = cleaned.toLowerCase()
  for (const token of Object.values(KNOWN_SOLANA_TOKENS_BY_MINT)) {
    if (token.name.toLowerCase() === lower) {
      return token
    }
  }
  return undefined
}
