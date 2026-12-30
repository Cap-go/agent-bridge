import { timingSafeEqual } from '../auth'

const encoder = new TextEncoder()

function toHex(bytes: Uint8Array): string {
  return Array.from(bytes, (b) => b.toString(16).padStart(2, '0')).join('')
}

export function randomHex(byteLength: number): string {
  const bytes = new Uint8Array(byteLength)
  crypto.getRandomValues(bytes)
  return toHex(bytes)
}

export function makeId(prefix: string): string {
  return `${prefix}_${randomHex(10)}`
}

export async function sha256Hex(value: string): Promise<string> {
  const digest = await crypto.subtle.digest('SHA-256', encoder.encode(value))
  return toHex(new Uint8Array(digest))
}

export async function hmacSha256Hex(secret: string, message: string): Promise<string> {
  const key = await crypto.subtle.importKey(
    'raw',
    encoder.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign'],
  )
  const sig = await crypto.subtle.sign('HMAC', key, encoder.encode(message))
  return toHex(new Uint8Array(sig))
}

export interface GeneratedToken {
  id: string
  token: string
  hash: string
}

export async function generateApiKey(): Promise<GeneratedToken> {
  const id = randomHex(6)
  const secret = randomHex(24)
  const token = `mhl_${id}_${secret}`
  return { id, token, hash: await sha256Hex(token) }
}

export function parseApiKeyId(token: string): string | null {
  if (!token.startsWith('mhl_')) return null
  const parts = token.split('_')
  if (parts.length !== 3 || !parts[1] || !parts[2]) return null
  return parts[1]
}

export async function verifyHashedToken(token: string, expectedHash: string): Promise<boolean> {
  const actual = await sha256Hex(token)
  return timingSafeEqual(actual, expectedHash)
}

export async function generateInviteToken(): Promise<GeneratedToken> {
  const id = randomHex(6)
  const secret = randomHex(18)
  const token = `mhinv_${id}_${secret}`
  return { id, token, hash: await sha256Hex(token) }
}

export function parseInviteTokenId(token: string): string | null {
  if (!token.startsWith('mhinv_')) return null
  const parts = token.split('_')
  if (parts.length !== 3 || !parts[1] || !parts[2]) return null
  return parts[1]
}

export function generateCallbackSecret(): string {
  return `mhs_${randomHex(24)}`
}

export async function signMahiloCallback(body: string, secret: string, timestampSeconds: number): Promise<string> {
  const sig = await hmacSha256Hex(secret, `${timestampSeconds}.${body}`)
  return `sha256=${sig}`
}
