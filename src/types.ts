export interface Env {
  DB: D1Database
  AI?: Ai
  HUB_ADMIN_TOKEN?: string
  WEBHOOK_HOSTS?: string
  REQUESTS: RateLimit
  REGISTRATIONS: RateLimit
}
export const DELIVERY_TIMEOUT_MS = 10000
export const MAX_ATTEMPTS = 6
