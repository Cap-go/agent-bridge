import { json, timingSafeEqual, unauthorized } from './auth'
import { handleMahiloAdmin, handleMahiloApi } from './mahilo/router'
import type { MahiloStore } from './mahilo/types'
import type { Env } from './types'
import { permitted } from './url'

export function callbacks(env: Env, send: typeof fetch = fetch): typeof fetch {
  return async (input, init) => {
    const url = input instanceof Request ? input.url : String(input)
    if (!permitted(url, env.WEBHOOK_HOSTS)) return new Response(null, { status: 403 })
    return send(input, { ...init, redirect: 'manual' })
  }
}

export async function handleFetch(request: Request, env: Env, send: typeof fetch = fetch,
  now = new Date(), store?: MahiloStore): Promise<Response> {
  const ip = request.headers.get('cf-connecting-ip') || 'local'
  const parts = new URL(request.url).pathname.split('/').filter(Boolean)
  const [prefix, version, section, action] = parts
  const registering = section === 'auth' && action === 'register'
  const limiter = registering ? env.REGISTRATIONS : env.REQUESTS
  if (!(await limiter.limit({ key: ip })).success) {
    return json({ error: 'rate_limited' }, 429, { 'retry-after': '60' })
  }
  if (!prefix && request.method === 'GET') return json({ service: 'Agent Bridge', setup: '/api/v1/setup' })
  if (request.body) {
    const size = Number(request.headers.get('content-length'))
    if (!size || size > 32768) return json({ error: 'bounded_body_required' }, 413)
  }
  if (prefix === 'admin' && version === 'mahilo') {
    if (!env.HUB_ADMIN_TOKEN || env.HUB_ADMIN_TOKEN.trim().length < 32) return json({ error: 'admin_disabled' }, 503)
    if (!timingSafeEqual(request.headers.get('authorization') || '', 'Bearer ' + env.HUB_ADMIN_TOKEN)) return unauthorized()
    return handleMahiloAdmin(request, env, parts.slice(2), now, store)
  }
  if (prefix !== 'api' || version !== 'v1') return json({ error: 'not_found' }, 404)
  return handleMahiloApi(request, env, parts.slice(2), () => {}, callbacks(env, send), now, store)
}
