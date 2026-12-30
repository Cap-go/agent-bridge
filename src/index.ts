import { callbacks, handleFetch } from './handle'
import { json } from './auth'
import { createD1MahiloStore } from './mahilo/store'
import { sweepMahiloDeliveries } from './mahilo/delivery'
import type { Env } from './types'

export default {
  async fetch(request, env) {
    try {
      return await handleFetch(request, env)
    } catch {
      return json({ error: 'request_failed' }, 503)
    }
  },
  async scheduled(_event, env) {
    await sweepMahiloDeliveries(createD1MahiloStore(env.DB), new Date(), callbacks(env))
  },
} satisfies ExportedHandler<Env>
