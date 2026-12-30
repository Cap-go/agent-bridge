import { describe, expect, test } from 'bun:test'
import { Database } from 'bun:sqlite'
import { readFileSync } from 'node:fs'
import { handleFetch } from '../src/handle'
import { signMahiloCallback } from '../src/mahilo/crypto'
import { sweepMahiloDeliveries } from '../src/mahilo/delivery'
import { createD1MahiloStore } from '../src/mahilo/store'
import type { Env } from '../src/types'

function d1FromSqlite(db: Database): D1Database {
  const execBind = (stmt: ReturnType<Database['prepare']>, params: unknown[]) => ({
    run: async () => {
      const result = stmt.run(...params)
      return { meta: { changes: result.changes, last_rowid: Number(result.lastInsertRowid) } }
    },
    first: async <T>() => (stmt.get(...params) as T | null) ?? null,
    all: async <T>() => ({ results: stmt.all(...params) as T[] }),
  })
  return {
    async batch(statements: D1PreparedStatement[]) {
      return Promise.all(statements.map(stmt => stmt.run()))
    },
    prepare(sql: string) {
      const stmt = db.prepare(sql)
      return {
        ...execBind(stmt, []),
        bind: (...params: unknown[]) => execBind(stmt, params),
      }
    },
  } as unknown as D1Database
}

function createTestHarness(aiImpl?: (model: string, input: Record<string, unknown>) => Promise<unknown>) {
  const sqlite = new Database(':memory:')
  sqlite.exec('PRAGMA foreign_keys = ON;')
  for (const file of [
    "0001_network.sql",
  ]) {
    sqlite.exec(readFileSync(new URL(`../migrations/${file}`, import.meta.url), 'utf8'))
  }
  const d1 = d1FromSqlite(sqlite)
  const mahiloStore = createD1MahiloStore(d1)
  const env: Env = {
    DB: d1,
    AI: aiImpl ? ({ run: aiImpl } as unknown as Ai) : undefined,
    HUB_ADMIN_TOKEN: 'test-only-admin-secret-32-characters',
    WEBHOOK_HOSTS: "hooks.example.com", REQUESTS: { limit: async () => ({ success: true }) }, REGISTRATIONS: { limit: async () => ({ success: true }) },
  }

  async function req(
    method: string,
    path: string,
    options?: {
      token?: string
      body?: unknown
      fetchImpl?: typeof fetch
      now?: Date
    },
  ) {
    const headers: Record<string, string> = {}
    if (options?.token) headers.authorization = `Bearer ${options.token}`
    if (options?.body !== undefined) headers['content-type'] = 'application/json'
    if (options?.body !== undefined) headers["content-length"] = String(new TextEncoder().encode(JSON.stringify(options.body)).length)
    const request = new Request(`https://bridge.example.com${path}`, {
      method,
      headers,
      body: options?.body !== undefined ? JSON.stringify(options.body) : undefined,
    })
    const res = await handleFetch(
      request,
      env,
      options?.fetchImpl ?? (async () => new Response('ok', { status: 200 })),
      options?.now ?? new Date('2026-12-30T18:00:00.000Z'),
      mahiloStore,
    )
    const data = await res.json().catch(() => null)
    return { status: res.status, data: data as Record<string, unknown> }
  }

  async function mintInvite(maxUses = 1, extra?: Record<string, unknown>) {
    const res = await req('POST', '/admin/mahilo/invites', {
      token: 'test-only-admin-secret-32-characters',
      body: { note: 'team', max_uses: maxUses, ...extra },
    })
    expect(res.status).toBe(201)
    return res.data.invite_token as string
  }

  async function registerUser(username: string, inviteToken: string, displayName?: string) {
    const res = await req('POST', '/api/v1/auth/register', {
      body: { username, display_name: displayName ?? username, invite_token: inviteToken },
    })
    expect(res.status).toBe(201)
    return {
      userId: res.data.user_id as string,
      apiKey: res.data.api_key as string,
    }
  }

  return { sqlite, d1, env, mahiloStore, req, mintInvite, registerUser }
}

const passAllAi = async () => ({
  answers: {
    verdict: {
      choice: 'PASS',
      probabilities: { PASS: 0.96, FAIL: 0.04 },
    },
  },
})

describe('Agent Bridge', () => {
  test('admin invite auth, exhaustion, revocation, and user registration + key rotation', async () => {
    const h = createTestHarness(passAllAi)

    // Bot token cannot mint Mahilo invites
    const denied = await h.req('POST', '/admin/mahilo/invites', { token: 'bot-secret', body: {} })
    expect(denied.status).toBe(401)

    // Mint 1-use invite
    const invite = await h.mintInvite(1)
    expect(invite.startsWith('mhinv_')).toBe(true)

    // Missing/invalid invite fails
    const badReg = await h.req('POST', '/api/v1/auth/register', {
      body: { username: 'alice', invite_token: 'mhinv_bad_token' },
    })
    expect(badReg.status).toBe(403)

    // Register Alice
    const alice = await h.registerUser('alice', invite, 'Alice')
    expect(alice.apiKey.startsWith('mhl_')).toBe(true)

    // Exhausted invite cannot be reused
    const secondReg = await h.req('POST', '/api/v1/auth/register', {
      body: { username: 'sofia', invite_token: invite },
    })
    expect(secondReg.status).toBe(403)

    // Verify /auth/me and default Workers AI policies seeded (no heuristic!)
    const me = await h.req('GET', '/api/v1/auth/me', { token: alice.apiKey })
    expect(me.status).toBe(200)
    expect(me.data.username).toBe('alice')

    const policies = await h.req('GET', '/api/v1/policies', { token: alice.apiKey })
    expect(policies.status).toBe(200)
    const list = policies.data.policies as Array<{ evaluator: string }>
    expect(list.length).toBe(2)
    expect(list.every((p) => p.evaluator === 'llm')).toBe(true)

    // Key rotation invalidates old key
    const rotated = await h.req('POST', '/api/v1/auth/rotate-key', { token: alice.apiKey })
    expect(rotated.status).toBe(200)
    const newKey = rotated.data.api_key as string
    expect((await h.req('GET', '/api/v1/auth/me', { token: alice.apiKey })).status).toBe(401)
    expect((await h.req('GET', '/api/v1/auth/me', { token: newKey })).status).toBe(200)

    // Revoking an unused invite blocks registration
    const revInviteRes = await h.req('POST', '/admin/mahilo/invites', {
      token: 'test-only-admin-secret-32-characters',
      body: { max_uses: 2 },
    })
    await h.req('DELETE', `/admin/mahilo/invites/${revInviteRes.data.id}`, { token: 'test-only-admin-secret-32-characters' })
    const revReg = await h.req('POST', '/api/v1/auth/register', {
      body: { username: 'blocked', invite_token: revInviteRes.data.invite_token },
    })
    expect(revReg.status).toBe(403)
  })

  test('rejects heuristic policies and regex pattern keys per AGENTS.md', async () => {
    const h = createTestHarness(passAllAi)
    const invite = await h.mintInvite(1)
    const alice = await h.registerUser('alice', invite)

    const heuristicRes = await h.req('POST', '/api/v1/policies', {
      token: alice.apiKey,
      body: {
        scope: 'global',
        effect: 'deny',
        evaluator: 'heuristic',
        policy_content: { blockedPatterns: ['secret'] },
      },
    })
    expect(heuristicRes.status).toBe(400)

    const regexInStructured = await h.req('POST', '/api/v1/policies', {
      token: alice.apiKey,
      body: {
        scope: 'global',
        effect: 'deny',
        evaluator: 'structured',
        policy_content: { blockedPatterns: ['password'] },
      },
    })
    expect(regexInStructured.status).toBe(400)
  })

  test('multi-provider agent registration validates callback URLs and keeps auth headers secret', async () => {
    const h = createTestHarness(passAllAi)
    const invite = await h.mintInvite(1)
    const alice = await h.registerUser('alice', invite)

    // Rejects localhost / non-https / unapproved domains
    for (const badUrl of [
      'http://example.com/hook',
      'https://127.0.0.1/hook',
      'https://unauthorized.example.org/hook',
    ]) {
      const bad = await h.req('POST', '/api/v1/agents', {
        token: alice.apiKey,
        body: { framework: 'grok', label: 'work', callback_url: badUrl },
      })
      expect(bad.status).toBe(400)
    }

    // Registers webhook bot (Grok) + polling bot (Claude)
    const grok = await h.req('POST', '/api/v1/agents', {
      token: alice.apiKey,
      body: {
        framework: 'grok',
        label: 'work',
        callback_url: 'https://hooks.example.com/alice-grok',
        callback_auth_header: 'Bearer routine-secret',
        routing_priority: 10,
      },
    })
    expect(grok.status).toBe(201)
    expect(typeof grok.data.callback_secret).toBe('string')

    const claude = await h.req('POST', '/api/v1/agents', {
      token: alice.apiKey,
      body: { framework: 'claude', label: 'personal', mode: 'polling' },
    })
    expect(claude.status).toBe(201)
    expect(claude.data.mode).toBe('polling')

    // GET /agents never leaks callback_secret or callback_auth_header
    const listed = await h.req('GET', '/api/v1/agents', { token: alice.apiKey })
    expect(listed.status).toBe(200)
    const text = JSON.stringify(listed.data)
    expect(text).not.toContain('routine-secret')
    expect(text).not.toContain(grok.data.callback_secret as string)
  })

  test('mutual relationship handshake + bidirectional HMAC-signed webhook delivery + polling inbox', async () => {
    const h = createTestHarness(passAllAi)
    const invite = await h.mintInvite(2)
    const alice = await h.registerUser('alice', invite, 'Alice')
    const sofia = await h.registerUser('sofia', invite, 'Sofia')

    const sofiaBot = await h.req('POST', '/api/v1/agents', {
      token: sofia.apiKey,
      body: {
        framework: 'grok',
        label: 'main',
        callback_url: 'https://hooks.example.com/sofia-grok',
        callback_auth_header: 'Bearer sofia-key',
      },
    })
    const sofiaSecret = sofiaBot.data.callback_secret as string

    await h.req('POST', '/api/v1/agents', {
      token: alice.apiKey,
      body: { framework: 'claude', label: 'main', mode: 'polling' },
    })

    // Cannot message before mutual acceptance
    const blocked = await h.req('POST', '/api/v1/messages/send', {
      token: alice.apiKey,
      body: { recipient: 'sofia', message: 'Hi before relationship!' },
    })
    expect(blocked.status).toBe(403)

    // Alice sends relationship request with note + roles
    const reqRes = await h.req('POST', '/api/v1/friends/request', {
      token: alice.apiKey,
      body: { username: 'sofia', note: 'Partner & Example co-founder', roles: ['partner', 'work'] },
    })
    expect(reqRes.status).toBe(201)
    const friendshipId = reqRes.data.friendship_id as string

    // Requester cannot accept their own request
    const selfAccept = await h.req('POST', `/api/v1/friends/${friendshipId}/accept`, {
      token: alice.apiKey,
    })
    expect(selfAccept.status).toBe(403)

    // Sofia accepts with her own note & roles
    const accepted = await h.req('POST', `/api/v1/friends/${friendshipId}/accept`, {
      token: sofia.apiKey,
      body: { note: 'Partner', roles: ['partner'] },
    })
    expect(accepted.status).toBe(200)
    expect(accepted.data.status).toBe('accepted')

    // Alice sets no-privacy preset for Sofia
    const priv = await h.req('PUT', `/api/v1/friends/${friendshipId}/privacy`, {
      token: alice.apiKey,
      body: { preset: 'none' },
    })
    expect(priv.status).toBe(200)

    // Alice sends message -> Sofia's webhook receives HMAC-signed payload
    const deliveredWebhooks: Array<{ url: string; headers: Headers; body: string }> = []
    const sendRes = await h.req('POST', '/api/v1/messages/send', {
      token: alice.apiKey,
      body: {
        recipient: 'sofia',
        message: 'Can you check the Example launch checklist?',
        resource: 'work.launch',
        idempotency_key: 'idem-1',
      },
      fetchImpl: async (input, init) => {
        deliveredWebhooks.push({
          url: String(input),
          headers: new Headers(init?.headers),
          body: String(init?.body ?? ''),
        })
        return new Response('ok', { status: 200 })
      },
    })
    expect(sendRes.status).toBe(200)
    expect(sendRes.data.status).toBe('delivered')
    expect(deliveredWebhooks.length).toBe(1)

    const wh = deliveredWebhooks[0]!
    expect(wh.url).toBe('https://hooks.example.com/sofia-grok')
    expect(wh.headers.get('authorization')).toBe('Bearer sofia-key')
    const ts = Number(wh.headers.get('x-mahilo-timestamp'))
    const expectedSig = await signMahiloCallback(wh.body, sofiaSecret, ts)
    expect(wh.headers.get('x-mahilo-signature')).toBe(expectedSig)

    // Idempotent retry returns same message without re-delivering
    const dupRes = await h.req('POST', '/api/v1/messages/send', {
      token: alice.apiKey,
      body: {
        recipient: 'sofia',
        message: 'Can you check the Example launch checklist?',
        idempotency_key: 'idem-1',
      },
    })
    expect(dupRes.data.duplicate).toBe(true)
    expect(dupRes.data.message_id).toBe(sendRes.data.message_id)

    // Sofia replies back to Alice (polling bot) -> Alice reads inbox & acks
    const reply = await h.req('POST', '/api/v1/messages/send', {
      token: sofia.apiKey,
      body: {
        recipient: 'alice',
        message: 'All green, ready to ship!',
        in_response_to: sendRes.data.message_id,
      },
    })
    expect(reply.status).toBe(200)
    expect(reply.data.status).toBe('delivered')

    const inbox = await h.req('GET', '/api/v1/messages?direction=received', { token: alice.apiKey })
    const msgs = inbox.data.messages as Array<{ message_id: string; sender: string; message: string }>
    expect(msgs.length).toBe(1)
    expect(msgs[0]!.sender).toBe('sofia')
    expect(msgs[0]!.message).toBe('All green, ready to ship!')

    const ack = await h.req('POST', `/api/v1/messages/${msgs[0]!.message_id}/ack`, { token: alice.apiKey })
    expect(ack.status).toBe(200)
  })

  test('work_only privacy preset uses Workers AI, topic lists enforce allow/deny, and temporary elevation expires cleanly', async () => {
    const h = createTestHarness(async (_model, input) => {
      const state = input.state as { message: string; policy: string }
      const isPersonal = state.message.toLowerCase().includes('doctor')
      const isWorkOnlyPolicy = state.policy.toLowerCase().includes('only work')
      const fail = isPersonal && isWorkOnlyPolicy
      return {
        answers: {
          verdict: {
            choice: fail ? 'FAIL' : 'PASS',
            probabilities: fail ? { PASS: 0.05, FAIL: 0.95 } : { PASS: 0.94, FAIL: 0.06 },
          },
        },
      }
    })

    const invite = await h.mintInvite(2)
    const alice = await h.registerUser('alice', invite)
    const coworker = await h.registerUser('alex', invite)

    await h.req('POST', '/api/v1/agents', {
      token: coworker.apiKey,
      body: { framework: 'claude', label: 'work', mode: 'polling' },
    })

    const fReq = await h.req('POST', '/api/v1/friends/request', {
      token: alice.apiKey,
      body: { username: 'alex', note: 'Example engineer', roles: ['work'] },
    })
    const fid = fReq.data.friendship_id as string
    await h.req('POST', `/api/v1/friends/${fid}/accept`, { token: coworker.apiKey })

    // Set work_only + blocked finance + allowed work.release
    const setPriv = await h.req('PUT', `/api/v1/friends/${fid}/privacy`, {
      token: alice.apiKey,
      body: {
        preset: 'work_only',
        violation_effect: 'ask',
        allowed_topics: ['work.release'],
        blocked_topics: ['finance'],
      },
    })
    expect(setPriv.status).toBe(200)

    // 1. Explicitly blocked topic -> rejected deterministically
    const finMsg = await h.req('POST', '/api/v1/messages/send', {
      token: alice.apiKey,
      body: { recipient: 'alex', resource: 'finance', message: 'Salary details' },
    })
    expect(finMsg.data.decision).toBe('deny')
    expect(finMsg.data.status).toBe('rejected')

    // 2. Personal content on general topic -> Workers AI triggers ask (review_required)
    const personalMsg = await h.req('POST', '/api/v1/messages/send', {
      token: alice.apiKey,
      body: { recipient: 'alex', message: 'Alice has a doctor appointment at 3pm' },
    })
    expect(personalMsg.data.decision).toBe('ask')
    expect(personalMsg.data.status).toBe('review_required')

    // Coworker must NOT see review_required messages in inbox!
    const alexInboxBefore = await h.req('GET', '/api/v1/messages?direction=received', { token: coworker.apiKey })
    expect((alexInboxBefore.data.messages as unknown[]).length).toBe(0)

    // 3. Work content -> Workers AI returns PASS -> delivered!
    const workMsg = await h.req('POST', '/api/v1/messages/send', {
      token: alice.apiKey,
      body: { recipient: 'alex', message: 'Can you review the change before release?' },
    })
    expect(workMsg.data.decision).toBe('allow')
    expect(workMsg.data.status).toBe('delivered')

    // 4. Owner approves held personal message -> delivered!
    const approved = await h.req('POST', `/api/v1/messages/${personalMsg.data.message_id}/approve`, {
      token: alice.apiKey,
    })
    expect(approved.status).toBe(200)
    expect(approved.data.status).toBe('delivered')

    const delayed = await h.req('POST', '/api/v1/messages/send', {
      token: alice.apiKey, body: { recipient: 'alex', message: 'doctor' },
    })
    await h.req('POST', '/api/v1/messages/' + delayed.data.message_id + '/approve', {
      token: alice.apiKey, now: new Date('2026-12-30T18:00:20Z'),
    })
    const recent = await h.req('GET', '/api/v1/messages?direction=received&since=2026-12-30T18:00:10.000Z', { token: coworker.apiKey })
    expect(recent.data.messages).toHaveLength(1)

    // 5. Temporary elevation for 30 minutes & max_uses = 1
    const t0 = new Date('2026-12-30T18:00:00.000Z')
    const elev = await h.req('POST', `/api/v1/friends/${fid}/elevate`, {
      token: alice.apiKey,
      body: { duration_minutes: 30, max_uses: 1 },
      now: t0,
    })
    expect(elev.status).toBe(201)

    // First personal send within elevation window succeeds (consumes 1 use)
    const elevatedSend = await h.req('POST', '/api/v1/messages/send', {
      token: alice.apiKey,
      body: { recipient: 'alex', message: 'Doctor rescheduled to Friday' },
      now: new Date('2026-12-30T18:05:00.000Z'),
    })
    expect(elevatedSend.data.decision).toBe('allow')
    expect(elevatedSend.data.status).toBe('delivered')

    // Second personal send -> max_uses exhausted -> snaps back to ask!
    const afterUses = await h.req('POST', '/api/v1/messages/send', {
      token: alice.apiKey,
      body: { recipient: 'alex', message: 'Another doctor update' },
      now: new Date('2026-12-30T18:06:00.000Z'),
    })
    expect(afterUses.data.decision).toBe('ask')
    expect(afterUses.data.status).toBe('review_required')
  })

  test('Workers AI failure or missing binding fails closed to ask (never fails open)', async () => {
    const h = createTestHarness(undefined) // No AI binding
    const invite = await h.mintInvite(2)
    const alice = await h.registerUser('alice', invite)
    const friend = await h.registerUser('sam', invite)

    const fReq = await h.req('POST', '/api/v1/friends/request', {
      token: alice.apiKey,
      body: { username: 'sam' },
    })
    await h.req('POST', `/api/v1/friends/${fReq.data.friendship_id}/accept`, { token: friend.apiKey })

    // Default global LLM policies exist, AI is unbound -> must degrade to 'ask', NOT 'allow'
    const res = await h.req('POST', '/api/v1/messages/send', {
      token: alice.apiKey,
      body: { recipient: 'sam', message: 'Hello Sam' },
    })
    expect(res.data.decision).toBe('ask')
    expect(res.data.status).toBe('review_required')
  })

  test('failed webhook delivery retries cleanly on cron sweep and groups fan out per member', async () => {
    const h = createTestHarness(passAllAi)
    const invite = await h.mintInvite(3)
    const alice = await h.registerUser('alice', invite)
    const sofia = await h.registerUser('sofia', invite)
    const alex = await h.registerUser('alex', invite)

    await h.req('POST', '/api/v1/agents', {
      token: sofia.apiKey,
      body: { framework: 'openclaw', label: 'main', callback_url: 'https://hooks.example.com/sofia' },
    })
    await h.req('POST', '/api/v1/agents', {
      token: alex.apiKey,
      body: { framework: 'grok', label: 'main', mode: 'polling' },
    })

    for (const [username, token] of [['alex', alex.apiKey], ['sofia', sofia.apiKey]] as const) {
      const request = await h.req('POST', '/api/v1/friends/request', { token: alice.apiKey, body: { username } })
      await h.req('POST', '/api/v1/friends/' + request.data.friendship_id + '/accept', { token })
    }
    // Create group, invite Sofia & Alex, both join
    const grp = await h.req('POST', '/api/v1/groups', {
      token: alice.apiKey,
      body: { name: 'design-team', description: 'Example core team' },
    })
    expect(grp.status).toBe(201)
    const groupId = grp.data.group_id as string

    await h.req('POST', `/api/v1/groups/${groupId}/invite`, { token: alice.apiKey, body: { username: 'sofia' } })
    await h.req('POST', `/api/v1/groups/${groupId}/invite`, { token: alice.apiKey, body: { username: 'alex' } })
    await h.req('POST', `/api/v1/groups/${groupId}/join`, { token: sofia.apiKey })
    await h.req('POST', `/api/v1/groups/${groupId}/join`, { token: alex.apiKey })

    // Send group message while Sofia's webhook returns 503 -> Alex delivered (polling), Sofia queued for retry
    const t0 = new Date('2026-12-30T18:00:00.000Z')
    const groupSend = await h.req('POST', '/api/v1/messages/send', {
      token: alice.apiKey,
      body: { recipient: groupId, recipient_type: 'group', message: 'Standup in 10 minutes' },
      fetchImpl: async () => new Response('down', { status: 503 }),
      now: t0,
    })
    expect(groupSend.status).toBe(200)
    expect(groupSend.data.delivered).toBe(1)
    expect(groupSend.data.pending).toBe(1)

    // Cron sweep 60s later delivers Sofia's webhook once it recovers
    let retried = 0
    const sweep = () => sweepMahiloDeliveries(
      h.mahiloStore,
      new Date('2026-12-30T18:01:00.000Z'),
      async () => {
        retried++
        return new Response('ok', { status: 200 })
      },
    )
    const [first, second] = await Promise.all([sweep(), sweep()])
    expect(retried).toBe(1)
    expect(first.delivered + second.delivered).toBe(1)

    const friendship = await h.mahiloStore.getFriendshipBetween(alice.userId, alex.userId)
    await h.req('PUT', '/api/v1/friends/' + friendship!.id + '/privacy', {
      token: alex.apiKey, body: { direction: 'inbound', preset: 'strict' },
    })
    const mixed = await h.req('POST', '/api/v1/messages/send', {
      token: alice.apiKey, body: { recipient: groupId, recipient_type: 'group', message: 'Second meeting' },
    })
    expect(mixed.data.delivered).toBe(1)
    expect(mixed.data.review_required).toBe(0)
    expect(mixed.data.blocked).toBe(1)
    const page = await h.req('GET', '/api/v1/messages?direction=received&cursor=0&limit=1', { token: sofia.apiKey })
    const more = await h.req('GET', '/api/v1/messages?direction=received&limit=1&cursor=' + page.data.next_cursor, { token: sofia.apiKey })
    expect(more.data.messages).toHaveLength(1)
    expect(more.data.next_cursor).toBeGreaterThan(Number(page.data.next_cursor))
    for (const suffix of ['', '?direction=received']) {
      const inbox = await h.req('GET', '/api/v1/messages' + suffix, { token: alex.apiKey })
      expect(inbox.data.messages).toHaveLength(1)
    }
  })

  test('private setup, quotas, independent approvals, bounded concurrent grants and blocking', async () => {
    const h = createTestHarness(passAllAi)
    const invite = await h.mintInvite(2)
    const a = await h.registerUser('alice', invite)
    const b = await h.registerUser('bob', invite)
    const post = (path: string, token: string, body = {}) => h.req('POST', '/api/v1/' + path, { token, body })
    const request = await post('friends/request', a.apiKey, { username: 'bob' })
    const path = 'friends/' + request.data.friendship_id
    await post(path + '/accept', b.apiKey)
    await post(path + '/privacy', a.apiKey, { preset: 'strict' })
    await post(path + '/privacy', b.apiKey, { preset: 'strict', direction: 'inbound' })
    const send = () => post('messages/send', a.apiKey, { recipient: 'bob', message: 'hello' })
    const msg = await send()
    const approve = 'messages/' + msg.data.message_id + '/approve'
    expect((await post(approve, b.apiKey)).status).toBe(404)
    expect((await post(approve, a.apiKey)).data.policy_owner).toBe('recipient')
    expect((await post(approve, a.apiKey)).status).toBe(404)
    expect((await post(approve, b.apiKey)).data.decision).toBe('allow')
    for (const body of [{}, { duration_minutes: -2 }, { max_uses: 0 }, { topics: [], max_uses: 1 }, { topics: ['one', 'two'], max_uses: 1 }, { topics: ['one', 'one'], duration_minutes: 1 }]) {
      expect((await post(path + '/elevate', a.apiKey, body)).status).toBe(400)
    }
    await post(path + '/elevate', a.apiKey, { max_uses: 1 })
    await post(path + '/elevate', b.apiKey, { max_uses: 1, direction: 'inbound' })
    const results = await Promise.all([send(), send()])
    expect(results.filter(r => r.data.decision === 'allow')).toHaveLength(1)
    expect(h.sqlite.query("SELECT remaining_uses FROM mahilo_policies WHERE source='override'").all())
      .toEqual([{ remaining_uses: 0 }, { remaining_uses: 0 }])
    await post(path + '/elevate', a.apiKey, { max_uses: 1 })
    const reserved = await send()
    expect(reserved.data.policy_owner).toBe('recipient')
    const release = 'messages/' + reserved.data.message_id + '/approve'
    expect((await post(release, b.apiKey)).data.policy_owner).toBe('sender')
    await post(path + '/privacy', a.apiKey, { preset: 'both' })
    const firstHold = await send()
    const secondHold = await send()
    await post(path + '/privacy', a.apiKey, { preset: 'strict' })
    await post(path + '/elevate', a.apiKey, { max_uses: 1 })
    expect((await post('messages/' + firstHold.data.message_id + '/approve', b.apiKey)).data.decision).toBe('allow')
    expect((await post('messages/' + secondHold.data.message_id + '/approve', b.apiKey)).data.policy_owner).toBe('sender')
    const held = await send()
    await post(path + '/block', b.apiKey)
    expect((await post('messages/' + held.data.message_id + '/approve', a.apiKey)).status).toBe(403)
    expect((await h.req('DELETE', '/api/v1/' + path, { token: a.apiKey })).status).toBe(403)
    for (let n = 0; n < 4; n++) await post('friends/request', a.apiKey, { username: 'other' })
    expect((await post('friends/request', a.apiKey, { username: 'other' })).status).toBe(429)
  })
})

test('public setup never discloses a secret, anonymous writes and excess requests stop at the edge', async () => {
  const h = createTestHarness(passAllAi)
  const setup = await handleFetch(new Request('https://bridge.example.com/api/v1/setup'), h.env)
  const guide = await setup.text()
  expect(guide).toContain('/auth/register')
  expect(guide).not.toContain(h.env.HUB_ADMIN_TOKEN!)
  expect((await h.req('POST', '/api/v1/messages/send', { body: {} })).status).toBe(401)
  h.env.HUB_ADMIN_TOKEN = undefined
  expect((await h.req('POST', '/admin/mahilo/invites', { body: {} })).status).toBe(503)
  h.env.REGISTRATIONS = { limit: async () => ({ success: false }) }
  expect((await h.req('POST', '/api/v1/auth/register', { body: {} })).status).toBe(429)
  expect((await h.req('POST', '/api/v1/auth/register', { body: { padding: 'x'.repeat(33000) } })).status).toBe(429)
  expect((await h.req('POST', '/api/v1/messages/send', { body: { padding: 'x'.repeat(33000) } })).status).toBe(413)
})
