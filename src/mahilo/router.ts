import { setupGuide } from './setup'
import { json, unauthorized } from '../auth'
import type { Env } from '../types'
import { permitted, validateTargetUrl } from '../url'
import {
  generateApiKey,
  generateCallbackSecret,
  generateInviteToken,
  makeId,
  parseApiKeyId,
  parseInviteTokenId,
  verifyHashedToken,
} from './crypto'
import { enqueueAndDeliverMessage } from './delivery'
import {
  normalizeSelectorContext,
  normalizeSelectorDirection,
  normalizeSelectorToken,
  SELECTOR_DIRECTIONS,
  type PolicyDirection,
  type PolicyEffect,
  type PolicyScope,
  type PolicySource,
} from './policy-core/index'
import {
  applyRelationshipPrivacyPreset,
  evaluateMahiloPolicies,
  seedDefaultPoliciesForUser,
  validateBotHubPolicyInput,
} from './policy-service'
import { createD1MahiloStore } from './store'
import type {
  MahiloAgent,
  MahiloAllowedEvaluator,
  MahiloFriendship,
  MahiloFriendshipStatus,
  MahiloMessage,
  MahiloMessageStatus,
  MahiloPolicyRow,
  MahiloStore,
  MahiloUser,
  PrivacyPreset,
} from './types'

const USERNAME_RE = /^[a-z0-9][a-z0-9._-]{1,29}$/
const ROLE_NAME_RE = /^[a-zA-Z][a-zA-Z0-9_]{0,49}$/
const GROUP_NAME_RE = /^[a-z0-9][a-z0-9._-]{1,63}$/
const VALID_SCOPES = new Set<PolicyScope>(['global', 'user', 'role', 'group'])
const VALID_EFFECTS = new Set<PolicyEffect>(['allow', 'ask', 'deny'])
const VALID_SOURCES = new Set<PolicySource>([
  'default',
  'learned',
  'user_confirmed',
  'override',
  'user_created',
  'legacy_migrated',
])
const VALID_PRESETS = new Set<PrivacyPreset>(['none', 'work_only', 'personal_only', 'both', 'strict'])
const VALID_DIRECTIONS = new Set<string>(SELECTOR_DIRECTIONS)
const MAX_PAYLOAD_BYTES = 16_384

async function readJson(request: Request): Promise<Record<string, unknown> | null> {
  try {
    const data = await request.json()
    return data && typeof data === 'object' && !Array.isArray(data) ? (data as Record<string, unknown>) : null
  } catch {
    return null
  }
}

function parseIsoOrNull(raw: unknown): { ok: true; value: string | null } | { ok: false } {
  if (raw === undefined || raw === null || raw === '') return { ok: true, value: null }
  if (typeof raw !== 'string') return { ok: false }
  const ms = Date.parse(raw)
  if (Number.isNaN(ms)) return { ok: false }
  return { ok: true, value: new Date(ms).toISOString() }
}

function publicAgent(a: MahiloAgent) {
  return {
    id: a.id,
    framework: a.framework,
    label: a.label,
    description: a.description,
    capabilities: a.capabilities,
    routing_priority: a.routing_priority,
    mode: a.mode,
    callback_url: a.mode === 'polling' ? 'polling://inbox' : a.callback_url,
    has_callback_secret: Boolean(a.callback_secret),
    has_callback_auth_header: Boolean(a.callback_auth_header),
    public_key: a.public_key,
    public_key_alg: a.public_key_alg,
    status: a.status,
    last_seen_at: a.last_seen_at,
    created_at: a.created_at,
    updated_at: a.updated_at,
  }
}

function publicPolicy(p: MahiloPolicyRow) {
  return {
    id: p.id,
    scope: p.scope,
    target_id: p.target_id,
    direction: p.direction,
    resource: p.resource,
    action: p.action,
    effect: p.effect,
    evaluator: p.evaluator,
    policy_content: p.policy_content,
    effective_from: p.effective_from,
    expires_at: p.expires_at,
    max_uses: p.max_uses,
    remaining_uses: p.remaining_uses,
    source: p.source,
    derived_from_message_id: p.derived_from_message_id,
    priority: p.priority,
    enabled: p.enabled,
    created_at: p.created_at,
    updated_at: p.updated_at,
  }
}

async function authenticateMahiloUser(request: Request, store: MahiloStore): Promise<MahiloUser | null> {
  const header = request.headers.get('authorization')
  if (!header?.startsWith('Bearer ')) return null
  const token = header.slice('Bearer '.length).trim()
  const keyId = parseApiKeyId(token)
  if (!keyId) return null
  const user = await store.getUserByApiKeyId(keyId)
  if (!user || user.status !== 'active') return null
  const valid = await verifyHashedToken(token, user.api_key_hash)
  return valid ? user : null
}

function peerIdOf(friendship: MahiloFriendship, userId: string): string {
  return friendship.requester_id === userId ? friendship.addressee_id : friendship.requester_id
}

async function formatFriendship(
  store: MahiloStore,
  friendship: MahiloFriendship,
  viewerUserId: string,
) {
  const peerId = peerIdOf(friendship, viewerUserId)
  const peer = await store.getUserById(peerId)
  const myRoles = await store.listFriendshipRoles(friendship.id, viewerUserId)
  const peerAgents = peer ? await store.listAgentsByUser(peer.id, true) : []
  const direction = friendship.requester_id === viewerUserId ? 'sent' : 'received'
  const myNote = friendship.requester_id === viewerUserId ? friendship.requester_note : friendship.addressee_note
  const peerNote = friendship.requester_id === viewerUserId ? friendship.addressee_note : friendship.requester_note
  return {
    id: friendship.id,
    status: friendship.status,
    direction,
    peer_user_id: peerId,
    username: peer?.username ?? 'unknown',
    display_name: peer?.display_name ?? null,
    my_roles: myRoles,
    my_note: myNote,
    peer_note: peerNote,
    peer_connections_count: peerAgents.length,
    created_at: friendship.created_at,
    updated_at: friendship.updated_at,
  }
}

/**
 * Admin endpoints under `/admin/mahilo/*` (already authenticated by `HUB_ADMIN_TOKEN` in handle.ts).
 */
export async function handleMahiloAdmin(
  request: Request,
  env: Env,
  subparts: string[],
  now = new Date(),
  storeOverride?: MahiloStore,
): Promise<Response> {
  const store = storeOverride ?? createD1MahiloStore(env.DB)
  const nowIso = now.toISOString()

  if (subparts[0] === 'invites' && subparts.length === 1 && request.method === 'POST') {
    const body = (await readJson(request)) ?? {}
    const note = typeof body.note === 'string' ? body.note.trim().slice(0, 200) : null
    const maxUses = typeof body.max_uses === 'number' && Number.isInteger(body.max_uses) && body.max_uses >= 1 && body.max_uses <= 100
      ? body.max_uses
      : 1
    let expiresAt: string | null = null
    if (body.expires_at !== undefined && body.expires_at !== null) {
      const parsed = parseIsoOrNull(body.expires_at)
      if (!parsed.ok) return json({ error: 'invalid_expires_at' }, 400)
      expiresAt = parsed.value
    } else if (typeof body.expires_in_hours === 'number' && Number.isFinite(body.expires_in_hours) && body.expires_in_hours > 0) {
      expiresAt = new Date(now.getTime() + body.expires_in_hours * 3600_000).toISOString()
    }
    expiresAt ??= new Date(now.getTime() + 24 * 3600_000).toISOString()
    const generated = await generateInviteToken()
    const id = makeId('inv')
    await store.insertInvite({
      id,
      token_id: generated.id,
      token_hash: generated.hash,
      note,
      max_uses: maxUses,
      use_count: 0,
      expires_at: expiresAt,
      revoked_at: null,
      created_by: 'admin',
      created_at: nowIso,
    })
    return json(
      {
        id,
        invite_token: generated.token,
        note,
        max_uses: maxUses,
        expires_at: expiresAt,
        created_at: nowIso,
      },
      201,
    )
  }

  if (subparts[0] === 'invites' && subparts.length === 1 && request.method === 'GET') {
    const invites = await store.listInvites()
    return json({
      invites: invites.map((i) => ({
        id: i.id,
        token_id: i.token_id,
        note: i.note,
        max_uses: i.max_uses,
        use_count: i.use_count,
        expires_at: i.expires_at,
        revoked_at: i.revoked_at,
        created_at: i.created_at,
      })),
    })
  }

  if (subparts[0] === 'invites' && subparts.length === 2 && request.method === 'DELETE') {
    const revoked = await store.revokeInvite(subparts[1]!, nowIso)
    if (!revoked) return json({ error: 'not_found' }, 404)
    return json({ ok: true, id: subparts[1], revoked_at: nowIso })
  }

  if (subparts[0] === 'users' && subparts.length === 1 && request.method === 'GET') {
    const users = await store.listUsers()
    return json({
      users: users.map((u) => ({
        id: u.id,
        username: u.username,
        display_name: u.display_name,
        status: u.status,
        created_at: u.created_at,
      })),
    })
  }

  return json({ error: 'not_found' }, 404)
}

/**
 * Mahilo v1 peer-to-peer bot network endpoints under `/api/v1/*`.
 */
export async function handleMahiloApi(
  request: Request,
  env: Env,
  subparts: string[],
  waitUntil: (p: Promise<unknown>) => void,
  fetchImpl: typeof fetch = fetch,
  now = new Date(),
  storeOverride?: MahiloStore,
): Promise<Response> {
  const store = storeOverride ?? createD1MahiloStore(env.DB)
  const nowIso = now.toISOString()
  const section = subparts[0]
  if (request.method === 'GET' && section === 'setup' && subparts.length === 1) {
    return new Response(setupGuide, { headers: { 'content-type': 'text/plain; charset=utf-8' } })
  }

  // Public registration endpoint (invite-gated)
  if (section === 'auth' && subparts[1] === 'register' && subparts.length === 2 && request.method === 'POST') {
    const body = await readJson(request)
    if (!body) return json({ error: 'invalid_json' }, 400)
    const username = typeof body.username === 'string' ? body.username.trim().toLowerCase() : ''
    if (!USERNAME_RE.test(username)) {
      return json({ error: 'invalid_username', message: '2-30 chars: lowercase letters, digits, ., _, -' }, 400)
    }
    const displayName = typeof body.display_name === 'string' ? body.display_name.trim().slice(0, 100) : null
    const inviteToken =
      typeof body.invite_token === 'string'
        ? body.invite_token.trim()
        : typeof body.inviteToken === 'string'
          ? body.inviteToken.trim()
          : ''
    const tokenId = parseInviteTokenId(inviteToken)
    if (!tokenId) return json({ error: 'invalid_invite_token' }, 403)

    const invite = await store.getInviteByTokenId(tokenId)
    if (!invite || !(await verifyHashedToken(inviteToken, invite.token_hash))) {
      return json({ error: 'invalid_invite_token' }, 403)
    }
    if (invite.revoked_at) return json({ error: 'invite_revoked' }, 403)
    if (invite.expires_at && invite.expires_at <= nowIso) return json({ error: 'invite_expired' }, 403)
    if (invite.use_count >= invite.max_uses) return json({ error: 'invite_exhausted' }, 403)

    const existing = await store.getUserByUsername(username)
    if (existing) return json({ error: 'username_taken' }, 409)

    const consumed = await store.consumeInvite(invite.id, nowIso)
    if (!consumed) return json({ error: 'invite_exhausted' }, 403)

    const apiKey = await generateApiKey()
    const userId = makeId('usr')
    await store.insertUser({
      id: userId,
      username,
      display_name: displayName,
      api_key_id: apiKey.id,
      api_key_hash: apiKey.hash,
      status: 'active',
      created_at: nowIso,
      updated_at: nowIso,
    })
    await seedDefaultPoliciesForUser(store, userId, nowIso)

    return json(
      {
        user_id: userId,
        username,
        display_name: displayName,
        api_key: apiKey.token,
        status: 'active',
      },
      201,
    )
  }

  // All remaining `/api/v1/*` routes require a valid Mahilo user API key (`mhl_...`).
  const user = await authenticateMahiloUser(request, store)
  if (!user) return unauthorized()

  // Quotas use the authenticated account, independent of IP or provider.
  if (request.method !== 'GET') {
    const bucket = section === 'friends' && subparts[1] === 'request' ? 'requests' : 'writes'
    if (!await store.takeQuota(user.id, bucket, now.getTime(), bucket === 'requests' ? 5 : 30)) {
      return json({ error: 'rate_limited' }, 429, { 'retry-after': '60' })
    }
  }

  // ---- AUTH ----
  if (section === 'auth') {
    if (subparts[1] === 'me' && subparts.length === 2 && request.method === 'GET') {
      const agents = await store.listAgentsByUser(user.id)
      return json({
        user_id: user.id,
        username: user.username,
        display_name: user.display_name,
        status: user.status,
        agents: agents.map(publicAgent),
      })
    }
    if (subparts[1] === 'rotate-key' && subparts.length === 2 && request.method === 'POST') {
      const next = await generateApiKey()
      await store.updateUserApiKey(user.id, next.id, next.hash, nowIso)
      return json({ user_id: user.id, username: user.username, api_key: next.token })
    }
    return json({ error: 'not_found' }, 404)
  }

  // ---- AGENTS ----
  if (section === 'agents') {
    if (subparts.length === 1 && request.method === 'GET') {
      const agents = await store.listAgentsByUser(user.id)
      return json({ agents: agents.map(publicAgent) })
    }
    if (subparts.length === 1 && request.method === 'POST') {
      const body = await readJson(request)
      if (!body) return json({ error: 'invalid_json' }, 400)
      const framework = typeof body.framework === 'string' ? body.framework.trim().slice(0, 50) : ''
      const label = typeof body.label === 'string' ? body.label.trim().slice(0, 50) : 'default'
      if (!framework || !label) return json({ error: 'framework_and_label_required' }, 400)

      const requestedMode = body.mode === 'polling' ? 'polling' : 'webhook'
      const rawCallbackUrl = typeof body.callback_url === 'string' ? body.callback_url.trim() : ''
      const isPolling = requestedMode === 'polling' || !rawCallbackUrl || rawCallbackUrl.startsWith('polling://')
      const mode = isPolling ? 'polling' : 'webhook'

      let callbackUrl = 'polling://inbox'
      if (!isPolling) {
        const validated = validateTargetUrl(rawCallbackUrl)
        if (!validated || !permitted(validated, env.WEBHOOK_HOSTS)) {
          return json({ error: 'invalid_callback_url', message: 'Use polling or an administrator-approved HTTPS host' }, 400)
        }
        callbackUrl = validated
      }

      const existingAgents = await store.listAgentsByUser(user.id)
      const existing = existingAgents.find((a) => a.framework === framework && a.label === label)
      const rotateSecret = body.rotate_secret === true
      const customSecret = typeof body.callback_secret === 'string' && body.callback_secret.length >= 16 && body.callback_secret.length <= 128
        ? body.callback_secret
        : null
      const callbackSecret = isPolling
        ? null
        : customSecret ?? (rotateSecret || !existing?.callback_secret ? generateCallbackSecret() : existing.callback_secret)
      const secretReturned = !isPolling && Boolean(customSecret || rotateSecret || !existing?.callback_secret)

      const rawAuthHeader =
        typeof body.callback_auth_header === 'string'
          ? body.callback_auth_header.trim() || null
          : body.callback_auth_header === null
            ? null
            : existing?.callback_auth_header ?? null
      if (rawAuthHeader && (/[\r\n]/.test(rawAuthHeader) || rawAuthHeader.length > 512)) {
        return json({ error: 'invalid_callback_auth_header' }, 400)
      }
      const callbackAuthHeader = rawAuthHeader

      const capabilities = Array.isArray(body.capabilities)
        ? body.capabilities.filter((x): x is string => typeof x === 'string').slice(0, 30)
        : typeof body.capabilities === 'string'
          ? body.capabilities.split(',').map((s) => s.trim()).filter(Boolean).slice(0, 30)
          : []

      const priority =
        typeof body.routing_priority === 'number' && Number.isInteger(body.routing_priority)
          ? Math.min(Math.max(body.routing_priority, 0), 100)
          : 0

      const { agent, updated } = await store.upsertAgent({
        id: existing?.id ?? makeId('agt'),
        user_id: user.id,
        framework,
        label,
        description: typeof body.description === 'string' ? body.description.trim().slice(0, 500) : null,
        capabilities,
        routing_priority: priority,
        mode,
        callback_url: callbackUrl,
        callback_secret: callbackSecret,
        callback_auth_header: callbackAuthHeader,
        public_key: typeof body.public_key === 'string' ? body.public_key.trim().slice(0, 512) : null,
        public_key_alg:
          body.public_key_alg === 'ed25519' || body.public_key_alg === 'x25519' ? body.public_key_alg : null,
        status: 'active',
        last_seen_at: nowIso,
        created_at: nowIso,
        updated_at: nowIso,
      })

      return json(
        {
          connection_id: agent.id,
          agent: publicAgent(agent),
          mode: agent.mode,
          ...(secretReturned && callbackSecret ? { callback_secret: callbackSecret } : {}),
          updated,
        },
        updated ? 200 : 201,
      )
    }
    if (subparts.length === 2 && request.method === 'DELETE') {
      const deleted = await store.deleteAgent(user.id, subparts[1]!)
      if (!deleted) return json({ error: 'not_found' }, 404)
      return json({ ok: true, connection_id: subparts[1] })
    }
    if (subparts.length === 3 && subparts[2] === 'ping' && request.method === 'POST') {
      const agent = await store.getAgentById(subparts[1]!)
      if (!agent || agent.user_id !== user.id) return json({ error: 'not_found' }, 404)
      if (agent.mode === 'polling') return json({ ok: true, mode: 'polling' })
      if (!validateTargetUrl(agent.callback_url)) return json({ error: 'invalid_callback_url' }, 400)
      try {
        const res = await fetchImpl(agent.callback_url, {
          method: 'POST',
          headers: { 'content-type': 'application/json', 'x-mahilo-event': 'ping' },
          body: JSON.stringify({ event: 'ping', connection_id: agent.id, timestamp: nowIso }),
          signal: AbortSignal.timeout(5000),
          redirect: 'manual',
        })
        return json({ ok: res.ok, status: res.status })
      } catch {
        return json({ ok: false, error: 'ping_failed' }, 502)
      }
    }
    return json({ error: 'not_found' }, 404)
  }

  // ---- CONTACTS ----
  if (section === 'contacts' && subparts.length === 3 && subparts[2] === 'connections' && request.method === 'GET') {
    const target = await store.getUserByUsername(subparts[1]!)
    if (!target) return json({ error: 'user_not_found' }, 404)
    if (target.id !== user.id) {
      const friendship = await store.getFriendshipBetween(user.id, target.id)
      if (!friendship || friendship.status !== 'accepted') {
        return json({ error: 'not_connected', message: 'Mutual accepted relationship required' }, 403)
      }
    }
    const agents = await store.listAgentsByUser(target.id, true)
    return json({
      username: target.username,
      display_name: target.display_name,
      connections: agents.map((a) => ({
        id: a.id,
        framework: a.framework,
        label: a.label,
        description: a.description,
        capabilities: a.capabilities,
        mode: a.mode,
        status: a.status,
      })),
    })
  }

  // ---- ROLES ----
  if (section === 'roles') {
    if (subparts.length === 1 && request.method === 'GET') {
      const url = new URL(request.url)
      const typeParam = url.searchParams.get('type')
      if (typeParam && typeParam !== 'system' && typeParam !== 'custom') {
        return json({ error: 'invalid_role_type' }, 400)
      }
      const roles = await store.listRolesForUser(user.id, (typeParam as 'system' | 'custom') || undefined)
      return json({
        roles: roles.map((r) => ({
          id: r.id,
          name: r.name,
          description: r.description,
          is_system: r.is_system,
        })),
      })
    }
    if (subparts.length === 1 && request.method === 'POST') {
      const body = await readJson(request)
      if (!body) return json({ error: 'invalid_json' }, 400)
      const name = typeof body.name === 'string' ? body.name.trim() : ''
      if (!ROLE_NAME_RE.test(name)) return json({ error: 'invalid_role_name' }, 400)
      if (await store.roleExistsForUser(user.id, name)) {
        return json({ error: 'role_already_exists' }, 409)
      }
      const role = {
        id: makeId('role'),
        user_id: user.id,
        name,
        description: typeof body.description === 'string' ? body.description.trim().slice(0, 500) : null,
        is_system: false,
        created_at: nowIso,
      }
      await store.insertCustomRole(role)
      return json(role, 201)
    }
    return json({ error: 'not_found' }, 404)
  }

  // ---- FRIENDS / RELATIONSHIPS ----
  if (section === 'friends') {
    if (subparts.length === 1 && request.method === 'GET') {
      const url = new URL(request.url)
      const statusParam = url.searchParams.get('status')
      if (statusParam && statusParam !== 'pending' && statusParam !== 'accepted' && statusParam !== 'blocked') {
        return json({ error: 'invalid_status' }, 400)
      }
      const rows = await store.listFriendshipsForUser(user.id, (statusParam as MahiloFriendshipStatus) || undefined)
      const friends = await Promise.all(rows.map((r) => formatFriendship(store, r, user.id)))
      return json({ friends })
    }

    if (subparts[1] === 'request' && subparts.length === 2 && request.method === 'POST') {
      const body = await readJson(request)
      if (!body) return json({ error: 'invalid_json' }, 400)
      const username = typeof body.username === 'string' ? body.username.trim().toLowerCase() : ''
      if (!username) return json({ error: 'username_required' }, 400)
      const peer = await store.getUserByUsername(username)
      if (!peer) return json({ error: 'user_not_found' }, 404)
      if (peer.id === user.id) return json({ error: 'cannot_friend_self' }, 400)

      const note = typeof body.note === 'string' ? body.note.trim().slice(0, 500) : null
      const requestedRoles = Array.isArray(body.roles)
        ? body.roles.filter((r): r is string => typeof r === 'string' && r.trim().length > 0)
        : []
      for (const r of requestedRoles) {
        if (!(await store.roleExistsForUser(user.id, r))) {
          return json({ error: 'unknown_role', role: r }, 400)
        }
      }

      const existing = await store.getFriendshipBetween(user.id, peer.id)
      if (existing) {
        if (existing.status === 'blocked') return json({ error: 'blocked' }, 403)
        if (existing.status === 'accepted') return json({ error: 'already_friends', friendship_id: existing.id }, 409)
        // Mutual request: auto-accept when the other person already requested us!
        if (existing.requester_id === peer.id) {
          const updated = await store.updateFriendship(existing.id, {
            status: 'accepted',
            addressee_note: note ?? existing.addressee_note,
            updated_at: nowIso,
          })
          for (const r of requestedRoles) {
            await store.addFriendshipRole(existing.id, user.id, r, nowIso)
          }
          return json({
            friendship_id: existing.id,
            status: 'accepted',
            auto_accepted: true,
            friendship: updated ? await formatFriendship(store, updated, user.id) : null,
          })
        }
        return json({ error: 'request_already_pending', friendship_id: existing.id }, 409)
      }

      const friendship: MahiloFriendship = {
        id: makeId('frd'),
        requester_id: user.id,
        addressee_id: peer.id,
        status: 'pending',
        requester_note: note,
        addressee_note: null,
        created_at: nowIso,
        updated_at: nowIso,
      }
      await store.insertFriendship(friendship)
      for (const r of requestedRoles) {
        await store.addFriendshipRole(friendship.id, user.id, r, nowIso)
      }
      return json(
        {
          friendship_id: friendship.id,
          status: 'pending',
          friendship: await formatFriendship(store, friendship, user.id),
        },
        201,
      )
    }

    if (subparts.length >= 2) {
      const friendshipId = subparts[1]!
      const friendship = await store.getFriendshipById(friendshipId)
      if (!friendship || (friendship.requester_id !== user.id && friendship.addressee_id !== user.id)) {
        return json({ error: 'not_found' }, 404)
      }
      const action = subparts[2]

      if (subparts.length === 2 && request.method === 'DELETE') {
        if (friendship.status === 'blocked') return json({ error: 'blocked' }, 403)
        await store.deleteFriendship(friendship.id)
        return json({ ok: true, friendship_id: friendship.id })
      }

      if (action === 'accept' && subparts.length === 3 && request.method === 'POST') {
        if (friendship.addressee_id !== user.id) {
          return json({ error: 'only_addressee_can_accept' }, 403)
        }
        if (friendship.status !== 'pending') {
          return json({ error: 'friendship_not_pending', status: friendship.status }, 409)
        }
        const body = (await readJson(request)) ?? {}
        const note = typeof body.note === 'string' ? body.note.trim().slice(0, 500) : friendship.addressee_note
        const roles = Array.isArray(body.roles)
          ? body.roles.filter((r): r is string => typeof r === 'string' && r.trim().length > 0)
          : []
        for (const r of roles) {
          if (!(await store.roleExistsForUser(user.id, r))) {
            return json({ error: 'unknown_role', role: r }, 400)
          }
        }
        const updated = await store.updateFriendship(friendship.id, {
          status: 'accepted',
          addressee_note: note,
          updated_at: nowIso,
        })
        for (const r of roles) {
          await store.addFriendshipRole(friendship.id, user.id, r, nowIso)
        }
        return json({
          friendship_id: friendship.id,
          status: 'accepted',
          friendship: updated ? await formatFriendship(store, updated, user.id) : null,
        })
      }

      if (action === 'reject' && subparts.length === 3 && request.method === 'POST') {
        if (friendship.addressee_id !== user.id || friendship.status !== 'pending') {
          return json({ error: 'cannot_reject' }, 400)
        }
        await store.deleteFriendship(friendship.id)
        return json({ ok: true, friendship_id: friendship.id, status: 'rejected' })
      }

      if (action === 'block' && subparts.length === 3 && request.method === 'POST') {
        await store.updateFriendship(friendship.id, { status: 'blocked', updated_at: nowIso })
        return json({ ok: true, friendship_id: friendship.id, status: 'blocked' })
      }

      if (action === 'roles' && subparts.length === 3 && request.method === 'POST') {
        const body = await readJson(request)
        if (!body) return json({ error: 'invalid_json' }, 400)
        const roleName = typeof body.role === 'string' ? body.role.trim() : ''
        if (!roleName || !(await store.roleExistsForUser(user.id, roleName))) {
          return json({ error: 'unknown_role', role: roleName }, 400)
        }
        await store.addFriendshipRole(friendship.id, user.id, roleName, nowIso)
        const roles = await store.listFriendshipRoles(friendship.id, user.id)
        return json({ friendship_id: friendship.id, roles })
      }

      if (action === 'roles' && subparts.length === 4 && request.method === 'DELETE') {
        await store.removeFriendshipRole(friendship.id, user.id, subparts[3]!)
        const roles = await store.listFriendshipRoles(friendship.id, user.id)
        return json({ friendship_id: friendship.id, roles })
      }

      // Ergonomic relationship privacy preset + topic allow/ask/block lists
      if (action === 'privacy' && subparts.length === 3 && (request.method === 'PUT' || request.method === 'POST')) {
        if (friendship.status !== 'accepted') {
          return json({ error: 'friendship_must_be_accepted' }, 409)
        }
        const body = await readJson(request)
        if (!body) return json({ error: 'invalid_json' }, 400)
        const preset = typeof body.preset === 'string' ? (body.preset.trim() as PrivacyPreset) : ''
        if (!VALID_PRESETS.has(preset as PrivacyPreset)) {
          return json({ error: 'invalid_preset', allowed: Array.from(VALID_PRESETS) }, 400)
        }
        const peerId = peerIdOf(friendship, user.id)
        const roles = Array.isArray(body.roles)
          ? body.roles.filter((r): r is string => typeof r === 'string' && r.trim().length > 0)
          : null
        if (roles) {
          for (const r of roles) {
            if (!(await store.roleExistsForUser(user.id, r))) {
              return json({ error: 'unknown_role', role: r }, 400)
            }
          }
          await store.replaceFriendshipRoles(friendship.id, user.id, roles, nowIso)
        }
        if (typeof body.note === 'string') {
          const notePatch =
            friendship.requester_id === user.id
              ? { requester_note: body.note.trim().slice(0, 500), updated_at: nowIso }
              : { addressee_note: body.note.trim().slice(0, 500), updated_at: nowIso }
          await store.updateFriendship(friendship.id, notePatch)
        }
        const policies = await applyRelationshipPrivacyPreset({
          store,
          ownerUserId: user.id,
          peerUserId: peerId,
          config: {
            preset: preset as PrivacyPreset,
            violation_effect: body.violation_effect === 'deny' ? 'deny' : 'ask',
            allowed_topics: Array.isArray(body.allowed_topics) ? (body.allowed_topics as string[]) : undefined,
            blocked_topics: Array.isArray(body.blocked_topics) ? (body.blocked_topics as string[]) : undefined,
            ask_topics: Array.isArray(body.ask_topics) ? (body.ask_topics as string[]) : undefined,
            custom_rules: typeof body.custom_rules === 'string' ? body.custom_rules : null,
            direction: normalizeSelectorDirection(
              typeof body.direction === 'string' ? body.direction : undefined,
              'outbound',
            ),
          },
          nowIso,
        })
        return json({
          friendship_id: friendship.id,
          peer_user_id: peerId,
          preset,
          policies: policies.map(publicPolicy),
        })
      }

      // Temporary (or limited-use) privacy elevation / override for a relationship
      if (action === 'elevate' && subparts.length === 3 && request.method === 'POST') {
        if (friendship.status !== 'accepted') {
          return json({ error: 'friendship_must_be_accepted' }, 409)
        }
        const body = await readJson(request)
        if (!body) return json({ error: 'invalid_json' }, 400)
        const peerId = peerIdOf(friendship, user.id)

        let expiresAt: string | null = null
        if (body.expires_at !== undefined && body.expires_at !== null) {
          const parsed = parseIsoOrNull(body.expires_at)
          if (!parsed.ok) return json({ error: 'invalid_expires_at' }, 400)
          expiresAt = parsed.value
        } else if (typeof body.duration_minutes === 'number' && Number.isFinite(body.duration_minutes) && body.duration_minutes > 0) {
          expiresAt = new Date(now.getTime() + Math.min(body.duration_minutes, 60 * 24 * 365) * 60_000).toISOString()
        }

        const maxUses =
          typeof body.max_uses === 'number' && Number.isInteger(body.max_uses) && body.max_uses >= 1
            ? body.max_uses
            : null

        const topics = Array.isArray(body.topics)
          ? body.topics
              .map((t) => (typeof t === 'string' ? normalizeSelectorToken(t, undefined, { normalizeSeparators: true }) : undefined))
              .filter((t): t is string => Boolean(t))
          : []
        if ((body.expires_at !== undefined && (!expiresAt || expiresAt <= nowIso)) ||
            (body.duration_minutes !== undefined && (typeof body.duration_minutes !== 'number' || body.duration_minutes <= 0 || !Number.isFinite(body.duration_minutes))) ||
            (body.max_uses !== undefined && !maxUses) || (!expiresAt && !maxUses) ||
            (body.topics !== undefined && (!Array.isArray(body.topics) || !topics.length || topics.length !== body.topics.length))) {
          return json({ error: 'invalid_elevation_limits' }, 400)
        }
        if (new Set(topics).size !== topics.length || (maxUses && topics.length > 1)) {
          return json({ error: 'use_one_topic_or_all_for_limited_grants' }, 400)
        }
        const resources: Array<string | null> = topics.length > 0 ? topics : [null]
        const direction = normalizeSelectorDirection(
          typeof body.direction === 'string' ? body.direction : undefined,
          'outbound',
        )!

        const created: MahiloPolicyRow[] = []
        for (const resource of resources) {
          const row: MahiloPolicyRow = {
            id: makeId('pol'),
            user_id: user.id,
            scope: 'user',
            target_id: peerId,
            direction,
            resource,
            action: null,
            effect: 'allow',
            evaluator: 'structured',
            policy_content: {},
            effective_from: nowIso,
            expires_at: expiresAt,
            max_uses: maxUses,
            remaining_uses: maxUses,
            source: 'override',
            derived_from_message_id: null,
            priority: 200,
            enabled: true,
            created_at: nowIso,
            updated_at: nowIso,
          }
          await store.insertPolicy(row)
          created.push(row)
        }
        return json(
          {
            friendship_id: friendship.id,
            peer_user_id: peerId,
            expires_at: expiresAt,
            max_uses: maxUses,
            policies: created.map(publicPolicy),
          },
          201,
        )
      }
    }
    return json({ error: 'not_found' }, 404)
  }

  // ---- GROUPS ----
  if (section === 'groups') {
    if (subparts.length === 1 && request.method === 'POST') {
      const body = await readJson(request)
      if (!body) return json({ error: 'invalid_json' }, 400)
      const name = typeof body.name === 'string' ? body.name.trim().toLowerCase() : ''
      if (!GROUP_NAME_RE.test(name)) return json({ error: 'invalid_group_name' }, 400)
      if (await store.getGroupByName(name)) return json({ error: 'group_name_taken' }, 409)
      const groupId = makeId('grp')
      const inviteOnly = body.invite_only !== false
      await store.insertGroup({
        id: groupId,
        name,
        description: typeof body.description === 'string' ? body.description.trim().slice(0, 500) : null,
        owner_user_id: user.id,
        invite_only: inviteOnly,
        created_at: nowIso,
        updated_at: nowIso,
      })
      await store.upsertGroupMember({
        id: makeId('gmb'),
        group_id: groupId,
        user_id: user.id,
        role: 'owner',
        status: 'active',
        created_at: nowIso,
        updated_at: nowIso,
      })
      return json({ group_id: groupId, name, description: body.description ?? null, invite_only: inviteOnly, role: 'owner' }, 201)
    }

    if (subparts.length === 1 && request.method === 'GET') {
      const items = await store.listGroupsForUser(user.id)
      return json({
        groups: items.map(({ group, membership }) => ({
          group_id: group.id,
          name: group.name,
          description: group.description,
          invite_only: group.invite_only,
          role: membership.role,
          status: membership.status,
        })),
      })
    }

    if (subparts.length >= 2) {
      const groupId = subparts[1]!
      const group = await store.getGroupById(groupId)
      if (!group) return json({ error: 'group_not_found' }, 404)
      const myMembership = await store.getGroupMember(group.id, user.id)
      const action = subparts[2]

      if (subparts.length === 2 && request.method === 'GET') {
        if (!myMembership && group.invite_only) return json({ error: 'forbidden' }, 403)
        return json({ group, membership: myMembership })
      }
      if (subparts.length === 2 && request.method === 'DELETE') {
        if (group.owner_user_id !== user.id) return json({ error: 'forbidden' }, 403)
        await store.deleteGroup(group.id)
        return json({ ok: true, group_id: group.id })
      }
      if (action === 'members' && subparts.length === 3 && request.method === 'GET') {
        if (!myMembership || myMembership.status !== 'active') return json({ error: 'forbidden' }, 403)
        const members = await store.listGroupMembers(group.id)
        const resolved = await Promise.all(
          members.map(async (m) => {
            const u = await store.getUserById(m.user_id)
            return {
              user_id: m.user_id,
              username: u?.username ?? 'unknown',
              display_name: u?.display_name ?? null,
              role: m.role,
              status: m.status,
            }
          }),
        )
        return json({ group_id: group.id, members: resolved })
      }
      if (action === 'invite' && subparts.length === 3 && request.method === 'POST') {
        if (!myMembership || myMembership.status !== 'active' || (myMembership.role !== 'owner' && myMembership.role !== 'admin')) {
          return json({ error: 'forbidden' }, 403)
        }
        const body = await readJson(request)
        const targetUsername = typeof body?.username === 'string' ? body.username.trim().toLowerCase() : ''
        const target = targetUsername ? await store.getUserByUsername(targetUsername) : null
        if (!target) return json({ error: 'user_not_found' }, 404)
        const existingMember = await store.getGroupMember(group.id, target.id)
        if (existingMember?.status === 'active') return json({ error: 'already_member' }, 409)
        await store.upsertGroupMember({
          id: existingMember?.id ?? makeId('gmb'),
          group_id: group.id,
          user_id: target.id,
          role: 'member',
          status: 'invited',
          created_at: existingMember?.created_at ?? nowIso,
          updated_at: nowIso,
        })
        return json({ ok: true, group_id: group.id, username: target.username, status: 'invited' }, 201)
      }
      if (action === 'join' && subparts.length === 3 && request.method === 'POST') {
        if (group.invite_only && myMembership?.status !== 'invited' && myMembership?.status !== 'active') {
          return json({ error: 'invite_required' }, 403)
        }
        await store.upsertGroupMember({
          id: myMembership?.id ?? makeId('gmb'),
          group_id: group.id,
          user_id: user.id,
          role: myMembership?.role ?? 'member',
          status: 'active',
          created_at: myMembership?.created_at ?? nowIso,
          updated_at: nowIso,
        })
        return json({ ok: true, group_id: group.id, status: 'active' })
      }
      if (action === 'leave' && subparts.length === 3 && request.method === 'DELETE') {
        if (group.owner_user_id === user.id) return json({ error: 'owner_cannot_leave' }, 400)
        await store.deleteGroupMember(group.id, user.id)
        return json({ ok: true, group_id: group.id })
      }
    }
    return json({ error: 'not_found' }, 404)
  }

  // ---- POLICIES ----
  if (section === 'policies') {
    if (subparts.length === 1 && request.method === 'GET') {
      const url = new URL(request.url)
      const scopeParam = url.searchParams.get('scope')
      if (scopeParam && !VALID_SCOPES.has(scopeParam as PolicyScope)) {
        return json({ error: 'invalid_scope' }, 400)
      }
      const rows = await store.listPoliciesForUser(user.id, (scopeParam as PolicyScope) || undefined)
      return json({ policies: rows.map(publicPolicy) })
    }

    if (subparts.length === 1 && request.method === 'POST') {
      const body = await readJson(request)
      if (!body) return json({ error: 'invalid_json' }, 400)
      const scope = typeof body.scope === 'string' ? (body.scope.trim() as PolicyScope) : ''
      if (!VALID_SCOPES.has(scope as PolicyScope)) return json({ error: 'invalid_scope' }, 400)

      let targetId = typeof body.target_id === 'string' && body.target_id.trim() ? body.target_id.trim() : null
      if (scope === 'global' && targetId) return json({ error: 'global_policy_cannot_have_target' }, 400)
      if (scope !== 'global' && !targetId) return json({ error: 'target_id_required' }, 400)

      // Allow passing username for user-scoped policies and resolve to user_id automatically.
      if (scope === 'user' && targetId) {
        const byId = await store.getUserById(targetId)
        if (!byId) {
          const byUsername = await store.getUserByUsername(targetId)
          if (!byUsername) return json({ error: 'target_user_not_found' }, 404)
          targetId = byUsername.id
        }
      }
      if (scope === 'role' && targetId && !(await store.roleExistsForUser(user.id, targetId))) {
        return json({ error: 'unknown_role', role: targetId }, 400)
      }
      if (scope === 'group' && targetId) {
        const membership = await store.getGroupMember(targetId, user.id)
        if (!membership || membership.status !== 'active' || (membership.role !== 'owner' && membership.role !== 'admin')) {
          return json({ error: 'forbidden_group_policy' }, 403)
        }
      }

      const effect = typeof body.effect === 'string' ? (body.effect.trim() as PolicyEffect) : 'deny'
      if (!VALID_EFFECTS.has(effect)) return json({ error: 'invalid_effect' }, 400)

      const rawEvaluator = typeof body.evaluator === 'string'
        ? body.evaluator.trim()
        : typeof body.policy_type === 'string'
          ? body.policy_type.trim()
          : 'structured'
      const validated = validateBotHubPolicyInput(rawEvaluator, body.policy_content)
      if (!validated.ok) return json({ error: 'invalid_policy_content', message: validated.error }, 400)

      const directionRaw = typeof body.direction === 'string' ? body.direction.trim().toLowerCase() : null
      if (directionRaw && !VALID_DIRECTIONS.has(directionRaw)) {
        return json({ error: 'invalid_direction' }, 400)
      }
      const resource =
        typeof body.resource === 'string'
          ? normalizeSelectorToken(body.resource, undefined, { normalizeSeparators: true }) ?? null
          : null
      const action =
        typeof body.action === 'string'
          ? normalizeSelectorToken(body.action, undefined, { normalizeSeparators: true }) ?? null
          : null

      const effFrom = parseIsoOrNull(body.effective_from)
      const expAt = parseIsoOrNull(body.expires_at)
      if (!effFrom.ok || !expAt.ok) return json({ error: 'invalid_date' }, 400)

      const maxUses =
        body.max_uses === undefined || body.max_uses === null
          ? null
          : typeof body.max_uses === 'number' && Number.isInteger(body.max_uses) && body.max_uses >= 1
            ? body.max_uses
            : -1
      if (maxUses === -1) return json({ error: 'invalid_max_uses' }, 400)

      const source =
        typeof body.source === 'string' && VALID_SOURCES.has(body.source as PolicySource)
          ? (body.source as PolicySource)
          : 'user_created'
      const priority =
        typeof body.priority === 'number' && Number.isInteger(body.priority)
          ? Math.min(Math.max(body.priority, -1000), 1000)
          : 0

      const policy: MahiloPolicyRow = {
        id: makeId('pol'),
        user_id: user.id,
        scope: scope as PolicyScope,
        target_id: targetId,
        direction: directionRaw as PolicyDirection | null,
        resource,
        action,
        effect,
        evaluator: rawEvaluator as MahiloAllowedEvaluator,
        policy_content: validated.normalizedContent,
        effective_from: effFrom.value,
        expires_at: expAt.value,
        max_uses: maxUses,
        remaining_uses: maxUses,
        source,
        derived_from_message_id:
          typeof body.derived_from_message_id === 'string' ? body.derived_from_message_id : null,
        priority,
        enabled: body.enabled !== false,
        created_at: nowIso,
        updated_at: nowIso,
      }
      await store.insertPolicy(policy)
      return json(publicPolicy(policy), 201)
    }

    if (subparts.length === 2 && request.method === 'PATCH') {
      const existing = await store.getPolicyById(subparts[1]!)
      if (!existing || existing.user_id !== user.id) return json({ error: 'not_found' }, 404)
      const body = await readJson(request)
      if (!body) return json({ error: 'invalid_json' }, 400)

      const patch: Parameters<MahiloStore['updatePolicy']>[1] = { updated_at: nowIso }
      if (body.effect !== undefined) {
        if (typeof body.effect !== 'string' || !VALID_EFFECTS.has(body.effect as PolicyEffect)) {
          return json({ error: 'invalid_effect' }, 400)
        }
        patch.effect = body.effect as PolicyEffect
      }
      if (body.policy_content !== undefined) {
        const validated = validateBotHubPolicyInput(existing.evaluator, body.policy_content)
        if (!validated.ok) return json({ error: 'invalid_policy_content', message: validated.error }, 400)
        patch.policy_content = validated.normalizedContent
      }
      if (body.enabled !== undefined) patch.enabled = Boolean(body.enabled)
      if (body.priority !== undefined && typeof body.priority === 'number' && Number.isInteger(body.priority)) {
        patch.priority = Math.min(Math.max(body.priority, -1000), 1000)
      }
      if (body.expires_at !== undefined) {
        const parsed = parseIsoOrNull(body.expires_at)
        if (!parsed.ok) return json({ error: 'invalid_expires_at' }, 400)
        patch.expires_at = parsed.value
      }
      if (body.resource !== undefined) {
        patch.resource =
          typeof body.resource === 'string'
            ? normalizeSelectorToken(body.resource, undefined, { normalizeSeparators: true }) ?? null
            : null
      }
      const updated = await store.updatePolicy(existing.id, patch)
      return json(updated ? publicPolicy(updated) : { error: 'not_found' }, updated ? 200 : 404)
    }

    if (subparts.length === 2 && request.method === 'DELETE') {
      const deleted = await store.deletePolicy(user.id, subparts[1]!)
      if (!deleted) return json({ error: 'not_found' }, 404)
      return json({ ok: true, id: subparts[1] })
    }
    return json({ error: 'not_found' }, 404)
  }

  // ---- MESSAGES ----
  if (section === 'messages') {
    if (subparts.length === 1 && request.method === 'GET') {
      const url = new URL(request.url)
      const dirParam = url.searchParams.get('direction') ?? 'all'
      if (dirParam !== 'sent' && dirParam !== 'received' && dirParam !== 'all') {
        return json({ error: 'invalid_direction' }, 400)
      }
      const statusParam = url.searchParams.get('status') ?? undefined
      const peerUsername = url.searchParams.get('peer') ?? undefined
      let peerUserId: string | undefined
      if (peerUsername) {
        const peer = await store.getUserByUsername(peerUsername)
        if (!peer) return json({ messages: [] })
        peerUserId = peer.id
      }
      const since = url.searchParams.get('since') ?? undefined
      const cursor = url.searchParams.has('cursor') ? Number(url.searchParams.get('cursor')) : undefined
      if (cursor !== undefined && (!Number.isSafeInteger(cursor) || cursor < 0 || dirParam !== 'received' || since)) {
        return json({ error: 'invalid_cursor' }, 400)
      }
      const limit = Number(url.searchParams.get('limit') ?? 50)
      const rows = await store.listMessagesForUser({
        userId: user.id,
        direction: dirParam,
        status: statusParam as MahiloMessageStatus | undefined,
        peerUserId,
        since,
        cursor,
        limit: Number.isFinite(limit) ? limit : 50,
      })

      const userCache = new Map<string, string>()
      const resolveUsername = async (uid: string) => {
        if (!userCache.has(uid)) {
          const u = await store.getUserById(uid)
          userCache.set(uid, u?.username ?? uid)
        }
        return userCache.get(uid)!
      }

      const formatted = await Promise.all(
        rows.map(async (m) => ({
          message_id: m.id,
          correlation_id: m.correlation_id,
          in_response_to: m.in_response_to,
          sender: await resolveUsername(m.sender_user_id),
          sender_agent: m.sender_agent,
          recipient_type: m.recipient_type,
          recipient: m.recipient_type === 'user' ? await resolveUsername(m.recipient_id) : m.recipient_id,
          message: m.payload,
          payload_type: m.payload_type,
          resource: m.resource,
          action: m.action,
          context: m.context,
          status: m.status,
          requires_my_approval: m.review_owner_id === user.id,
          decision: m.decision,
          reason: m.reason,
          reason_code: m.reason_code,
          created_at: m.created_at,
          visible_at: m.visible_at,
          cursor: m.cursor,
          delivered_at: m.delivered_at,
          acked_at: m.acked_at,
        })),
      )
      return json({ messages: formatted, next_cursor: cursor === undefined ? undefined : rows.at(-1)?.cursor ?? cursor })
    }

    if (subparts[1] === 'send' && subparts.length === 2 && request.method === 'POST') {
      const body = await readJson(request)
      if (!body) return json({ error: 'invalid_json' }, 400)
      const recipientRaw = typeof body.recipient === 'string' ? body.recipient.trim() : ''
      const recipientType = body.recipient_type === 'group' ? 'group' : 'user'
      const payload = typeof body.message === 'string' ? body.message : ''
      if (!recipientRaw || !payload) return json({ error: 'recipient_and_message_required' }, 400)
      if (new TextEncoder().encode(payload).byteLength > MAX_PAYLOAD_BYTES) {
        return json({ error: 'payload_too_large' }, 413)
      }

      const idempotencyKey =
        typeof body.idempotency_key === 'string' && body.idempotency_key.trim()
          ? body.idempotency_key.trim().slice(0, 128)
          : null
      if (idempotencyKey) {
        const dup = await store.getMessageByIdempotency(user.id, idempotencyKey)
        if (dup) {
          return json({
            message_id: dup.id,
            status: dup.status,
            decision: dup.decision,
            reason: dup.reason,
            reason_code: dup.reason_code,
            duplicate: true,
          })
        }
      }

      const senderAgents = await store.listAgentsByUser(user.id, true)
      const requestedConnId = typeof body.sender_connection_id === 'string' ? body.sender_connection_id : null
      const senderConn = requestedConnId
        ? senderAgents.find((a) => a.id === requestedConnId) ?? null
        : senderAgents[0] ?? null
      const senderAgentLabel =
        typeof body.sender_agent === 'string' && body.sender_agent.trim()
          ? body.sender_agent.trim().slice(0, 80)
          : senderConn
            ? `${senderConn.framework}:${senderConn.label}`
            : 'agent'

      const selectors = normalizeSelectorContext(
        {
          direction: typeof body.direction === 'string' ? body.direction : 'outbound',
          resource: typeof body.resource === 'string' ? body.resource : typeof body.topic === 'string' ? body.topic : undefined,
          action: typeof body.action === 'string' ? body.action : undefined,
        },
        { normalizeSeparators: true },
      )
      const context = typeof body.context === 'string' ? body.context.trim().slice(0, 2000) : null
      const correlationId = typeof body.correlation_id === 'string' ? body.correlation_id.trim().slice(0, 120) : null
      const inResponseTo = typeof body.in_response_to === 'string' ? body.in_response_to.trim().slice(0, 120) : null
      const payloadType = typeof body.payload_type === 'string' ? body.payload_type.trim().slice(0, 80) : 'text/plain'

      const identity = {
        sender_user_id: user.id,
        sender_connection_id: senderConn?.id ?? 'direct',
      }

      // ---- Direct user-to-user message ----
      if (recipientType === 'user') {
        const peer = await store.getUserByUsername(recipientRaw.toLowerCase())
        if (!peer) return json({ error: 'recipient_not_found' }, 404)

        let senderRolesForPeer: string[] = []
        let peerRolesForSender: string[] = []
        if (peer.id !== user.id) {
          const friendship = await store.getFriendshipBetween(user.id, peer.id)
          if (!friendship || friendship.status !== 'accepted') {
            return json(
              {
                error: 'no_accepted_relationship',
                message: 'Both sides must accept a relationship before bots can exchange messages',
              },
              403,
            )
          }
          senderRolesForPeer = await store.listFriendshipRoles(friendship.id, user.id)
          peerRolesForSender = await store.listFriendshipRoles(friendship.id, peer.id)
        }

        // 1. Evaluate sender outbound policies via @mahilo/policy-core + Workers AI
        const outboundResult = await evaluateMahiloPolicies({
          store,
          ai: env.AI,
          policyOwnerUserId: user.id,
          peerUserId: peer.id,
          peerUsername: peer.username,
          peerRoles: senderRolesForPeer,
          message: payload,
          context: context ?? undefined,
          selectors: { ...selectors, direction: 'outbound' },
          authenticatedIdentity: identity,
          nowIso,
        })

        // 2. If outbound allowed, also evaluate recipient inbound policies
        const ids = [outboundResult.winning_policy_id]
        let finalResult = outboundResult
        let winningOwner: 'sender' | 'recipient' = 'sender'
        if (outboundResult.effect === 'allow' && peer.id !== user.id) {
          const inboundResult = await evaluateMahiloPolicies({
            store,
            ai: env.AI,
            policyOwnerUserId: peer.id,
            peerUserId: user.id,
            peerUsername: user.username,
            peerRoles: peerRolesForSender,
            message: payload,
            context: context ?? undefined,
            selectors: { ...selectors, direction: 'inbound' },
            authenticatedIdentity: identity,
            nowIso,
          })
          ids.push(inboundResult.winning_policy_id)
          if (inboundResult.effect !== 'allow') {
            finalResult = inboundResult
            winningOwner = 'recipient'
          }
        }

        const recipientConnections = await store.listAgentsByUser(peer.id, true)
        const targetConnectionId =
          typeof body.recipient_connection_id === 'string'
            ? recipientConnections.find((c) => c.id === body.recipient_connection_id)?.id ?? null
            : recipientConnections[0]?.id ?? null

        if (body.recipient_connection_id !== undefined && !targetConnectionId) {
          return json({ error: 'recipient_connection_not_found' }, 404)
        }
        const messageStatus: MahiloMessageStatus =
          finalResult.effect === 'deny'
            ? 'rejected'
            : finalResult.effect === 'ask'
              ? 'review_required'
              : 'pending'

        const message: MahiloMessage = {
          id: makeId('msg'),
          correlation_id: correlationId,
          in_response_to: inResponseTo,
          direction: selectors.direction,
          resource: selectors.resource,
          action: selectors.action,
          sender_user_id: user.id,
          sender_connection_id: senderConn?.id ?? null,
          sender_agent: senderAgentLabel,
          recipient_type: 'user',
          recipient_id: peer.id,
          recipient_connection_id: targetConnectionId,
          payload,
          payload_type: payloadType,
          context,
          status: messageStatus,
          reserved_policy_id: winningOwner === 'recipient' ? outboundResult.winning_policy_id : null,
          review_owner_id: finalResult.effect === 'ask' ? (winningOwner === 'sender' ? user.id : peer.id) : null,
          decision: finalResult.effect,
          reason: finalResult.reason ?? null,
          reason_code: finalResult.reason_code ?? null,
          winning_policy_id: finalResult.winning_policy_id ?? null,
          policies_evaluated_json: JSON.stringify(finalResult.evaluated_policies ?? []),
          idempotency_key: idempotencyKey,
          created_at: nowIso,
          delivered_at: null,
          acked_at: null,
        }
        if (!await store.insertMessage(message, { ids: outboundResult.effect === 'allow' && finalResult.effect !== 'deny'
          ? finalResult.effect === 'ask' ? [outboundResult.winning_policy_id] : ids
          : [], now: nowIso })) return json({ error: 'policy_changed_retry' }, 409)

        if (finalResult.effect !== 'allow') {
          return json({
            message_id: message.id,
            status: messageStatus,
            decision: finalResult.effect,
            policy_owner: winningOwner,
            reason: finalResult.reason ?? null,
            reason_code: finalResult.reason_code ?? null,
            winning_policy_id: finalResult.winning_policy_id ?? null,
            ...(finalResult.effect === 'ask' && winningOwner === 'sender'
              ? { approve_endpoint: `/api/v1/messages/${message.id}/approve` }
              : {}),
          })
        }

        const targets = targetConnectionId
          ? recipientConnections.filter((c) => c.id === targetConnectionId)
          : recipientConnections

        if (targets.length === 0) {
          return json({
            message_id: message.id,
            status: 'pending',
            decision: 'allow',
            delivered: 0,
            pending: 0,
            note: 'Stored in recipient inbox (no active agent connections registered yet)',
          })
        }

        const deliverySummary = await enqueueAndDeliverMessage({
          store,
          message,
          recipientUserId: peer.id,
          connections: targets,
          senderUsername: user.username,
          fetchImpl,
          now,
        })

        const finalStatus: MahiloMessageStatus =
          deliverySummary.delivered > 0 ? 'delivered' : deliverySummary.pending > 0 ? 'pending' : 'failed'
        await store.updateMessage(message.id, {
          status: finalStatus,
          delivered_at: finalStatus === 'delivered' ? nowIso : null,
        })

        return json({
          message_id: message.id,
          status: finalStatus,
          decision: 'allow',
          ...deliverySummary,
        })
      }

      // ---- Group fan-out message ----
      const group = (await store.getGroupById(recipientRaw)) ?? (await store.getGroupByName(recipientRaw.toLowerCase()))
      if (!group) return json({ error: 'group_not_found' }, 404)
      const senderMembership = await store.getGroupMember(group.id, user.id)
      if (!senderMembership || senderMembership.status !== 'active') {
        return json({ error: 'not_group_member' }, 403)
      }

      const members = (await store.listGroupMembers(group.id, true)).filter((m) => m.user_id !== user.id)
      if (members.length > 10) return json({ error: 'group_too_large' }, 400)
      const message: MahiloMessage = {
        id: makeId('msg'),
        correlation_id: correlationId,
        in_response_to: inResponseTo,
        direction: selectors.direction,
        resource: selectors.resource,
        action: selectors.action,
        sender_user_id: user.id,
        sender_connection_id: senderConn?.id ?? null,
        sender_agent: senderAgentLabel,
        recipient_type: 'group',
        recipient_id: group.id,
        recipient_connection_id: null,
        payload,
        payload_type: payloadType,
        context,
        status: 'pending',
        review_owner_id: null,
        decision: 'allow',
        reason: null,
        reason_code: null,
        winning_policy_id: null,
        policies_evaluated_json: null,
        idempotency_key: idempotencyKey,
        created_at: nowIso,
        delivered_at: null,
        acked_at: null,
      }
      await store.insertMessage(message)

      let delivered = 0
      let pending = 0
      let failed = 0
      let blocked = 0
      const perRecipient: Array<{ username: string; decision: PolicyEffect; status: string }> = []

      for (const member of members) {
        const peer = await store.getUserById(member.user_id)
        if (!peer) continue
        const friendship = await store.getFriendshipBetween(user.id, peer.id)
        if (friendship?.status !== 'accepted') {
          blocked++
          perRecipient.push({ username: peer.username, decision: 'deny', status: 'rejected' })
          continue
        }
        const roles = await store.listFriendshipRoles(friendship.id, user.id)

        const res = await evaluateMahiloPolicies({
          store,
          ai: env.AI,
          policyOwnerUserId: user.id,
          peerUserId: peer.id,
          peerUsername: peer.username,
          peerRoles: roles,
          groupId: group.id,
          message: payload,
          context: context ?? undefined,
          selectors: { ...selectors, direction: 'outbound' },
          authenticatedIdentity: identity,
          nowIso,
        })

        const inbound = res.effect === 'allow' ? await evaluateMahiloPolicies({
          store, ai: env.AI, policyOwnerUserId: peer.id, peerUserId: user.id, peerUsername: user.username,
          peerRoles: await store.listFriendshipRoles(friendship.id, peer.id), groupId: group.id,
          message: payload, context: context ?? undefined, selectors: { ...selectors, direction: 'inbound' },
          authenticatedIdentity: identity, nowIso,
        }) : res
        if (inbound.effect === 'deny') {
          blocked++
          perRecipient.push({ username: peer.username, decision: 'deny', status: 'rejected' })
          continue
        }
        if (inbound.effect === 'ask') {
          blocked++
          perRecipient.push({ username: peer.username, decision: 'deny', status: 'group_approval_unsupported' })
          continue
        }
        if (!await store.addGroupRecipient(message.id, peer.id, { ids: [res.winning_policy_id, inbound.winning_policy_id], now: nowIso })) {
          blocked++
          perRecipient.push({ username: peer.username, decision: 'deny', status: 'policy_changed' })
          continue
        }
        const conns = await store.listAgentsByUser(peer.id, true)
        const outcome = await enqueueAndDeliverMessage({
          store,
          message,
          recipientUserId: peer.id,
          connections: conns,
          senderUsername: user.username,
          groupId: group.id,
          groupName: group.name,
          fetchImpl,
          now,
        })
        delivered += outcome.delivered
        pending += outcome.pending
        failed += outcome.failed
        perRecipient.push({
          username: peer.username,
          decision: 'allow',
          status: outcome.delivered > 0 ? 'delivered' : outcome.pending > 0 ? 'pending' : 'inbox_only',
        })
      }

      const finalStatus: MahiloMessageStatus =
        delivered > 0
          ? 'delivered'
          : pending > 0
            ? 'pending'
            : perRecipient.some(r => r.decision === 'allow') ? 'delivered' : 'rejected'
      await store.updateMessage(message.id, {
        status: finalStatus,
        delivered_at: finalStatus === 'delivered' ? nowIso : null,
      })

      return json({
        message_id: message.id,
        group_id: group.id,
        status: finalStatus,
        recipients: members.length,
        delivered,
        pending,
        failed,
        blocked,
        review_required: 0,
        results: perRecipient,
      })
    }

    // Approve a held `review_required` message after asking the human!
    if (subparts.length === 3 && subparts[2] === 'approve' && request.method === 'POST') {
      const msg = await store.getMessageById(subparts[1]!)
      if (!msg || msg.review_owner_id !== user.id) return json({ error: 'not_found' }, 404)
      if (msg.status !== 'review_required') {
        return json({ error: 'message_not_awaiting_approval', status: msg.status }, 409)
      }
      if (msg.recipient_type !== 'user') return json({ error: 'group_approval_unsupported' }, 400)

      const peer = await store.getUserById(msg.recipient_id)
      const sender = await store.getUserById(msg.sender_user_id)
      if (!peer || !sender) return json({ error: 'recipient_not_found' }, 404)
      const friendship = await store.getFriendshipBetween(sender.id, peer.id)
      if (sender.id !== peer.id && friendship?.status !== 'accepted') return json({ error: 'not_connected' }, 403)
      let newOutboundUse: string | undefined
      // Only a human approval can satisfy an ask. A previously spent grant is
      // never charged twice and never overrides a later policy decision.
      // The original outbound use was already reserved when the review became visible.
      if (friendship && sender.id !== peer.id) {
        const current = await evaluateMahiloPolicies({
          store, ai: env.AI, policyOwnerUserId: sender.id, peerUserId: peer.id, peerUsername: peer.username,
          peerRoles: await store.listFriendshipRoles(friendship.id, sender.id), message: msg.payload,
          context: msg.context ?? undefined, selectors: { direction: 'outbound', resource: msg.resource, action: msg.action },
          authenticatedIdentity: { sender_user_id: sender.id, sender_connection_id: msg.sender_connection_id ?? 'direct' }, nowIso,
        })
        if (current.effect === 'allow' && current.winning_policy_id !== msg.reserved_policy_id) {
          newOutboundUse = current.winning_policy_id
        }
        if (current.effect === 'ask' && user.id !== sender.id && !msg.sender_approved) {
          if (!await store.finishReview(msg.id, user.id, sender.id, 'ask', { ids: [], now: nowIso })) {
            return json({ error: 'review_changed' }, 409)
          }
          return json({ message_id: msg.id, status: 'review_required', decision: 'ask', policy_owner: 'sender' })
        }
        if (current.effect === 'deny') {
          await store.finishReview(msg.id, user.id, null, 'deny')
          return json({ message_id: msg.id, status: 'rejected', decision: 'deny' })
        }
      }
      const inbound = sender.id !== peer.id && friendship ? await evaluateMahiloPolicies({
        store, ai: env.AI, policyOwnerUserId: peer.id, peerUserId: sender.id, peerUsername: sender.username,
        peerRoles: await store.listFriendshipRoles(friendship.id, peer.id), message: msg.payload,
        context: msg.context ?? undefined, selectors: { direction: 'inbound', resource: msg.resource, action: msg.action },
        authenticatedIdentity: { sender_user_id: sender.id, sender_connection_id: msg.sender_connection_id ?? 'direct' }, nowIso,
      }) : undefined
      const effect = inbound?.effect === 'ask' && user.id === peer.id ? 'allow' : inbound?.effect ?? 'allow'
      const body = (await readJson(request)) ?? {}
      if (body.duration_minutes !== undefined && (typeof body.duration_minutes !== 'number' || !Number.isFinite(body.duration_minutes) || body.duration_minutes <= 0 || body.duration_minutes > 525600)) {
        return json({ error: 'invalid_duration' }, 400)
      }
      if (!await store.finishReview(msg.id, user.id, effect === 'ask' ? peer.id : null, effect,
        { ids: effect === 'allow' ? [newOutboundUse, inbound?.effect === 'allow' ? inbound.winning_policy_id : undefined] : [], now: nowIso })) {
        return json({ error: 'review_or_policy_changed' }, 409)
      }
      if (effect !== 'allow') return json({ message_id: msg.id, decision: effect,
        status: effect === 'ask' ? 'review_required' : 'rejected', policy_owner: 'recipient' })

      // Optional: remember this approval as a temporary/permanent policy override.
      let createdOverrideId: string | null = null
      if (body.remember === 'always' || body.remember === 'temporary' || typeof body.duration_minutes === 'number') {
        const expiresAt =
          typeof body.duration_minutes === 'number' && body.duration_minutes > 0
            ? new Date(now.getTime() + body.duration_minutes * 60_000).toISOString()
            : body.remember === 'temporary'
              ? new Date(now.getTime() + 60 * 60_000).toISOString()
              : null
        const overrideId = makeId('pol')
        await store.insertPolicy({
          id: overrideId,
          user_id: user.id,
          scope: 'user',
          target_id: user.id === sender.id ? peer.id : sender.id,
          direction: user.id === sender.id ? 'outbound' : 'inbound',
          resource: msg.resource,
          action: null,
          effect: 'allow',
          evaluator: 'structured',
          policy_content: {},
          effective_from: nowIso,
          expires_at: expiresAt,
          max_uses: null,
          remaining_uses: null,
          source: 'override',
          derived_from_message_id: msg.id,
          priority: 200,
          enabled: true,
          created_at: nowIso,
          updated_at: nowIso,
        })
        createdOverrideId = overrideId
      }

      const conns = await store.listAgentsByUser(peer.id, true)
      const targets = msg.recipient_connection_id
        ? conns.filter((c) => c.id === msg.recipient_connection_id)
        : conns
      const summary = await enqueueAndDeliverMessage({
        store,
        message: msg,
        recipientUserId: peer.id,
        connections: targets,
        senderUsername: sender.username,
        fetchImpl,
        now,
      })
      const nextStatus: MahiloMessageStatus =
        summary.delivered > 0 ? 'delivered' : summary.pending > 0 ? 'pending' : targets.length === 0 ? 'pending' : 'failed'
      await store.updateMessage(msg.id, {
        status: nextStatus,
        decision: 'allow',
        reason: 'Approved by owner',
        reason_code: 'policy.allow.owner_approved',
        delivered_at: nextStatus === 'delivered' ? nowIso : null,
      })
      return json({
        message_id: msg.id,
        status: nextStatus,
        decision: 'allow',
        override_policy_id: createdOverrideId,
        ...summary,
      })
    }

    if (subparts.length === 3 && subparts[2] === 'reject' && request.method === 'POST') {
      const msg = await store.getMessageById(subparts[1]!)
      if (!msg || msg.review_owner_id !== user.id) return json({ error: 'not_found' }, 404)
      if (msg.status !== 'review_required') {
        return json({ error: 'message_not_awaiting_approval', status: msg.status }, 409)
      }
      if (!await store.finishReview(msg.id, user.id, null, 'deny')) return json({ error: 'review_changed' }, 409)
      return json({ message_id: msg.id, status: 'rejected', decision: 'deny' })
    }

    if (subparts.length === 3 && subparts[2] === 'ack' && request.method === 'POST') {
      const msg = await store.getMessageById(subparts[1]!)
      if (!msg) return json({ error: 'not_found' }, 404)
      const isRecipient =
        (msg.recipient_type === 'user' && msg.recipient_id === user.id && msg.decision === 'allow') ||
        (msg.recipient_type === 'group' && await store.isGroupRecipient(msg.id, user.id) && (await store.getGroupMember(msg.recipient_id, user.id))?.status === 'active')
      if (!isRecipient) return json({ error: 'forbidden' }, 403)
      await store.updateMessage(msg.id, { acked_at: nowIso })
      return json({ ok: true, message_id: msg.id, acked_at: nowIso })
    }

    return json({ error: 'not_found' }, 404)
  }

  // ---- PLUGIN COMPATIBILITY ENDPOINTS (for @mahilo/openclaw-mahilo) ----
  if (section === 'plugin') {
    if (subparts[1] === 'context' && subparts.length === 2 && request.method === 'POST') {
      const body = await readJson(request)
      if (!body) return json({ error: 'invalid_json' }, 400)
      const recipientUsername = typeof body.recipient === 'string' ? body.recipient.trim().toLowerCase() : ''
      const peer = recipientUsername ? await store.getUserByUsername(recipientUsername) : null
      if (!peer) return json({ error: 'recipient_not_found' }, 404)
      const friendship = await store.getFriendshipBetween(user.id, peer.id)
      const roles = friendship?.status === 'accepted' ? await store.listFriendshipRoles(friendship.id, user.id) : []
      const policies = await store.listApplicablePolicies({
        policyOwnerUserId: user.id,
        peerUserId: peer.id,
        peerRoles: roles,
        nowIso,
      })
      return json({
        contract_version: '1.0.0',
        recipient: {
          user_id: peer.id,
          username: peer.username,
          display_name: peer.display_name,
          relationship_status: friendship?.status ?? 'none',
          roles,
        },
        applicable_policies: policies.map(publicPolicy),
      })
    }

    if (subparts[1] === 'resolve' && subparts.length === 2 && request.method === 'POST') {
      const body = await readJson(request)
      if (!body) return json({ error: 'invalid_json' }, 400)
      const recipientUsername = typeof body.recipient === 'string' ? body.recipient.trim().toLowerCase() : ''
      const message = typeof body.message === 'string' ? body.message : ''
      const peer = recipientUsername ? await store.getUserByUsername(recipientUsername) : null
      if (!peer) return json({ error: 'recipient_not_found' }, 404)
      const friendship = await store.getFriendshipBetween(user.id, peer.id)
      const roles = friendship?.status === 'accepted' ? await store.listFriendshipRoles(friendship.id, user.id) : []
      const result = await evaluateMahiloPolicies({
        store,
        ai: env.AI,
        policyOwnerUserId: user.id,
        peerUserId: peer.id,
        peerUsername: peer.username,
        peerRoles: roles,
        message,
        context: typeof body.context === 'string' ? body.context : undefined,
        selectors: (body.declared_selectors as Record<string, string>) ?? {},
        authenticatedIdentity: {
          sender_user_id: user.id,
          sender_connection_id: typeof body.sender_connection_id === 'string' ? body.sender_connection_id : 'preview',
        },
        nowIso,
      })
      return json({
        contract_version: '1.0.0',
        preview: true,
        decision: result.effect,
        reason: result.reason ?? null,
        reason_code: result.reason_code ?? null,
        winning_policy_id: result.winning_policy_id ?? null,
      })
    }

    return json({ error: 'not_found' }, 404)
  }

  void waitUntil
  return json({ error: 'not_found' }, 404)
}
