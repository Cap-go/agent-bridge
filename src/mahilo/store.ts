import { makeId } from './crypto'
import type {
  DueMahiloDelivery,
  MahiloAgent,
  MahiloAllowedEvaluator,
  MahiloDelivery,
  MahiloFriendship,
  MahiloFriendshipStatus,
  MahiloGroup,
  MahiloGroupMember,
  MahiloInvite,
  MahiloMessage,
  MahiloMessageStatus,
  MahiloPolicyRow,
  MahiloRole,
  MahiloStore,
  MahiloUser,
} from './types'
import type { PolicyDirection, PolicyEffect, PolicyScope, PolicySource } from './policy-core/index'

function str(v: unknown): string {
  return String(v ?? '')
}

function nullableStr(v: unknown): string | null {
  return v == null ? null : String(v)
}

function nullableNum(v: unknown): number | null {
  return v == null ? null : Number(v)
}

function parseCapabilities(raw: unknown): string[] {
  if (typeof raw !== 'string') return []
  try {
    const parsed = JSON.parse(raw)
    return Array.isArray(parsed) ? parsed.filter((x): x is string => typeof x === 'string') : []
  } catch {
    return []
  }
}

function parsePolicyContent(raw: unknown, evaluator: string): unknown {
  if (typeof raw !== 'string') return raw
  if (evaluator === 'structured') {
    try {
      return JSON.parse(raw)
    } catch {
      return {}
    }
  }
  return raw
}

function userFromRow(row: Record<string, unknown>): MahiloUser {
  return {
    id: str(row.id),
    username: str(row.username),
    display_name: nullableStr(row.display_name),
    api_key_id: str(row.api_key_id),
    api_key_hash: str(row.api_key_hash),
    status: str(row.status) as MahiloUser['status'],
    created_at: str(row.created_at),
    updated_at: str(row.updated_at),
  }
}

function inviteFromRow(row: Record<string, unknown>): MahiloInvite {
  return {
    id: str(row.id),
    token_id: str(row.token_id),
    token_hash: str(row.token_hash),
    note: nullableStr(row.note),
    max_uses: Number(row.max_uses ?? 1),
    use_count: Number(row.use_count ?? 0),
    expires_at: nullableStr(row.expires_at),
    revoked_at: nullableStr(row.revoked_at),
    created_by: nullableStr(row.created_by),
    created_at: str(row.created_at),
  }
}

function agentFromRow(row: Record<string, unknown>): MahiloAgent {
  return {
    id: str(row.id),
    user_id: str(row.user_id),
    framework: str(row.framework),
    label: str(row.label),
    description: nullableStr(row.description),
    capabilities: parseCapabilities(row.capabilities_json),
    routing_priority: Number(row.routing_priority ?? 0),
    mode: str(row.mode) === 'polling' ? 'polling' : 'webhook',
    callback_url: str(row.callback_url),
    callback_secret: nullableStr(row.callback_secret),
    callback_auth_header: nullableStr(row.callback_auth_header),
    public_key: nullableStr(row.public_key),
    public_key_alg: nullableStr(row.public_key_alg),
    status: str(row.status) === 'inactive' ? 'inactive' : 'active',
    last_seen_at: nullableStr(row.last_seen_at),
    created_at: str(row.created_at),
    updated_at: str(row.updated_at),
  }
}

function friendshipFromRow(row: Record<string, unknown>): MahiloFriendship {
  return {
    id: str(row.id),
    requester_id: str(row.requester_id),
    addressee_id: str(row.addressee_id),
    status: str(row.status) as MahiloFriendshipStatus,
    requester_note: nullableStr(row.requester_note),
    addressee_note: nullableStr(row.addressee_note),
    created_at: str(row.created_at),
    updated_at: str(row.updated_at),
  }
}

function roleFromRow(row: Record<string, unknown>): MahiloRole {
  return {
    id: str(row.id),
    user_id: nullableStr(row.user_id),
    name: str(row.name),
    description: nullableStr(row.description),
    is_system: Number(row.is_system ?? 0) === 1,
    created_at: str(row.created_at),
  }
}

function groupFromRow(row: Record<string, unknown>): MahiloGroup {
  return {
    id: str(row.id),
    name: str(row.name),
    description: nullableStr(row.description),
    owner_user_id: str(row.owner_user_id),
    invite_only: Number(row.invite_only ?? 1) === 1,
    created_at: str(row.created_at),
    updated_at: str(row.updated_at),
  }
}

function groupMemberFromRow(row: Record<string, unknown>): MahiloGroupMember {
  return {
    id: str(row.id),
    group_id: str(row.group_id),
    user_id: str(row.user_id),
    role: str(row.role) as MahiloGroupMember['role'],
    status: str(row.status) as MahiloGroupMember['status'],
    created_at: str(row.created_at),
    updated_at: str(row.updated_at),
  }
}

function policyFromRow(row: Record<string, unknown>): MahiloPolicyRow {
  const evaluator = (str(row.evaluator) === 'llm' ? 'llm' : 'structured') as MahiloAllowedEvaluator
  return {
    id: str(row.id),
    user_id: str(row.user_id),
    scope: str(row.scope) as PolicyScope,
    target_id: nullableStr(row.target_id),
    direction: nullableStr(row.direction) as PolicyDirection | null,
    resource: nullableStr(row.resource),
    action: nullableStr(row.action),
    effect: str(row.effect) as PolicyEffect,
    evaluator,
    policy_content: parsePolicyContent(row.policy_content, evaluator),
    effective_from: nullableStr(row.effective_from),
    expires_at: nullableStr(row.expires_at),
    max_uses: nullableNum(row.max_uses),
    remaining_uses: nullableNum(row.remaining_uses),
    source: str(row.source || 'user_created') as PolicySource,
    derived_from_message_id: nullableStr(row.derived_from_message_id),
    priority: Number(row.priority ?? 0),
    enabled: Number(row.enabled ?? 1) === 1,
    created_at: str(row.created_at),
    updated_at: str(row.updated_at),
  }
}

function messageFromRow(row: Record<string, unknown>): MahiloMessage {
  return {
    id: str(row.id),
    correlation_id: nullableStr(row.correlation_id),
    in_response_to: nullableStr(row.in_response_to),
    direction: str(row.direction || 'outbound') as PolicyDirection,
    resource: str(row.resource || 'message.general'),
    action: str(row.action || 'share'),
    sender_user_id: str(row.sender_user_id),
    sender_connection_id: nullableStr(row.sender_connection_id),
    sender_agent: str(row.sender_agent),
    recipient_type: str(row.recipient_type) === 'group' ? 'group' : 'user',
    recipient_id: str(row.recipient_id),
    recipient_connection_id: nullableStr(row.recipient_connection_id),
    payload: str(row.payload),
    payload_type: str(row.payload_type || 'text/plain'),
    context: nullableStr(row.context),
    status: str(row.status) as MahiloMessageStatus,
    decision: str(row.decision || 'allow') as PolicyEffect,
    reason: nullableStr(row.reason),
    reason_code: nullableStr(row.reason_code),
    cursor: nullableNum(row.inbox_seq) ?? undefined,
    sender_approved: Number(row.sender_approved) === 1,
    reserved_policy_id: nullableStr(row.reserved_policy_id),
    visible_at: str(row.visible_at || row.created_at),
    review_owner_id: nullableStr(row.review_owner_id),
    winning_policy_id: nullableStr(row.winning_policy_id),
    policies_evaluated_json: nullableStr(row.policies_evaluated_json),
    idempotency_key: nullableStr(row.idempotency_key),
    created_at: str(row.created_at),
    delivered_at: nullableStr(row.delivered_at),
    acked_at: nullableStr(row.acked_at),
  }
}

function deliveryFromRow(row: Record<string, unknown>): MahiloDelivery {
  return {
    id: str(row.id),
    message_id: str(row.message_id),
    recipient_user_id: str(row.recipient_user_id),
    connection_id: str(row.connection_id),
    group_id: nullableStr(row.group_id),
    status: str(row.status) as MahiloDelivery['status'],
    attempts: Number(row.attempts ?? 0),
    max_attempts: Number(row.max_attempts ?? 6),
    next_attempt_at: str(row.next_attempt_at),
    last_error: nullableStr(row.last_error),
    last_status: nullableNum(row.last_status),
    created_at: str(row.created_at),
    updated_at: str(row.updated_at),
  }
}

function serializePolicyContent(content: unknown, evaluator: MahiloAllowedEvaluator): string {
  if (evaluator === 'llm') return typeof content === 'string' ? content : JSON.stringify(content)
  return typeof content === 'string' ? content : JSON.stringify(content ?? {})
}

export function createD1MahiloStore(db: D1Database): MahiloStore {
  // D1 batch is transactional. Only spend uses if the guarded insert/update won.
  async function accept(sql: string, args: unknown[], uses?: import('./types').PolicyUses) {
    const ids = [...new Set(uses?.ids.filter((id): id is string => !!id))]
    const join = sql.startsWith('UPDATE') ? ' AND ' : ' WHERE '
    if (!uses || !ids.length) return (await db.prepare(sql).bind(...args).run()).meta.changes > 0
    const slots = ids.map(() => '?').join(',')
    const guard = `(SELECT COUNT(*) FROM mahilo_policies WHERE id IN (${slots}) AND enabled = 1
      AND (remaining_uses IS NULL OR remaining_uses > 0) AND (expires_at IS NULL OR expires_at > ?)) = ?`
    const [result] = await db.batch([
      db.prepare(sql + join + guard).bind(...args, ...ids, uses.now, ids.length),
      db.prepare(`UPDATE mahilo_policies SET remaining_uses = remaining_uses - 1, updated_at = ?
        WHERE changes() = 1 AND id IN (${slots}) AND remaining_uses IS NOT NULL`).bind(uses.now, ...ids),
    ])
    return result!.meta.changes > 0
  }

  const policyStatement = (policy: MahiloPolicyRow) => db
        .prepare(
          `INSERT INTO mahilo_policies (
             id, user_id, scope, target_id, direction, resource, action, effect, evaluator,
             policy_content, effective_from, expires_at, max_uses, remaining_uses, source,
             derived_from_message_id, priority, enabled, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          policy.id,
          policy.user_id,
          policy.scope,
          policy.target_id,
          policy.direction,
          policy.resource,
          policy.action,
          policy.effect,
          policy.evaluator,
          serializePolicyContent(policy.policy_content, policy.evaluator),
          policy.effective_from,
          policy.expires_at,
          policy.max_uses,
          policy.remaining_uses,
          policy.source,
          policy.derived_from_message_id,
          policy.priority,
          policy.enabled ? 1 : 0,
          policy.created_at ?? policy.updated_at,
          policy.updated_at,
        )

  return {
    async insertInvite(invite) {
      await db
        .prepare(
          `INSERT INTO mahilo_invites (id, token_id, token_hash, note, max_uses, use_count, expires_at, revoked_at, created_by, created_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          invite.id,
          invite.token_id,
          invite.token_hash,
          invite.note,
          invite.max_uses,
          invite.use_count,
          invite.expires_at,
          invite.revoked_at,
          invite.created_by,
          invite.created_at,
        )
        .run()
    },

    async listInvites() {
      const res = await db
        .prepare('SELECT * FROM mahilo_invites ORDER BY created_at DESC LIMIT 200')
        .all<Record<string, unknown>>()
      return (res.results ?? []).map(inviteFromRow)
    },

    async getInviteByTokenId(tokenId) {
      const row = await db
        .prepare('SELECT * FROM mahilo_invites WHERE token_id = ? LIMIT 1')
        .bind(tokenId)
        .first<Record<string, unknown>>()
      return row ? inviteFromRow(row) : null
    },

    async consumeInvite(inviteId, nowIso) {
      const res = await db
        .prepare(
          `UPDATE mahilo_invites
           SET use_count = use_count + 1
           WHERE id = ?
             AND revoked_at IS NULL
             AND use_count < max_uses
             AND (expires_at IS NULL OR expires_at > ?)`,
        )
        .bind(inviteId, nowIso)
        .run()
      return Number(res.meta?.changes ?? 0) > 0
    },

    async revokeInvite(inviteId, nowIso) {
      const res = await db
        .prepare('UPDATE mahilo_invites SET revoked_at = ? WHERE id = ? AND revoked_at IS NULL')
        .bind(nowIso, inviteId)
        .run()
      return Number(res.meta?.changes ?? 0) > 0
    },

    async insertUser(user) {
      await db
        .prepare(
          `INSERT INTO mahilo_users (id, username, display_name, api_key_id, api_key_hash, status, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          user.id,
          user.username,
          user.display_name,
          user.api_key_id,
          user.api_key_hash,
          user.status,
          user.created_at,
          user.updated_at,
        )
        .run()
    },

    async getUserById(id) {
      const row = await db
        .prepare('SELECT * FROM mahilo_users WHERE id = ? LIMIT 1')
        .bind(id)
        .first<Record<string, unknown>>()
      return row ? userFromRow(row) : null
    },

    async getUserByUsername(username) {
      const row = await db
        .prepare('SELECT * FROM mahilo_users WHERE username = ? LIMIT 1')
        .bind(username.toLowerCase())
        .first<Record<string, unknown>>()
      return row ? userFromRow(row) : null
    },

    async getUserByApiKeyId(keyId) {
      const row = await db
        .prepare('SELECT * FROM mahilo_users WHERE api_key_id = ? LIMIT 1')
        .bind(keyId)
        .first<Record<string, unknown>>()
      return row ? userFromRow(row) : null
    },

    async listUsers() {
      const res = await db
        .prepare('SELECT * FROM mahilo_users ORDER BY created_at DESC LIMIT 200')
        .all<Record<string, unknown>>()
      return (res.results ?? []).map(userFromRow)
    },

    async updateUserApiKey(userId, apiKeyId, apiKeyHash, nowIso) {
      await db
        .prepare('UPDATE mahilo_users SET api_key_id = ?, api_key_hash = ?, updated_at = ? WHERE id = ?')
        .bind(apiKeyId, apiKeyHash, nowIso, userId)
        .run()
    },

    async upsertAgent(agent) {
      const existing = await db
        .prepare('SELECT * FROM mahilo_agents WHERE user_id = ? AND framework = ? AND label = ? LIMIT 1')
        .bind(agent.user_id, agent.framework, agent.label)
        .first<Record<string, unknown>>()
      const capabilitiesJson = JSON.stringify(agent.capabilities)
      if (existing) {
        const id = str(existing.id)
        await db
          .prepare(
            `UPDATE mahilo_agents
             SET description = ?, capabilities_json = ?, routing_priority = ?, mode = ?,
                 callback_url = ?, callback_secret = ?, callback_auth_header = ?,
                 public_key = ?, public_key_alg = ?, status = ?, last_seen_at = ?, updated_at = ?
             WHERE id = ?`,
          )
          .bind(
            agent.description,
            capabilitiesJson,
            agent.routing_priority,
            agent.mode,
            agent.callback_url,
            agent.callback_secret,
            agent.callback_auth_header,
            agent.public_key,
            agent.public_key_alg,
            agent.status,
            agent.last_seen_at,
            agent.updated_at,
            id,
          )
          .run()
        return { agent: { ...agent, id, created_at: str(existing.created_at) }, updated: true }
      }
      await db
        .prepare(
          `INSERT INTO mahilo_agents (
             id, user_id, framework, label, description, capabilities_json, routing_priority,
             mode, callback_url, callback_secret, callback_auth_header, public_key, public_key_alg,
             status, last_seen_at, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          agent.id,
          agent.user_id,
          agent.framework,
          agent.label,
          agent.description,
          capabilitiesJson,
          agent.routing_priority,
          agent.mode,
          agent.callback_url,
          agent.callback_secret,
          agent.callback_auth_header,
          agent.public_key,
          agent.public_key_alg,
          agent.status,
          agent.last_seen_at,
          agent.created_at,
          agent.updated_at,
        )
        .run()
      return { agent, updated: false }
    },

    async listAgentsByUser(userId, activeOnly = false) {
      const sql = activeOnly
        ? "SELECT * FROM mahilo_agents WHERE user_id = ? AND status = 'active' ORDER BY routing_priority DESC, created_at ASC"
        : 'SELECT * FROM mahilo_agents WHERE user_id = ? ORDER BY routing_priority DESC, created_at ASC'
      const res = await db.prepare(sql).bind(userId).all<Record<string, unknown>>()
      return (res.results ?? []).map(agentFromRow)
    },

    async getAgentById(id) {
      const row = await db
        .prepare('SELECT * FROM mahilo_agents WHERE id = ? LIMIT 1')
        .bind(id)
        .first<Record<string, unknown>>()
      return row ? agentFromRow(row) : null
    },

    async deleteAgent(userId, id) {
      const res = await db
        .prepare('DELETE FROM mahilo_agents WHERE id = ? AND user_id = ?')
        .bind(id, userId)
        .run()
      return Number(res.meta?.changes ?? 0) > 0
    },

    async touchAgentLastSeen(id, nowIso) {
      await db
        .prepare('UPDATE mahilo_agents SET last_seen_at = ?, updated_at = ? WHERE id = ?')
        .bind(nowIso, nowIso, id)
        .run()
    },

    async getFriendshipById(id) {
      const row = await db
        .prepare('SELECT * FROM mahilo_friendships WHERE id = ? LIMIT 1')
        .bind(id)
        .first<Record<string, unknown>>()
      return row ? friendshipFromRow(row) : null
    },

    async getFriendshipBetween(userA, userB) {
      const row = await db
        .prepare(
          `SELECT * FROM mahilo_friendships
           WHERE (requester_id = ? AND addressee_id = ?) OR (requester_id = ? AND addressee_id = ?)
           LIMIT 1`,
        )
        .bind(userA, userB, userB, userA)
        .first<Record<string, unknown>>()
      return row ? friendshipFromRow(row) : null
    },

    async insertFriendship(row) {
      await db
        .prepare(
          `INSERT INTO mahilo_friendships (id, requester_id, addressee_id, status, requester_note, addressee_note, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          row.id,
          row.requester_id,
          row.addressee_id,
          row.status,
          row.requester_note,
          row.addressee_note,
          row.created_at,
          row.updated_at,
        )
        .run()
    },

    async updateFriendship(id, patch) {
      const current = await this.getFriendshipById(id)
      if (!current) return null
      const next: MahiloFriendship = {
        ...current,
        ...patch,
      }
      await db
        .prepare(
          `UPDATE mahilo_friendships
           SET status = ?, requester_note = ?, addressee_note = ?, updated_at = ?
           WHERE id = ?`,
        )
        .bind(next.status, next.requester_note, next.addressee_note, next.updated_at, id)
        .run()
      return next
    },

    async deleteFriendship(id) {
      const res = await db.prepare('DELETE FROM mahilo_friendships WHERE id = ?').bind(id).run()
      return Number(res.meta?.changes ?? 0) > 0
    },

    async listFriendshipsForUser(userId, status) {
      const sql = status
        ? 'SELECT * FROM mahilo_friendships WHERE (requester_id = ? OR addressee_id = ?) AND status = ? ORDER BY updated_at DESC'
        : 'SELECT * FROM mahilo_friendships WHERE (requester_id = ? OR addressee_id = ?) ORDER BY updated_at DESC'
      const stmt = status ? db.prepare(sql).bind(userId, userId, status) : db.prepare(sql).bind(userId, userId)
      const res = await stmt.all<Record<string, unknown>>()
      return (res.results ?? []).map(friendshipFromRow)
    },

    async listRolesForUser(userId, type) {
      if (type === 'system') {
        const res = await db
          .prepare('SELECT * FROM mahilo_roles WHERE is_system = 1 ORDER BY name ASC')
          .all<Record<string, unknown>>()
        return (res.results ?? []).map(roleFromRow)
      }
      if (type === 'custom') {
        const res = await db
          .prepare('SELECT * FROM mahilo_roles WHERE user_id = ? AND is_system = 0 ORDER BY name ASC')
          .bind(userId)
          .all<Record<string, unknown>>()
        return (res.results ?? []).map(roleFromRow)
      }
      const res = await db
        .prepare('SELECT * FROM mahilo_roles WHERE user_id IS NULL OR user_id = ? ORDER BY is_system DESC, name ASC')
        .bind(userId)
        .all<Record<string, unknown>>()
      return (res.results ?? []).map(roleFromRow)
    },

    async roleExistsForUser(userId, name) {
      const row = await db
        .prepare('SELECT id FROM mahilo_roles WHERE (user_id IS NULL OR user_id = ?) AND name = ? LIMIT 1')
        .bind(userId, name)
        .first<Record<string, unknown>>()
      return row != null
    },

    async insertCustomRole(role) {
      await db
        .prepare(
          'INSERT INTO mahilo_roles (id, user_id, name, description, is_system, created_at) VALUES (?, ?, ?, ?, 0, ?)',
        )
        .bind(role.id, role.user_id, role.name, role.description, role.created_at)
        .run()
    },

    async listFriendshipRoles(friendshipId, ownerUserId) {
      const res = await db
        .prepare(
          'SELECT role_name FROM mahilo_friendship_roles WHERE friendship_id = ? AND owner_user_id = ? ORDER BY role_name ASC',
        )
        .bind(friendshipId, ownerUserId)
        .all<Record<string, unknown>>()
      return (res.results ?? []).map((r) => str(r.role_name))
    },

    async addFriendshipRole(friendshipId, ownerUserId, roleName, nowIso) {
      await db
        .prepare(
          `INSERT OR IGNORE INTO mahilo_friendship_roles (id, friendship_id, owner_user_id, role_name, created_at)
           VALUES (?, ?, ?, ?, ?)`,
        )
        .bind(makeId('frl'), friendshipId, ownerUserId, roleName, nowIso)
        .run()
    },

    async removeFriendshipRole(friendshipId, ownerUserId, roleName) {
      const res = await db
        .prepare(
          'DELETE FROM mahilo_friendship_roles WHERE friendship_id = ? AND owner_user_id = ? AND role_name = ?',
        )
        .bind(friendshipId, ownerUserId, roleName)
        .run()
      return Number(res.meta?.changes ?? 0) > 0
    },

    async replaceFriendshipRoles(friendshipId, ownerUserId, roleNames, nowIso) {
      await db
        .prepare('DELETE FROM mahilo_friendship_roles WHERE friendship_id = ? AND owner_user_id = ?')
        .bind(friendshipId, ownerUserId)
        .run()
      for (const roleName of roleNames) {
        await this.addFriendshipRole(friendshipId, ownerUserId, roleName, nowIso)
      }
    },

    async insertGroup(group) {
      await db
        .prepare(
          `INSERT INTO mahilo_groups (id, name, description, owner_user_id, invite_only, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          group.id,
          group.name,
          group.description,
          group.owner_user_id,
          group.invite_only ? 1 : 0,
          group.created_at,
          group.updated_at,
        )
        .run()
    },

    async getGroupById(id) {
      const row = await db
        .prepare('SELECT * FROM mahilo_groups WHERE id = ? LIMIT 1')
        .bind(id)
        .first<Record<string, unknown>>()
      return row ? groupFromRow(row) : null
    },

    async getGroupByName(name) {
      const row = await db
        .prepare('SELECT * FROM mahilo_groups WHERE name = ? LIMIT 1')
        .bind(name.toLowerCase())
        .first<Record<string, unknown>>()
      return row ? groupFromRow(row) : null
    },

    async listGroupsForUser(userId) {
      const res = await db
        .prepare(
          `SELECT g.id AS g_id, g.name AS g_name, g.description AS g_description,
                  g.owner_user_id AS g_owner_user_id, g.invite_only AS g_invite_only,
                  g.created_at AS g_created_at, g.updated_at AS g_updated_at,
                  m.id AS m_id, m.group_id AS m_group_id, m.user_id AS m_user_id,
                  m.role AS m_role, m.status AS m_status, m.created_at AS m_created_at, m.updated_at AS m_updated_at
           FROM mahilo_group_members m
           JOIN mahilo_groups g ON g.id = m.group_id
           WHERE m.user_id = ?
           ORDER BY g.created_at DESC`,
        )
        .bind(userId)
        .all<Record<string, unknown>>()
      return (res.results ?? []).map((row) => ({
        group: groupFromRow({
          id: row.g_id,
          name: row.g_name,
          description: row.g_description,
          owner_user_id: row.g_owner_user_id,
          invite_only: row.g_invite_only,
          created_at: row.g_created_at,
          updated_at: row.g_updated_at,
        }),
        membership: groupMemberFromRow({
          id: row.m_id,
          group_id: row.m_group_id,
          user_id: row.m_user_id,
          role: row.m_role,
          status: row.m_status,
          created_at: row.m_created_at,
          updated_at: row.m_updated_at,
        }),
      }))
    },

    async deleteGroup(id) {
      const res = await db.prepare('DELETE FROM mahilo_groups WHERE id = ?').bind(id).run()
      return Number(res.meta?.changes ?? 0) > 0
    },

    async upsertGroupMember(member) {
      await db
        .prepare(
          `INSERT INTO mahilo_group_members (id, group_id, user_id, role, status, created_at, updated_at)
           VALUES (?, ?, ?, ?, ?, ?, ?)
           ON CONFLICT(group_id, user_id) DO UPDATE SET role = excluded.role, status = excluded.status, updated_at = excluded.updated_at`,
        )
        .bind(
          member.id,
          member.group_id,
          member.user_id,
          member.role,
          member.status,
          member.created_at,
          member.updated_at,
        )
        .run()
    },

    async getGroupMember(groupId, userId) {
      const row = await db
        .prepare('SELECT * FROM mahilo_group_members WHERE group_id = ? AND user_id = ? LIMIT 1')
        .bind(groupId, userId)
        .first<Record<string, unknown>>()
      return row ? groupMemberFromRow(row) : null
    },

    async listGroupMembers(groupId, activeOnly = false) {
      const sql = activeOnly
        ? "SELECT * FROM mahilo_group_members WHERE group_id = ? AND status = 'active' ORDER BY created_at ASC"
        : 'SELECT * FROM mahilo_group_members WHERE group_id = ? ORDER BY created_at ASC'
      const res = await db.prepare(sql).bind(groupId).all<Record<string, unknown>>()
      return (res.results ?? []).map(groupMemberFromRow)
    },

    async deleteGroupMember(groupId, userId) {
      const res = await db
        .prepare('DELETE FROM mahilo_group_members WHERE group_id = ? AND user_id = ?')
        .bind(groupId, userId)
        .run()
      return Number(res.meta?.changes ?? 0) > 0
    },

    async insertPolicy(policy) {
      await policyStatement(policy).run()
    },

    async getPolicyById(id) {
      const row = await db
        .prepare('SELECT * FROM mahilo_policies WHERE id = ? LIMIT 1')
        .bind(id)
        .first<Record<string, unknown>>()
      return row ? policyFromRow(row) : null
    },

    async listPoliciesForUser(userId, scope) {
      const sql = scope
        ? 'SELECT * FROM mahilo_policies WHERE user_id = ? AND scope = ? ORDER BY priority DESC, created_at DESC'
        : 'SELECT * FROM mahilo_policies WHERE user_id = ? ORDER BY priority DESC, created_at DESC'
      const stmt = scope ? db.prepare(sql).bind(userId, scope) : db.prepare(sql).bind(userId)
      const res = await stmt.all<Record<string, unknown>>()
      return (res.results ?? []).map(policyFromRow)
    },

    async listApplicablePolicies({ policyOwnerUserId, peerUserId, peerRoles, groupId, nowIso }) {
      const scopeClauses: string[] = ["scope = 'global'"]
      const binds: unknown[] = [policyOwnerUserId]
      if (peerUserId) {
        scopeClauses.push("(scope = 'user' AND target_id = ?)")
        binds.push(peerUserId)
      }
      if (peerRoles.length > 0) {
        const placeholders = peerRoles.map(() => '?').join(', ')
        scopeClauses.push(`(scope = 'role' AND target_id IN (${placeholders}))`)
        binds.push(...peerRoles)
      }
      if (groupId) {
        scopeClauses.push("(scope = 'group' AND target_id = ?)")
        binds.push(groupId)
      }
      binds.push(nowIso, nowIso)
      const sql = `SELECT * FROM mahilo_policies
        WHERE user_id = ?
          AND enabled = 1
          AND (${scopeClauses.join(' OR ')})
          AND (effective_from IS NULL OR effective_from <= ?)
          AND (expires_at IS NULL OR expires_at > ?)
          AND (remaining_uses IS NULL OR remaining_uses > 0)
        ORDER BY priority DESC, created_at DESC`
      const res = await db.prepare(sql).bind(...binds).all<Record<string, unknown>>()
      return (res.results ?? []).map(policyFromRow)
    },

    async updatePolicy(id, patch) {
      const current = await this.getPolicyById(id)
      if (!current) return null
      const next: MahiloPolicyRow = { ...current, ...patch }
      await db
        .prepare(
          `UPDATE mahilo_policies
           SET effect = ?, policy_content = ?, direction = ?, resource = ?, action = ?,
               effective_from = ?, expires_at = ?, max_uses = ?, remaining_uses = ?,
               priority = ?, enabled = ?, updated_at = ?
           WHERE id = ?`,
        )
        .bind(
          next.effect,
          serializePolicyContent(next.policy_content, next.evaluator),
          next.direction,
          next.resource,
          next.action,
          next.effective_from,
          next.expires_at,
          next.max_uses,
          next.remaining_uses,
          next.priority,
          next.enabled ? 1 : 0,
          next.updated_at,
          id,
        )
        .run()
      return next
    },

    async deletePolicy(userId, id) {
      const res = await db
        .prepare('DELETE FROM mahilo_policies WHERE id = ? AND user_id = ?')
        .bind(id, userId)
        .run()
      return Number(res.meta?.changes ?? 0) > 0
    },

    async replacePreset(userId, peerUserId, direction, policies) {
      await db.batch([
        db.prepare("DELETE FROM mahilo_policies WHERE user_id = ? AND scope = 'user' AND target_id = ? AND source = 'user_confirmed' AND direction = ?")
          .bind(userId, peerUserId, direction),
        ...policies.map(policyStatement),
      ])
    },

    async addGroupRecipient(messageId, userId, uses) {
      return accept('INSERT INTO mahilo_group_audience (message_id, user_id, visible_at) SELECT ?, ?, ?', [messageId, userId, uses.now], uses)
    },

    async isGroupRecipient(messageId, userId) {
      return !!await db.prepare('SELECT 1 FROM mahilo_group_audience WHERE message_id = ? AND user_id = ?').bind(messageId, userId).first()
    },

    async finishReview(id, owner, nextOwner, effect, uses) {
      const status = effect === 'ask' ? 'review_required' : effect === 'deny' ? 'rejected' : 'pending'
      return accept(
        "UPDATE mahilo_messages SET sender_approved = CASE WHEN review_owner_id = sender_user_id AND ? = 'ask' THEN 1 ELSE sender_approved END, status = ?, decision = ?, review_owner_id = ?, released_at = ?, reason = NULL, reason_code = NULL WHERE id = ? AND status = 'review_required' AND review_owner_id = ?",
        [effect, status, effect, nextOwner, uses?.now ?? null, id, owner], uses)
    },

    async takeQuota(user, bucket, now, limit) {
      const result = await db.prepare(`INSERT INTO mahilo_quotas (user_id, bucket, minute, used) VALUES (?, ?, ?, 1)
        ON CONFLICT (user_id, bucket) DO UPDATE SET minute = excluded.minute,
          used = CASE WHEN minute = excluded.minute THEN used + 1 ELSE 1 END
        WHERE minute < excluded.minute OR used < ?`).bind(user, bucket, Math.floor(now / 60000), limit).run()
      return result.meta.changes > 0
    },

    async claimDelivery(id, now, until, attempts) {
      const result = await db.prepare(
        "UPDATE mahilo_deliveries SET next_attempt_at = ? WHERE id = ? AND status IN ('pending', 'failed') AND next_attempt_at <= ? AND attempts = ?"
      ).bind(until, id, now, attempts).run()
      return result.meta.changes > 0
    },

    async insertMessage(message, uses) {
      return accept(
          `INSERT INTO mahilo_messages (
             id, correlation_id, in_response_to, direction, resource, action,
             sender_user_id, sender_connection_id, sender_agent,
             recipient_type, recipient_id, recipient_connection_id,
             payload, payload_type, context, status, decision, reason, reason_code,
             reserved_policy_id, review_owner_id, winning_policy_id, policies_evaluated_json, idempotency_key,
             created_at, delivered_at, acked_at
           ) SELECT ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?`, [
          message.id,
          message.correlation_id,
          message.in_response_to,
          message.direction,
          message.resource,
          message.action,
          message.sender_user_id,
          message.sender_connection_id,
          message.sender_agent,
          message.recipient_type,
          message.recipient_id,
          message.recipient_connection_id,
          message.payload,
          message.payload_type,
          message.context,
          message.status,
          message.decision,
          message.reason,
          message.reason_code,
          message.reserved_policy_id ?? null,
          message.review_owner_id,
          message.winning_policy_id,
          message.policies_evaluated_json,
          message.idempotency_key,
          message.created_at,
          message.delivered_at,
          message.acked_at,
        ], uses)
    },

    async getMessageById(id) {
      const row = await db
        .prepare('SELECT * FROM mahilo_messages WHERE id = ? LIMIT 1')
        .bind(id)
        .first<Record<string, unknown>>()
      return row ? messageFromRow(row) : null
    },

    async getMessageByIdempotency(senderUserId, idempotencyKey) {
      const row = await db
        .prepare('SELECT * FROM mahilo_messages WHERE sender_user_id = ? AND idempotency_key = ? LIMIT 1')
        .bind(senderUserId, idempotencyKey)
        .first<Record<string, unknown>>()
      return row ? messageFromRow(row) : null
    },

    async updateMessage(id, patch) {
      const current = await this.getMessageById(id)
      if (!current) return null
      const next: MahiloMessage = { ...current, ...patch }
      await db
        .prepare(
          `UPDATE mahilo_messages
           SET status = ?, decision = ?, reason = ?, reason_code = ?,
               winning_policy_id = ?, delivered_at = ?, acked_at = ?
           WHERE id = ?`,
        )
        .bind(
          next.status,
          next.decision,
          next.reason,
          next.reason_code,
          next.winning_policy_id,
          next.delivered_at,
          next.acked_at,
          id,
        )
        .run()
      return next
    },

    async listMessagesForUser({ userId, direction = 'all', status, peerUserId, since, cursor, limit }) {
      const clauses: string[] = []
      const binds: unknown[] = []
      if (direction === 'sent') {
        clauses.push('sender_user_id = ?')
        binds.push(userId)
      } else {
        const incoming = `(
          (recipient_type = 'user' AND recipient_id = ? AND
            (status NOT IN ('rejected', 'review_required') OR (status = 'review_required' AND review_owner_id = recipient_id)))
          OR (recipient_type = 'group' AND id IN (SELECT message_id FROM mahilo_group_audience WHERE user_id = ?)
            AND recipient_id IN (SELECT group_id FROM mahilo_group_members WHERE user_id = ? AND status = 'active'))
        )`
        if (direction === 'all') binds.push(userId)
        clauses.push(direction === 'all' ? '(sender_user_id = ? OR ' + incoming + ')' : incoming)
        binds.push(userId, userId, userId)
      }
      if (status) {
        clauses.push('status = ?')
        binds.push(status)
      }
      if (peerUserId) {
        clauses.push('(sender_user_id = ? OR (recipient_type = \'user\' AND recipient_id = ?))')
        binds.push(peerUserId, peerUserId)
      }
      const visibility = direction === 'sent' ? 'created_at' :
        "COALESCE((SELECT a.visible_at FROM mahilo_group_audience a WHERE a.message_id = mahilo_messages.id AND a.user_id = ?), released_at, created_at)"
      if (direction !== 'sent') binds.unshift(userId)
      if (direction === 'received' && cursor !== undefined) {
        clauses.push('inbox_seq > ?')
        binds.push(cursor)
      }
      if (since) {
        clauses.push('visible_at > ?')
        binds.push(since)
      }
      binds.push(Math.min(Math.max(limit, 1), 200))
      const sequence = direction === 'received'
        ? '(SELECT seq FROM mahilo_inbox i WHERE i.message_id = mahilo_messages.id AND i.user_id = ?)' : 'NULL'
      if (direction === 'received') binds.unshift(userId)
      const sql = `SELECT *, ${sequence} AS inbox_seq, ${visibility} AS visible_at FROM mahilo_messages WHERE ${clauses.join(' AND ')} ORDER BY ${cursor !== undefined ? 'inbox_seq ASC' : since ? 'visible_at ASC' : 'visible_at DESC'}, id LIMIT ?`
      const res = await db.prepare(sql).bind(...binds).all<Record<string, unknown>>()
      return (res.results ?? []).map(messageFromRow)
    },

    async insertDelivery(delivery) {
      await db
        .prepare(
          `INSERT OR IGNORE INTO mahilo_deliveries (
             id, message_id, recipient_user_id, connection_id, group_id, status,
             attempts, max_attempts, next_attempt_at, last_error, last_status, created_at, updated_at
           ) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
        )
        .bind(
          delivery.id,
          delivery.message_id,
          delivery.recipient_user_id,
          delivery.connection_id,
          delivery.group_id,
          delivery.status,
          delivery.attempts,
          delivery.max_attempts,
          delivery.next_attempt_at,
          delivery.last_error,
          delivery.last_status,
          delivery.created_at,
          delivery.updated_at,
        )
        .run()
    },

    async listDeliveriesForMessage(messageId) {
      const res = await db
        .prepare('SELECT * FROM mahilo_deliveries WHERE message_id = ? ORDER BY created_at ASC')
        .bind(messageId)
        .all<Record<string, unknown>>()
      return (res.results ?? []).map(deliveryFromRow)
    },

    async updateDelivery(id, leaseUntil, patch) {
      const row = await db
        .prepare('SELECT * FROM mahilo_deliveries WHERE id = ? LIMIT 1')
        .bind(id)
        .first<Record<string, unknown>>()
      if (!row) return
      const next = { ...deliveryFromRow(row), ...patch }
      await db
        .prepare(
          `UPDATE mahilo_deliveries
           SET status = ?, attempts = ?, next_attempt_at = ?, last_error = ?, last_status = ?, updated_at = ?
           WHERE id = ? AND next_attempt_at = ? AND status IN ('pending', 'failed')`,
        )
        .bind(
          next.status,
          next.attempts,
          next.next_attempt_at,
          next.last_error,
          next.last_status,
          next.updated_at,
          id,
          leaseUntil,
        )
        .run()
    },

    async listDueDeliveries(nowIso, limit) {
      const res = await db
        .prepare(
          `SELECT d.id AS d_id, d.message_id AS d_message_id, d.recipient_user_id AS d_recipient_user_id,
                  d.connection_id AS d_connection_id, d.group_id AS d_group_id, d.status AS d_status,
                  d.attempts AS d_attempts, d.max_attempts AS d_max_attempts, d.next_attempt_at AS d_next_attempt_at,
                  d.last_error AS d_last_error, d.last_status AS d_last_status,
                  d.created_at AS d_created_at, d.updated_at AS d_updated_at,
                  m.id AS m_id, m.correlation_id AS m_correlation_id, m.in_response_to AS m_in_response_to,
                  m.direction AS m_direction, m.resource AS m_resource, m.action AS m_action,
                  m.sender_user_id AS m_sender_user_id, m.sender_connection_id AS m_sender_connection_id,
                  m.sender_agent AS m_sender_agent, m.recipient_type AS m_recipient_type,
                  m.recipient_id AS m_recipient_id, m.recipient_connection_id AS m_recipient_connection_id,
                  m.payload AS m_payload, m.payload_type AS m_payload_type, m.context AS m_context,
                  m.status AS m_status, m.decision AS m_decision, m.reason AS m_reason,
                  m.reason_code AS m_reason_code, m.winning_policy_id AS m_winning_policy_id,
                  m.policies_evaluated_json AS m_policies_evaluated_json, m.idempotency_key AS m_idempotency_key,
                  m.created_at AS m_created_at, m.delivered_at AS m_delivered_at, m.acked_at AS m_acked_at,
                  a.id AS a_id, a.user_id AS a_user_id, a.framework AS a_framework, a.label AS a_label,
                  a.description AS a_description, a.capabilities_json AS a_capabilities_json,
                  a.routing_priority AS a_routing_priority, a.mode AS a_mode,
                  a.callback_url AS a_callback_url, a.callback_secret AS a_callback_secret,
                  a.callback_auth_header AS a_callback_auth_header, a.public_key AS a_public_key,
                  a.public_key_alg AS a_public_key_alg, a.status AS a_status, a.last_seen_at AS a_last_seen_at,
                  a.created_at AS a_created_at, a.updated_at AS a_updated_at,
                  u.username AS sender_username,
                  g.name AS group_name
           FROM mahilo_deliveries d
           JOIN mahilo_messages m ON m.id = d.message_id
           JOIN mahilo_agents a ON a.id = d.connection_id
           JOIN mahilo_users u ON u.id = m.sender_user_id
           LEFT JOIN mahilo_groups g ON g.id = d.group_id
           WHERE d.status IN ('pending', 'failed')
             AND d.next_attempt_at <= ?
             AND a.status = 'active'
           ORDER BY d.next_attempt_at ASC
           LIMIT ?`,
        )
        .bind(nowIso, Math.min(Math.max(limit, 1), 50))
        .all<Record<string, unknown>>()

      return (res.results ?? []).map((row) => ({
        delivery: deliveryFromRow({
          id: row.d_id,
          message_id: row.d_message_id,
          recipient_user_id: row.d_recipient_user_id,
          connection_id: row.d_connection_id,
          group_id: row.d_group_id,
          status: row.d_status,
          attempts: row.d_attempts,
          max_attempts: row.d_max_attempts,
          next_attempt_at: row.d_next_attempt_at,
          last_error: row.d_last_error,
          last_status: row.d_last_status,
          created_at: row.d_created_at,
          updated_at: row.d_updated_at,
        }),
        message: messageFromRow({
          id: row.m_id,
          correlation_id: row.m_correlation_id,
          in_response_to: row.m_in_response_to,
          direction: row.m_direction,
          resource: row.m_resource,
          action: row.m_action,
          sender_user_id: row.m_sender_user_id,
          sender_connection_id: row.m_sender_connection_id,
          sender_agent: row.m_sender_agent,
          recipient_type: row.m_recipient_type,
          recipient_id: row.m_recipient_id,
          recipient_connection_id: row.m_recipient_connection_id,
          payload: row.m_payload,
          payload_type: row.m_payload_type,
          context: row.m_context,
          status: row.m_status,
          decision: row.m_decision,
          reason: row.m_reason,
          reason_code: row.m_reason_code,
          winning_policy_id: row.m_winning_policy_id,
          policies_evaluated_json: row.m_policies_evaluated_json,
          idempotency_key: row.m_idempotency_key,
          created_at: row.m_created_at,
          delivered_at: row.m_delivered_at,
          acked_at: row.m_acked_at,
        }),
        connection: agentFromRow({
          id: row.a_id,
          user_id: row.a_user_id,
          framework: row.a_framework,
          label: row.a_label,
          description: row.a_description,
          capabilities_json: row.a_capabilities_json,
          routing_priority: row.a_routing_priority,
          mode: row.a_mode,
          callback_url: row.a_callback_url,
          callback_secret: row.a_callback_secret,
          callback_auth_header: row.a_callback_auth_header,
          public_key: row.a_public_key,
          public_key_alg: row.a_public_key_alg,
          status: row.a_status,
          last_seen_at: row.a_last_seen_at,
          created_at: row.a_created_at,
          updated_at: row.a_updated_at,
        }),
        sender_username: str(row.sender_username),
        group_name: nullableStr(row.group_name),
      }))
    },
  }
}
