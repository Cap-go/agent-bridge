import type {
  CorePolicy,
  PolicyDirection,
  PolicyEffect,
  PolicyScope,
  PolicySource,
} from './policy-core/index'

export type MahiloUserStatus = 'active' | 'suspended'
export type MahiloAgentMode = 'webhook' | 'polling'
export type MahiloFriendshipStatus = 'pending' | 'accepted' | 'blocked'
export type MahiloGroupRole = 'owner' | 'admin' | 'member'
export type MahiloGroupMemberStatus = 'invited' | 'active'
export type MahiloAllowedEvaluator = 'structured' | 'llm'
export type MahiloMessageStatus = 'pending' | 'delivered' | 'failed' | 'rejected' | 'review_required'
export type MahiloDeliveryStatus = 'pending' | 'delivered' | 'failed' | 'dead'
export type PrivacyPreset = 'none' | 'work_only' | 'personal_only' | 'both' | 'strict'

export interface MahiloUser {
  id: string
  username: string
  display_name: string | null
  api_key_id: string
  api_key_hash: string
  status: MahiloUserStatus
  created_at: string
  updated_at: string
}

export interface MahiloInvite {
  id: string
  token_id: string
  token_hash: string
  note: string | null
  max_uses: number
  use_count: number
  expires_at: string | null
  revoked_at: string | null
  created_by: string | null
  created_at: string
}

export interface MahiloAgent {
  id: string
  user_id: string
  framework: string
  label: string
  description: string | null
  capabilities: string[]
  routing_priority: number
  mode: MahiloAgentMode
  callback_url: string
  callback_secret: string | null
  callback_auth_header: string | null
  public_key: string | null
  public_key_alg: string | null
  status: 'active' | 'inactive'
  last_seen_at: string | null
  created_at: string
  updated_at: string
}

export interface MahiloFriendship {
  id: string
  requester_id: string
  addressee_id: string
  status: MahiloFriendshipStatus
  requester_note: string | null
  addressee_note: string | null
  created_at: string
  updated_at: string
}

export interface MahiloRole {
  id: string
  user_id: string | null
  name: string
  description: string | null
  is_system: boolean
  created_at: string
}

export interface MahiloGroup {
  id: string
  name: string
  description: string | null
  owner_user_id: string
  invite_only: boolean
  created_at: string
  updated_at: string
}

export interface MahiloGroupMember {
  id: string
  group_id: string
  user_id: string
  role: MahiloGroupRole
  status: MahiloGroupMemberStatus
  created_at: string
  updated_at: string
}

export interface MahiloPolicyRow extends CorePolicy {
  user_id: string
  target_id: string | null
  direction: PolicyDirection | null
  resource: string | null
  action: string | null
  evaluator: MahiloAllowedEvaluator
  enabled: boolean
  updated_at: string
}

export interface MahiloMessage {
  visible_at?: string
  cursor?: number
  sender_approved?: boolean
  reserved_policy_id?: string | null
  id: string
  correlation_id: string | null
  in_response_to: string | null
  direction: PolicyDirection
  resource: string
  action: string
  sender_user_id: string
  sender_connection_id: string | null
  sender_agent: string
  recipient_type: 'user' | 'group'
  recipient_id: string
  recipient_connection_id: string | null
  payload: string
  payload_type: string
  context: string | null
  status: MahiloMessageStatus
  decision: PolicyEffect
  reason: string | null
  reason_code: string | null
  review_owner_id: string | null
  winning_policy_id: string | null
  policies_evaluated_json: string | null
  idempotency_key: string | null
  created_at: string
  delivered_at: string | null
  acked_at: string | null
}

export interface MahiloDelivery {
  id: string
  message_id: string
  recipient_user_id: string
  connection_id: string
  group_id: string | null
  status: MahiloDeliveryStatus
  attempts: number
  max_attempts: number
  next_attempt_at: string
  last_error: string | null
  last_status: number | null
  created_at: string
  updated_at: string
}

export interface DueMahiloDelivery {
  delivery: MahiloDelivery
  message: MahiloMessage
  connection: MahiloAgent
  sender_username: string
  group_name: string | null
}

export interface MahiloStore {
  // Invites
  insertInvite(invite: MahiloInvite): Promise<void>
  listInvites(): Promise<MahiloInvite[]>
  getInviteByTokenId(tokenId: string): Promise<MahiloInvite | null>
  consumeInvite(inviteId: string, nowIso: string): Promise<boolean>
  revokeInvite(inviteId: string, nowIso: string): Promise<boolean>

  // Users
  insertUser(user: MahiloUser): Promise<void>
  getUserById(id: string): Promise<MahiloUser | null>
  getUserByUsername(username: string): Promise<MahiloUser | null>
  getUserByApiKeyId(keyId: string): Promise<MahiloUser | null>
  listUsers(): Promise<MahiloUser[]>
  updateUserApiKey(userId: string, apiKeyId: string, apiKeyHash: string, nowIso: string): Promise<void>

  // Agents
  upsertAgent(agent: MahiloAgent): Promise<{ agent: MahiloAgent; updated: boolean }>
  listAgentsByUser(userId: string, activeOnly?: boolean): Promise<MahiloAgent[]>
  getAgentById(id: string): Promise<MahiloAgent | null>
  deleteAgent(userId: string, id: string): Promise<boolean>
  touchAgentLastSeen(id: string, nowIso: string): Promise<void>

  // Friendships & roles
  getFriendshipById(id: string): Promise<MahiloFriendship | null>
  getFriendshipBetween(userA: string, userB: string): Promise<MahiloFriendship | null>
  insertFriendship(row: MahiloFriendship): Promise<void>
  updateFriendship(
    id: string,
    patch: Partial<Pick<MahiloFriendship, 'status' | 'requester_note' | 'addressee_note' | 'updated_at'>>,
  ): Promise<MahiloFriendship | null>
  deleteFriendship(id: string): Promise<boolean>
  listFriendshipsForUser(userId: string, status?: MahiloFriendshipStatus): Promise<MahiloFriendship[]>

  listRolesForUser(userId: string, type?: 'system' | 'custom'): Promise<MahiloRole[]>
  roleExistsForUser(userId: string, name: string): Promise<boolean>
  insertCustomRole(role: MahiloRole): Promise<void>
  listFriendshipRoles(friendshipId: string, ownerUserId: string): Promise<string[]>
  addFriendshipRole(friendshipId: string, ownerUserId: string, roleName: string, nowIso: string): Promise<void>
  removeFriendshipRole(friendshipId: string, ownerUserId: string, roleName: string): Promise<boolean>
  replaceFriendshipRoles(friendshipId: string, ownerUserId: string, roleNames: string[], nowIso: string): Promise<void>

  // Groups
  insertGroup(group: MahiloGroup): Promise<void>
  getGroupById(id: string): Promise<MahiloGroup | null>
  getGroupByName(name: string): Promise<MahiloGroup | null>
  listGroupsForUser(userId: string): Promise<Array<{ group: MahiloGroup; membership: MahiloGroupMember }>>
  deleteGroup(id: string): Promise<boolean>
  upsertGroupMember(member: MahiloGroupMember): Promise<void>
  getGroupMember(groupId: string, userId: string): Promise<MahiloGroupMember | null>
  listGroupMembers(groupId: string, activeOnly?: boolean): Promise<MahiloGroupMember[]>
  deleteGroupMember(groupId: string, userId: string): Promise<boolean>

  // Policies
  insertPolicy(policy: MahiloPolicyRow): Promise<void>
  getPolicyById(id: string): Promise<MahiloPolicyRow | null>
  listPoliciesForUser(userId: string, scope?: PolicyScope): Promise<MahiloPolicyRow[]>
  listApplicablePolicies(params: {
    policyOwnerUserId: string
    peerUserId?: string
    peerRoles: string[]
    groupId?: string
    nowIso: string
  }): Promise<MahiloPolicyRow[]>
  updatePolicy(
    id: string,
    patch: Partial<Pick<MahiloPolicyRow, 'effect' | 'policy_content' | 'direction' | 'resource' | 'action' | 'effective_from' | 'expires_at' | 'max_uses' | 'remaining_uses' | 'priority' | 'enabled' | 'updated_at'>>,
  ): Promise<MahiloPolicyRow | null>
  deletePolicy(userId: string, id: string): Promise<boolean>
  replacePreset(userId: string, peerUserId: string, direction: PolicyDirection, policies: MahiloPolicyRow[]): Promise<void>
  takeQuota(user: string, bucket: string, now: number, limit: number): Promise<boolean>
  claimDelivery(id: string, now: string, until: string, attempts: number): Promise<boolean>

  // Messages & deliveries
  addGroupRecipient(messageId: string, userId: string, uses: PolicyUses): Promise<boolean>
  isGroupRecipient(messageId: string, userId: string): Promise<boolean>
  finishReview(id: string, owner: string, nextOwner: string | null, effect: PolicyEffect, uses?: PolicyUses): Promise<boolean>
  insertMessage(message: MahiloMessage, uses?: PolicyUses): Promise<boolean>
  getMessageById(id: string): Promise<MahiloMessage | null>
  getMessageByIdempotency(senderUserId: string, idempotencyKey: string): Promise<MahiloMessage | null>
  updateMessage(
    id: string,
    patch: Partial<Pick<MahiloMessage, 'status' | 'decision' | 'reason' | 'reason_code' | 'winning_policy_id' | 'delivered_at' | 'acked_at'>>,
  ): Promise<MahiloMessage | null>
  listMessagesForUser(params: {
    userId: string
    direction?: 'sent' | 'received' | 'all'
    status?: MahiloMessageStatus
    peerUserId?: string
    since?: string
    cursor?: number
    limit: number
  }): Promise<MahiloMessage[]>

  insertDelivery(delivery: MahiloDelivery): Promise<void>
  listDeliveriesForMessage(messageId: string): Promise<MahiloDelivery[]>
  updateDelivery(
    id: string,
    leaseUntil: string,
    patch: Partial<Pick<MahiloDelivery, 'status' | 'attempts' | 'next_attempt_at' | 'last_error' | 'last_status' | 'updated_at'>>,
  ): Promise<void>
  listDueDeliveries(nowIso: string, limit: number): Promise<DueMahiloDelivery[]>
}

export interface PolicyCreateInput {
  scope: PolicyScope
  target_id?: string | null
  direction?: PolicyDirection | null
  resource?: string | null
  action?: string | null
  effect: PolicyEffect
  evaluator: MahiloAllowedEvaluator
  policy_content: unknown
  effective_from?: string | null
  expires_at?: string | null
  max_uses?: number | null
  source?: PolicySource
  derived_from_message_id?: string | null
  priority?: number
  enabled?: boolean
}

export interface PolicyUses { ids: (string | undefined)[]; now: string }
