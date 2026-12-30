import {
  filterPolicyCandidatesBySelectors,
  normalizeSelectorContext,
  normalizeSelectorToken,
  resolvePolicySet,
  type AuthenticatedSenderIdentity,
  type PolicyDirection,
  type PolicyEffect,
  type PolicyResult,
  type PolicySelectorInput,
} from './policy-core/index'
import { createWorkersAiPolicyEvaluator } from './ai-evaluator'
import { makeId } from './crypto'
import type { MahiloAllowedEvaluator, MahiloPolicyRow, MahiloStore, PrivacyPreset } from './types'

const DISALLOWED_HEURISTIC_KEYS = new Set(['blockedPatterns', 'requiredPatterns'])

export function validateBotHubPolicyInput(
  evaluator: string,
  content: unknown,
): { ok: true; normalizedContent: unknown } | { ok: false; error: string } {
  if (evaluator === 'heuristic') {
    return {
      ok: false,
      error: 'heuristic_not_allowed: use structured (explicit rules) or llm (Workers AI)',
    }
  }
  if (evaluator === 'llm') {
    if (typeof content !== 'string' || content.trim().length === 0) {
      return { ok: false, error: 'llm policy_content must be a non-empty prompt string' }
    }
    if (content.length > 4000) {
      return { ok: false, error: 'llm policy_content must be <= 4000 characters' }
    }
    return { ok: true, normalizedContent: content.trim() }
  }
  if (evaluator === 'structured') {
    let obj: Record<string, unknown>
    if (typeof content === 'string') {
      try {
        const parsed = JSON.parse(content)
        if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
          return { ok: false, error: 'structured policy_content must be a JSON object' }
        }
        obj = parsed as Record<string, unknown>
      } catch {
        return { ok: false, error: 'structured policy_content must be valid JSON' }
      }
    } else if (content && typeof content === 'object' && !Array.isArray(content)) {
      obj = content as Record<string, unknown>
    } else if (content === undefined || content === null) {
      obj = {}
    } else {
      return { ok: false, error: 'structured policy_content must be a JSON object' }
    }

    for (const key of Object.keys(obj)) {
      if (DISALLOWED_HEURISTIC_KEYS.has(key)) {
        return {
          ok: false,
          error: `heuristic_not_allowed: ${key} is disabled; use evaluator "llm" (Workers AI) for content policies`,
        }
      }
    }
    if (obj.maxLength !== undefined && (typeof obj.maxLength !== 'number' || obj.maxLength < 1)) {
      return { ok: false, error: 'maxLength must be a positive number' }
    }
    if (obj.minLength !== undefined && (typeof obj.minLength !== 'number' || obj.minLength < 0)) {
      return { ok: false, error: 'minLength must be a non-negative number' }
    }
    return { ok: true, normalizedContent: obj }
  }
  return { ok: false, error: `unsupported evaluator: ${evaluator}` }
}

/**
 * Seeds default Workers AI privacy guardrails for a newly registered user.
 * Uses `llm` policies only (no regex/heuristic rules).
 */
export async function seedDefaultPoliciesForUser(
  store: MahiloStore,
  userId: string,
  nowIso: string,
): Promise<void> {
  const defaults: Array<{
    effect: PolicyEffect
    priority: number
    content: string
  }> = [
    {
      effect: 'deny',
      priority: 100,
      content:
        'Never share passwords, API keys, bearer tokens, private keys, bank account or payment card numbers, or government ID numbers.',
    },
    {
      effect: 'ask',
      priority: 90,
      content:
        'Require owner confirmation before sharing exact home/street addresses, real-time GPS coordinates, private health or financial details, or confidential calendar event details. General city-level location and free/busy availability are acceptable.',
    },
  ]

  for (const item of defaults) {
    await store.insertPolicy({
      id: makeId('pol'),
      user_id: userId,
      scope: 'global',
      target_id: null,
      direction: 'outbound',
      resource: null,
      action: null,
      effect: item.effect,
      evaluator: 'llm',
      policy_content: item.content,
      effective_from: null,
      expires_at: null,
      max_uses: null,
      remaining_uses: null,
      source: 'default',
      derived_from_message_id: null,
      priority: item.priority,
      enabled: true,
      created_at: nowIso,
      updated_at: nowIso,
    })
  }
}

export interface RelationshipPrivacyConfig {
  preset: PrivacyPreset
  violation_effect?: 'deny' | 'ask'
  allowed_topics?: string[]
  blocked_topics?: string[]
  ask_topics?: string[]
  custom_rules?: string | null
  direction?: PolicyDirection
}

function normalizeTopics(topics?: string[]): string[] {
  if (!Array.isArray(topics)) return []
  const seen = new Set<string>()
  const out: string[] = []
  for (const raw of topics) {
    const token = normalizeSelectorToken(raw, undefined, { normalizeSeparators: true })
    if (token && !seen.has(token)) {
      seen.add(token)
      out.push(token)
    }
  }
  return out
}

/**
 * Replaces the owner's managed (`source = 'user_confirmed'`) relationship privacy policies
 * for a given peer using canonical Mahilo policies (preset + topic allow/ask/deny lists).
 * Does NOT remove active temporary elevations (`source = 'override'`).
 */
export async function applyRelationshipPrivacyPreset(params: {
  store: MahiloStore
  ownerUserId: string
  peerUserId: string
  config: RelationshipPrivacyConfig
  nowIso: string
}): Promise<MahiloPolicyRow[]> {
  const { store, ownerUserId, peerUserId, config, nowIso } = params

  const direction: PolicyDirection = config.direction ?? 'outbound'
  const violationEffect: PolicyEffect = config.violation_effect === 'deny' ? 'deny' : 'ask'
  const allowedTopics = normalizeTopics(config.allowed_topics)
  const blockedTopics = normalizeTopics(config.blocked_topics)
  const askTopics = normalizeTopics(config.ask_topics)
  const created: MahiloPolicyRow[] = []

  const pushPolicy = async (input: {
    resource: string | null
    effect: PolicyEffect
    evaluator: MahiloAllowedEvaluator
    policy_content: unknown
    priority: number
  }) => {
    const row: MahiloPolicyRow = {
      id: makeId('pol'),
      user_id: ownerUserId,
      scope: 'user',
      target_id: peerUserId,
      direction,
      resource: input.resource,
      action: null,
      effect: input.effect,
      evaluator: input.evaluator,
      policy_content: input.policy_content,
      effective_from: null,
      expires_at: null,
      max_uses: null,
      remaining_uses: null,
      source: 'user_confirmed',
      derived_from_message_id: null,
      priority: input.priority,
      enabled: true,
      created_at: nowIso,
      updated_at: nowIso,
    }
    created.push(row)
  }

  if (config.preset === 'none') {
    await pushPolicy({
      resource: null,
      effect: 'allow',
      evaluator: 'structured',
      policy_content: {},
      priority: 150,
    })
  } else if (config.preset === 'strict') {
    await pushPolicy({
      resource: null,
      effect: 'ask',
      evaluator: 'structured',
      policy_content: {},
      priority: 120,
    })
  } else if (config.preset === 'work_only') {
    await pushPolicy({
      resource: null,
      effect: violationEffect,
      evaluator: 'llm',
      policy_content:
        'Only work, professional, project, technical, and work-scheduling topics are allowed with this contact. Personal life, family, health, personal finances, home address, and private personal topics are NOT allowed.',
      priority: 120,
    })
  } else if (config.preset === 'personal_only') {
    await pushPolicy({
      resource: null,
      effect: violationEffect,
      evaluator: 'llm',
      policy_content:
        'Only personal, social, friends/family, and casual topics are allowed with this contact. Work, company confidential information, customer data, internal business metrics, and proprietary code/projects are NOT allowed.',
      priority: 120,
    })
  } else if (config.preset === 'both') {
    await pushPolicy({
      resource: null,
      effect: 'allow',
      evaluator: 'structured',
      policy_content: {},
      priority: 110,
    })
  }

  for (const topic of allowedTopics) {
    await pushPolicy({
      resource: topic,
      effect: 'allow',
      evaluator: 'structured',
      policy_content: {},
      priority: 130,
    })
  }

  for (const topic of askTopics) {
    await pushPolicy({
      resource: topic,
      effect: 'ask',
      evaluator: 'structured',
      policy_content: {},
      priority: 135,
    })
  }

  for (const topic of blockedTopics) {
    await pushPolicy({
      resource: topic,
      effect: 'deny',
      evaluator: 'structured',
      policy_content: {},
      priority: 140,
    })
  }

  // Keep different effects separate so an untagged ask topic never becomes a denial.
  for (const [topics, effect] of [[blockedTopics, 'deny'], [askTopics, 'ask']] as const) {
    if (topics.length) await pushPolicy({
      resource: null, effect, evaluator: 'llm', priority: 125,
      policy_content: 'FAIL if the message or context discusses any of these topics: ' + topics.join(', '),
    })
  }
  if (config.custom_rules?.trim()) await pushPolicy({
    resource: null, effect: violationEffect, evaluator: 'llm', priority: 125,
    policy_content: config.custom_rules.trim(),
  })

  await store.replacePreset(ownerUserId, peerUserId, direction, created)
  return created
}

/**
 * Evaluates applicable Mahilo policies for a message using vendored `@mahilo/policy-core`.
 *
 * Resolution layers:
 * 1. Active `source === 'override'` policies on `scope === 'user'` (temporary elevations /
 *    one-time grants) take precedence over non-override user/role/global policies while active.
 *    Group constraints still apply as strictest-effect bounds.
 * 2. Within `scope === 'user'`, exact topic (`resource !== null`) matches take precedence
 *    over wildcard (`resource === null`) rules, allowing `strict` + `allowed_topics` or
 *    `both` + `blocked_topics` to work intuitively while preserving `@mahilo/policy-core`
 *    precedence (`user > role > global`, `deny > ask > allow`, `group` strictest bound).
 * 3. All `llm` policies run through Cloudflare Workers AI (`llmErrorFallback: 'fail_closed'`).
 */
export async function evaluateMahiloPolicies(params: {
  store: MahiloStore
  ai: Ai | undefined
  policyOwnerUserId: string
  peerUserId?: string
  peerUsername?: string
  peerRoles: string[]
  groupId?: string
  message: string
  context?: string
  selectors: PolicySelectorInput
  authenticatedIdentity: AuthenticatedSenderIdentity
  nowIso: string
}): Promise<PolicyResult> {
  const {
    store,
    ai,
    policyOwnerUserId,
    peerUserId,
    peerUsername,
    peerRoles,
    groupId,
    message,
    context,
    selectors,
    authenticatedIdentity,
    nowIso,
  } = params

  const normalizedSelectors = normalizeSelectorContext(selectors)
  const rawPolicies = await store.listApplicablePolicies({
    policyOwnerUserId,
    peerUserId,
    peerRoles,
    groupId,
    nowIso,
  })
  const applicable = filterPolicyCandidatesBySelectors(rawPolicies, normalizedSelectors)
  const llmEvaluator = createWorkersAiPolicyEvaluator(ai)

  // Separate group policies (which always constrain via strictest effect in policy-core).
  const groupPolicies = applicable.filter((p) => p.scope === 'group')
  const nonGroup = applicable.filter((p) => p.scope !== 'group')

  // Layer 1: Active temporary elevation / explicit override on this user.
  const activeUserOverrides = nonGroup.filter((p) => p.scope === 'user' && p.source === 'override')
  if (activeUserOverrides.length > 0) {
    const specificOverrides = activeUserOverrides.filter((p) => p.resource !== null)
    const chosenOverrides = specificOverrides.length > 0 ? specificOverrides : activeUserOverrides
    return resolvePolicySet({
      policies: [...chosenOverrides, ...groupPolicies],
      ownerUserId: policyOwnerUserId,
      message,
      context,
      recipientUsername: peerUsername,
      llmSubject: peerUsername ?? 'peer',
      authenticatedIdentity,
      resolverLayer: 'user_policies',
      llmEvaluator,
      llmUnavailableMode: 'ask',
      llmErrorMode: 'ask',
      llmSkipMode: 'ask',
    })
  }

  // Layer 2: Normal user / role / global resolution.
  // Within user scope, exact topic policies override wildcard user policies (e.g., strict + allowed_topics).
  const userPolicies = nonGroup.filter((p) => p.scope === 'user')
  const otherPolicies = nonGroup.filter((p) => p.scope !== 'user')
  const exactTopicUserPolicies = userPolicies.filter((p) => p.resource !== null)
  const effectiveUserPolicies = exactTopicUserPolicies.length > 0
    ? userPolicies.filter(p => p.resource !== null || p.evaluator === 'llm')
    : userPolicies

  return resolvePolicySet({
    policies: [...effectiveUserPolicies, ...otherPolicies, ...groupPolicies],
    ownerUserId: policyOwnerUserId,
    message,
    context,
    recipientUsername: peerUsername,
    llmSubject: peerUsername ?? 'peer',
    authenticatedIdentity,
    resolverLayer: 'user_policies',
    llmEvaluator,
    llmUnavailableMode: 'ask',
    llmErrorMode: 'ask',
    llmSkipMode: 'ask',
  })
}
