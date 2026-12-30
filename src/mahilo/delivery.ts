import { applyAuthHeader } from '../delivery'
import { backoffMs } from '../delivery'
import { DELIVERY_TIMEOUT_MS, MAX_ATTEMPTS } from '../types'
import { validateTargetUrl } from '../url'
import { makeId, signMahiloCallback } from './crypto'
import type { MahiloAgent, MahiloDelivery, MahiloMessage, MahiloStore } from './types'

export interface MahiloWebhookPayload {
  message_id: string
  delivery_id: string
  correlation_id?: string
  in_response_to?: string
  recipient_connection_id: string
  sender: string
  sender_agent: string
  message: string
  payload_type: string
  resource: string
  action: string
  context?: string
  group_id?: string
  group_name?: string
  timestamp: string
}

export function buildWebhookPayload(params: {
  message: MahiloMessage
  deliveryId: string
  connectionId: string
  senderUsername: string
  groupId?: string | null
  groupName?: string | null
}): MahiloWebhookPayload {
  const { message, deliveryId, connectionId, senderUsername, groupId, groupName } = params
  return {
    message_id: message.id,
    delivery_id: deliveryId,
    ...(message.correlation_id ? { correlation_id: message.correlation_id } : {}),
    ...(message.in_response_to ? { in_response_to: message.in_response_to } : {}),
    recipient_connection_id: connectionId,
    sender: senderUsername,
    sender_agent: message.sender_agent,
    message: message.payload,
    payload_type: message.payload_type,
    resource: message.resource,
    action: message.action,
    ...(message.context ? { context: message.context } : {}),
    ...(groupId ? { group_id: groupId } : {}),
    ...(groupName ? { group_name: groupName } : {}),
    timestamp: message.created_at,
  }
}

export async function attemptMahiloDelivery(params: {
  store: MahiloStore
  delivery: MahiloDelivery
  message: MahiloMessage
  connection: MahiloAgent
  senderUsername: string
  groupName?: string | null
  fetchImpl: typeof fetch
  now: Date
}): Promise<{ ok: boolean; status: 'delivered' | 'pending' | 'dead'; error: string | null }> {
  const { store, delivery, message, connection, senderUsername, groupName, fetchImpl, now } = params
  const nowIso = now.toISOString()

  const leaseUntil = new Date(now.getTime() + DELIVERY_TIMEOUT_MS + 30_000).toISOString()
  if (!await store.claimDelivery(delivery.id, nowIso, leaseUntil, delivery.attempts)) {
    return { ok: false, status: 'pending', error: null }
  }

  // Polling agents pick up messages via GET /api/v1/messages?direction=received.
  if (connection.mode === 'polling' || connection.callback_url.startsWith('polling://')) {
    await store.updateDelivery(delivery.id, leaseUntil, {
      status: 'delivered',
      attempts: delivery.attempts + 1,
      last_error: null,
      last_status: 200,
      updated_at: nowIso,
    })
    return { ok: true, status: 'delivered', error: null }
  }

  if (!validateTargetUrl(connection.callback_url)) {
    const attempts = delivery.attempts + 1
    await store.updateDelivery(delivery.id, leaseUntil, {
      status: 'dead',
      attempts,
      last_error: 'blocked_target_url',
      last_status: 0,
      updated_at: nowIso,
    })
    return { ok: false, status: 'dead', error: 'blocked_target_url' }
  }

  const payload = buildWebhookPayload({
    message,
    deliveryId: delivery.id,
    connectionId: connection.id,
    senderUsername,
    groupId: delivery.group_id,
    groupName,
  })
  const body = JSON.stringify(payload)
  const tsSeconds = Math.floor(now.getTime() / 1000)

  const headers = new Headers({
    'content-type': 'application/json',
    'x-mahilo-timestamp': String(tsSeconds),
    'x-mahilo-message-id': message.id,
    'x-mahilo-delivery-id': delivery.id,
  })
  if (delivery.group_id) {
    headers.set('x-mahilo-group-id', delivery.group_id)
  }
  if (connection.callback_secret) {
    headers.set('x-mahilo-signature', await signMahiloCallback(body, connection.callback_secret, tsSeconds))
  }
  if (connection.callback_auth_header) {
    const raw = connection.callback_auth_header.trim()
    const split = raw.indexOf(':')
    if (split > 0) {
      const name = raw.slice(0, split).trim().toLowerCase()
      if (name && name !== 'host' && name !== 'content-type' && name !== 'content-length' && !name.startsWith('x-mahilo-')) {
        applyAuthHeader(headers, raw)
      }
    } else if (raw) {
      headers.set('authorization', raw)
    }
  }

  let ok = false
  let httpStatus = 0
  let error: string | null = null
  try {
    const res = await fetchImpl(connection.callback_url, {
      method: 'POST',
      headers,
      body,
      signal: AbortSignal.timeout(DELIVERY_TIMEOUT_MS),
      redirect: 'manual',
    })
    httpStatus = res.status
    if (res.status >= 300 && res.status < 400) {
      error = 'redirect'
    } else if (res.ok) {
      ok = true
    } else {
      error = `http_${res.status}`
    }
  } catch (err) {
    const name = err instanceof Error ? err.name : 'error'
    error = name === 'TimeoutError' || name === 'AbortError' ? 'timeout' : 'network'
  }

  const attempts = delivery.attempts + 1
  if (ok) {
    await store.updateDelivery(delivery.id, leaseUntil, {
      status: 'delivered',
      attempts,
      last_error: null,
      last_status: httpStatus,
      updated_at: nowIso,
    })
    await store.touchAgentLastSeen(connection.id, nowIso)
    return { ok: true, status: 'delivered', error: null }
  }

  const dead = attempts >= delivery.max_attempts
  const nextAttempt = new Date(now.getTime() + backoffMs(attempts)).toISOString()
  await store.updateDelivery(delivery.id, leaseUntil, {
    status: dead ? 'dead' : 'failed',
    attempts,
    next_attempt_at: nextAttempt,
    last_error: error,
    last_status: httpStatus || null,
    updated_at: nowIso,
  })
  return { ok: false, status: dead ? 'dead' : 'pending', error }
}

export async function enqueueAndDeliverMessage(params: {
  store: MahiloStore
  message: MahiloMessage
  recipientUserId: string
  connections: MahiloAgent[]
  senderUsername: string
  groupId?: string | null
  groupName?: string | null
  fetchImpl: typeof fetch
  now: Date
}): Promise<{ delivered: number; pending: number; failed: number }> {
  const { store, message, recipientUserId, connections, senderUsername, groupId, groupName, fetchImpl, now } = params
  const nowIso = now.toISOString()
  let delivered = 0
  let pending = 0
  let failed = 0

  const start = Date.now()
  for (const connection of connections) {
    const delivery: MahiloDelivery = {
      id: makeId('mdlv'),
      message_id: message.id,
      recipient_user_id: recipientUserId,
      connection_id: connection.id,
      group_id: groupId ?? null,
      status: 'pending',
      attempts: 0,
      max_attempts: MAX_ATTEMPTS,
      next_attempt_at: nowIso,
      last_error: null,
      last_status: null,
      created_at: nowIso,
      updated_at: nowIso,
    }
    await store.insertDelivery(delivery)
    const outcome = await attemptMahiloDelivery({
      store,
      delivery,
      message,
      connection,
      senderUsername,
      groupName,
      fetchImpl,
      now: new Date(now.getTime() + (Date.now() - start)),
    })
    if (outcome.status === 'delivered') delivered++
    else if (outcome.status === 'pending') pending++
    else failed++
  }

  return { delivered, pending, failed }
}

export async function sweepMahiloDeliveries(
  store: MahiloStore,
  now: Date,
  fetchImpl: typeof fetch = fetch,
): Promise<{ attempted: number; delivered: number; dead: number }> {
  const due = await store.listDueDeliveries(now.toISOString(), 25)
  let delivered = 0
  let dead = 0
  const start = Date.now()
  for (const item of due) {
    const res = await attemptMahiloDelivery({
      store,
      delivery: item.delivery,
      message: item.message,
      connection: item.connection,
      senderUsername: item.sender_username,
      groupName: item.group_name,
      fetchImpl,
      now: new Date(now.getTime() + (Date.now() - start)),
    })
    if (res.status === 'delivered') {
      delivered++
      if (item.message.status === 'pending') {
        await store.updateMessage(item.message.id, { status: 'delivered', delivered_at: now.toISOString() })
      }
    } else if (res.status === 'dead') {
      dead++
    }
  }
  return { attempted: due.length, delivered, dead }
}
