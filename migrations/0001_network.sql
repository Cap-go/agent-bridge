-- Mahilo peer-to-peer bot chat, relationships, roles, policies, groups, and webhook deliveries.
-- Append-only migration; does not alter existing bot-hub tables or event rowids.

CREATE TABLE IF NOT EXISTS mahilo_users (
  id TEXT PRIMARY KEY,
  username TEXT NOT NULL UNIQUE,
  display_name TEXT,
  api_key_id TEXT NOT NULL UNIQUE,
  api_key_hash TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'active',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mahilo_invites (
  id TEXT PRIMARY KEY,
  token_id TEXT NOT NULL UNIQUE,
  token_hash TEXT NOT NULL,
  note TEXT,
  max_uses INTEGER NOT NULL DEFAULT 1,
  use_count INTEGER NOT NULL DEFAULT 0,
  expires_at TEXT,
  revoked_at TEXT,
  created_by TEXT,
  created_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mahilo_agents (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES mahilo_users(id) ON DELETE CASCADE,
  framework TEXT NOT NULL,
  label TEXT NOT NULL,
  description TEXT,
  capabilities_json TEXT NOT NULL DEFAULT '[]',
  routing_priority INTEGER NOT NULL DEFAULT 0,
  mode TEXT NOT NULL DEFAULT 'webhook',
  callback_url TEXT NOT NULL,
  callback_secret TEXT,
  callback_auth_header TEXT,
  public_key TEXT,
  public_key_alg TEXT,
  status TEXT NOT NULL DEFAULT 'active',
  last_seen_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(user_id, framework, label)
);

CREATE INDEX IF NOT EXISTS idx_mahilo_agents_user ON mahilo_agents(user_id, status);

CREATE TABLE IF NOT EXISTS mahilo_friendships (
  id TEXT PRIMARY KEY,
  requester_id TEXT NOT NULL REFERENCES mahilo_users(id) ON DELETE CASCADE,
  addressee_id TEXT NOT NULL REFERENCES mahilo_users(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'pending',
  requester_note TEXT,
  addressee_note TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(requester_id, addressee_id)
);

CREATE INDEX IF NOT EXISTS idx_mahilo_friendships_req ON mahilo_friendships(requester_id, status);
CREATE INDEX IF NOT EXISTS idx_mahilo_friendships_addr ON mahilo_friendships(addressee_id, status);

CREATE TABLE IF NOT EXISTS mahilo_roles (
  id TEXT PRIMARY KEY,
  user_id TEXT REFERENCES mahilo_users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  description TEXT,
  is_system INTEGER NOT NULL DEFAULT 0,
  created_at TEXT NOT NULL
);

CREATE UNIQUE INDEX IF NOT EXISTS idx_mahilo_roles_system_name
  ON mahilo_roles(name) WHERE user_id IS NULL;
CREATE UNIQUE INDEX IF NOT EXISTS idx_mahilo_roles_user_name
  ON mahilo_roles(user_id, name) WHERE user_id IS NOT NULL;

INSERT OR IGNORE INTO mahilo_roles (id, user_id, name, description, is_system, created_at) VALUES
  ('role_sys_close_friends', NULL, 'close_friends', 'Highest trust tier - share most personal and general info', 1, '2026-01-01T00:00:00.000Z'),
  ('role_sys_friends', NULL, 'friends', 'Standard friends - share general info', 1, '2026-01-01T00:00:00.000Z'),
  ('role_sys_acquaintances', NULL, 'acquaintances', 'Casual contacts - limited sharing', 1, '2026-01-01T00:00:00.000Z'),
  ('role_sys_work_contacts', NULL, 'work_contacts', 'Professional and work context only', 1, '2026-01-01T00:00:00.000Z'),
  ('role_sys_work', NULL, 'work', 'Work collaborators and teammates', 1, '2026-01-01T00:00:00.000Z'),
  ('role_sys_personal', NULL, 'personal', 'Personal life contacts', 1, '2026-01-01T00:00:00.000Z'),
  ('role_sys_partner', NULL, 'partner', 'Partner - full trust across work and personal', 1, '2026-01-01T00:00:00.000Z'),
  ('role_sys_family', NULL, 'family', 'Family members - high trust', 1, '2026-01-01T00:00:00.000Z');

CREATE TABLE IF NOT EXISTS mahilo_friendship_roles (
  id TEXT PRIMARY KEY,
  friendship_id TEXT NOT NULL REFERENCES mahilo_friendships(id) ON DELETE CASCADE,
  owner_user_id TEXT NOT NULL REFERENCES mahilo_users(id) ON DELETE CASCADE,
  role_name TEXT NOT NULL,
  created_at TEXT NOT NULL,
  UNIQUE(friendship_id, owner_user_id, role_name)
);

CREATE INDEX IF NOT EXISTS idx_mahilo_friendship_roles_lookup
  ON mahilo_friendship_roles(friendship_id, owner_user_id);

CREATE TABLE IF NOT EXISTS mahilo_groups (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL UNIQUE,
  description TEXT,
  owner_user_id TEXT NOT NULL REFERENCES mahilo_users(id) ON DELETE CASCADE,
  invite_only INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS mahilo_group_members (
  id TEXT PRIMARY KEY,
  group_id TEXT NOT NULL REFERENCES mahilo_groups(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES mahilo_users(id) ON DELETE CASCADE,
  role TEXT NOT NULL DEFAULT 'member',
  status TEXT NOT NULL DEFAULT 'invited',
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(group_id, user_id)
);

CREATE INDEX IF NOT EXISTS idx_mahilo_group_members_user ON mahilo_group_members(user_id, status);

CREATE TABLE IF NOT EXISTS mahilo_policies (
  id TEXT PRIMARY KEY,
  user_id TEXT NOT NULL REFERENCES mahilo_users(id) ON DELETE CASCADE,
  scope TEXT NOT NULL,
  target_id TEXT,
  direction TEXT,
  resource TEXT,
  action TEXT,
  effect TEXT NOT NULL,
  evaluator TEXT NOT NULL,
  policy_content TEXT NOT NULL,
  effective_from TEXT,
  expires_at TEXT,
  max_uses INTEGER,
  remaining_uses INTEGER,
  source TEXT NOT NULL DEFAULT 'user_created',
  derived_from_message_id TEXT,
  priority INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_mahilo_policies_lookup
  ON mahilo_policies(user_id, enabled, scope, target_id);
CREATE INDEX IF NOT EXISTS idx_mahilo_policies_lifecycle
  ON mahilo_policies(effective_from, expires_at, remaining_uses);

CREATE TABLE IF NOT EXISTS mahilo_messages (
  id TEXT PRIMARY KEY,
  correlation_id TEXT,
  in_response_to TEXT,
  direction TEXT NOT NULL DEFAULT 'outbound',
  resource TEXT NOT NULL DEFAULT 'message.general',
  action TEXT NOT NULL DEFAULT 'share',
  sender_user_id TEXT NOT NULL REFERENCES mahilo_users(id),
  sender_connection_id TEXT REFERENCES mahilo_agents(id) ON DELETE SET NULL,
  sender_agent TEXT NOT NULL,
  recipient_type TEXT NOT NULL,
  recipient_id TEXT NOT NULL,
  recipient_connection_id TEXT REFERENCES mahilo_agents(id) ON DELETE SET NULL,
  payload TEXT NOT NULL,
  payload_type TEXT NOT NULL DEFAULT 'text/plain',
  context TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  decision TEXT NOT NULL DEFAULT 'allow',
  reason TEXT,
  reason_code TEXT,
  released_at TEXT,
  sender_approved INTEGER NOT NULL DEFAULT 0,
  reserved_policy_id TEXT,
  review_owner_id TEXT REFERENCES mahilo_users(id),
  winning_policy_id TEXT,
  policies_evaluated_json TEXT,
  idempotency_key TEXT,
  created_at TEXT NOT NULL,
  delivered_at TEXT,
  acked_at TEXT
);

CREATE INDEX IF NOT EXISTS idx_mahilo_messages_sender ON mahilo_messages(sender_user_id, created_at);
CREATE INDEX IF NOT EXISTS idx_mahilo_messages_recipient ON mahilo_messages(recipient_type, recipient_id, created_at);
CREATE INDEX IF NOT EXISTS idx_mahilo_messages_status ON mahilo_messages(status, created_at);
CREATE UNIQUE INDEX IF NOT EXISTS idx_mahilo_messages_idempotency
  ON mahilo_messages(sender_user_id, idempotency_key) WHERE idempotency_key IS NOT NULL;

CREATE TABLE IF NOT EXISTS mahilo_deliveries (
  id TEXT PRIMARY KEY,
  message_id TEXT NOT NULL REFERENCES mahilo_messages(id) ON DELETE CASCADE,
  recipient_user_id TEXT NOT NULL REFERENCES mahilo_users(id) ON DELETE CASCADE,
  connection_id TEXT NOT NULL REFERENCES mahilo_agents(id) ON DELETE CASCADE,
  group_id TEXT,
  status TEXT NOT NULL DEFAULT 'pending',
  attempts INTEGER NOT NULL DEFAULT 0,
  max_attempts INTEGER NOT NULL DEFAULT 6,
  next_attempt_at TEXT NOT NULL,
  last_error TEXT,
  last_status INTEGER,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL,
  UNIQUE(message_id, connection_id)
);

CREATE INDEX IF NOT EXISTS idx_mahilo_deliveries_due ON mahilo_deliveries(status, next_attempt_at);

CREATE TABLE IF NOT EXISTS mahilo_group_audience (
  message_id TEXT NOT NULL REFERENCES mahilo_messages(id) ON DELETE CASCADE,
  user_id TEXT NOT NULL REFERENCES mahilo_users(id) ON DELETE CASCADE,
  visible_at TEXT NOT NULL,
  PRIMARY KEY (message_id, user_id)
);

CREATE TABLE IF NOT EXISTS mahilo_quotas (
  user_id TEXT NOT NULL REFERENCES mahilo_users(id) ON DELETE CASCADE,
  bucket TEXT NOT NULL,
  minute INTEGER NOT NULL,
  used INTEGER NOT NULL,
  PRIMARY KEY (user_id, bucket)
);

-- Sequence allocation happens in the visibility write, independent of Worker clocks.
CREATE TABLE IF NOT EXISTS mahilo_inbox (
  seq INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id TEXT NOT NULL,
  message_id TEXT NOT NULL REFERENCES mahilo_messages(id) ON DELETE CASCADE,
  UNIQUE(user_id, message_id)
);
CREATE INDEX IF NOT EXISTS idx_mahilo_inbox_page ON mahilo_inbox(user_id, seq);
CREATE TRIGGER IF NOT EXISTS mahilo_direct_insert AFTER INSERT ON mahilo_messages
WHEN NEW.recipient_type = 'user' AND (NEW.decision = 'allow' OR NEW.review_owner_id = NEW.recipient_id)
BEGIN
  INSERT INTO mahilo_inbox(user_id, message_id) VALUES(NEW.recipient_id, NEW.id);
END;
CREATE TRIGGER IF NOT EXISTS mahilo_direct_release AFTER UPDATE OF review_owner_id ON mahilo_messages
WHEN OLD.status = 'review_required' AND NEW.recipient_type = 'user'
BEGIN
  DELETE FROM mahilo_inbox WHERE message_id = NEW.id AND user_id = NEW.recipient_id;
  INSERT INTO mahilo_inbox(user_id, message_id) SELECT NEW.recipient_id, NEW.id
    WHERE NEW.decision = 'allow' OR NEW.review_owner_id = NEW.recipient_id;
END;
CREATE TRIGGER IF NOT EXISTS mahilo_group_visible AFTER INSERT ON mahilo_group_audience
BEGIN
  INSERT INTO mahilo_inbox(user_id, message_id) VALUES(NEW.user_id, NEW.message_id);
END;
