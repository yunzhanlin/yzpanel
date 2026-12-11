CREATE TABLE IF NOT EXISTS instances (
  instance_id TEXT PRIMARY KEY NOT NULL,
  first_version TEXT NOT NULL,
  current_version TEXT NOT NULL,
  os TEXT NOT NULL,
  os_version TEXT NOT NULL DEFAULT '',
  arch TEXT NOT NULL,
  install_method TEXT NOT NULL DEFAULT 'unknown',
  country TEXT NOT NULL DEFAULT 'XX',
  install_count INTEGER NOT NULL DEFAULT 1,
  first_seen_at INTEGER NOT NULL,
  last_seen_at INTEGER NOT NULL,
  last_event_at INTEGER NOT NULL DEFAULT 0
);

CREATE INDEX IF NOT EXISTS idx_instances_first_seen ON instances(first_seen_at);
CREATE INDEX IF NOT EXISTS idx_instances_last_seen ON instances(last_seen_at);
CREATE INDEX IF NOT EXISTS idx_instances_version ON instances(current_version);

CREATE TABLE IF NOT EXISTS daily_stats (
  stat_date TEXT PRIMARY KEY NOT NULL,
  new_installs INTEGER NOT NULL DEFAULT 0,
  upgrades INTEGER NOT NULL DEFAULT 0,
  active_instances INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS dashboard_sessions (
  session_hash TEXT PRIMARY KEY NOT NULL,
  expires_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_dashboard_sessions_expiry ON dashboard_sessions(expires_at);

CREATE TABLE IF NOT EXISTS instance_network (
  instance_id TEXT PRIMARY KEY NOT NULL REFERENCES instances(instance_id) ON DELETE CASCADE,
  encrypted_ip TEXT NOT NULL,
  seen_at INTEGER NOT NULL
);
