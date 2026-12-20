-- WKD service schema: domains, published OpenPGP keys, local-part entries,
-- and an audit trail. All timestamps are UTC ISO-8601 strings.

CREATE TABLE IF NOT EXISTS domains (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain TEXT NOT NULL UNIQUE,
  verified INTEGER NOT NULL DEFAULT 0,
  verification_token TEXT NOT NULL,
  created_at TEXT NOT NULL,
  verified_at TEXT,
  updated_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS keys (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  fingerprint TEXT NOT NULL UNIQUE,
  key_id TEXT NOT NULL,
  version INTEGER NOT NULL,
  algorithm INTEGER NOT NULL,
  creation_time INTEGER NOT NULL,
  uids TEXT NOT NULL,
  emails TEXT NOT NULL,
  key_material BLOB NOT NULL,
  size INTEGER NOT NULL,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_keys_fingerprint ON keys (fingerprint);

CREATE TABLE IF NOT EXISTS wkd_entries (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  domain_id INTEGER NOT NULL REFERENCES domains (id) ON DELETE CASCADE,
  localpart TEXT NOT NULL,
  localpart_hash TEXT NOT NULL,
  key_id INTEGER NOT NULL REFERENCES keys (id),
  active INTEGER NOT NULL DEFAULT 1,
  revoked_at TEXT,
  created_at TEXT NOT NULL,
  updated_at TEXT NOT NULL
);

-- Only one key may be active for a given domain and local-part hash. The
-- full history of previous keys remains in the table with active = 0.
CREATE UNIQUE INDEX IF NOT EXISTS idx_wkd_entries_active
  ON wkd_entries (domain_id, localpart_hash)
  WHERE active = 1;

CREATE INDEX IF NOT EXISTS idx_wkd_entries_lookup
  ON wkd_entries (domain_id, localpart_hash, active);

CREATE INDEX IF NOT EXISTS idx_wkd_entries_domain
  ON wkd_entries (domain_id);

CREATE INDEX IF NOT EXISTS idx_wkd_entries_key
  ON wkd_entries (key_id);

CREATE TABLE IF NOT EXISTS audit_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts TEXT NOT NULL,
  action TEXT NOT NULL,
  domain TEXT,
  localpart_hash TEXT,
  detail TEXT NOT NULL DEFAULT '{}'
);

CREATE INDEX IF NOT EXISTS idx_audit_log_ts ON audit_log (ts);
CREATE INDEX IF NOT EXISTS idx_audit_log_domain ON audit_log (domain);
