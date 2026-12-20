import type { SqlDriver, SqlStatement } from "./d1";

/**
 * The only module in the codebase that contains SQL. All statements are
 * parameterized; no user-controlled value is ever interpolated into SQL.
 */

export interface DomainRecord {
  id: number;
  domain: string;
  verified: boolean;
  verification_token: string;
  created_at: string;
  verified_at: string | null;
  updated_at: string;
}

export interface KeyMetadata {
  id: number;
  fingerprint: string;
  key_id: string;
  version: number;
  algorithm: number;
  creation_time: number;
  uids: string[];
  emails: string[];
  size: number;
  created_at: string;
  updated_at: string;
}

export interface EntryView {
  localpart: string;
  localpart_hash: string;
  fingerprint: string;
  key_id: string;
  active: boolean;
  revoked_at: string | null;
  created_at: string;
  updated_at: string;
}

export interface ActiveKeyMaterial {
  fingerprint: string;
  key_id: string;
  key_material: Uint8Array;
  updated_at: string;
}

export interface KeyUsage {
  id: number;
  key_material: Uint8Array;
  domainIds: number[];
}

export interface DomainSummary {
  domain: string;
  verified: boolean;
  created_at: string;
  verified_at: string | null;
  updated_at: string;
  active_entries: number;
}

export interface DomainKeysListing {
  domain: DomainRecord;
  keys: KeyMetadata[];
  entries: EntryView[];
}

export interface KeyInput {
  fingerprint: string;
  key_id: string;
  version: number;
  algorithm: number;
  creation_time: number;
  uids: string[];
  emails: string[];
  key_material: Uint8Array;
  size: number;
}

export interface EntryInput {
  localpart: string;
  localpart_hash: string;
}

interface DomainDbRow {
  id: number;
  domain: string;
  verified: number;
  verification_token: string;
  created_at: string;
  verified_at: string | null;
  updated_at: string;
}

interface KeyMetadataDbRow {
  id: number;
  fingerprint: string;
  key_id: string;
  version: number;
  algorithm: number;
  creation_time: number;
  uids: string;
  emails: string;
  size: number;
  created_at: string;
  updated_at: string;
}

interface ActiveKeyDbRow {
  fingerprint: string;
  key_id: string;
  key_material: unknown;
  updated_at: string;
}

interface EntryWithKeyDbRow {
  id: number;
  localpart: string;
  localpart_hash: string;
  active: number;
  revoked_at: string | null;
  created_at: string;
  updated_at: string;
  fingerprint: string;
  key_id: string;
}

interface DomainSummaryDbRow {
  domain: string;
  verified: number;
  created_at: string;
  verified_at: string | null;
  updated_at: string;
  active_entries: number;
}

const KEY_METADATA_COLUMNS =
  "k.id, k.fingerprint, k.key_id, k.version, k.algorithm, k.creation_time, k.uids, k.emails, k.size, k.created_at, k.updated_at";

function mapDomain(row: DomainDbRow): DomainRecord {
  return {
    id: row.id,
    domain: row.domain,
    verified: row.verified === 1,
    verification_token: row.verification_token,
    created_at: row.created_at,
    verified_at: row.verified_at,
    updated_at: row.updated_at,
  };
}

function parseStringArray(value: string): string[] {
  try {
    const parsed: unknown = JSON.parse(value);
    if (Array.isArray(parsed) && parsed.every((item) => typeof item === "string")) {
      return parsed;
    }
  } catch {
    // fall through
  }
  return [];
}

function mapKeyMetadata(row: KeyMetadataDbRow): KeyMetadata {
  return {
    id: row.id,
    fingerprint: row.fingerprint,
    key_id: row.key_id,
    version: row.version,
    algorithm: row.algorithm,
    creation_time: row.creation_time,
    uids: parseStringArray(row.uids),
    emails: parseStringArray(row.emails),
    size: row.size,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function mapEntry(row: EntryWithKeyDbRow): EntryView {
  return {
    localpart: row.localpart,
    localpart_hash: row.localpart_hash,
    fingerprint: row.fingerprint,
    key_id: row.key_id,
    active: row.active === 1,
    revoked_at: row.revoked_at,
    created_at: row.created_at,
    updated_at: row.updated_at,
  };
}

function toBytes(value: unknown): Uint8Array {
  if (value instanceof Uint8Array) return new Uint8Array(value);
  if (value instanceof ArrayBuffer) return new Uint8Array(value);
  if (ArrayBuffer.isView(value)) {
    return new Uint8Array(value.buffer, value.byteOffset, value.byteLength);
  }
  if (Array.isArray(value)) return Uint8Array.from(value as number[]);
  throw new Error("Unexpected blob representation from database.");
}

export class WkdStore {
  constructor(
    private readonly driver: SqlDriver,
    private readonly clock: () => string = () => new Date().toISOString(),
  ) {}

  private now(): string {
    return this.clock();
  }

  async getDomain(domain: string): Promise<DomainRecord | null> {
    const row = await this.driver.get<DomainDbRow>(
      "SELECT id, domain, verified, verification_token, created_at, verified_at, updated_at FROM domains WHERE domain = ?",
      [domain],
    );
    return row ? mapDomain(row) : null;
  }

  async createDomain(domain: string, token: string): Promise<{ domain: DomainRecord; created: boolean }> {
    const existing = await this.getDomain(domain);
    if (existing) return { domain: existing, created: false };
    const now = this.now();
    await this.driver.run(
      "INSERT INTO domains (domain, verified, verification_token, created_at, updated_at) VALUES (?, 0, ?, ?, ?) ON CONFLICT(domain) DO NOTHING",
      [domain, token, now, now],
    );
    const created = await this.getDomain(domain);
    if (!created) throw new Error("Failed to create domain record.");
    return { domain: created, created: true };
  }

  async markDomainVerified(domain: string): Promise<DomainRecord | null> {
    const now = this.now();
    await this.driver.run(
      "UPDATE domains SET verified = 1, verified_at = COALESCE(verified_at, ?), updated_at = ? WHERE domain = ?",
      [now, now, domain],
    );
    return this.getDomain(domain);
  }

  async getKeyUsage(fingerprint: string): Promise<KeyUsage | null> {
    const row = await this.driver.get<{ id: number; key_material: unknown }>(
      "SELECT id, key_material FROM keys WHERE fingerprint = ?",
      [fingerprint],
    );
    if (!row) return null;
    const entries = await this.driver.all<{ domain_id: number }>(
      "SELECT DISTINCT domain_id FROM wkd_entries WHERE key_id = ?",
      [row.id],
    );
    return {
      id: Number(row.id),
      key_material: toBytes(row.key_material),
      domainIds: entries.map((entry) => Number(entry.domain_id)),
    };
  }

  async upsertKey(key: KeyInput): Promise<KeyMetadata> {
    const now = this.now();
    await this.driver.run(
      "INSERT INTO keys (fingerprint, key_id, version, algorithm, creation_time, uids, emails, key_material, size, created_at, updated_at) " +
        "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) " +
        "ON CONFLICT(fingerprint) DO UPDATE SET " +
        "key_id = excluded.key_id, version = excluded.version, algorithm = excluded.algorithm, " +
        "creation_time = excluded.creation_time, uids = excluded.uids, emails = excluded.emails, " +
        "key_material = excluded.key_material, size = excluded.size, updated_at = excluded.updated_at",
      [
        key.fingerprint,
        key.key_id,
        key.version,
        key.algorithm,
        key.creation_time,
        JSON.stringify(key.uids),
        JSON.stringify(key.emails),
        key.key_material,
        key.size,
        now,
        now,
      ],
    );
    const row = await this.driver.get<KeyMetadataDbRow>(
      `SELECT ${KEY_METADATA_COLUMNS} FROM keys k WHERE k.fingerprint = ?`,
      [key.fingerprint],
    );
    if (!row) throw new Error("Failed to read stored key.");
    return mapKeyMetadata(row);
  }

  private async findActiveEntries(domainId: number, hashes: string[]): Promise<EntryView[]> {
    if (hashes.length === 0) return [];
    const placeholders = hashes.map(() => "?").join(", ");
    const rows = await this.driver.all<EntryWithKeyDbRow>(
      "SELECT e.id, e.localpart, e.localpart_hash, e.active, e.revoked_at, e.created_at, e.updated_at, k.fingerprint, k.key_id " +
        "FROM wkd_entries e JOIN keys k ON k.id = e.key_id " +
        `WHERE e.domain_id = ? AND e.active = 1 AND e.localpart_hash IN (${placeholders}) ` +
        "ORDER BY e.localpart",
      [domainId, ...hashes],
    );
    return rows.map(mapEntry);
  }

  private async listEntriesForHashes(domainId: number, hashes: string[]): Promise<EntryView[]> {
    if (hashes.length === 0) return [];
    const placeholders = hashes.map(() => "?").join(", ");
    const rows = await this.driver.all<EntryWithKeyDbRow>(
      "SELECT e.id, e.localpart, e.localpart_hash, e.active, e.revoked_at, e.created_at, e.updated_at, k.fingerprint, k.key_id " +
        "FROM wkd_entries e JOIN keys k ON k.id = e.key_id " +
        `WHERE e.domain_id = ? AND e.active = 1 AND e.localpart_hash IN (${placeholders}) ` +
        "ORDER BY e.localpart",
      [domainId, ...hashes],
    );
    return rows.map(mapEntry);
  }

  async publishEntries(
    domain: DomainRecord,
    key: KeyMetadata,
    entries: EntryInput[],
  ): Promise<EntryView[]> {
    if (entries.length === 0) return [];
    const now = this.now();
    const hashes = entries.map((entry) => entry.localpart_hash);
    const previous = await this.findActiveEntries(domain.id, hashes);
    const previousByHash = new Map(previous.map((entry) => [entry.localpart_hash, entry]));

    const statements: SqlStatement[] = [];
    for (const entry of entries) {
      const prior = previousByHash.get(entry.localpart_hash);
      const action =
        prior === undefined
          ? "key.publish"
          : prior.fingerprint === key.fingerprint
            ? "key.update"
            : "key.rotate";

      statements.push({
        sql:
          "UPDATE wkd_entries SET active = 0, revoked_at = NULL, updated_at = ? " +
          "WHERE domain_id = ? AND localpart_hash = ? AND active = 1 AND key_id != ?",
        params: [now, domain.id, entry.localpart_hash, key.id],
      });
      statements.push({
        sql:
          "UPDATE wkd_entries SET updated_at = ? " +
          "WHERE domain_id = ? AND localpart_hash = ? AND active = 1 AND key_id = ?",
        params: [now, domain.id, entry.localpart_hash, key.id],
      });
      statements.push({
        sql:
          "INSERT INTO wkd_entries (domain_id, localpart, localpart_hash, key_id, active, revoked_at, created_at, updated_at) " +
          "SELECT ?, ?, ?, ?, 1, NULL, ?, ? " +
          "WHERE NOT EXISTS (SELECT 1 FROM wkd_entries WHERE domain_id = ? AND localpart_hash = ? AND active = 1)",
        params: [
          domain.id,
          entry.localpart,
          entry.localpart_hash,
          key.id,
          now,
          now,
          domain.id,
          entry.localpart_hash,
        ],
      });
      statements.push({
        sql: "INSERT INTO audit_log (ts, action, domain, localpart_hash, detail) VALUES (?, ?, ?, ?, ?)",
        params: [
          now,
          action,
          domain.domain,
          entry.localpart_hash,
          JSON.stringify({ fingerprint: key.fingerprint }),
        ],
      });
    }

    await this.driver.batch(statements);
    return this.listEntriesForHashes(domain.id, hashes);
  }

  async revokeEntries(
    domain: DomainRecord,
    entries: EntryInput[],
  ): Promise<{ revoked: EntryView[]; remaining: EntryView[] }> {
    if (entries.length === 0) return { revoked: [], remaining: [] };
    const now = this.now();
    const hashes = entries.map((entry) => entry.localpart_hash);
    const active = await this.findActiveEntries(domain.id, hashes);
    const activeByHash = new Map(active.map((entry) => [entry.localpart_hash, entry]));
    const statements: SqlStatement[] = [];

    for (const entry of entries) {
      const prior = activeByHash.get(entry.localpart_hash);
      statements.push({
        sql:
          "UPDATE wkd_entries SET active = 0, revoked_at = ?, updated_at = ? " +
          "WHERE domain_id = ? AND localpart_hash = ? AND active = 1",
        params: [now, now, domain.id, entry.localpart_hash],
      });
      statements.push({
        sql: "INSERT INTO audit_log (ts, action, domain, localpart_hash, detail) VALUES (?, ?, ?, ?, ?)",
        params: [
          now,
          "key.revoke",
          domain.domain,
          entry.localpart_hash,
          JSON.stringify({ fingerprint: prior?.fingerprint ?? null }),
        ],
      });
    }

    await this.driver.batch(statements);

    const refreshed = await this.driver.all<EntryWithKeyDbRow>(
      "SELECT e.id, e.localpart, e.localpart_hash, e.active, e.revoked_at, e.created_at, e.updated_at, k.fingerprint, k.key_id " +
        "FROM wkd_entries e JOIN keys k ON k.id = e.key_id " +
        "WHERE e.domain_id = ? AND e.active = 0 AND e.revoked_at IS NOT NULL " +
        "ORDER BY e.localpart, e.id",
      [domain.id],
    );
    const revokedHashes = new Set(activeByHash.keys());
    const remaining = await this.listEntriesForHashes(domain.id, hashes);

    return {
      revoked: active.map((entry) => ({
        ...entry,
        active: false,
        revoked_at: now,
        updated_at: now,
      })),
      remaining: refreshed
        .filter((row) => revokedHashes.has(row.localpart_hash))
        .map(mapEntry),
    };
  }

  async getActiveKeyForLocalpart(domain: string, hash: string): Promise<ActiveKeyMaterial | null> {
    const row = await this.driver.get<ActiveKeyDbRow>(
      "SELECT k.fingerprint, k.key_id, k.key_material, k.updated_at " +
        "FROM wkd_entries e " +
        "JOIN domains d ON d.id = e.domain_id " +
        "JOIN keys k ON k.id = e.key_id " +
        "WHERE d.domain = ? AND d.verified = 1 AND e.localpart_hash = ? AND e.active = 1 " +
        "LIMIT 1",
      [domain, hash],
    );
    if (!row) return null;
    return {
      fingerprint: row.fingerprint,
      key_id: row.key_id,
      key_material: toBytes(row.key_material),
      updated_at: row.updated_at,
    };
  }

  async listDomains(): Promise<DomainSummary[]> {
    const rows = await this.driver.all<DomainSummaryDbRow>(
      "SELECT d.domain, d.verified, d.created_at, d.verified_at, d.updated_at, " +
        "(SELECT COUNT(*) FROM wkd_entries e WHERE e.domain_id = d.id AND e.active = 1) AS active_entries " +
        "FROM domains d ORDER BY d.domain",
      [],
    );
    return rows.map((row) => ({
      domain: row.domain,
      verified: row.verified === 1,
      created_at: row.created_at,
      verified_at: row.verified_at,
      updated_at: row.updated_at,
      active_entries: Number(row.active_entries),
    }));
  }

  async listDomainKeys(domain: string): Promise<DomainKeysListing | null> {
    const record = await this.getDomain(domain);
    if (!record) return null;
    const keyRows = await this.driver.all<KeyMetadataDbRow>(
      `SELECT DISTINCT ${KEY_METADATA_COLUMNS} ` +
        "FROM keys k JOIN wkd_entries e ON e.key_id = k.id " +
        "WHERE e.domain_id = ? ORDER BY k.fingerprint",
      [record.id],
    );
    const entryRows = await this.driver.all<EntryWithKeyDbRow>(
      "SELECT e.id, e.localpart, e.localpart_hash, e.active, e.revoked_at, e.created_at, e.updated_at, k.fingerprint, k.key_id " +
        "FROM wkd_entries e JOIN keys k ON k.id = e.key_id " +
        "WHERE e.domain_id = ? ORDER BY e.localpart, e.id",
      [record.id],
    );
    return {
      domain: record,
      keys: keyRows.map(mapKeyMetadata),
      entries: entryRows.map(mapEntry),
    };
  }

  async recordAudit(
    action: string,
    domain: string | null,
    localpartHash: string | null,
    detail: Record<string, unknown> | null = null,
  ): Promise<void> {
    await this.driver.run(
      "INSERT INTO audit_log (ts, action, domain, localpart_hash, detail) VALUES (?, ?, ?, ?, ?)",
      [this.now(), action, domain, localpartHash, JSON.stringify(detail ?? {})],
    );
  }
}
