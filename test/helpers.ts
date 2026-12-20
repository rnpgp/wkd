import { readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { DatabaseSync, type SQLInputValue } from "node:sqlite";
import { fileURLToPath } from "node:url";
import type { Env } from "../src/config";
import type { D1BoundStatement, D1DatabaseLike, D1PreparedStatement } from "../src/store/d1";

/**
 * Real-SQL test rig: in-memory node:sqlite, the committed migration files,
 * and a D1-shaped adapter. Tests drive the real app through app.fetch.
 */
export class SqliteAsD1 implements D1DatabaseLike {
  constructor(private readonly db: DatabaseSync) {}

  prepare(sql: string): D1PreparedStatement {
    const statement = this.db.prepare(sql);
    return {
      bind: (...params: unknown[]): D1BoundStatement => {
        const bound = params.map((p) => (p === undefined ? null : p)) as SQLInputValue[];
        return {
          all: async <T>() => ({ results: statement.all(...bound) as T[] }),
          first: async <T>() => (statement.get(...bound) as T | undefined) ?? null,
          run: async () => statement.run(...bound),
        };
      },
    };
  }

  async exec(sql: string): Promise<void> {
    this.db.exec(sql);
  }

  async batch(statements: D1BoundStatement[]): Promise<void> {
    this.db.exec("BEGIN");
    try {
      for (const statement of statements) {
        await statement.run();
      }
      this.db.exec("COMMIT");
    } catch (cause) {
      this.db.exec("ROLLBACK");
      throw cause;
    }
  }
}

export function applyMigrations(db: DatabaseSync): void {
  const dir = fileURLToPath(new URL("../migrations", import.meta.url));
  for (const file of readdirSync(dir).sort()) {
    if (file.endsWith(".sql")) {
      db.exec(readFileSync(join(dir, file), "utf8"));
    }
  }
}

type StringEnvKey =
  | "OPS_TOKEN"
  | "ALLOW_DEV_TOKENS"
  | "DNS_RESOLVER_URL"
  | "EMAIL_FROM"
  | "POLICY_TEXT"
  | "SERVICE_NAME";

export interface TestEnvOptions {
  vars?: Partial<Record<StringEnvKey, string>>;
  without?: StringEnvKey[];
  email?: Env["EMAIL"];
}

export function createTestEnv(options: TestEnvOptions = {}): Env {
  const db = new DatabaseSync(":memory:");
  applyMigrations(db);
  const env: Env = {
    DB: new SqliteAsD1(db),
    OPS_TOKEN: "ops-token",
    SERVICE_NAME: "Test WKD Service",
  };
  if (options.vars) {
    for (const [key, value] of Object.entries(options.vars)) {
      if (value !== undefined) {
        (env as unknown as Record<string, unknown>)[key] = value;
      }
    }
  }
  if (options.email !== undefined) {
    env.EMAIL = options.email;
  }
  for (const key of options.without ?? []) {
    delete (env as unknown as Record<string, unknown>)[key];
  }
  return env;
}

export function readFixture(name: string): string {
  return readFileSync(fileURLToPath(new URL(`./fixtures/${name}`, import.meta.url)), "utf8");
}

export function readAliceArmor(): string {
  return readFixture("alice-pub.asc");
}

export function readV6Armor(): string {
  return readFixture("v6-pub.asc");
}

/** Independent base64 armor decoder used only to compute expected test bytes. */
export function decodeArmorForTest(armor: string): Uint8Array {
  const lines = armor.split(/\r\n|\n|\r/);
  const body: string[] = [];
  let inBody = false;
  for (const line of lines) {
    const trimmed = line.trim();
    if (trimmed.startsWith("-----BEGIN")) continue;
    if (trimmed.startsWith("-----END")) break;
    if (trimmed === "") {
      if (body.length > 0) continue;
      inBody = true;
      continue;
    }
    if (trimmed.startsWith("=")) continue;
    if (inBody) body.push(trimmed);
  }
  return new Uint8Array(Buffer.from(body.join(""), "base64"));
}

export function crc24ForTest(data: Uint8Array): number {
  let crc = 0xb704ce;
  for (const byte of data) {
    crc ^= byte << 16;
    for (let i = 0; i < 8; i += 1) {
      crc <<= 1;
      if ((crc & 0x1000000) !== 0) crc ^= 0x1864cfb;
    }
  }
  return crc & 0xffffff;
}

export function concatBytes(...arrays: Uint8Array[]): Uint8Array {
  const total = arrays.reduce((sum, array) => sum + array.length, 0);
  const out = new Uint8Array(total);
  let offset = 0;
  for (const array of arrays) {
    out.set(array, offset);
    offset += array.length;
  }
  return out;
}

export function makePacket(tag: number, body: Uint8Array, mode: "new" | "old" = "new"): Uint8Array {
  if (mode === "old") {
    const lengthType = body.length < 256 ? 0 : body.length < 65536 ? 1 : 2;
    const header = 0x80 | ((tag & 0x0f) << 2) | lengthType;
    let lengthBytes: Uint8Array;
    if (lengthType === 0) {
      lengthBytes = new Uint8Array([body.length]);
    } else if (lengthType === 1) {
      lengthBytes = new Uint8Array([(body.length >> 8) & 0xff, body.length & 0xff]);
    } else {
      lengthBytes = new Uint8Array([
        (body.length >>> 24) & 0xff,
        (body.length >> 16) & 0xff,
        (body.length >> 8) & 0xff,
        body.length & 0xff,
      ]);
    }
    return concatBytes(new Uint8Array([header]), lengthBytes, body);
  }

  const header = 0xc0 | (tag & 0x3f);
  if (body.length < 192) {
    return concatBytes(new Uint8Array([header, body.length]), body);
  }
  if (body.length < 8384) {
    const adjusted = body.length - 192;
    return concatBytes(
      new Uint8Array([header, (adjusted >> 8) + 192, adjusted & 0xff]),
      body,
    );
  }
  const prefix = new Uint8Array(6);
  prefix[0] = header;
  prefix[1] = 255;
  prefix[2] = (body.length >>> 24) & 0xff;
  prefix[3] = (body.length >> 16) & 0xff;
  prefix[4] = (body.length >> 8) & 0xff;
  prefix[5] = body.length & 0xff;
  return concatBytes(prefix, body);
}

export interface ArmorOptions {
  label?: string;
  includeChecksum?: boolean;
  header?: string;
  trailing?: string;
}

export function armorBytes(binary: Uint8Array, options: ArmorOptions = {}): string {
  const label = options.label ?? "PGP PUBLIC KEY BLOCK";
  const base64 = Buffer.from(binary).toString("base64");
  const lines = base64.match(/.{1,64}/g) ?? [];
  const parts: string[] = [`-----BEGIN ${label}-----`];
  if (options.header) parts.push(options.header);
  parts.push("");
  parts.push(...lines);
  if (options.includeChecksum !== false) {
    const checksum = crc24ForTest(binary);
    const checksumBase64 = Buffer.from([
      (checksum >> 16) & 0xff,
      (checksum >> 8) & 0xff,
      checksum & 0xff,
    ]).toString("base64");
    parts.push(`=${checksumBase64}`);
  }
  parts.push(`-----END ${label}-----`);
  return `${parts.join("\n")}\n${options.trailing ?? ""}`;
}

export interface SyntheticKeyOptions {
  creationTime?: number;
  mode?: "new" | "old";
  uid?: string;
  includeChecksum?: boolean;
}

export interface SyntheticKey {
  binary: Uint8Array;
  armor: string;
  email: string;
  creationTime: number;
  uid: string;
}

export function rsaKeyBody(creationTime = 1700000000): Uint8Array {
  return new Uint8Array([
    4,
    (creationTime >>> 24) & 0xff,
    (creationTime >>> 16) & 0xff,
    (creationTime >>> 8) & 0xff,
    creationTime & 0xff,
    1,
    0x00,
    0x10,
    0x80,
    0x01,
    0x00,
    0x11,
    0x01,
    0x00,
    0x01,
  ]);
}

export function buildSyntheticKey(
  email: string,
  options: SyntheticKeyOptions = {},
): SyntheticKey {
  const creationTime = options.creationTime ?? 1700000000;
  const mode = options.mode ?? "new";
  const uid = options.uid ?? `Test User <${email}>`;
  const keyBody = rsaKeyBody(creationTime);
  const keyPacket = makePacket(6, keyBody, mode);
  const uidPacket = makePacket(13, new TextEncoder().encode(uid), mode);
  const binary = concatBytes(keyPacket, uidPacket);
  return {
    binary,
    armor: armorBytes(binary, { includeChecksum: options.includeChecksum ?? true }),
    email,
    creationTime,
    uid,
  };
}
