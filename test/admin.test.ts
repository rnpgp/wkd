import { beforeEach, describe, expect, it } from "vitest";
import { createApp } from "../src/app";
import type { WkdApp } from "../src/app";
import type { Env } from "../src/config";
import { DEV_TOKEN } from "../src/config";
import {
  armorBytes,
  buildSyntheticKey,
  concatBytes,
  createTestEnv,
  makePacket,
  readAliceArmor,
} from "./helpers";

const ALICE_FINGERPRINT = "73EDCC9119AFC8E2DBBDCDE50451409669FFDE3C";
const ALICE_HASH = "kei1q4tipxxu1yj79k9kfukdhfy631xe";

function call(app: WkdApp, path: string, init?: RequestInit): Promise<Response> {
  return app.fetch(new Request(`https://wkd.test${path}`, init));
}

function jsonCall(
  app: WkdApp,
  method: string,
  path: string,
  body?: unknown,
  token = "ops-token",
): Promise<Response> {
  return call(app, path, {
    method,
    headers: {
      "content-type": "application/json",
      ...(token ? { authorization: `Bearer ${token}` } : {}),
    },
    body: body === undefined ? undefined : JSON.stringify(body),
  });
}

interface DnsFixture {
  app: WkdApp;
  env: Env;
  records: Map<string, string[]>;
  names: string[];
}

function makeDnsApp(env: Env): { app: WkdApp; records: Map<string, string[]>; names: string[] } {
  const records = new Map<string, string[]>();
  const names: string[] = [];
  const app = createApp(env, {
    dnsLookup: async (name) => {
      names.push(name);
      return records.get(name) ?? [];
    },
  });
  return { app, records, names };
}

async function createVerifiedDomain(
  domain: string,
  env?: Env,
): Promise<DnsFixture & { challenge: Record<string, unknown> }> {
  const effectiveEnv = env ?? createTestEnv();
  const { app, records, names } = makeDnsApp(effectiveEnv);
  const createResponse = await jsonCall(app, "POST", "/api/domains", { domain });
  expect(createResponse.status).toBe(201);
  const challenge = (await createResponse.json()) as Record<string, unknown>;
  records.set(`_openpgpkey.${domain}`, [challenge.txt_value as string]);
  const verifyResponse = await jsonCall(app, "POST", `/api/domains/${domain}/verify`);
  expect(verifyResponse.status).toBe(200);
  return { app, env: effectiveEnv, records, names, challenge };
}

describe("health endpoint", () => {
  it("is public and reports the configured service name", async () => {
    const app = createApp(createTestEnv({ vars: { SERVICE_NAME: "RNP WKD" } }));
    const response = await call(app, "/api/health");
    expect(response.status).toBe(200);
    expect(response.headers.get("content-type")).toContain("application/json");
    expect(await response.json()).toEqual({ status: "ok", service: "RNP WKD" });
  });

  it("falls back to the default service name", async () => {
    const app = createApp(createTestEnv({ without: ["SERVICE_NAME"] }));
    const response = await call(app, "/api/health");
    const body = (await response.json()) as { service: string };
    expect(body.service).toBe("RNP Web Key Directory");
  });
});

describe("admin authentication", () => {
  let app: WkdApp;

  beforeEach(() => {
    app = createApp(createTestEnv());
  });

  it("rejects missing, malformed, and wrong bearer tokens", async () => {
    const noAuth = await call(app, "/api/domains");
    expect(noAuth.status).toBe(401);
    expect(noAuth.headers.get("www-authenticate")).toContain("Bearer");

    const wrongToken = await jsonCall(app, "GET", "/api/domains", undefined, "wrong-token");
    expect(wrongToken.status).toBe(401);

    const basicAuth = await call(app, "/api/domains", {
      headers: { authorization: "Basic b3BzOnRva2Vu" },
    });
    expect(basicAuth.status).toBe(401);

    const trailingToken = await call(app, "/api/domains", {
      headers: { authorization: "Bearer ops-token extra" },
    });
    expect(trailingToken.status).toBe(401);

    const emptyToken = await call(app, "/api/domains", {
      headers: { authorization: "Bearer " },
    });
    expect(emptyToken.status).toBe(401);
  });

  it("fails closed when OPS_TOKEN is unset", async () => {
    const open = createApp(createTestEnv({ without: ["OPS_TOKEN"] }));
    const withOpsToken = await jsonCall(open, "GET", "/api/domains", undefined, "ops-token");
    expect(withOpsToken.status).toBe(401);
    const withDevToken = await jsonCall(open, "GET", "/api/domains", undefined, DEV_TOKEN);
    expect(withDevToken.status).toBe(401);
  });

  it("honors ALLOW_DEV_TOKENS only in development mode without OPS_TOKEN", async () => {
    const dev = createApp(
      createTestEnv({ without: ["OPS_TOKEN"], vars: { ALLOW_DEV_TOKENS: "true" } }),
    );
    const devOk = await jsonCall(dev, "GET", "/api/domains", undefined, DEV_TOKEN);
    expect(devOk.status).toBe(200);

    const strict = createApp(createTestEnv({ vars: { ALLOW_DEV_TOKENS: "true" } }));
    const devRejected = await jsonCall(strict, "GET", "/api/domains", undefined, DEV_TOKEN);
    expect(devRejected.status).toBe(401);
  });
});

describe("domain management", () => {
  it("creates a domain challenge and is idempotent", async () => {
    const app = createApp(createTestEnv());
    const first = await jsonCall(app, "POST", "/api/domains", { domain: "rnp" });
    expect(first.status).toBe(201);
    const challenge = (await first.json()) as Record<string, string>;
    expect(challenge.domain).toBe("rnp");
    expect(challenge.verified).toBe(false);
    expect(challenge.verification_token).toMatch(/^[0-9a-f]{48}$/);
    expect(challenge.txt_name).toBe("_openpgpkey.rnp");
    expect(challenge.txt_value).toBe(`rnp-wkd=${challenge.verification_token}`);
    expect(challenge.verification).toEqual({
      type: "TXT",
      name: "_openpgpkey.rnp",
      value: `rnp-wkd=${challenge.verification_token}`,
    });

    const second = await jsonCall(app, "POST", "/api/domains", { domain: "RNP" });
    expect(second.status).toBe(200);
    const repeat = (await second.json()) as Record<string, string>;
    expect(repeat.verification_token).toBe(challenge.verification_token);
  });

  it("validates domain input and rejects malformed JSON", async () => {
    const app = createApp(createTestEnv());
    for (const domain of ["", "-bad.example", "bad..example", "exämple.org", `${"a".repeat(300)}.com`]) {
      const response = await jsonCall(app, "POST", "/api/domains", { domain });
      expect(response.status).toBe(400);
      const body = (await response.json()) as { error: string };
      expect(body.error).toBe("invalid_domain");
    }
    const missing = await jsonCall(app, "POST", "/api/domains", {});
    expect(missing.status).toBe(400);

    const notJson = await call(app, "/api/domains", {
      method: "POST",
      headers: { authorization: "Bearer ops-token", "content-type": "application/json" },
      body: "{not json",
    });
    expect(notJson.status).toBe(400);
    expect(((await notJson.json()) as { error: string }).error).toBe("invalid_json");

    const tooLarge = await call(app, "/api/domains", {
      method: "POST",
      headers: { authorization: "Bearer ops-token", "content-type": "application/json" },
      body: JSON.stringify({ domain: "rnp", filler: "x".repeat(20 * 1024) }),
    });
    expect(tooLarge.status).toBe(413);
  });

  it("verifies domain ownership through the injected DNS boundary", async () => {
    const { app, records, names } = await (async () => {
      const fixture = makeDnsApp(createTestEnv());
      const create = await jsonCall(fixture.app, "POST", "/api/domains", { domain: "example.org" });
      const challenge = (await create.json()) as Record<string, string>;
      fixture.records.set("_openpgpkey.example.org", [`"${challenge.txt_value}"`]);
      return fixture;
    })();

    const verify = await jsonCall(app, "POST", "/api/domains/example.org/verify");
    expect(verify.status).toBe(200);
    const body = (await verify.json()) as { domain: string; verified: boolean; verified_at: string | null };
    expect(body.verified).toBe(true);
    expect(body.domain).toBe("example.org");
    expect(body.verified_at).toBeTruthy();
    expect(names).toContain("_openpgpkey.example.org");
    expect(records.get("_openpgpkey.example.org")).toBeDefined();
  });

  it("returns 400 when the TXT record does not match and 404 for unknown domains", async () => {
    const { app, records } = makeDnsApp(createTestEnv());
    const create = await jsonCall(app, "POST", "/api/domains", { domain: "rnp" });
    const challenge = (await create.json()) as Record<string, string>;
    records.set("_openpgpkey.rnp", ["rnp-wkd=not-the-token"]);

    const mismatch = await jsonCall(app, "POST", "/api/domains/rnp/verify");
    expect(mismatch.status).toBe(400);
    expect(((await mismatch.json()) as { error: string }).error).toBe("verification_failed");

    const noRecords = await jsonCall(app, "POST", "/api/domains/missing.example/verify");
    expect(noRecords.status).toBe(404);

    records.delete("_openpgpkey.rnp");
    const empty = await jsonCall(app, "POST", "/api/domains/rnp/verify");
    expect(empty.status).toBe(400);
  });

  it("returns 400 when the DNS resolver fails", async () => {
    const app = createApp(createTestEnv(), {
      dnsLookup: async () => {
        throw new Error("resolver down");
      },
    });
    await jsonCall(app, "POST", "/api/domains", { domain: "rnp" });
    const response = await jsonCall(app, "POST", "/api/domains/rnp/verify");
    expect(response.status).toBe(400);
  });

  it("lists domains without exposing verification tokens", async () => {
    const fixture = makeDnsApp(createTestEnv());
    for (const domain of ["rnp", "example.org"]) {
      const create = await jsonCall(fixture.app, "POST", "/api/domains", { domain });
      const challenge = (await create.json()) as Record<string, string>;
      fixture.records.set(`_openpgpkey.${domain}`, [challenge.txt_value!]);
      const verify = await jsonCall(fixture.app, "POST", `/api/domains/${domain}/verify`);
      expect(verify.status).toBe(200);
    }
    const response = await jsonCall(fixture.app, "GET", "/api/domains");
    expect(response.status).toBe(200);
    const body = (await response.json()) as { domains: Array<Record<string, unknown>> };
    expect(body.domains.map((d) => d.domain)).toEqual(["example.org", "rnp"]);
    const serialized = JSON.stringify(body);
    expect(serialized).not.toContain("verification_token");
    expect(serialized).not.toContain("rnp-wkd=");
    const rnp = body.domains.find((d) => d.domain === "rnp") as Record<string, unknown>;
    expect(rnp.verified).toBe(true);
    expect(rnp.active_entries).toBe(0);
  });
});

describe("publishing keys", () => {
  it("rejects publishing before verification and for unknown domains", async () => {
    const app = createApp(createTestEnv());
    await jsonCall(app, "POST", "/api/domains", { domain: "rnp" });
    const unverified = await jsonCall(app, "PUT", "/api/domains/rnp/keys", {
      localparts: ["alice"],
      key: readAliceArmor(),
    });
    expect(unverified.status).toBe(409);
    expect(((await unverified.json()) as { error: string }).error).toBe("domain_not_verified");

    const unknown = await jsonCall(app, "PUT", "/api/domains/never-added/keys", {
      localparts: ["alice"],
      key: readAliceArmor(),
    });
    expect(unknown.status).toBe(404);
  });

  it("publishes a verified key and returns metadata plus entries", async () => {
    const fixture = await createVerifiedDomain("rnp");
    const response = await jsonCall(fixture.app, "PUT", "/api/domains/rnp/keys", {
      localparts: ["alice"],
      key: readAliceArmor(),
    });
    expect(response.status).toBe(200);
    const body = (await response.json()) as Record<string, unknown>;
    expect(body.domain).toBe("rnp");
    expect(body.fingerprint).toBe(ALICE_FINGERPRINT);
    const key = body.key as Record<string, unknown>;
    expect(key.fingerprint).toBe(ALICE_FINGERPRINT);
    expect(key.key_id).toBe("0451409669FFDE3C");
    expect(key.version).toBe(4);
    expect(key.algorithm).toBe(22);
    expect(key.creation_time).toBe(1577369391);
    expect(key.emails).toEqual(["alice@rnp"]);
    const entries = body.entries as Array<Record<string, unknown>>;
    expect(entries).toHaveLength(1);
    expect(entries[0]!.localpart).toBe("alice");
    expect(entries[0]!.localpart_hash).toBe(ALICE_HASH);
    expect(entries[0]!.active).toBe(true);
    expect(entries[0]!.fingerprint).toBe(ALICE_FINGERPRINT);
  });

  it("rejects keys without a matching User ID and never stores entries", async () => {
    const fixture = await createVerifiedDomain("rnp");
    const mismatch = await jsonCall(fixture.app, "PUT", "/api/domains/rnp/keys", {
      localparts: ["bob"],
      key: readAliceArmor(),
    });
    expect(mismatch.status).toBe(400);
    expect(((await mismatch.json()) as { error: string }).error).toBe("uid_mismatch");

    const partial = await jsonCall(fixture.app, "PUT", "/api/domains/rnp/keys", {
      localparts: ["alice", "bob"],
      key: readAliceArmor(),
    });
    expect(partial.status).toBe(400);

    const listing = await jsonCall(fixture.app, "GET", "/api/domains/rnp/keys");
    const body = (await listing.json()) as { entries: unknown[] };
    expect(body.entries).toHaveLength(0);
  });

  it("rejects invalid, secret, and malformed keys", async () => {
    const fixture = await createVerifiedDomain("rnp");
    const invalid = await jsonCall(fixture.app, "PUT", "/api/domains/rnp/keys", {
      localparts: ["alice"],
      key: "not a key",
    });
    expect(invalid.status).toBe(400);
    expect(((await invalid.json()) as { error: string }).error).toBe("invalid_key");

    const secret = buildSyntheticKey("alice@rnp", { creationTime: 1600000000 });
    const privateArmor = secret.armor.replace("PGP PUBLIC KEY BLOCK", "PGP PRIVATE KEY BLOCK");
    const secretResponse = await jsonCall(fixture.app, "PUT", "/api/domains/rnp/keys", {
      localparts: ["alice"],
      key: privateArmor,
    });
    expect(secretResponse.status).toBe(400);
    const secretBody = (await secretResponse.json()) as { message: string };
    expect(secretBody.message.toLowerCase()).toContain("secret");

    const trailing = `${readAliceArmor()}\ngarbage\n`;
    const trailingResponse = await jsonCall(fixture.app, "PUT", "/api/domains/rnp/keys", {
      localparts: ["alice"],
      key: trailing,
    });
    expect(trailingResponse.status).toBe(400);
  });

  it("validates localparts input", async () => {
    const fixture = await createVerifiedDomain("rnp");
    for (const localparts of [[], ["alice", 42], ["with space"], new Array(101).fill("a")]) {
      const response = await jsonCall(fixture.app, "PUT", "/api/domains/rnp/keys", {
        localparts,
        key: readAliceArmor(),
      });
      expect(response.status).toBe(400);
      expect(((await response.json()) as { error: string }).error).toBe("invalid_localparts");
    }
  });

  it("normalizes localpart case and deduplicates entries", async () => {
    const fixture = await createVerifiedDomain("rnp");
    const response = await jsonCall(fixture.app, "PUT", "/api/domains/rnp/keys", {
      localparts: ["ALICE", "alice"],
      key: readAliceArmor(),
    });
    expect(response.status).toBe(200);
    const body = (await response.json()) as { entries: Array<Record<string, unknown>> };
    expect(body.entries).toHaveLength(1);
    expect(body.entries[0]!.localpart).toBe("alice");
  });

  it("updates the same key idempotently and keeps one active entry", async () => {
    const fixture = await createVerifiedDomain("rnp");
    const first = await jsonCall(fixture.app, "PUT", "/api/domains/rnp/keys", {
      localparts: ["alice"],
      key: readAliceArmor(),
    });
    const firstBody = (await first.json()) as { entries: Array<Record<string, unknown>> };
    const createdAt = firstBody.entries[0]!.created_at as string;

    const second = await jsonCall(fixture.app, "PUT", "/api/domains/rnp/keys", {
      localparts: ["alice"],
      key: readAliceArmor(),
    });
    const secondBody = (await second.json()) as { entries: Array<Record<string, unknown>> };
    expect(secondBody.entries).toHaveLength(1);
    expect(secondBody.entries[0]!.created_at).toBe(createdAt);

    const listing = await jsonCall(fixture.app, "GET", "/api/domains/rnp/keys");
    const listBody = (await listing.json()) as {
      keys: Array<Record<string, unknown>>;
      entries: Array<Record<string, unknown>>;
    };
    expect(listBody.entries.filter((entry) => entry.active)).toHaveLength(1);
    expect(listBody.keys).toHaveLength(1);
    expect(JSON.stringify(listBody)).not.toContain("key_material");
    expect(JSON.stringify(listBody)).not.toContain("mDMEXgS");
  });

  it("rejects conflicting key material for a fingerprint used by another domain", async () => {
    const fixture = makeDnsApp(createTestEnv());
    for (const domain of ["rnp", "example.org"]) {
      const create = await jsonCall(fixture.app, "POST", "/api/domains", { domain });
      const challenge = (await create.json()) as Record<string, string>;
      fixture.records.set(`_openpgpkey.${domain}`, [challenge.txt_value!]);
      const verify = await jsonCall(fixture.app, "POST", `/api/domains/${domain}/verify`);
      expect(verify.status).toBe(200);
    }
    const base = buildSyntheticKey("alice@rnp", { creationTime: 1700000000 });
    const multiUidBinary = concatBytes(
      base.binary,
      makePacket(13, new TextEncoder().encode("Alice Example <alice@example.org>")),
    );
    const multiUidArmor = armorBytes(multiUidBinary);
    for (const domain of ["rnp", "example.org"]) {
      const publish = await jsonCall(fixture.app, "PUT", `/api/domains/${domain}/keys`, {
        localparts: ["alice"],
        key: multiUidArmor,
      });
      expect(publish.status).toBe(200);
    }

    const revokedBinary = concatBytes(multiUidBinary, makePacket(2, new Uint8Array([4, 0x20, 0, 0, 0, 0])));
    const conflict = await jsonCall(fixture.app, "PUT", "/api/domains/rnp/keys", {
      localparts: ["alice"],
      key: armorBytes(revokedBinary),
    });
    expect(conflict.status).toBe(409);
    expect(((await conflict.json()) as { error: string }).error).toBe("key_conflict");
  });

  it("rotates the active key for a localpart and keeps history", async () => {
    const fixture = await createVerifiedDomain("rnp");
    await jsonCall(fixture.app, "PUT", "/api/domains/rnp/keys", {
      localparts: ["alice"],
      key: readAliceArmor(),
    });
    const rotated = buildSyntheticKey("alice@rnp", { creationTime: 1700000000 });
    const rotate = await jsonCall(fixture.app, "PUT", "/api/domains/rnp/keys", {
      localparts: ["alice"],
      key: rotated.armor,
    });
    expect(rotate.status).toBe(200);
    const body = (await rotate.json()) as { entries: Array<Record<string, unknown>> };
    expect(body.entries[0]!.fingerprint).not.toBe(ALICE_FINGERPRINT);
    expect(body.entries[0]!.active).toBe(true);

    const listing = await jsonCall(fixture.app, "GET", "/api/domains/rnp/keys");
    const listBody = (await listing.json()) as {
      keys: Array<Record<string, unknown>>;
      entries: Array<Record<string, unknown>>;
    };
    expect(listBody.keys).toHaveLength(2);
    const activeEntries = listBody.entries.filter((entry) => entry.active);
    expect(activeEntries).toHaveLength(1);
    expect(activeEntries[0]!.fingerprint).not.toBe(ALICE_FINGERPRINT);
    const inactive = listBody.entries.find((entry) => !entry.active);
    expect(inactive!.fingerprint).toBe(ALICE_FINGERPRINT);
    expect(inactive!.revoked_at).toBeNull();
  });
});

describe("revoking keys and listing state", () => {
  it("revokes entries and reports the revoked localparts", async () => {
    const fixture = await createVerifiedDomain("rnp");
    await jsonCall(fixture.app, "PUT", "/api/domains/rnp/keys", {
      localparts: ["alice"],
      key: readAliceArmor(),
    });
    const revoke = await jsonCall(fixture.app, "DELETE", "/api/domains/rnp/keys", {
      localparts: ["alice"],
    });
    expect(revoke.status).toBe(200);
    const body = (await revoke.json()) as {
      revoked: string[];
      entries: Array<Record<string, unknown>>;
    };
    expect(body.revoked).toEqual(["alice"]);
    expect(body.entries[0]!.active).toBe(false);
    expect(body.entries[0]!.revoked_at).toBeTruthy();

    const again = await jsonCall(fixture.app, "DELETE", "/api/domains/rnp/keys", {
      localparts: ["alice"],
    });
    expect(again.status).toBe(200);
    expect(((await again.json()) as { revoked: string[] }).revoked).toEqual([]);

    const listing = await jsonCall(fixture.app, "GET", "/api/domains/rnp/keys");
    const listBody = (await listing.json()) as { entries: Array<Record<string, unknown>> };
    expect(listBody.entries[0]!.active).toBe(false);
  });

  it("validates revoke input and unknown domains", async () => {
    const fixture = await createVerifiedDomain("rnp");
    const badInput = await jsonCall(fixture.app, "DELETE", "/api/domains/rnp/keys", {});
    expect(badInput.status).toBe(400);
    const unknown = await jsonCall(fixture.app, "DELETE", "/api/domains/missing/keys", {
      localparts: ["alice"],
    });
    expect(unknown.status).toBe(404);
  });

  it("requires authentication for every admin route", async () => {
    const app = createApp(createTestEnv());
    const paths = [
      ["GET", "/api/domains"],
      ["POST", "/api/domains"],
      ["POST", "/api/domains/rnp/verify"],
      ["GET", "/api/domains/rnp/keys"],
      ["PUT", "/api/domains/rnp/keys"],
      ["DELETE", "/api/domains/rnp/keys"],
    ] as const;
    for (const [method, path] of paths) {
      const response = await call(app, path, { method });
      expect(response.status).toBe(401);
    }
  });

  it("returns 404 for unknown API paths and 405 for wrong methods", async () => {
    const app = createApp(createTestEnv());
    const unknown = await jsonCall(app, "GET", "/api/unknown");
    expect(unknown.status).toBe(404);

    const wrongMethod = await jsonCall(app, "PATCH", "/api/domains/rnp/keys", {});
    expect(wrongMethod.status).toBe(405);
    expect(wrongMethod.headers.get("allow")).toBe("GET, PUT, DELETE");
  });

  it("sends optional email notifications through the EMAIL binding", async () => {
    const sent: Array<{ to: string; subject: string; from: string }> = [];
    const env = createTestEnv({
      vars: { EMAIL_FROM: "wkd-notify@example.org" },
      email: {
        send: async (message) => {
          sent.push({ to: message.to, subject: message.subject, from: message.from });
        },
      },
    });
    const fixture = await createVerifiedDomain("rnp", env);
    await jsonCall(fixture.app, "PUT", "/api/domains/rnp/keys", {
      localparts: ["alice"],
      key: readAliceArmor(),
    });
    await jsonCall(fixture.app, "DELETE", "/api/domains/rnp/keys", { localparts: ["alice"] });
    expect(sent.map((message) => message.to)).toEqual(["alice@rnp", "alice@rnp"]);
    expect(sent.every((message) => message.from === "wkd-notify@example.org")).toBe(true);
  });
});
