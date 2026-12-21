import { describe, expect, it } from "vitest";
import { createApp } from "../src/app";
import type { Env } from "../src/config";
import { validatePolicyText, wkdHash } from "../src/kernel/wkd";
import { toHex } from "../src/kernel/sha1";
import { sha256 } from "../src/kernel/sha256";
import {
  armorBytes,
  buildSyntheticKey,
  concatBytes,
  createTestEnv,
  decodeArmorForTest,
  makePacket,
  readAliceArmor,
} from "./helpers";

const ALICE_HASH = "kei1q4tipxxu1yj79k9kfukdhfy631xe";
const FINGERPRINT = "73EDCC9119AFC8E2DBBDCDE50451409669FFDE3C";

function call(app: ReturnType<typeof createApp>, path: string, init?: RequestInit): Promise<Response> {
  return app.fetch(new Request(`https://wkd.test${path}`, init));
}

function adminCall(
  app: ReturnType<typeof createApp>,
  method: string,
  path: string,
  body?: unknown,
  token = "ops-token",
): Promise<Response> {
  return app.fetch(
    new Request(`https://wkd.test${path}`, {
      method,
      headers: {
        "content-type": "application/json",
        ...(token ? { authorization: `Bearer ${token}` } : {}),
      },
      body: body === undefined ? undefined : JSON.stringify(body),
    }),
  );
}

interface SetupResult {
  app: ReturnType<typeof createApp>;
  env: Env;
  records: Map<string, string[]>;
}

async function setupVerifiedKey(domain: string, localpart: string, key: string): Promise<SetupResult> {
  return setupDomainAndKey(domain, [{ localpart, key }]);
}

async function setupDomainAndKey(
  domain: string,
  keys: Array<{ localpart: string; key: string }>,
  options: { env?: Env } = {},
): Promise<SetupResult> {
  const env = options.env ?? createTestEnv();
  const records = new Map<string, string[]>();
  const app = createApp(env, {
    dnsLookup: async (name) => records.get(name) ?? [],
  });
  const create = await adminCall(app, "POST", "/api/domains", { domain });
  expect(create.status).toBe(201);
  const challenge = (await create.json()) as { verification_token: string };
  records.set(`_openpgpkey.${domain}`, [`rnp-wkd=${challenge.verification_token}`]);
  const verify = await adminCall(app, "POST", `/api/domains/${domain}/verify`);
  expect(verify.status).toBe(200);
  for (const item of keys) {
    const publish = await adminCall(app, "PUT", `/api/domains/${domain}/keys`, {
      localparts: [item.localpart],
      key: item.key,
    });
    expect(publish.status).toBe(200);
  }
  return { app, env, records };
}

describe("end-to-end WKD lookup", () => {
  it("publishes, looks up (advanced and direct), rotates, revokes, and 404s", async () => {
    const aliceArmor = readAliceArmor();
    const expectedBytes = Buffer.from(decodeArmorForTest(aliceArmor));
    const expectedEtag = `"key-${toHex(sha256(new Uint8Array(expectedBytes)))}"`;
    const { app } = await setupVerifiedKey("rnp", "alice", aliceArmor);
    const advancedPath = `https://openpgpkey.rnp/.well-known/openpgpkey/rnp/hu/${ALICE_HASH}?l=alice`;
    const directPath = `https://rnp/.well-known/openpgpkey/hu/${ALICE_HASH}?l=alice`;

    const advanced = await app.fetch(new Request(advancedPath));
    expect(advanced.status).toBe(200);
    expect(advanced.headers.get("content-type")).toBe("application/octet-stream");
    expect(advanced.headers.get("cache-control")).toContain("public");
    expect(advanced.headers.get("cache-control")).toContain("max-age=300");
    expect(advanced.headers.get("strict-transport-security")).toContain("max-age=31536000");
    expect(advanced.headers.get("referrer-policy")).toBe("no-referrer");
    expect(advanced.headers.get("cross-origin-opener-policy")).toBe("same-origin");
    expect(advanced.headers.get("cross-origin-resource-policy")).toBe("same-origin");
    expect(advanced.headers.get("x-permitted-cross-domain-policies")).toBe("none");
    expect(advanced.headers.get("etag")).toBe(expectedEtag);
    expect(advanced.headers.get("content-length")).toBe(String(expectedBytes.length));
    const advancedBytes = Buffer.from(await advanced.arrayBuffer());
    expect(advancedBytes.equals(expectedBytes)).toBe(true);
    expect(advancedBytes.toString("latin1").startsWith("-----BEGIN")).toBe(false);

    const direct = await app.fetch(new Request(directPath));
    expect(direct.status).toBe(200);
    expect(direct.headers.get("content-type")).toBe("application/octet-stream");
    const directBytes = Buffer.from(await direct.arrayBuffer());
    expect(directBytes.equals(expectedBytes)).toBe(true);

    const noParam = await app.fetch(
      new Request(`https://openpgpkey.rnp/.well-known/openpgpkey/rnp/hu/${ALICE_HASH}`),
    );
    expect(noParam.status).toBe(200);

    const upperCaseParam = await app.fetch(
      new Request(`https://openpgpkey.rnp/.well-known/openpgpkey/rnp/hu/${ALICE_HASH}?l=ALICE`),
    );
    expect(upperCaseParam.status).toBe(200);

    const head = await app.fetch(new Request(advancedPath, { method: "HEAD" }));
    expect(head.status).toBe(200);
    expect(head.headers.get("content-type")).toBe("application/octet-stream");
    expect(head.headers.get("etag")).toBe(expectedEtag);
    expect(head.headers.get("content-length")).toBe(String(expectedBytes.length));
    expect(await head.text()).toBe("");

    const notModified = await app.fetch(
      new Request(advancedPath, {
        headers: { "if-none-match": expectedEtag },
      }),
    );
    expect(notModified.status).toBe(304);
    expect(notModified.headers.get("etag")).toBe(expectedEtag);
    expect(await notModified.text()).toBe("");

    const weakEtag = await app.fetch(
      new Request(advancedPath, { headers: { "if-none-match": `W/${expectedEtag}` } }),
    );
    expect(weakEtag.status).toBe(304);

    const staleEtag = await app.fetch(
      new Request(advancedPath, { headers: { "if-none-match": '"different"' } }),
    );
    expect(staleEtag.status).toBe(200);

    // A mismatched l parameter returns the same privacy-safe 404 as an
    // unknown localpart hash.
    const mismatch = await app.fetch(
      new Request(`https://openpgpkey.rnp/.well-known/openpgpkey/rnp/hu/${ALICE_HASH}?l=bob`),
    );
    expect(mismatch.status).toBe(404);
    const mismatchBody = await mismatch.text();
    const unknownHash = await app.fetch(
      new Request("https://openpgpkey.rnp/.well-known/openpgpkey/rnp/hu/yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy?l=bob"),
    );
    expect(unknownHash.status).toBe(404);
    expect(await unknownHash.text()).toBe(mismatchBody);
    expect(mismatch.headers.get("cache-control")).toBe("no-store");
    expect(mismatch.headers.get("referrer-policy")).toBe("no-referrer");
    expect(mismatch.headers.get("cross-origin-resource-policy")).toBe("same-origin");

    const directMismatch = await app.fetch(
      new Request(`https://rnp/.well-known/openpgpkey/hu/${ALICE_HASH}?l=bob`),
    );
    expect(directMismatch.status).toBe(404);

    for (const url of [
      `https://openpgpkey.rnp/.well-known/openpgpkey/other.rnp/hu/${ALICE_HASH}`,
      `https://openpgpkey.rnp/.well-known/openpgpkey/rnp/hu/short`,
      `https://rnp/.well-known/openpgpkey/hu/${ALICE_HASH}/extra`,
      `https://rnp/.well-known/openpgpkey/hu/${ALICE_HASH}?l=%E0%A4%A`,
      "https://rnp/.well-known/openpgpkey/",
    ]) {
      const response = await app.fetch(new Request(url));
      expect(response.status).toBe(404);
    }

    const postLookup = await app.fetch(new Request(advancedPath, { method: "POST" }));
    expect(postLookup.status).toBe(405);
    expect(postLookup.headers.get("allow")).toBe("GET, HEAD");

    const headMissing = await app.fetch(
      new Request(advancedPath.replace(ALICE_HASH, "yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy"), {
        method: "HEAD",
      }),
    );
    expect(headMissing.status).toBe(404);
    expect(await headMissing.text()).toBe("");

    // Policy files for both methods.
    const advancedPolicy = await app.fetch(
      new Request("https://openpgpkey.rnp/.well-known/openpgpkey/rnp/policy"),
    );
    expect(advancedPolicy.status).toBe(200);
    expect(advancedPolicy.headers.get("content-type")).toContain("text/plain");
    const policyText = await advancedPolicy.text();
    expect(validatePolicyText(policyText).ok).toBe(true);
    expect(policyText).toContain("# Web Key Directory policy");

    const directPolicy = await app.fetch(new Request("https://rnp/.well-known/openpgpkey/policy"));
    expect(directPolicy.status).toBe(200);
    expect(await directPolicy.text()).toBe(policyText);

    const policyHead = await app.fetch(
      new Request("https://rnp/.well-known/openpgpkey/policy", { method: "HEAD" }),
    );
    expect(policyHead.status).toBe(200);
    expect(policyHead.headers.get("content-type")).toContain("text/plain");
    expect(await policyHead.text()).toBe("");

    const policyEtag = advancedPolicy.headers.get("etag");
    expect(policyEtag).toBeTruthy();
    const policyNotModified = await app.fetch(
      new Request("https://rnp/.well-known/openpgpkey/policy", {
        headers: { "if-none-match": policyEtag ?? "" },
      }),
    );
    expect(policyNotModified.status).toBe(304);

    // Rotation serves the new key bytes.
    const rotated = buildSyntheticKey("alice@rnp", { creationTime: 1700000000 });
    const rotate = await adminCall(app, "PUT", "/api/domains/rnp/keys", {
      localparts: ["alice"],
      key: rotated.armor,
    });
    expect(rotate.status).toBe(200);
    const rotatedResponse = await app.fetch(new Request(advancedPath));
    expect(rotatedResponse.status).toBe(200);
    expect(rotatedResponse.headers.get("etag")).not.toBe(expectedEtag);
    const rotatedBytes = Buffer.from(await rotatedResponse.arrayBuffer());
    expect(rotatedBytes.equals(Buffer.from(rotated.binary))).toBe(true);

    // Revocation makes both lookup methods return 404 while policy remains.
    const revoke = await adminCall(app, "DELETE", "/api/domains/rnp/keys", {
      localparts: ["alice"],
    });
    expect(revoke.status).toBe(200);
    expect((await app.fetch(new Request(advancedPath))).status).toBe(404);
    expect((await app.fetch(new Request(directPath))).status).toBe(404);
    expect((await app.fetch(new Request("https://rnp/.well-known/openpgpkey/policy"))).status).toBe(200);
  });

  it("serves multiple domains independently with the direct and advanced methods", async () => {
    const bob = buildSyntheticKey("bob@example.org", { creationTime: 1710000000 });
    const { app } = await setupDomainAndKey(
      "example.org",
      [{ localpart: "Bob", key: bob.armor }],
      {},
    );
    const bobHash = wkdHash("bob");
    const advanced = await app.fetch(
      new Request(`https://openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/${bobHash}?l=Bob`),
    );
    expect(advanced.status).toBe(200);
    expect(Buffer.from(await advanced.arrayBuffer()).equals(Buffer.from(bob.binary))).toBe(true);

    const direct = await app.fetch(
      new Request(`https://example.org/.well-known/openpgpkey/hu/${bobHash}?l=bob`),
    );
    expect(direct.status).toBe(200);

    const wrongDomain = await app.fetch(
      new Request(`https://openpgpkey.other.org/.well-known/openpgpkey/other.org/hu/${bobHash}?l=bob`),
    );
    expect(wrongDomain.status).toBe(404);
  });

  it("validates and serves configured policy text", async () => {
    const valid = createApp(
      createTestEnv({ vars: { POLICY_TEXT: "protocol-version: 22\n" } }),
    );
    const response = await valid.fetch(
      new Request("https://rnp/.well-known/openpgpkey/policy"),
    );
    expect(response.status).toBe(200);
    expect(await response.text()).toBe("protocol-version: 22\n");

    const invalid = createApp(
      createTestEnv({ vars: { POLICY_TEXT: "mailbox-only\n" } }),
    );
    const invalidResponse = await invalid.fetch(
      new Request("https://rnp/.well-known/openpgpkey/policy"),
    );
    expect(invalidResponse.status).toBe(500);
  });

  it("serves the portal and docs without exposing admin state", async () => {
    const env = createTestEnv({ vars: { SERVICE_NAME: "RNP WKD <safe>" } });
    const app = createApp(env);
    const portal = await call(app, "/");
    expect(portal.status).toBe(200);
    expect(portal.headers.get("content-type")).toContain("text/html");
    expect(portal.headers.get("content-security-policy")).toContain("default-src 'none'");
    expect(portal.headers.get("strict-transport-security")).toContain("max-age=31536000");
    expect(portal.headers.get("referrer-policy")).toBe("no-referrer");
    const html = await portal.text();
    expect(html).toContain("RNP WKD &lt;safe&gt;");
    expect(html).not.toContain("RNP WKD <safe>");
    expect(html).toContain('href="/docs"');
    expect(html).toContain('href="/api/health"');
    expect(html).toContain("openpgpkey");

    const docs = await call(app, "/docs");
    expect(docs.status).toBe(200);
    const docsHtml = await docs.text();
    expect(docsHtml).toContain("Lookup endpoints");
    expect(docsHtml).toContain("PUT /api/domains/example.org/keys");

    const head = await call(app, "/", { method: "HEAD" });
    expect(head.status).toBe(200);
    expect(head.headers.get("content-type")).toContain("text/html");
    expect(await head.text()).toBe("");

    const health = await call(app, "/api/health");
    expect(health.headers.get("strict-transport-security")).toContain("max-age=31536000");
    expect(health.headers.get("referrer-policy")).toBe("no-referrer");
    expect(await health.json()).toEqual({ status: "ok", service: "RNP WKD <safe>" });

    const missing = await call(app, "/nothing-here");
    expect(missing.status).toBe(404);
  });

  it("does not log localparts or query strings during lookups", async () => {
    const { app } = await setupVerifiedKey("rnp", "alice", readAliceArmor());
    const logs: string[] = [];
    const original = {
      log: console.log,
      warn: console.warn,
      error: console.error,
      info: console.info,
    };
    console.log = (...args: unknown[]) => void logs.push(args.join(" "));
    console.warn = (...args: unknown[]) => void logs.push(args.join(" "));
    console.error = (...args: unknown[]) => void logs.push(args.join(" "));
    console.info = (...args: unknown[]) => void logs.push(args.join(" "));
    try {
      await app.fetch(
        new Request(`https://openpgpkey.rnp/.well-known/openpgpkey/rnp/hu/${ALICE_HASH}?l=alice`),
      );
      await app.fetch(
        new Request(`https://openpgpkey.rnp/.well-known/openpgpkey/rnp/hu/${ALICE_HASH}?l=bob`),
      );
    } finally {
      Object.assign(console, original);
    }
    expect(logs).toEqual([]);
  });
});

describe("revocation publication", () => {
  it("publishes and serves an updated key block containing a revocation signature", async () => {
    const base = decodeArmorForTest(readAliceArmor());
    const revocationSignature = makePacket(2, new Uint8Array([4, 0x20, 0, 0, 0, 0]));
    const revokedBinary = concatBytes(base, revocationSignature);
    const revokedArmor = armorBytes(revokedBinary);
    const { app } = await setupVerifiedKey("rnp", "alice", revokedArmor);

    const lookup = await app.fetch(
      new Request(`https://openpgpkey.rnp/.well-known/openpgpkey/rnp/hu/${ALICE_HASH}?l=alice`),
    );
    expect(lookup.status).toBe(200);
    const served = Buffer.from(await lookup.arrayBuffer());
    expect(served.equals(Buffer.from(revokedBinary))).toBe(true);
  });

  it("changes the ETag when key bytes change for the same fingerprint", async () => {
    const baseArmor = readAliceArmor();
    const { app } = await setupVerifiedKey("rnp", "alice", baseArmor);
    const path = `https://openpgpkey.rnp/.well-known/openpgpkey/rnp/hu/${ALICE_HASH}?l=alice`;
    const initial = await app.fetch(new Request(path));
    expect(initial.status).toBe(200);
    const initialEtag = initial.headers.get("etag");
    expect(initialEtag).toBeTruthy();

    const revokedBinary = concatBytes(
      decodeArmorForTest(baseArmor),
      makePacket(2, new Uint8Array([4, 0x20, 0, 0, 0, 0])),
    );
    const update = await adminCall(app, "PUT", "/api/domains/rnp/keys", {
      localparts: ["alice"],
      key: armorBytes(revokedBinary),
    });
    expect(update.status).toBe(200);

    const stale = await app.fetch(
      new Request(path, { headers: { "if-none-match": initialEtag ?? "" } }),
    );
    expect(stale.status).toBe(200);
    expect(stale.headers.get("etag")).not.toBe(initialEtag);
    const served = Buffer.from(await stale.arrayBuffer());
    expect(served.equals(Buffer.from(revokedBinary))).toBe(true);
  });
});
