import { describe, expect, it } from "vitest";
import { createApp, type WkdApp } from "../src/app";
import {
  algorithmIsDraft,
  algorithmName,
  algorithmPublicKeyMaterialLength,
  algorithmSource,
  isPostQuantumAlgorithm,
} from "../src/kernel/algorithms";
import { OpenPgpError, parsePublicKey } from "../src/kernel/openpgp";
import {
  armorBytes,
  concatBytes,
  createTestEnv,
  makePacket,
} from "./helpers";

const PQC_NAMES: Record<number, string> = {
  30: "ML-DSA-65 + Ed25519",
  31: "ML-DSA-87 + Ed448",
  32: "SLH-DSA-SHAKE-128s",
  33: "SLH-DSA-SHAKE-128f",
  34: "SLH-DSA-SHAKE-256s",
  35: "ML-KEM-768 + X25519",
  36: "ML-KEM-1024 + X448",
  37: "ML-KEM-768 + NIST P-384",
  38: "ML-KEM-1024 + NIST P-521",
  39: "ML-KEM-768 + brainpoolP384r1",
  40: "ML-KEM-1024 + brainpoolP512r1",
  41: "ML-DSA-65 + NIST P-384",
  42: "ML-DSA-87 + NIST P-521",
  43: "ML-DSA-65 + brainpoolP384r1",
  44: "ML-DSA-87 + brainpoolP512r1",
};

function uint32BE(value: number): Uint8Array {
  return new Uint8Array([
    (value >>> 24) & 0xff,
    (value >>> 16) & 0xff,
    (value >>> 8) & 0xff,
    value & 0xff,
  ]);
}

function pqcKeyBodyV6(createdAt: number, algorithm: number, payloadLength: number): Uint8Array {
  const payload = new Uint8Array(payloadLength);
  for (let i = 0; i < payload.length; i += 1) payload[i] = (i * 29 + algorithm) & 0xff;
  return concatBytes(
    new Uint8Array([6]),
    uint32BE(createdAt),
    new Uint8Array([algorithm]),
    uint32BE(payload.length),
    payload,
  );
}

function pqcKeyArmor(
  algorithm: number,
  email: string,
  payloadLength?: number,
  createdAt = 1700000000,
): string {
  const expected = algorithmPublicKeyMaterialLength(algorithm);
  if (expected === null) throw new Error(`No material length for ${algorithm}`);
  const body = pqcKeyBodyV6(createdAt, algorithm, payloadLength ?? expected);
  const uid = new TextEncoder().encode(`PQC User <${email}>`);
  return armorBytes(concatBytes(makePacket(6, body), makePacket(13, uid)));
}

function expectMalformed(action: () => unknown): void {
  try {
    action();
  } catch (cause) {
    expect(cause).toBeInstanceOf(OpenPgpError);
    expect((cause as OpenPgpError).code).toBe("MALFORMED_PACKET");
    return;
  }
  throw new Error("Expected MALFORMED_PACKET");
}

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

async function createVerifiedDomain(domain: string) {
  const env = createTestEnv();
  const records = new Map<string, string[]>();
  const app = createApp(env, {
    dnsLookup: async (name) => records.get(name) ?? [],
  });
  const createResponse = await jsonCall(app, "POST", "/api/domains", { domain });
  expect(createResponse.status).toBe(201);
  const challenge = (await createResponse.json()) as { txt_value: string };
  records.set(`_openpgpkey.${domain}`, [challenge.txt_value]);
  const verifyResponse = await jsonCall(app, "POST", `/api/domains/${domain}/verify`);
  expect(verifyResponse.status).toBe(200);
  return app;
}

describe("WKD post-quantum algorithm metadata", () => {
  it("reports names, sources and material lengths for code points 30-44", () => {
    for (const [idText, name] of Object.entries(PQC_NAMES)) {
      const id = Number(idText);
      expect(algorithmName(id)).toBe(name);
      expect(isPostQuantumAlgorithm(id)).toBe(true);
      expect(algorithmSource(id)).toBe(id <= 36 ? "RFC 9980" : "draft-ietf-openpgp-nist-bp-comp");
      expect(algorithmIsDraft(id)).toBe(id >= 37);
      expect(algorithmPublicKeyMaterialLength(id)).toBeGreaterThan(0);
    }
    expect(algorithmName(22)).toBe("EdDSA");
    expect(algorithmName(45)).toBe("Algorithm 45");
    expect(algorithmSource(45)).toBeNull();
    expect(algorithmPublicKeyMaterialLength(45)).toBeNull();
  });
});

describe("WKD post-quantum public key parsing", () => {
  it("accepts exact material lengths for all supported PQC algorithms", () => {
    for (const idText of Object.keys(PQC_NAMES)) {
      const id = Number(idText);
      const armor = pqcKeyArmor(id, "pqc@example.org");
      const parsed = parsePublicKey(armor);
      expect(parsed.version).toBe(6);
      expect(parsed.algorithm).toBe(id);
      expect(parsed.fingerprint).toHaveLength(64);
      expect(parsed.emails).toEqual(["pqc@example.org"]);
    }
  });

  it("rejects short, long and empty PQC public key material", () => {
    for (const idText of Object.keys(PQC_NAMES)) {
      const id = Number(idText);
      const expected = algorithmPublicKeyMaterialLength(id)!;
      for (const length of [0, expected - 1, expected + 1]) {
        const armor = pqcKeyArmor(id, "pqc@example.org", length);
        expectMalformed(() => parsePublicKey(armor));
      }
    }
  });

  it("accepts unknown algorithms with opaque non-empty material", () => {
    const body = concatBytes(
      new Uint8Array([6]),
      uint32BE(1700000000),
      new Uint8Array([45]),
      uint32BE(3),
      new Uint8Array([0x01, 0x02, 0x03]),
    );
    const armor = armorBytes(
      concatBytes(
        makePacket(6, body),
        makePacket(13, new TextEncoder().encode("Unknown <unknown@example.org>")),
      ),
    );
    const parsed = parsePublicKey(armor);
    expect(parsed.algorithm).toBe(45);
  });

  it("reports PQC names and draft source when publishing through the admin API", async () => {
    const app = await createVerifiedDomain("rnp");
    const rfcKey = pqcKeyArmor(35, "pqc@rnp");
    const response = await jsonCall(app, "PUT", "/api/domains/rnp/keys", {
      localparts: ["pqc"],
      key: rfcKey,
    });
    expect(response.status).toBe(200);
    const body = (await response.json()) as { key: Record<string, unknown> };
    expect(body.key.algorithm).toBe(35);
    expect(body.key.algorithm_name).toBe("ML-KEM-768 + X25519");
    expect(body.key.algorithm_source).toBe("RFC 9980");

    const draftApp = await createVerifiedDomain("rnp");
    const draftKey = pqcKeyArmor(41, "pqc@rnp");
    const draftResponse = await jsonCall(draftApp, "PUT", "/api/domains/rnp/keys", {
      localparts: ["pqc"],
      key: draftKey,
    });
    expect(draftResponse.status).toBe(200);
    const draftBody = (await draftResponse.json()) as { key: Record<string, unknown> };
    expect(draftBody.key.algorithm).toBe(41);
    expect(draftBody.key.algorithm_name).toBe("ML-DSA-65 + NIST P-384");
    expect(draftBody.key.algorithm_source).toBe("draft-ietf-openpgp-nist-bp-comp");

    const listing = await jsonCall(draftApp, "GET", "/api/domains/rnp/keys");
    expect(listing.status).toBe(200);
    const listingBody = (await listing.json()) as { keys: Array<Record<string, unknown>> };
    expect(listingBody.keys[0]!.algorithm_name).toBe("ML-DSA-65 + NIST P-384");
    expect(listingBody.keys[0]!.algorithm_source).toBe("draft-ietf-openpgp-nist-bp-comp");
  });
});
