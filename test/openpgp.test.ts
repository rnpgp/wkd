import { describe, expect, it } from "vitest";
import {
  MAX_KEY_BYTES,
  OpenPgpError,
  crc24,
  decodeAsciiArmor,
  extractEmails,
  keyMatchesAddress,
  parsePublicKey,
} from "../src/kernel/openpgp";
import {
  armorBytes,
  buildSyntheticKey,
  concatBytes,
  crc24ForTest,
  decodeArmorForTest,
  makePacket,
  readAliceArmor,
  readV6Armor,
  rsaKeyBody,
} from "./helpers";
import { sha256 } from "../src/kernel/sha256";

function expectOpenPgpError(action: () => unknown, code: string): void {
  try {
    action();
  } catch (cause) {
    expect(cause).toBeInstanceOf(OpenPgpError);
    expect((cause as OpenPgpError).code).toBe(code);
    return;
  }
  throw new Error(`Expected OpenPgpError ${code}`);
}

describe("OpenPGP public key parsing", () => {
  const aliceArmor = readAliceArmor();

  it("parses the alice fixture and extracts v4 fingerprint, key ID, metadata, and UID", () => {
    const parsed = parsePublicKey(aliceArmor);
    expect(parsed.fingerprint).toBe("73EDCC9119AFC8E2DBBDCDE50451409669FFDE3C");
    expect(parsed.key_id).toBe("0451409669FFDE3C");
    expect(parsed.version).toBe(4);
    expect(parsed.algorithm).toBe(22);
    expect(parsed.creation_time).toBe(1577369391);
    expect(parsed.uids).toEqual(["Alice <alice@rnp>"]);
    expect(parsed.emails).toEqual(["alice@rnp"]);
    expect(parsed.size).toBe(parsed.binary.length);
    expect(parsed.size).toBeGreaterThan(0);
    expect(parsed.subkeys).toEqual([]);
  });

  it("parses a v6 fixture with SHA-256 fingerprint and high-64-bit key ID", () => {
    const parsed = parsePublicKey(readV6Armor());
    expect(parsed.version).toBe(6);
    expect(parsed.algorithm).toBe(27);
    expect(parsed.fingerprint).toBe(
      "CB186C4F0609A697E4D52DFA6C722B0C1F1E27C18A56708F6525EC27BAD9ACC9",
    );
    expect(parsed.key_id).toBe("CB186C4F0609A697");
    expect(parsed.subkeys).toHaveLength(1);
    expect(parsed.subkeys[0]!.version).toBe(6);
    expect(parsed.subkeys[0]!.fingerprint).toHaveLength(64);
  });

  it("computes SHA-256 test vectors for v6 fingerprints", () => {
    expect(Buffer.from(sha256(new TextEncoder().encode("abc"))).toString("hex")).toBe(
      "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad",
    );
  });

  it("rejects a v6 key packet whose declared material length is wrong", () => {
    const parsed = parsePublicKey(readV6Armor());
    const corrupted = new Uint8Array(parsed.binary);
    corrupted[11] = (corrupted[11]! + 1) & 0xff;
    expectOpenPgpError(() => parsePublicKey(corrupted), "MALFORMED_PACKET");
  });

  it("returns the exact binary material decoded from the armor", () => {
    const parsed = parsePublicKey(aliceArmor);
    const expected = decodeArmorForTest(aliceArmor);
    expect(Buffer.from(parsed.binary).equals(Buffer.from(expected))).toBe(true);
  });

  it("accepts armor without a CRC-24 checksum line", () => {
    const withoutChecksum = aliceArmor
      .split(/\r?\n/)
      .filter((line) => !line.startsWith("="))
      .join("\n");
    const parsed = parsePublicKey(withoutChecksum);
    expect(parsed.fingerprint).toBe("73EDCC9119AFC8E2DBBDCDE50451409669FFDE3C");
  });

  it("computes the OpenPGP CRC-24 check value", () => {
    expect(crc24(new TextEncoder().encode("123456789"))).toBe(0x21cf02);
    const binary = decodeArmorForTest(aliceArmor);
    expect(crc24(binary)).toBe(crc24ForTest(binary));
  });

  it("rejects a corrupt CRC-24 checksum", () => {
    const damaged = aliceArmor.replace(/^=[A-Za-z0-9+/]{4}$/m, "=AAAA");
    expect(damaged).not.toBe(aliceArmor);
    expectOpenPgpError(() => parsePublicKey(damaged), "CRC_MISMATCH");
  });

  it("rejects malformed base64 in the armor body", () => {
    const damaged = aliceArmor.replace(/^[A-Za-z0-9+/]+$/m, "!!!!");
    expectOpenPgpError(() => parsePublicKey(damaged), "INVALID_BASE64");
    expect(() => decodeAsciiArmor(armorBytes(new Uint8Array([0x01])))).not.toThrow();
    // Non-zero unused padding bits must be rejected.
    const badPadding = armorBytes(new Uint8Array([0x01])).replace(/^[A-Za-z0-9+/]+(?==)/m, "AR");
    expectOpenPgpError(() => decodeAsciiArmor(badPadding), "INVALID_BASE64");
  });

  it("rejects control characters in armor headers", () => {
    const damaged = aliceArmor.replace(
      "-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n",
      "-----BEGIN PGP PUBLIC KEY BLOCK-----\nComment: bad\u0007value\n\n",
    );
    expectOpenPgpError(() => parsePublicKey(damaged), "INVALID_ARMOR");
  });

  it("rejects trailing garbage after the armor footer", () => {
    expectOpenPgpError(() => parsePublicKey(`${aliceArmor}\ngarbage\n`), "INVALID_ARMOR");
  });

  it("rejects secret-key armor and secret-key packets", () => {
    const privateArmor = armorBytes(decodeArmorForTest(aliceArmor), {
      label: "PGP PRIVATE KEY BLOCK",
    });
    expectOpenPgpError(() => parsePublicKey(privateArmor), "SECRET_KEY");

    const key = buildSyntheticKey("alice@example.org");
    const withSecret = concatBytes(key.binary, makePacket(5, new Uint8Array([4, 0, 0, 0, 0])));
    expectOpenPgpError(() => parsePublicKey(armorBytes(withSecret)), "SECRET_KEY");

    const withSecretSubkey = concatBytes(key.binary, makePacket(7, new Uint8Array([4, 0, 0, 0, 0])));
    expectOpenPgpError(() => parsePublicKey(armorBytes(withSecretSubkey)), "SECRET_KEY");
  });

  it("parses new-format and old-format packet headers identically", () => {
    const modern = buildSyntheticKey("alice@example.org", { mode: "new" });
    const legacy = buildSyntheticKey("alice@example.org", { mode: "old" });
    const parsedModern = parsePublicKey(modern.armor);
    const parsedLegacy = parsePublicKey(legacy.armor);
    expect(parsedLegacy.fingerprint).toBe(parsedModern.fingerprint);
    expect(parsedLegacy.key_id).toBe(parsedModern.key_id);
    expect(parsedLegacy.uids).toEqual(["Test User <alice@example.org>"]);
    expect(parsedLegacy.emails).toEqual(["alice@example.org"]);
  });

  it("supports two-octet new-format packet lengths and subkey packets", () => {
    const primary = makePacket(6, rsaKeyBody(1700000000));
    const largeUid = new Uint8Array(300);
    const prefix = new TextEncoder().encode("Alice <alice@example.org> ");
    largeUid.set(prefix);
    for (let i = prefix.length; i < largeUid.length; i += 1) largeUid[i] = 0x20;
    const uid = makePacket(13, largeUid);
    const subkeyBody = rsaKeyBody(1700003600);
    const subkey = makePacket(14, subkeyBody);
    const parsed = parsePublicKey(concatBytes(primary, uid, subkey));
    expect(parsed.uids[0]).toContain("alice@example.org");
    expect(parsed.subkeys).toHaveLength(1);
    expect(parsed.subkeys[0]!.version).toBe(4);
    expect(parsed.subkeys[0]!.fingerprint).toHaveLength(40);
  });

  it("rejects truncated packets and trailing garbage bytes", () => {
    const sync = buildSyntheticKey("alice@example.org");
    expectOpenPgpError(
      () => parsePublicKey(sync.binary.subarray(0, sync.binary.length - 3)),
      "MALFORMED_PACKET",
    );
    expectOpenPgpError(
      () => parsePublicKey(concatBytes(sync.binary, new Uint8Array([0x00]))),
      "MALFORMED_PACKET",
    );
    expectOpenPgpError(
      () => parsePublicKey(concatBytes(sync.binary, makePacket(6, new Uint8Array([4, 0, 0, 0, 0, 1])))),
      "MULTIPLE_PUBLIC_KEYS",
    );
  });

  it("rejects key blocks with no public key and unexpected packet tags", () => {
    const uidOnly = armorBytes(makePacket(13, new TextEncoder().encode("Alice <alice@example.org>")));
    expectOpenPgpError(() => parsePublicKey(uidOnly), "NO_PUBLIC_KEY");

    const sync = buildSyntheticKey("alice@example.org");
    const withPkesk = concatBytes(sync.binary, makePacket(1, new Uint8Array([3, 1, 2])));
    expectOpenPgpError(() => parsePublicKey(armorBytes(withPkesk)), "MALFORMED_PACKET");
  });

  it("rejects unsupported key versions and malformed key packets cleanly", () => {
    const version5 = armorBytes(makePacket(6, new Uint8Array([5, 0, 0, 0, 1, 1, 0, 0, 0, 1])));
    expectOpenPgpError(() => parsePublicKey(version5), "UNSUPPORTED_KEY_VERSION");

    const tooShort = armorBytes(makePacket(6, new Uint8Array([4, 0, 0])));
    expectOpenPgpError(() => parsePublicKey(tooShort), "MALFORMED_PACKET");

    const badAlgorithm = armorBytes(makePacket(6, new Uint8Array([4, 0, 0, 0, 1, 0])));
    expectOpenPgpError(() => parsePublicKey(badAlgorithm), "MALFORMED_PACKET");
  });

  it("rejects invalid UTF-8 User IDs and enforces the size limit", () => {
    const sync = buildSyntheticKey("alice@example.org");
    const primary = makePacket(6, rsaKeyBody(1700000000));
    expect(sync.binary.length).toBeGreaterThan(0);
    const badUtf8 = concatBytes(primary, makePacket(13, new Uint8Array([0xff, 0xfe])));
    expectOpenPgpError(() => parsePublicKey(armorBytes(badUtf8)), "INVALID_UTF8");

    expect(MAX_KEY_BYTES).toBe(1024 * 1024);
    expectOpenPgpError(() => parsePublicKey(sync.armor, { maxBytes: 8 }), "TOO_LARGE");
    expectOpenPgpError(
      () => parsePublicKey(armorBytes(new Uint8Array(MAX_KEY_BYTES + 1))),
      "TOO_LARGE",
    );
  });

  it("rejects invalid User ID sizes, counts, and control characters", () => {
    const primary = makePacket(6, rsaKeyBody(1700000000));
    expectOpenPgpError(
      () => parsePublicKey(armorBytes(concatBytes(primary, makePacket(13, new Uint8Array(0))))),
      "INVALID_UID",
    );
    expectOpenPgpError(
      () =>
        parsePublicKey(
          armorBytes(concatBytes(primary, makePacket(13, new Uint8Array(1025).fill(0x41)))),
        ),
      "INVALID_UID",
    );
    expectOpenPgpError(
      () =>
        parsePublicKey(
          armorBytes(
            concatBytes(primary, makePacket(13, new TextEncoder().encode("Bad\u0007Uid <a@b>"))),
          ),
        ),
      "INVALID_UID",
    );
    const many: Uint8Array[] = [primary];
    for (let i = 0; i < 21; i += 1) {
      many.push(makePacket(13, new TextEncoder().encode(`User ${i} <user${i}@example.org>`)));
    }
    expectOpenPgpError(() => parsePublicKey(armorBytes(concatBytes(...many))), "INVALID_UID");
  });

  it("validates algorithm-specific public key material", () => {
    const valid = buildSyntheticKey("alice@example.org");
    expect(() => parsePublicKey(valid.armor)).not.toThrow();

    // RSA with only one MPI / trailing material.
    expectOpenPgpError(
      () => parsePublicKey(armorBytes(makePacket(6, new Uint8Array([4, 0, 0, 0, 1, 1, 0, 0, 0, 1])))),
      "MALFORMED_PACKET",
    );
    expectOpenPgpError(
      () =>
        parsePublicKey(
          armorBytes(makePacket(6, concatBytes(rsaKeyBody(1700000000), new Uint8Array([0, 1])))),
        ),
      "MALFORMED_PACKET",
    );
    // Ed25519 material must be exactly 32 bytes.
    expectOpenPgpError(
      () =>
        parsePublicKey(
          armorBytes(
            concatBytes(
              makePacket(6, new Uint8Array([4, 0, 0, 0, 1, 27, 0, 0, 0])),
              makePacket(13, new TextEncoder().encode("Alice <alice@example.org>")),
            ),
          ),
        ),
      "MALFORMED_PACKET",
    );
    // EdDSA legacy with a truncated point MPI.
    expectOpenPgpError(
      () =>
        parsePublicKey(
          armorBytes(makePacket(6, new Uint8Array([4, 0, 0, 0, 1, 22, 1, 0x2b, 0x00, 0x10, 0x01]))),
        ),
      "MALFORMED_PACKET",
    );
  });

  it("rejects partial packets with too many chunks", () => {
    const chunks: Uint8Array[] = [makePacket(6, rsaKeyBody(1700000000)), new Uint8Array([0xcd])];
    for (let i = 0; i < 4097; i += 1) chunks.push(new Uint8Array([0xe0, 0x61]));
    expectOpenPgpError(() => parsePublicKey(concatBytes(...chunks)), "MALFORMED_PACKET");
  });

  it("accepts a UTF-8 BOM before the armor", () => {
    const parsed = parsePublicKey("\ufeff" + readAliceArmor());
    expect(parsed.fingerprint).toBe("73EDCC9119AFC8E2DBBDCDE50451409669FFDE3C");
  });

  it("decodes armor only for PGP public key blocks", () => {
    const sync = buildSyntheticKey("alice@example.org");
    expect(decodeAsciiArmor(sync.armor).length).toBe(sync.binary.length);
    expectOpenPgpError(
      () => decodeAsciiArmor(armorBytes(sync.binary, { label: "PGP MESSAGE" })),
      "INVALID_ARMOR",
    );
  });
});

describe("User ID email extraction and matching", () => {
  it("extracts addresses from display-name, bare, and multi-address User IDs", () => {
    expect(extractEmails("Alice <alice@rnp>")).toEqual(["alice@rnp"]);
    expect(extractEmails("alice@example.org")).toEqual(["alice@example.org"]);
    expect(extractEmails("Alice (alice@example.org), Bob <bob@example.org>")).toEqual([
      "alice@example.org",
      "bob@example.org",
    ]);
    expect(extractEmails("Alice <ALICE@Example.ORG>")).toEqual(["ALICE@Example.ORG"]);
    expect(extractEmails("No address here")).toEqual([]);
  });

  it("rejects malformed addresses and trailing punctuation", () => {
    expect(extractEmails("Alice <alice@example.org>.")).toEqual(["alice@example.org"]);
    expect(extractEmails("alice@-bad.example")).toEqual([]);
    expect(extractEmails("alice@bad-.example")).toEqual([]);
    expect(extractEmails(".alice@example.org")).toEqual([]);
    expect(extractEmails("alice..bob@example.org")).toEqual([]);
    expect(extractEmails("@example.org")).toEqual([]);
    expect(extractEmails("alice@")).toEqual([]);
    expect(extractEmails(`${"a".repeat(65)}@example.org`)).toEqual([]);
    expect(extractEmails(`alice@${"b".repeat(64)}.org`)).toEqual([]);
  });

  it("processes adversarial User IDs in linear time", () => {
    const hostile = `a@${"a.".repeat(100_000)}!`;
    const start = Date.now();
    expect(extractEmails(hostile)).toEqual([]);
    expect(Date.now() - start).toBeLessThan(1000);
  });

  it("matches addresses case-insensitively", () => {
    const parsed = parsePublicKey(readAliceArmor());
    expect(keyMatchesAddress(parsed, "alice", "rnp")).toBe(true);
    expect(keyMatchesAddress(parsed, "ALICE", "RNP")).toBe(true);
    expect(keyMatchesAddress(parsed, "bob", "rnp")).toBe(false);
    expect(keyMatchesAddress(parsed, "alice", "example.org")).toBe(false);
  });
});
