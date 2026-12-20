import { describe, expect, it } from "vitest";
import {
  DEFAULT_POLICY_TEXT,
  asciiLower,
  buildLookupUrl,
  isValidWkdHash,
  normalizeDomain,
  normalizeLocalpart,
  parseLocalpartQuery,
  parseWkdRoute,
  resolvePolicyText,
  validateLocalpart,
  validatePolicyText,
  wkdHash,
  zbase32Encode,
} from "../src/kernel/wkd";

const ALICE_HASH = "kei1q4tipxxu1yj79k9kfukdhfy631xe";
const DRAFT_JOE_HASH = "iy9q119eutrkn8s1mk4r39qejnbu3n5q";

describe("WKD local-part hashing", () => {
  it("matches the draft example vector for Joe.Doe@Example.ORG", () => {
    expect(wkdHash("Joe.Doe")).toBe(DRAFT_JOE_HASH);
    expect(wkdHash("joe.doe")).toBe(DRAFT_JOE_HASH);
    expect(wkdHash("ALICE")).toBe(ALICE_HASH);
  });

  it("lowercases only ASCII A-Z and leaves non-ASCII characters unchanged", () => {
    expect(normalizeLocalpart("Joe.Doe")).toBe("joe.doe");
    expect(normalizeLocalpart("ÄLICE")).toBe("Älice");
    expect(normalizeLocalpart("Älice")).toBe("Älice");
    expect(wkdHash("ÄLICE")).toBe(wkdHash("Älice"));
    expect(wkdHash("Älice")).not.toBe(wkdHash("älice"));
    expect(wkdHash("Älice")).toBe("jr9wa5rffzwidbus7apj4nzq7tya659e");
    expect(wkdHash("álice")).toBe("3w5g7r4szakas7auh856krgp7a15o8js");
  });

  it("produces 32-character z-base-32 identifiers", () => {
    expect(zbase32Encode(new Uint8Array(20))).toBe("yyyyyyyyyyyyyyyyyyyyyyyyyyyyyyyy");
    const hash = wkdHash("alice");
    expect(hash).toBe(ALICE_HASH);
    expect(hash).toHaveLength(32);
    expect(isValidWkdHash(hash)).toBe(true);
    expect(isValidWkdHash(hash.toUpperCase())).toBe(false);
    expect(isValidWkdHash(hash.slice(0, 31))).toBe(false);
    expect(isValidWkdHash(`${hash.slice(0, 31)}!`)).toBe(false);
  });

  it("builds advanced and direct lookup URLs", () => {
    expect(buildLookupUrl("example.org", "Joe.Doe", "advanced")).toBe(
      `https://openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/${DRAFT_JOE_HASH}?l=Joe.Doe`,
    );
    expect(buildLookupUrl("example.org", "Joe.Doe", "direct")).toBe(
      `https://example.org/.well-known/openpgpkey/hu/${DRAFT_JOE_HASH}?l=Joe.Doe`,
    );
  });
});

describe("domain and local-part validation", () => {
  it("normalizes valid ASCII domains and rejects invalid ones", () => {
    expect(normalizeDomain("Example.ORG")).toBe("example.org");
    expect(normalizeDomain("rnp")).toBe("rnp");
    expect(normalizeDomain("sub.example-2.org")).toBe("sub.example-2.org");
    expect(normalizeDomain("")).toBeNull();
    expect(normalizeDomain("-bad.example")).toBeNull();
    expect(normalizeDomain("bad-.example")).toBeNull();
    expect(normalizeDomain("bad..example")).toBeNull();
    expect(normalizeDomain("bad_domain.example")).toBeNull();
    expect(normalizeDomain("exämple.org")).toBeNull();
    expect(normalizeDomain("a".repeat(64) + ".org")).toBeNull();
    // Must leave room for the `_openpgpkey.` TXT label and `openpgpkey.` host.
    expect(normalizeDomain(`${"a".repeat(58)}.${"b".repeat(58)}.${"c".repeat(58)}.${"d".repeat(64)}.example`)).toBeNull();
    const maxDomain = `${"a".repeat(60)}.${"b".repeat(60)}.${"c".repeat(60)}.${"d".repeat(58)}`;
    expect(maxDomain.length).toBe(241);
    expect(normalizeDomain(maxDomain)).toBe(maxDomain);
    expect(normalizeDomain(maxDomain + "e")).toBeNull();
  });

  it("normalizes and validates local-parts", () => {
    const alice = validateLocalpart("Alice");
    expect(alice.ok).toBe(true);
    expect(alice.normalized).toBe("alice");
    expect(validateLocalpart("first.last+tag").ok).toBe(true);
    expect(validateLocalpart("").ok).toBe(false);
    expect(validateLocalpart("with space").ok).toBe(false);
    expect(validateLocalpart("bad@local").ok).toBe(false);
    expect(validateLocalpart(".leading").ok).toBe(false);
    expect(validateLocalpart("trailing.").ok).toBe(false);
    expect(validateLocalpart("two..dots").ok).toBe(false);
    expect(validateLocalpart("x".repeat(65)).ok).toBe(false);
  });
});

describe("WKD route parsing", () => {
  it("parses advanced lookup URLs", () => {
    const route = parseWkdRoute(
      new URL(`https://openpgpkey.example.org/.well-known/openpgpkey/example.org/hu/${DRAFT_JOE_HASH}?l=Joe.Doe`),
    );
    expect(route).toEqual({
      kind: "lookup",
      method: "advanced",
      domain: "example.org",
      hash: DRAFT_JOE_HASH,
    });
  });

  it("parses direct lookup URLs", () => {
    const route = parseWkdRoute(
      new URL(`https://example.org/.well-known/openpgpkey/hu/${DRAFT_JOE_HASH}?l=Joe.Doe`),
    );
    expect(route).toEqual({
      kind: "lookup",
      method: "direct",
      domain: "example.org",
      hash: DRAFT_JOE_HASH,
    });
  });

  it("parses advanced and direct policy URLs", () => {
    expect(
      parseWkdRoute(new URL("https://openpgpkey.example.org/.well-known/openpgpkey/example.org/policy")),
    ).toEqual({ kind: "policy", method: "advanced", domain: "example.org" });
    expect(parseWkdRoute(new URL("https://example.org/.well-known/openpgpkey/policy"))).toEqual({
      kind: "policy",
      method: "direct",
      domain: "example.org",
    });
  });

  it("rejects mismatched domains, hosts, paths, and hashes", () => {
    const advancedMismatch = parseWkdRoute(
      new URL(`https://openpgpkey.example.org/.well-known/openpgpkey/other.org/hu/${DRAFT_JOE_HASH}`),
    );
    expect(advancedMismatch).toEqual({ kind: "invalid" });

    const directHostMismatch = parseWkdRoute(
      new URL(`https://openpgpkey.example.org/.well-known/openpgpkey/hu/${DRAFT_JOE_HASH}`),
    );
    expect(directHostMismatch).toEqual({
      kind: "lookup",
      method: "direct",
      domain: "openpgpkey.example.org",
      hash: DRAFT_JOE_HASH,
    });

    for (const path of [
      "/.well-known/openpgpkey",
      "/.well-known/openpgpkey/",
      "/.well-known/openpgpkey/example.org/hu/short",
      "/.well-known/openpgpkey/example.org/hu/UPPERUPPERUPPERUPPERUPPERUPPERU",
      "/.well-known/openpgpkey/example.org/hu/hash/extra",
      "/.well-known/openpgpkey/example.org/policy/",
      "/.well-known/openpgpkey/example.org/hu/hash%2F",
      "/.well-known/openpgpkey/example.org/nope/policy",
    ]) {
      expect(parseWkdRoute(new URL(`https://openpgpkey.example.org${path}`))).toEqual({
        kind: "invalid",
      });
    }

    expect(parseWkdRoute(new URL("https://example.org/other"))).toEqual({ kind: "none" });
    expect(parseWkdRoute(new URL("https://example.org/.well-known/openpgpkeyx/hu/x"))).toEqual({
      kind: "none",
    });
  });

  it("parses the optional l query parameter without turning plus into space", () => {
    expect(parseLocalpartQuery("?l=Joe.Doe")).toEqual({
      valid: true,
      present: true,
      localpart: "Joe.Doe",
    });
    expect(parseLocalpartQuery("?l=a%2Bb")).toEqual({
      valid: true,
      present: true,
      localpart: "a+b",
    });
    expect(parseLocalpartQuery("?l=a+b")).toEqual({
      valid: true,
      present: true,
      localpart: "a+b",
    });
    expect(parseLocalpartQuery("")).toEqual({ valid: true, present: false, localpart: null });
    expect(parseLocalpartQuery("?foo=bar")).toEqual({ valid: true, present: false, localpart: null });
    expect(parseLocalpartQuery("?l=%E0%A4%A")).toEqual({
      valid: false,
      present: false,
      localpart: null,
    });
    expect(parseLocalpartQuery("?l=alice&l=bob")).toEqual({
      valid: false,
      present: false,
      localpart: null,
    });
  });
});

describe("policy validation", () => {
  it("accepts empty and comment-only policy files", () => {
    expect(validatePolicyText("")).toEqual({ ok: true, text: "" });
    expect(validatePolicyText(DEFAULT_POLICY_TEXT).ok).toBe(true);
  });

  it("accepts valid keywords and namespaced experimental keywords", () => {
    expect(validatePolicyText("protocol-version: 22\n").ok).toBe(true);
    expect(validatePolicyText("submission-address: key-submit@example.org\n").ok).toBe(true);
    expect(validatePolicyText("auth-submit\n").ok).toBe(true);
    expect(validatePolicyText("example.org_feature: enabled\n").ok).toBe(true);
  });

  it("rejects mailbox-only because publishing does not enforce it", () => {
    const result = validatePolicyText("mailbox-only\n");
    expect(result.ok).toBe(false);
    if (!result.ok) expect(result.error).toContain("mailbox-only");
  });

  it("rejects malformed keywords and invalid values", () => {
    expect(validatePolicyText("UPPERCASE\n").ok).toBe(false);
    expect(validatePolicyText("protocol-version: abc\n").ok).toBe(false);
    expect(validatePolicyText("protocol-version\n").ok).toBe(false);
    expect(validatePolicyText("unknown-keyword\n").ok).toBe(false);
    expect(validatePolicyText("1bad\n").ok).toBe(false);
    expect(validatePolicyText("submission-address: not-an-address\n").ok).toBe(false);
    expect(validatePolicyText("example.org_\n").ok).toBe(false);
    expect(validatePolicyText("example_org_feature: x\n").ok).toBe(false);
    expect(validatePolicyText("example..org_feature: x\n").ok).toBe(false);
    expect(validatePolicyText("-example.org_feature: x\n").ok).toBe(false);
    expect(validatePolicyText("example.org_feature..x: y\n").ok).toBe(false);
    expect(validatePolicyText("example.org_feature-: y\n").ok).toBe(false);
    expect(validatePolicyText(`submission-address: ${"a".repeat(255)}@example.org\n`).ok).toBe(false);
    expect(validatePolicyText(`# comment\n${"a".repeat(16385)}\n`).ok).toBe(false);
    expect(validatePolicyText("  # indented comment\nprotocol-version: 22\n").ok).toBe(true);
  });

  it("uses the default comment policy when POLICY_TEXT is unset", () => {
    const resolved = resolvePolicyText(undefined);
    expect(resolved.ok).toBe(true);
    if (resolved.ok) {
      expect(resolved.text).toBe(DEFAULT_POLICY_TEXT);
      expect(resolved.text.split("\n").every((line) => line === "" || line.startsWith("#"))).toBe(true);
    }
    expect(resolvePolicyText("").ok).toBe(true);
  });

  it("treats only ASCII uppercase as lowercase", () => {
    expect(asciiLower("ABCxyzÄÖÜ")).toBe("abcxyzÄÖÜ");
  });
});
