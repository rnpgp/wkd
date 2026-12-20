import { sha1 } from "./sha1";

/** RFC 6189 section 5.1.6 z-base-32 alphabet. */
export const ZBASE32_ALPHABET = "ybndrfg8ejkmcpqxot1uwisza345h769";
export const WKD_HASH_LENGTH = 32;

export const DEFAULT_POLICY_TEXT =
  "# Web Key Directory policy\n" +
  "# This directory publishes OpenPGP keys submitted by the domain administrator.\n";

export function asciiLower(value: string): string {
  return value.replace(/[A-Z]/g, (char) => char.toLowerCase());
}

/**
 * WKD local-part normalization: only ASCII A-Z are lowercased; every other
 * code point (including non-ASCII letters) is left unchanged.
 */
export function normalizeLocalpart(localpart: string): string {
  return asciiLower(localpart);
}

export function zbase32Encode(bytes: Uint8Array): string {
  let output = "";
  let bits = 0;
  let value = 0;
  for (const byte of bytes) {
    value = (value << 8) | byte;
    bits += 8;
    while (bits >= 5) {
      output += ZBASE32_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
    value &= (1 << bits) - 1;
  }
  if (bits > 0) {
    output += ZBASE32_ALPHABET[(value << (5 - bits)) & 31];
  }
  return output;
}

/** Compute the 32-character WKD lookup hash for a local-part. */
export function wkdHash(localpart: string): string {
  const normalized = normalizeLocalpart(localpart);
  const digest = sha1(new TextEncoder().encode(normalized));
  return zbase32Encode(digest);
}

export function isValidWkdHash(value: string): boolean {
  if (value.length !== WKD_HASH_LENGTH) return false;
  for (let i = 0; i < value.length; i += 1) {
    if (!ZBASE32_ALPHABET.includes(value[i]!)) return false;
  }
  return true;
}

const DOMAIN_LABEL_RE = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
/** Bound so `_openpgpkey.<domain>` stays within the 253-character DNS name limit. */
export const MAX_DOMAIN_LENGTH = 241;

/**
 * Validate and lowercase an ASCII DNS domain name. Returns null when invalid.
 */
export function normalizeDomain(input: string): string | null {
  if (typeof input !== "string") return null;
  const domain = asciiLower(input);
  if (domain.length === 0 || domain.length > MAX_DOMAIN_LENGTH) return null;
  if (domain.startsWith(".") || domain.endsWith(".") || domain.includes("..")) return null;
  const labels = domain.split(".");
  if (labels.length === 0 || labels.length > 127) return null;
  for (const label of labels) {
    if (!DOMAIN_LABEL_RE.test(label)) return null;
  }
  return domain;
}

export interface LocalpartValidation {
  ok: boolean;
  normalized: string;
  reason?: string;
}

export function validateLocalpart(input: string): LocalpartValidation {
  if (typeof input !== "string") {
    return { ok: false, normalized: "", reason: "Local-part must be a string." };
  }
  if (input.length === 0) {
    return { ok: false, normalized: "", reason: "Local-part must not be empty." };
  }
  const byteLength = new TextEncoder().encode(input).length;
  if (byteLength > 64) {
    return { ok: false, normalized: "", reason: "Local-part must be at most 64 bytes." };
  }
  // Control characters, whitespace, and characters that would be ambiguous in
  // a mail address or URL are rejected.
  if (/[\s\x00-\x1f\x7f]/.test(input)) {
    return { ok: false, normalized: "", reason: "Local-part contains invalid whitespace or control characters." };
  }
  if (/[@/\\?#]/.test(input)) {
    return { ok: false, normalized: "", reason: "Local-part contains characters that are not permitted." };
  }
  if (input.startsWith(".") || input.endsWith(".") || input.includes("..")) {
    return { ok: false, normalized: "", reason: "Local-part has an invalid dot placement." };
  }
  return { ok: true, normalized: normalizeLocalpart(input) };
}

export type WkdMethod = "advanced" | "direct";

export type WkdRoute =
  | { kind: "none" }
  | { kind: "invalid" }
  | { kind: "lookup"; method: WkdMethod; domain: string; hash: string }
  | { kind: "policy"; method: WkdMethod; domain: string };

/**
 * Parse a WKD URL route according to draft-koch-openpgp-webkey-service:
 *
 * Advanced lookup:
 *   https://openpgpkey.<domain>/.well-known/openpgpkey/<domain>/hu/<hash>
 * Direct lookup:
 *   https://<domain>/.well-known/openpgpkey/hu/<hash>
 *
 * Policy:
 *   https://openpgpkey.<domain>/.well-known/openpgpkey/<domain>/policy
 *   https://<domain>/.well-known/openpgpkey/policy
 */
export function parseWkdRoute(url: URL): WkdRoute {
  const path = url.pathname;
  const prefix = "/.well-known/openpgpkey";
  if (path === prefix) return { kind: "invalid" };
  if (!path.startsWith(`${prefix}/`)) return { kind: "none" };
  if (path.includes("%")) return { kind: "invalid" };

  const host = asciiLower(url.hostname);
  const rest = path.slice(prefix.length + 1);
  if (rest.length === 0) return { kind: "invalid" };
  const segments = rest.split("/");

  const matchAdvancedHost = (pathDomain: string): string | null => {
    const domain = normalizeDomain(pathDomain);
    if (!domain || pathDomain !== domain) return null;
    if (!host.startsWith("openpgpkey.")) return null;
    const hostDomain = normalizeDomain(host.slice("openpgpkey.".length));
    if (!hostDomain || hostDomain !== domain) return null;
    return domain;
  };

  if (segments.length === 2 && segments[0] === "hu") {
    const hash = segments[1]!;
    const domain = normalizeDomain(host);
    if (!domain || !isValidWkdHash(hash)) return { kind: "invalid" };
    return { kind: "lookup", method: "direct", domain, hash };
  }

  if (segments.length === 3 && segments[1] === "hu") {
    const domain = matchAdvancedHost(segments[0]!);
    const hash = segments[2]!;
    if (!domain || !isValidWkdHash(hash)) return { kind: "invalid" };
    return { kind: "lookup", method: "advanced", domain, hash };
  }

  if (segments.length === 1 && segments[0] === "policy") {
    const domain = normalizeDomain(host);
    if (!domain) return { kind: "invalid" };
    return { kind: "policy", method: "direct", domain };
  }

  if (segments.length === 2 && segments[1] === "policy") {
    const domain = matchAdvancedHost(segments[0]!);
    if (!domain) return { kind: "invalid" };
    return { kind: "policy", method: "advanced", domain };
  }

  return { kind: "invalid" };
}

export interface LocalpartQuery {
  valid: boolean;
  present: boolean;
  localpart: string | null;
}

/**
 * Parse the optional `l` query parameter without treating `+` as a space.
 * WKD requires the unchanged local-part with percent escaping, and `+` is a
 * legal local-part character.
 */
export function parseLocalpartQuery(search: string): LocalpartQuery {
  const raw = search.startsWith("?") ? search.slice(1) : search;
  if (raw.length === 0) return { valid: true, present: false, localpart: null };

  let present = false;
  let localpart: string | null = null;
  for (const part of raw.split("&")) {
    if (part.length === 0) continue;
    const eq = part.indexOf("=");
    const rawKey = eq === -1 ? part : part.slice(0, eq);
    const rawValue = eq === -1 ? "" : part.slice(eq + 1);
    let key: string;
    try {
      key = decodeURIComponent(rawKey);
    } catch {
      return { valid: false, present: false, localpart: null };
    }
    if (key !== "l") continue;
    if (present) return { valid: false, present: false, localpart: null };
    present = true;
    try {
      localpart = decodeURIComponent(rawValue);
    } catch {
      return { valid: false, present: false, localpart: null };
    }
  }
  return { valid: true, present, localpart };
}

export type PolicyValidation =
  | { ok: true; text: string }
  | { ok: false; error: string };

const POLICY_LINE_RE = /^([a-z][a-z0-9._-]*)(?::[ \t]*(.*))?$/;

/**
 * Validate a WKD policy file. Empty files and comment lines are valid.
 * Keywords follow section 4.5 of draft-koch-openpgp-webkey-service:
 * lowercase letters, digits, hyphens, dots, optional namespace underscore,
 * first character a letter. Known update-protocol keywords that this service
 * does not implement (and mailbox-only, which publishing does not enforce)
 * are rejected so the policy cannot make a false claim.
 */
export function validatePolicyText(text: string): PolicyValidation {
  if (typeof text !== "string") {
    return { ok: false, error: "Policy text must be a string." };
  }
  if (new TextEncoder().encode(text).length > 16384) {
    return { ok: false, error: "Policy text is too long." };
  }
  const lines = text.split(/\r\n|\n|\r/);
  for (const line of lines) {
    if (line.trim() === "" || line.trimStart().startsWith("#")) continue;
    const match = POLICY_LINE_RE.exec(line);
    if (!match) {
      return { ok: false, error: "Invalid policy keyword line." };
    }
    const keyword = match[1]!;
    const hasValue = match[2] !== undefined;
    const value = (match[2] ?? "").trim();

    if (keyword === "mailbox-only") {
      return { ok: false, error: "The mailbox-only policy keyword is not enforced by this service." };
    }
    if (keyword === "dane-only" || keyword === "auth-submit") {
      if (hasValue) {
        return { ok: false, error: `${keyword} does not take a value.` };
      }
      continue;
    }
    if (keyword === "protocol-version") {
      if (!hasValue || !/^[0-9]+$/.test(value)) {
        return { ok: false, error: "protocol-version requires an integer value." };
      }
      continue;
    }
    if (keyword === "submission-address") {
      if (!hasValue || value.length > 254 || !/^[^\s@]+@[^\s@]+$/.test(value)) {
        return { ok: false, error: "submission-address requires an address value." };
      }
      continue;
    }
    const underscore = keyword.indexOf("_");
    if (underscore === -1) {
      return { ok: false, error: "Unknown policy keyword." };
    }
    const namespace = keyword.slice(0, underscore);
    const suffix = keyword.slice(underscore + 1);
    const NAMESPACE_RE = /^[a-z](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z](?:[a-z0-9-]*[a-z0-9])?)+$/;
    const SUFFIX_RE = /^[a-z][a-z0-9]*(?:[._-][a-z0-9]+)*$/;
    if (!NAMESPACE_RE.test(namespace) || !SUFFIX_RE.test(suffix)) {
      return { ok: false, error: "Unknown policy keyword." };
    }
  }
  return { ok: true, text };
}

export function resolvePolicyText(policy: string | undefined): PolicyValidation {
  if (policy === undefined || policy === "") {
    return { ok: true, text: DEFAULT_POLICY_TEXT };
  }
  return validatePolicyText(policy);
}

export function buildLookupUrl(domain: string, localpart: string, method: WkdMethod): string {
  const hash = wkdHash(localpart);
  const encodedLocalpart = encodeURIComponent(localpart);
  if (method === "advanced") {
    return `https://openpgpkey.${domain}/.well-known/openpgpkey/${domain}/hu/${hash}?l=${encodedLocalpart}`;
  }
  return `https://${domain}/.well-known/openpgpkey/hu/${hash}?l=${encodedLocalpart}`;
}
