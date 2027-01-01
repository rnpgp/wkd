import { authenticate } from "./auth";
import type { Env } from "./config";
import { DEFAULT_DNS_RESOLVER_URL, resolveServiceName } from "./config";
import type { DnsTxtLookup } from "./dns";
import { makeDnsLookup, txtContainsChallenge } from "./dns";
import { notifyKeyChange } from "./email";
import { OpenPgpError, parsePublicKey } from "./kernel/openpgp";
import { algorithmName, algorithmSource } from "./kernel/algorithms";
import type { KeyMetadata } from "./store/store";
import {
  asciiLower,
  normalizeDomain,
  parseLocalpartQuery,
  parseWkdRoute,
  resolvePolicyText,
  validateLocalpart,
  wkdHash,
} from "./kernel/wkd";
import { sha1, toHex } from "./kernel/sha1";
import { sha256 } from "./kernel/sha256";
import { renderDocs, renderPortal } from "./portal";
import { D1Driver } from "./store/d1";
import { WkdStore } from "./store/store";

export interface AppOptions {
  dnsLookup?: DnsTxtLookup;
  fetchImpl?: typeof fetch;
  now?: () => string;
}

export interface WkdApp {
  fetch(request: Request): Promise<Response>;
}

const textEncoder = new TextEncoder();

function generateVerificationToken(): string {
  const bytes = new Uint8Array(24);
  crypto.getRandomValues(bytes);
  return toHex(bytes);
}

function jsonResponse(
  data: unknown,
  status = 200,
  extraHeaders: Record<string, string> = {},
  headOnly = false,
): Response {
  const body = JSON.stringify(data);
  const bytes = textEncoder.encode(body);
  const headers = new Headers();
  headers.set("Content-Type", "application/json; charset=utf-8");
  headers.set("Cache-Control", "no-store");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Cross-Origin-Opener-Policy", "same-origin");
  headers.set("Cross-Origin-Resource-Policy", "same-origin");
  headers.set("X-Permitted-Cross-Domain-Policies", "none");
  headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  headers.set("Content-Length", String(bytes.length));
  for (const [key, value] of Object.entries(extraHeaders)) {
    headers.set(key, value);
  }
  return new Response(headOnly ? null : bytes, { status, headers });
}

function jsonError(
  status: number,
  error: string,
  message: string,
  extraHeaders: Record<string, string> = {},
): Response {
  return jsonResponse({ error, message }, status, extraHeaders);
}

function methodNotAllowed(allow: string, json = false): Response {
  const headers = new Headers();
  headers.set("Allow", allow);
  headers.set("Cache-Control", "no-store");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Cross-Origin-Opener-Policy", "same-origin");
  headers.set("Cross-Origin-Resource-Policy", "same-origin");
  headers.set("X-Permitted-Cross-Domain-Policies", "none");
  headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  if (json) {
    headers.set("Content-Type", "application/json; charset=utf-8");
    return new Response(
      JSON.stringify({ error: "method_not_allowed", message: "Method not allowed." }),
      { status: 405, headers },
    );
  }
  headers.set("Content-Type", "text/plain; charset=utf-8");
  return new Response("Method Not Allowed\n", { status: 405, headers });
}

function plainResponse(status: number, text: string, headOnly = false): Response {
  const bytes = textEncoder.encode(text);
  const headers = new Headers();
  headers.set("Content-Type", "text/plain; charset=utf-8");
  headers.set("Cache-Control", "no-store");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Cross-Origin-Opener-Policy", "same-origin");
  headers.set("Cross-Origin-Resource-Policy", "same-origin");
  headers.set("X-Permitted-Cross-Domain-Policies", "none");
  headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  headers.set("Content-Length", String(bytes.length));
  return new Response(headOnly ? null : bytes, { status, headers });
}

function privacyNotFound(headOnly: boolean): Response {
  const headers = new Headers();
  headers.set("Content-Type", "text/plain; charset=utf-8");
  headers.set("Cache-Control", "no-store");
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Cross-Origin-Opener-Policy", "same-origin");
  headers.set("Cross-Origin-Resource-Policy", "same-origin");
  headers.set("X-Permitted-Cross-Domain-Policies", "none");
  headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  headers.set("Content-Length", String(textEncoder.encode("Not Found\n").length));
  return new Response(headOnly ? null : "Not Found\n", { status: 404, headers });
}

function htmlResponse(html: string, headOnly: boolean): Response {
  const bytes = textEncoder.encode(html);
  const headers = new Headers();
  headers.set("Content-Type", "text/html; charset=utf-8");
  headers.set("Cache-Control", "public, max-age=300");
  headers.set("Content-Length", String(bytes.length));
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Cross-Origin-Opener-Policy", "same-origin");
  headers.set("Cross-Origin-Resource-Policy", "same-origin");
  headers.set("X-Permitted-Cross-Domain-Policies", "none");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  headers.set(
    "Content-Security-Policy",
    "default-src 'none'; style-src 'unsafe-inline'; font-src 'self'; img-src 'self' data:; base-uri 'none'; form-action 'none'",
  );
  return new Response(headOnly ? null : bytes, { status: 200, headers });
}

function etagMatches(header: string | null, etag: string): boolean {
  if (!header) return false;
  for (const part of header.split(",")) {
    const candidate = part.trim();
    if (candidate === "*") return true;
    const normalized = candidate.startsWith("W/") ? candidate.slice(2) : candidate;
    if (normalized === etag) return true;
  }
  return false;
}

function keyResponse(request: Request, method: string, key: {
  fingerprint: string;
  key_material: Uint8Array;
}): Response {
  const etag = `"key-${toHex(sha256(key.key_material))}"`;
  const cacheControl = "public, max-age=300";
  if (etagMatches(request.headers.get("If-None-Match"), etag)) {
    const headers = new Headers();
    headers.set("ETag", etag);
    headers.set("Cache-Control", cacheControl);
    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("Referrer-Policy", "no-referrer");
    headers.set("Cross-Origin-Opener-Policy", "same-origin");
    headers.set("Cross-Origin-Resource-Policy", "same-origin");
    headers.set("X-Permitted-Cross-Domain-Policies", "none");
    headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    return new Response(null, { status: 304, headers });
  }
  const headers = new Headers();
  headers.set("Content-Type", "application/octet-stream");
  headers.set("Content-Length", String(key.key_material.length));
  headers.set("Cache-Control", cacheControl);
  headers.set("ETag", etag);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Cross-Origin-Opener-Policy", "same-origin");
  headers.set("Cross-Origin-Resource-Policy", "same-origin");
  headers.set("X-Permitted-Cross-Domain-Policies", "none");
  headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  if (method === "HEAD") {
    return new Response(null, { status: 200, headers });
  }
  return new Response(key.key_material as unknown as BodyInit, { status: 200, headers });
}

function policyResponse(request: Request, method: string, text: string): Response {
  const bytes = textEncoder.encode(text);
  const etag = `"policy-${toHex(sha1(bytes))}"`;
  const cacheControl = "public, max-age=3600";
  if (etagMatches(request.headers.get("If-None-Match"), etag)) {
    const headers = new Headers();
    headers.set("ETag", etag);
    headers.set("Cache-Control", cacheControl);
    headers.set("X-Content-Type-Options", "nosniff");
    headers.set("Referrer-Policy", "no-referrer");
    headers.set("Cross-Origin-Opener-Policy", "same-origin");
    headers.set("Cross-Origin-Resource-Policy", "same-origin");
    headers.set("X-Permitted-Cross-Domain-Policies", "none");
    headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
    return new Response(null, { status: 304, headers });
  }
  const headers = new Headers();
  headers.set("Content-Type", "text/plain; charset=utf-8");
  headers.set("Content-Length", String(bytes.length));
  headers.set("Cache-Control", cacheControl);
  headers.set("ETag", etag);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("Referrer-Policy", "no-referrer");
  headers.set("Cross-Origin-Opener-Policy", "same-origin");
  headers.set("Cross-Origin-Resource-Policy", "same-origin");
  headers.set("X-Permitted-Cross-Domain-Policies", "none");
  headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  if (method === "HEAD") {
    return new Response(null, { status: 200, headers });
  }
  return new Response(bytes as unknown as BodyInit, { status: 200, headers });
}

type JsonBodyResult =
  | { ok: true; value: Record<string, unknown> }
  | { ok: false; status: number; error: string; message: string };

async function readJsonObject(request: Request, maxBytes: number): Promise<JsonBodyResult> {
  const tooLarge: JsonBodyResult = {
    ok: false,
    status: 413,
    error: "payload_too_large",
    message: "Request body is too large.",
  };
  const contentLength = request.headers.get("content-length");
  if (contentLength !== null) {
    const declared = Number(contentLength);
    if (Number.isFinite(declared) && declared > maxBytes) return tooLarge;
  }

  let text = "";
  if (request.body !== null) {
    const reader = request.body.getReader();
    const decoder = new TextDecoder("utf-8", { fatal: true });
    let total = 0;
    try {
      for (;;) {
        const { done, value } = await reader.read();
        if (done) break;
        if (value) {
          total += value.byteLength;
          if (total > maxBytes) {
            await reader.cancel();
            return tooLarge;
          }
          text += decoder.decode(value, { stream: true });
        }
      }
      text += decoder.decode();
    } catch {
      return { ok: false, status: 400, error: "invalid_request", message: "Unable to read request body." };
    }
  }
  if (text.trim().length === 0) {
    return { ok: false, status: 400, error: "invalid_json", message: "Request body must be valid JSON." };
  }
  let value: unknown;
  try {
    value = JSON.parse(text);
  } catch {
    return { ok: false, status: 400, error: "invalid_json", message: "Request body must be valid JSON." };
  }
  if (typeof value !== "object" || value === null || Array.isArray(value)) {
    return { ok: false, status: 400, error: "invalid_json", message: "Request body must be a JSON object." };
  }
  return { ok: true, value: value as Record<string, unknown> };
}

interface ParsedLocalpartEntry {
  localpart: string;
  localpart_hash: string;
}

function parseLocalparts(
  value: unknown,
): { ok: true; entries: ParsedLocalpartEntry[] } | { ok: false; message: string } {
  if (!Array.isArray(value) || value.length === 0) {
    return { ok: false, message: "localparts must be a non-empty array of strings." };
  }
  if (value.length > 100) {
    return { ok: false, message: "localparts must contain at most 100 entries." };
  }
  const entries: ParsedLocalpartEntry[] = [];
  const seen = new Set<string>();
  for (const item of value) {
    if (typeof item !== "string") {
      return { ok: false, message: "localparts must be a non-empty array of strings." };
    }
    const validation = validateLocalpart(item);
    if (!validation.ok) {
      return { ok: false, message: validation.reason ?? "Invalid localpart." };
    }
    const normalized = validation.normalized;
    if (seen.has(normalized)) continue;
    seen.add(normalized);
    entries.push({ localpart: normalized, localpart_hash: wkdHash(normalized) });
  }
  if (entries.length === 0) {
    return { ok: false, message: "localparts must be a non-empty array of strings." };
  }
  return { ok: true, entries };
}

function keyMetadataView(key: KeyMetadata): Record<string, unknown> {
  let creationDate: string | null = null;
  if (Number.isFinite(key.creation_time) && key.creation_time > 0) {
    const date = new Date(key.creation_time * 1000);
    if (!Number.isNaN(date.getTime())) creationDate = date.toISOString();
  }
  return {
    fingerprint: key.fingerprint,
    key_id: key.key_id,
    version: key.version,
    algorithm: key.algorithm,
    algorithm_name: algorithmName(key.algorithm),
    algorithm_source: algorithmSource(key.algorithm),
    creation_time: key.creation_time,
    creation_date: creationDate,
    uids: key.uids,
    emails: key.emails,
    size: key.size,
    created_at: key.created_at,
    updated_at: key.updated_at,
  };
}

function encodePathSegment(raw: string): { ok: true; domain: string } | { ok: false } {
  let decoded: string;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    return { ok: false };
  }
  const domain = normalizeDomain(decoded);
  if (!domain) return { ok: false };
  return { ok: true, domain };
}

export function createApp(env: Env, options: AppOptions = {}): WkdApp {
  const serviceName = resolveServiceName(env);
  const store = new WkdStore(
    new D1Driver(env.DB),
    options.now ?? (() => new Date().toISOString()),
  );
  const fetchImpl = options.fetchImpl ?? globalThis.fetch.bind(globalThis);
  const dnsLookup =
    options.dnsLookup ??
    makeDnsLookup(env.DNS_RESOLVER_URL ?? DEFAULT_DNS_RESOLVER_URL, fetchImpl);
  const policy = resolvePolicyText(env.POLICY_TEXT);

  async function handleWkd(request: Request, url: URL, method: string): Promise<Response> {
    const route = parseWkdRoute(url);
    if (route.kind === "none" || route.kind === "invalid") {
      return privacyNotFound(method === "HEAD");
    }

    if (route.kind === "lookup") {
      if (method !== "GET" && method !== "HEAD") {
        return methodNotAllowed("GET, HEAD");
      }
      const query = parseLocalpartQuery(url.search);
      if (!query.valid) return privacyNotFound(method === "HEAD");
      if (query.present) {
        if (query.localpart === null) return privacyNotFound(method === "HEAD");
        if (wkdHash(query.localpart) !== route.hash) {
          return privacyNotFound(method === "HEAD");
        }
      }
      const active = await store.getActiveKeyForLocalpart(route.domain, route.hash);
      if (!active) return privacyNotFound(method === "HEAD");
      return keyResponse(request, method, active);
    }

    if (method !== "GET" && method !== "HEAD") {
      return methodNotAllowed("GET, HEAD");
    }
    if (!policy.ok) {
      return plainResponse(500, "Policy configuration error.\n", method === "HEAD");
    }
    return policyResponse(request, method, policy.text);
  }

  async function createDomain(request: Request): Promise<Response> {
    const parsed = await readJsonObject(request, 16 * 1024);
    if (!parsed.ok) return jsonError(parsed.status, parsed.error, parsed.message);
    const domainInput = parsed.value.domain;
    if (typeof domainInput !== "string") {
      return jsonError(400, "invalid_domain", "domain must be a valid DNS name.");
    }
    const domain = normalizeDomain(domainInput);
    if (!domain) {
      return jsonError(400, "invalid_domain", "domain must be a valid ASCII DNS name.");
    }
    const token = generateVerificationToken();
    const result = await store.createDomain(domain, token);
    if (result.created) {
      await store.recordAudit("domain.create", domain, null, null);
    }
    const record = result.domain;
    const txtName = `_openpgpkey.${record.domain}`;
    const txtValue = `rnp-wkd=${record.verification_token}`;
    return jsonResponse(
      {
        domain: record.domain,
        verified: record.verified,
        verification_token: record.verification_token,
        txt_name: txtName,
        txt_value: txtValue,
        verification: { type: "TXT", name: txtName, value: txtValue },
        created_at: record.created_at,
        verified_at: record.verified_at,
      },
      result.created ? 201 : 200,
    );
  }

  async function verifyDomain(domainSegment: string): Promise<Response> {
    const decoded = encodePathSegment(domainSegment);
    if (!decoded.ok) {
      return jsonError(400, "invalid_domain", "domain must be a valid ASCII DNS name.");
    }
    const domain = decoded.domain;
    const record = await store.getDomain(domain);
    if (!record) {
      return jsonError(404, "not_found", "Domain not found.");
    }
    let records: string[];
    try {
      records = await dnsLookup(`_openpgpkey.${domain}`);
    } catch {
      await store.recordAudit("domain.verify_failed", domain, null, { reason: "dns_error" });
      return jsonError(400, "verification_failed", "DNS lookup failed.");
    }
    if (!txtContainsChallenge(records, record.verification_token)) {
      await store.recordAudit("domain.verify_failed", domain, null, { reason: "mismatch" });
      return jsonError(400, "verification_failed", "DNS TXT record did not match the verification token.");
    }
    const verified = await store.markDomainVerified(domain);
    if (!verified) {
      return jsonError(404, "not_found", "Domain not found.");
    }
    await store.recordAudit("domain.verify", domain, null, null);
    return jsonResponse({
      domain: verified.domain,
      verified: true,
      verified_at: verified.verified_at,
    });
  }

  async function publishKeys(domainSegment: string, request: Request): Promise<Response> {
    const decoded = encodePathSegment(domainSegment);
    if (!decoded.ok) {
      return jsonError(400, "invalid_domain", "domain must be a valid ASCII DNS name.");
    }
    const domain = decoded.domain;
    const parsedBody = await readJsonObject(request, 4 * 1024 * 1024);
    if (!parsedBody.ok) {
      return jsonError(parsedBody.status, parsedBody.error, parsedBody.message);
    }
    const localparts = parseLocalparts(parsedBody.value.localparts);
    if (!localparts.ok) {
      return jsonError(400, "invalid_localparts", localparts.message);
    }
    const keyText = parsedBody.value.key;
    if (typeof keyText !== "string" || keyText.length === 0) {
      return jsonError(400, "invalid_key", "key must be an ASCII-armored OpenPGP public key.");
    }
    let parsedKey;
    try {
      parsedKey = parsePublicKey(keyText);
    } catch (cause) {
      if (cause instanceof OpenPgpError) {
        return jsonError(400, "invalid_key", cause.message);
      }
      throw cause;
    }

    const domainRecord = await store.getDomain(domain);
    if (!domainRecord) {
      return jsonError(404, "not_found", "Domain not found.");
    }
    if (!domainRecord.verified) {
      return jsonError(409, "domain_not_verified", "Domain must be verified before publishing keys.");
    }

    const matched = localparts.entries.every((entry) => {
      const expected = `${entry.localpart}@${domainRecord.domain}`;
      return parsedKey.emails.some((email) => asciiLower(email) === asciiLower(expected));
    });
    if (!matched) {
      return jsonError(
        400,
        "uid_mismatch",
        "The public key does not contain a User ID matching each requested localpart.",
      );
    }

    const existingUsage = await store.getKeyUsage(parsedKey.fingerprint);
    if (existingUsage) {
      let sameMaterial = existingUsage.key_material.length === parsedKey.binary.length;
      if (sameMaterial) {
        for (let i = 0; i < parsedKey.binary.length; i += 1) {
          if (existingUsage.key_material[i] !== parsedKey.binary[i]) {
            sameMaterial = false;
            break;
          }
        }
      }
      const usedByOtherDomain = existingUsage.domainIds.some((id) => id !== domainRecord.id);
      if (!sameMaterial && usedByOtherDomain) {
        return jsonError(
          409,
          "key_conflict",
          "This key fingerprint is already published under another domain with different key material.",
        );
      }
    }

    const metadata = await store.upsertKey({
      fingerprint: parsedKey.fingerprint,
      key_id: parsedKey.key_id,
      version: parsedKey.version,
      algorithm: parsedKey.algorithm,
      creation_time: parsedKey.creation_time,
      uids: parsedKey.uids,
      emails: parsedKey.emails,
      key_material: parsedKey.binary,
      size: parsedKey.size,
    });
    const entries = await store.publishEntries(
      domainRecord,
      metadata,
      localparts.entries,
    );
    await notifyKeyChange(
      env,
      "published",
      domainRecord.domain,
      localparts.entries.map((entry) => entry.localpart),
      metadata.fingerprint,
    );
    return jsonResponse({
      domain: domainRecord.domain,
      fingerprint: metadata.fingerprint,
      key: keyMetadataView(metadata),
      entries,
    });
  }

  async function revokeKeys(domainSegment: string, request: Request): Promise<Response> {
    const decoded = encodePathSegment(domainSegment);
    if (!decoded.ok) {
      return jsonError(400, "invalid_domain", "domain must be a valid ASCII DNS name.");
    }
    const domain = decoded.domain;
    const parsedBody = await readJsonObject(request, 128 * 1024);
    if (!parsedBody.ok) {
      return jsonError(parsedBody.status, parsedBody.error, parsedBody.message);
    }
    const localparts = parseLocalparts(parsedBody.value.localparts);
    if (!localparts.ok) {
      return jsonError(400, "invalid_localparts", localparts.message);
    }
    const domainRecord = await store.getDomain(domain);
    if (!domainRecord) {
      return jsonError(404, "not_found", "Domain not found.");
    }
    const result = await store.revokeEntries(domainRecord, localparts.entries);
    await notifyKeyChange(
      env,
      "revoked",
      domainRecord.domain,
      result.revoked.map((entry) => entry.localpart),
    );
    return jsonResponse({
      domain: domainRecord.domain,
      revoked: result.revoked.map((entry) => entry.localpart),
      entries: result.revoked,
    });
  }

  async function listDomainKeys(domainSegment: string): Promise<Response> {
    const decoded = encodePathSegment(domainSegment);
    if (!decoded.ok) {
      return jsonError(400, "invalid_domain", "domain must be a valid ASCII DNS name.");
    }
    const listing = await store.listDomainKeys(decoded.domain);
    if (!listing) {
      return jsonError(404, "not_found", "Domain not found.");
    }
    return jsonResponse({
      domain: listing.domain.domain,
      verified: listing.domain.verified,
      created_at: listing.domain.created_at,
      verified_at: listing.domain.verified_at,
      keys: listing.keys.map(keyMetadataView),
      entries: listing.entries,
    });
  }

  async function handleAdmin(request: Request, method: string, path: string): Promise<Response> {
    if (!authenticate(request, env)) {
      return jsonError(401, "unauthorized", "Invalid or missing bearer token.", {
        "WWW-Authenticate": 'Bearer realm="wkd"',
      });
    }

    if (path === "/api/domains") {
      if (method === "GET") {
        const domains = await store.listDomains();
        return jsonResponse({ domains });
      }
      if (method === "POST") {
        return createDomain(request);
      }
      return methodNotAllowed("GET, POST", true);
    }

    const verifyMatch = /^\/api\/domains\/([^/]+)\/verify$/.exec(path);
    if (verifyMatch) {
      if (method !== "POST") return methodNotAllowed("POST", true);
      return verifyDomain(verifyMatch[1]!);
    }

    const keysMatch = /^\/api\/domains\/([^/]+)\/keys$/.exec(path);
    if (keysMatch) {
      const segment = keysMatch[1]!;
      if (method === "GET") return listDomainKeys(segment);
      if (method === "PUT") return publishKeys(segment, request);
      if (method === "DELETE") return revokeKeys(segment, request);
      return methodNotAllowed("GET, PUT, DELETE", true);
    }

    return jsonError(404, "not_found", "Not found.");
  }

  async function handle(request: Request): Promise<Response> {
    let url: URL;
    try {
      url = new URL(request.url);
    } catch {
      return jsonError(400, "invalid_request", "Invalid request URL.");
    }
    const method = request.method.toUpperCase();
    const path = url.pathname;

    if (path === "/.well-known/openpgpkey" || path.startsWith("/.well-known/openpgpkey/")) {
      return handleWkd(request, url, method);
    }

    if (path === "/api/health") {
      if (method !== "GET" && method !== "HEAD") return methodNotAllowed("GET, HEAD", true);
      return jsonResponse({ status: "ok", service: serviceName }, 200, {}, method === "HEAD");
    }

    if (path === "/") {
      if (method !== "GET" && method !== "HEAD") return methodNotAllowed("GET, HEAD");
      return htmlResponse(renderPortal(serviceName), method === "HEAD");
    }

    if (path === "/docs") {
      if (method !== "GET" && method !== "HEAD") return methodNotAllowed("GET, HEAD");
      return htmlResponse(renderDocs(serviceName), method === "HEAD");
    }

    if (path === "/api/domains" || path.startsWith("/api/domains/")) {
      return handleAdmin(request, method, path);
    }

    if (path.startsWith("/api/")) {
      return jsonError(404, "not_found", "Not found.");
    }

    return plainResponse(404, "Not Found\n", method === "HEAD");
  }

  return {
    async fetch(request: Request): Promise<Response> {
      try {
        return await handle(request);
      } catch {
        return jsonError(500, "internal_error", "Internal server error.");
      }
    },
  };
}
