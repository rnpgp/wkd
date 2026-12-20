import { DEFAULT_DNS_RESOLVER_URL } from "./config";

export type DnsTxtLookup = (name: string) => Promise<string[]>;

interface DohAnswer {
  type?: number;
  data?: string;
}

interface DohResponse {
  Status?: number;
  Answer?: DohAnswer[];
}

/**
 * Decode a DNS TXT RDATA string as returned by a DoH JSON API. Values may be
 * quoted and split into multiple character-string chunks.
 */
export function decodeTxtRecordData(raw: string): string {
  let output = "";
  let i = 0;
  while (i < raw.length) {
    while (i < raw.length && /\s/.test(raw[i]!)) i += 1;
    if (i >= raw.length) break;
    if (raw[i] === '"') {
      i += 1;
      while (i < raw.length && raw[i] !== '"') {
        if (raw[i] === "\\" && i + 1 < raw.length) {
          i += 1;
          output += raw[i];
        } else {
          output += raw[i];
        }
        i += 1;
      }
      if (i < raw.length && raw[i] === '"') i += 1;
    } else {
      let end = i;
      while (end < raw.length && !/\s/.test(raw[end]!)) end += 1;
      output += raw.slice(i, end);
      i = end;
    }
  }
  return output;
}

export function normalizeTxtRecord(record: string): string {
  let value = record.trim();
  if (value.length >= 2 && value.startsWith('"') && value.endsWith('"')) {
    value = decodeTxtRecordData(value);
  }
  return value.trim();
}

export function txtContainsChallenge(records: string[], token: string): boolean {
  const expected = `rnp-wkd=${token}`;
  return records.some((record) => normalizeTxtRecord(record) === expected);
}

const DOH_TIMEOUT_MS = 5000;
const MAX_DOH_RESPONSE_BYTES = 64 * 1024;
const MAX_DNS_NAME_LENGTH = 253;

function parseResolverUrl(resolverUrl: string): URL {
  let url: URL;
  try {
    url = new URL(resolverUrl);
  } catch {
    throw new Error("Invalid DNS resolver URL.");
  }
  const localHost =
    url.hostname === "localhost" || url.hostname === "127.0.0.1" || url.hostname === "[::1]";
  if (url.protocol !== "https:" && !(url.protocol === "http:" && localHost)) {
    throw new Error("DNS resolver URL must use HTTPS.");
  }
  if (url.username || url.password) {
    throw new Error("DNS resolver URL must not contain credentials.");
  }
  return url;
}

export async function lookupTxtViaDoh(
  name: string,
  resolverUrl: string,
  fetchImpl: typeof fetch = fetch,
): Promise<string[]> {
  if (name.length === 0 || name.length > MAX_DNS_NAME_LENGTH) {
    throw new Error("DNS query name is invalid or too long.");
  }
  const url = parseResolverUrl(resolverUrl);
  url.searchParams.set("name", name);
  url.searchParams.set("type", "TXT");
  const signal =
    typeof AbortSignal !== "undefined" && typeof AbortSignal.timeout === "function"
      ? AbortSignal.timeout(DOH_TIMEOUT_MS)
      : undefined;
  const response = await fetchImpl(url.toString(), {
    headers: { accept: "application/dns-json" },
    redirect: "manual",
    signal,
  });
  if (!response.ok) {
    throw new Error(`DNS resolver returned HTTP ${response.status}.`);
  }
  const declaredLength = Number(response.headers.get("content-length") ?? "");
  if (Number.isFinite(declaredLength) && declaredLength > MAX_DOH_RESPONSE_BYTES) {
    throw new Error("DNS resolver response is too large.");
  }
  const body = await response.text();
  if (body.length > MAX_DOH_RESPONSE_BYTES) {
    throw new Error("DNS resolver response is too large.");
  }
  let data: DohResponse;
  try {
    data = JSON.parse(body) as DohResponse;
  } catch {
    throw new Error("DNS resolver returned invalid JSON.");
  }
  if (typeof data.Status === "number" && data.Status !== 0) {
    // NXDOMAIN and other negative answers simply yield no TXT records.
    return [];
  }
  const answers = Array.isArray(data.Answer) ? data.Answer : [];
  const records: string[] = [];
  for (const answer of answers) {
    if (answer.type === 16 && typeof answer.data === "string") {
      // Return raw RDATA; txtContainsChallenge normalizes (decodes) it once.
      records.push(answer.data);
    }
  }
  return records;
}

export function makeDnsLookup(
  resolverUrl = DEFAULT_DNS_RESOLVER_URL,
  fetchImpl: typeof fetch = fetch,
): DnsTxtLookup {
  return (name: string) => lookupTxtViaDoh(name, resolverUrl, fetchImpl);
}
