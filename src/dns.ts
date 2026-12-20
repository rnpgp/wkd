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

export async function lookupTxtViaDoh(
  name: string,
  resolverUrl: string,
  fetchImpl: typeof fetch = fetch,
): Promise<string[]> {
  const url = new URL(resolverUrl);
  url.searchParams.set("name", name);
  url.searchParams.set("type", "TXT");
  const response = await fetchImpl(url.toString(), {
    headers: { accept: "application/dns-json" },
  });
  if (!response.ok) {
    throw new Error(`DNS resolver returned HTTP ${response.status}.`);
  }
  const data = (await response.json()) as DohResponse;
  if (typeof data.Status === "number" && data.Status !== 0) {
    // NXDOMAIN and other negative answers simply yield no TXT records.
    return [];
  }
  const answers = Array.isArray(data.Answer) ? data.Answer : [];
  const records: string[] = [];
  for (const answer of answers) {
    if (answer.type === 16 && typeof answer.data === "string") {
      records.push(decodeTxtRecordData(answer.data));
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
