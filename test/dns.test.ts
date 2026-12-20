import { describe, expect, it } from "vitest";
import {
  decodeTxtRecordData,
  lookupTxtViaDoh,
  normalizeTxtRecord,
  txtContainsChallenge,
} from "../src/dns";

describe("TXT record decoding", () => {
  it("decodes quoted, escaped, and multi-chunk TXT RDATA", () => {
    expect(decodeTxtRecordData('"rnp-wkd=abc"')).toBe("rnp-wkd=abc");
    expect(decodeTxtRecordData('"rnp-" "wkd=abc"')).toBe("rnp-wkd=abc");
    expect(decodeTxtRecordData('"a\\"b"')).toBe('a"b');
    expect(normalizeTxtRecord('  "rnp-wkd=abc"  ')).toBe("rnp-wkd=abc");
    expect(normalizeTxtRecord("rnp-wkd=abc")).toBe("rnp-wkd=abc");
  });

  it("matches only the exact challenge value after one decode", () => {
    expect(txtContainsChallenge(['"rnp-wkd=abc"'], "abc")).toBe(true);
    expect(txtContainsChallenge(["rnp-wkd=abc"], "abc")).toBe(true);
    expect(txtContainsChallenge(['"\\"rnp-wkd=abc\\""'], "abc")).toBe(false);
    expect(txtContainsChallenge(['"rnp-wkd=abcd"'], "abc")).toBe(false);
    expect(txtContainsChallenge([], "abc")).toBe(false);
  });
});

describe("DNS-over-HTTPS lookup", () => {
  it("queries the resolver with the expected parameters and headers", async () => {
    let seenUrl = "";
    let seenInit: RequestInit | undefined;
    const records = await lookupTxtViaDoh(
      "_openpgpkey.example.org",
      "https://dns.example/dns-query",
      async (input, init) => {
        seenUrl = String(input);
        seenInit = init;
        return new Response(
          JSON.stringify({
            Status: 0,
            Answer: [
              { type: 16, data: '"rnp-wkd=token"', name: "_openpgpkey.example.org" },
              { type: 1, data: "192.0.2.1" },
            ],
          }),
          { status: 200, headers: { "content-type": "application/dns-json" } },
        );
      },
    );
    expect(records).toEqual(['"rnp-wkd=token"']);
    const url = new URL(seenUrl);
    expect(url.searchParams.get("name")).toBe("_openpgpkey.example.org");
    expect(url.searchParams.get("type")).toBe("TXT");
    expect(seenInit?.headers).toEqual({ accept: "application/dns-json" });
    expect(seenInit?.redirect).toBe("manual");
    expect(seenInit?.signal).toBeInstanceOf(AbortSignal);
  });

  it("returns no records for negative DNS statuses", async () => {
    const records = await lookupTxtViaDoh(
      "_openpgpkey.example.org",
      "https://dns.example/dns-query",
      async () => new Response(JSON.stringify({ Status: 3 }), { status: 200 }),
    );
    expect(records).toEqual([]);
  });

  it("rejects invalid resolver URLs and query names", async () => {
    const fetchStub: typeof fetch = async () =>
      new Response(JSON.stringify({ Status: 0 }), { status: 200 });
    await expect(lookupTxtViaDoh("example.org", "http://dns.example/dns-query", fetchStub)).rejects.toThrow(
      /HTTPS/,
    );
    await expect(
      lookupTxtViaDoh("example.org", "https://user:pass@dns.example/dns-query", fetchStub),
    ).rejects.toThrow(/credentials/);
    await expect(lookupTxtViaDoh("example.org", "not a url", fetchStub)).rejects.toThrow(
      /Invalid DNS resolver URL/,
    );
    await expect(
      lookupTxtViaDoh("a".repeat(254), "https://dns.example/dns-query", fetchStub),
    ).rejects.toThrow(/too long/);
  });

  it("rejects HTTP errors, redirects, oversized bodies, and invalid JSON", async () => {
    const resolver = "https://dns.example/dns-query";
    await expect(
      lookupTxtViaDoh("example.org", resolver, async () => new Response("down", { status: 503 })),
    ).rejects.toThrow(/HTTP 503/);
    await expect(
      lookupTxtViaDoh(
        "example.org",
        resolver,
        async () => new Response("", { status: 302, headers: { location: "https://evil.example/" } }),
      ),
    ).rejects.toThrow(/HTTP 302/);
    await expect(
      lookupTxtViaDoh(
        "example.org",
        resolver,
        async () =>
          new Response("x", {
            status: 200,
            headers: { "content-length": String(128 * 1024) },
          }),
      ),
    ).rejects.toThrow(/too large/);
    await expect(
      lookupTxtViaDoh("example.org", resolver, async () => new Response("{not json", { status: 200 })),
    ).rejects.toThrow(/invalid JSON/);
  });
});
