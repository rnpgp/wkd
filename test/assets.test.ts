import { existsSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { describe, expect, it } from "vitest";

const PUBLIC_DIR = fileURLToPath(new URL("../public", import.meta.url));

describe("static assets", () => {
  it("ships font license text and static asset security/cache headers", () => {
    const oflPath = join(PUBLIC_DIR, "fonts/OFL.txt");
    expect(existsSync(oflPath)).toBe(true);
    const ofl = readFileSync(oflPath, "utf8");
    expect(ofl).toContain("SIL Open Font License");
    expect(ofl).toContain("IBM Corp.");

    const headersPath = join(PUBLIC_DIR, "_headers");
    expect(existsSync(headersPath)).toBe(true);
    const headers = readFileSync(headersPath, "utf8");
    expect(headers).toContain("Strict-Transport-Security: max-age=31536000; includeSubDomains");
    expect(headers).toContain("Referrer-Policy: no-referrer");
    expect(headers).toContain("Cross-Origin-Opener-Policy: same-origin");
    expect(headers).toContain("Cross-Origin-Resource-Policy: same-origin");
    expect(headers).toContain("/fonts/*");
    expect(headers).toContain("Cache-Control: public, max-age=31536000, immutable");
  });
});
