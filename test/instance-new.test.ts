import { mkdtemp, readFile, rm } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { afterEach, describe, expect, it } from "vitest";
import { createInstance, validateInstanceName } from "../scripts/instance-new";

const tempDirs: string[] = [];

afterEach(async () => {
  for (const dir of tempDirs.splice(0)) {
    await rm(dir, { recursive: true, force: true });
  }
});

describe("instance scaffold", () => {
  it("validates instance names", () => {
    expect(validateInstanceName("acme")).toBeNull();
    expect(validateInstanceName("acme-2")).toBeNull();
    expect(validateInstanceName("A")).not.toBeNull();
    expect(validateInstanceName("bad_name")).not.toBeNull();
    expect(validateInstanceName("-bad")).not.toBeNull();
    expect(validateInstanceName("trailing-")).not.toBeNull();
    expect(validateInstanceName("a".repeat(59))).toBeNull();
    expect(validateInstanceName("a".repeat(60))).not.toBeNull();
  });

  it("emits a wrangler config, checklist, and dev vars example", async () => {
    const root = await mkdtemp(join(tmpdir(), "wkd-instance-"));
    tempDirs.push(root);
    const dir = await createInstance({ name: "acme", rootDir: root });
    expect(dir).toBe(join(root, "acme"));

    const wrangler = await readFile(join(dir, "wrangler.toml"), "utf8");
    expect(wrangler).toContain('name = "acme-wkd"');
    expect(wrangler).toContain('binding = "DB"');
    expect(wrangler).toContain('database_name = "acme-wkd"');
    expect(wrangler).toContain("REPLACE_WITH_D1_DATABASE_ID");
    expect(wrangler).toContain("../../migrations");
    expect(wrangler).toContain("../../public");

    const readme = await readFile(join(dir, "README.md"), "utf8");
    expect(readme).toContain("Deployment checklist");
    expect(readme).toContain("wrangler d1 create acme-wkd");
    expect(readme).toContain("wrangler secret put OPS_TOKEN");
    expect(readme).toContain("openpgpkey.<domain>");

    const devVars = await readFile(join(dir, ".dev.vars.example"), "utf8");
    expect(devVars).toContain("OPS_TOKEN=");
    expect(devVars).not.toMatch(/OPS_TOKEN=[0-9a-f]{32,}/);

    await expect(createInstance({ name: "acme", rootDir: root })).rejects.toThrow(
      /Cannot create instance directory/,
    );
  });
});
