import path from "node:path";
import fs from "node:fs";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it, vi } from "vitest";

const desktop = fileURLToPath(new URL("..", import.meta.url));
const apps = path.dirname(desktop);
const root = path.dirname(apps);
const ext = process.platform === "win32" ? ".exe" : "";

afterEach(() => {
  vi.unstubAllEnvs();
  vi.restoreAllMocks();
  vi.resetModules();
});

describe("grouped desktop paths", () => {
  it("resolves existing manifests and proto alongside desktop", async () => {
    const paths = await import("../lib/paths");
    expect(paths.REPO_ROOT).toBe(root);
    expect(paths.CLI_MANIFEST).toBe(path.join(apps, "sutram-cli", "Cargo.toml"));
    expect(paths.DAEMON_MANIFEST).toBe(path.join(apps, "sutram-fsd", "Cargo.toml"));
    expect(paths.PROTO_PATH).toBe(path.join(apps, "sutram-fsd", "proto", "sutramfs.proto"));
    for (const file of [paths.CLI_MANIFEST, paths.DAEMON_MANIFEST, paths.PROTO_PATH]) {
      expect(fs.statSync(file).isFile()).toBe(true);
    }
  });

  it("honors explicit binary overrides", async () => {
    vi.stubEnv("SUTRAMFS_BIN", "custom-cli");
    vi.stubEnv("SUTRAMFSD_BIN", "custom-daemon");
    const paths = await import("../lib/paths");
    expect(paths.sutramfsBin()).toBe("custom-cli");
    expect(paths.sutramfsdBin()).toBe("custom-daemon");
  });

  it("selects grouped release before debug, then CLI workspace and PATH fallbacks", async () => {
    vi.stubEnv("SUTRAMFS_BIN", "");
    vi.stubEnv("SUTRAMFSD_BIN", "");
    const existing = new Set<string>();
    vi.spyOn(fs, "existsSync").mockImplementation((p) => existing.has(String(p)));
    const paths = await import("../lib/paths");
    const cli = (base: string, profile: string) => path.join(base, "target", profile, `sutramfs${ext}`);
    const daemon = (profile: string) => path.join(apps, "sutram-fsd", "target", profile, `sutramfsd${ext}`);
    expect(paths.sutramfsBin()).toBe(`sutramfs${ext}`);
    expect(paths.sutramfsdBin()).toBeNull();
    existing.add(cli(root, "debug"));
    existing.add(cli(root, "release"));
    expect(paths.sutramfsBin()).toBe(cli(root, "release"));
    existing.add(cli(path.join(apps, "sutram-cli"), "debug"));
    expect(paths.sutramfsBin()).toBe(cli(path.join(apps, "sutram-cli"), "debug"));
    existing.add(cli(path.join(apps, "sutram-cli"), "release"));
    existing.add(daemon("debug"));
    existing.add(daemon("release"));
    expect(paths.sutramfsBin()).toBe(cli(path.join(apps, "sutram-cli"), "release"));
    expect(paths.sutramfsdBin()).toBe(daemon("release"));
    existing.delete(daemon("release"));
    expect(paths.sutramfsdBin()).toBe(daemon("debug"));
  });
});
