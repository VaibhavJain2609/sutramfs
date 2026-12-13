import fs from "node:fs";
import path from "node:path";

// The Next.js server runs from apps/desktop, alongside the CLI and daemon.
const appsDir = path.resolve(process.cwd(), "..");
export const REPO_ROOT = path.resolve(appsDir, "..");
const cliDir = path.join(appsDir, "sutram-cli");
const daemonDir = path.join(appsDir, "sutram-fsd");
const extension = process.platform === "win32" ? ".exe" : "";

export const CLI_MANIFEST = path.join(cliDir, "Cargo.toml");
export const DAEMON_MANIFEST = path.join(daemonDir, "Cargo.toml");
export const PROTO_PATH = path.join(daemonDir, "proto", "sutramfs.proto");

function firstExisting(candidates: string[]): string | null {
  for (const c of candidates) {
    try {
      if (c && fs.existsSync(c)) return c;
    } catch {
      /* ignore */
    }
  }
  return null;
}

export function sutramfsBin(): string {
  if (process.env.SUTRAMFS_BIN) return process.env.SUTRAMFS_BIN;
  const bin = `sutramfs${extension}`;
  return (
    firstExisting([
      path.join(cliDir, "target", "release", bin),
      path.join(cliDir, "target", "debug", bin),
      path.join(REPO_ROOT, "target", "release", bin),
      path.join(REPO_ROOT, "target", "debug", bin),
    ]) ?? bin // fall back to PATH
  );
}

export function sutramfsdBin(): string | null {
  if (process.env.SUTRAMFSD_BIN) return process.env.SUTRAMFSD_BIN;
  const bin = `sutramfsd${extension}`;
  return firstExisting([
    path.join(daemonDir, "target", "release", bin),
    path.join(daemonDir, "target", "debug", bin),
  ]);
}

export const DAEMON_ADDR = process.env.SUTRAMFSD_ADDR ?? "127.0.0.1:50051";
