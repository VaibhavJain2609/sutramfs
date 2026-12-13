#!/usr/bin/env node
// Build sutramfsd and stage it where Tauri expects an `externalBin` sidecar:
//
//   src-tauri/binaries/sutramfsd-<target-triple>[.exe]
//
// Tauri resolves `bundle.externalBin: ["binaries/sutramfsd"]` by appending
// the target triple of the app being built, then ships the file next to the
// app executable as plain `sutramfsd` (see src-tauri/README.md).
//
// Usage:
//   node scripts/prepare-sidecar.mjs            # debug build, host triple
//   node scripts/prepare-sidecar.mjs --release  # release build
//   node scripts/prepare-sidecar.mjs --release --target aarch64-apple-darwin
//
// Set SUTRAMFSD_PREBUILT=/path/to/sutramfsd to stage an existing binary
// instead of building one.

import { execFileSync, spawn } from "node:child_process";
import { once } from "node:events";
import fs from "node:fs";
import path from "node:path";
import { createInterface } from "node:readline";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const desktopDir = path.resolve(here, "..");
const daemonDir = path.resolve(desktopDir, "..", "sutram-fsd");
const fsdManifest = path.join(daemonDir, "Cargo.toml");
const outDir = path.join(desktopDir, "src-tauri", "binaries");

const args = process.argv.slice(2);
const release = args.includes("--release");
const ti = args.indexOf("--target");
const explicitTarget = ti >= 0 ? args[ti + 1] : process.env.TAURI_ENV_TARGET_TRIPLE;

function hostTriple() {
  const out = execFileSync("rustc", ["-vV"], { cwd: daemonDir, encoding: "utf8" });
  const m = out.match(/^host:\s*(\S+)/m);
  if (!m) throw new Error("could not determine host triple from `rustc -vV`");
  return m[1];
}

async function reportedExecutable(input) {
  let executable;
  for await (const line of createInterface({ input, crlfDelay: Infinity })) {
    let message;
    try {
      message = JSON.parse(line);
    } catch {
      console.error(line);
      continue;
    }
    if (message?.reason === "compiler-message" && message.message?.rendered) {
      process.stderr.write(message.message.rendered);
    }
    if (
      message?.reason === "compiler-artifact" &&
      message.target?.name === "sutramfsd" &&
      Array.isArray(message.target.kind) && message.target.kind.includes("bin") &&
      typeof message.executable === "string" && message.executable
    ) {
      executable = message.executable;
    }
  }
  return executable;
}

async function buildDaemon(triple) {
  const cargoArgs = ["build", "--manifest-path", fsdManifest, "--bin", "sutramfsd", "--message-format=json"];
  if (release) cargoArgs.push("--release");
  if (explicitTarget) cargoArgs.push("--target", explicitTarget);
  // Do not let Cargo config select a different target from the staging filename.
  const env = explicitTarget ? process.env : { ...process.env, CARGO_BUILD_TARGET: triple };
  console.log(`[sidecar] cargo ${cargoArgs.join(" ")}`);
  // Cargo can put the binary outside its default target directory.
  const cargo = spawn("cargo", cargoArgs, { cwd: daemonDir, env, stdio: ["ignore", "pipe", "inherit"] });
  const [[code, signal], executable] = await Promise.all([
    once(cargo, "close"),
    reportedExecutable(cargo.stdout),
  ]);
  if (code !== 0) throw new Error(`cargo build failed (${signal ?? `exit ${code}`})`);
  if (!executable) throw new Error("cargo did not report a sutramfsd executable");
  return executable;
}

try {
  const triple = explicitTarget || hostTriple();
  const exe = triple.includes("windows") ? ".exe" : "";
  const src = process.env.SUTRAMFSD_PREBUILT || await buildDaemon(triple);
  if (!fs.existsSync(src)) throw new Error(`binary not found: ${src}`);

  fs.mkdirSync(outDir, { recursive: true });
  const dest = path.join(outDir, `sutramfsd-${triple}${exe}`);
  fs.copyFileSync(src, dest);
  fs.chmodSync(dest, 0o755);
  console.log(`[sidecar] staged ${src} -> ${path.relative(desktopDir, dest)}`);
} catch (error) {
  console.error(`[sidecar] ${error.message}`);
  process.exitCode = 1;
}
