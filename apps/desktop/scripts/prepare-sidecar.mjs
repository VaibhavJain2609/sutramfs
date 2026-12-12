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

import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const here = path.dirname(fileURLToPath(import.meta.url));
const guiDir = path.resolve(here, "..");
const repoRoot = path.resolve(guiDir, "..");
const fsdManifest = path.join(repoRoot, "sutram-fsd", "Cargo.toml");
const outDir = path.join(guiDir, "src-tauri", "binaries");

const args = process.argv.slice(2);
const release = args.includes("--release");
const ti = args.indexOf("--target");
const explicitTarget = ti >= 0 ? args[ti + 1] : process.env.TAURI_ENV_TARGET_TRIPLE;

function hostTriple() {
  const out = execFileSync("rustc", ["-vV"], { encoding: "utf8" });
  const m = out.match(/^host:\s*(\S+)/m);
  if (!m) throw new Error("could not determine host triple from `rustc -vV`");
  return m[1];
}

const triple = explicitTarget || hostTriple();
const exe = triple.includes("windows") ? ".exe" : "";

let src = process.env.SUTRAMFSD_PREBUILT;
if (!src) {
  const cargoArgs = ["build", "--manifest-path", fsdManifest, "--bin", "sutramfsd"];
  if (release) cargoArgs.push("--release");
  if (explicitTarget) cargoArgs.push("--target", explicitTarget);
  console.log(`[sidecar] cargo ${cargoArgs.join(" ")}`);
  execFileSync("cargo", cargoArgs, { stdio: "inherit" });
  const profile = release ? "release" : "debug";
  const targetDir = path.join(repoRoot, "sutram-fsd", "target");
  src = explicitTarget
    ? path.join(targetDir, explicitTarget, profile, `sutramfsd${exe}`)
    : path.join(targetDir, profile, `sutramfsd${exe}`);
}

if (!fs.existsSync(src)) {
  console.error(`[sidecar] binary not found: ${src}`);
  process.exit(1);
}

fs.mkdirSync(outDir, { recursive: true });
const dest = path.join(outDir, `sutramfsd-${triple}${exe}`);
fs.copyFileSync(src, dest);
fs.chmodSync(dest, 0o755);
console.log(`[sidecar] staged ${src} -> ${path.relative(guiDir, dest)}`);
