import type { NextConfig } from "next";
import { PHASE_PRODUCTION_BUILD } from "next/constants";

// Two build flavours share this config:
//
// * Web / dev (default): a normal Next.js server. API routes under app/api/*
//   talk gRPC to sutramfsd and shell out to the sutramfs CLI. Everything
//   runs locally — no edge runtime, no external calls.
//
// * Desktop (Tauri): a static export into ./out that the Tauri webview loads
//   from its embedded asset bundle. There is no Node server in the desktop
//   app; data comes from Rust #[tauri::command]s via lib/api.ts. Enabled
//   when the Tauri CLI runs `beforeBuildCommand` (it sets
//   TAURI_ENV_PLATFORM) or explicitly with SUTRAM_STATIC_EXPORT=1.
//
//   Route handlers (app/api/**/route.ts) cannot be statically exported, so in
//   this mode pageExtensions is narrowed to tsx/jsx: every page/layout is
//   .tsx, every route handler is .ts, so the handlers drop out of the build.
//   (A single-entry ["tsx"] list trips a Next 15.5 resolver bug —
//   "Can't resolve private-next-app-dir/.../page" — hence the extra "jsx".)
export default function config(phase: string): NextConfig {
  const staticExport =
    phase === PHASE_PRODUCTION_BUILD &&
    (process.env.SUTRAM_STATIC_EXPORT === "1" || !!process.env.TAURI_ENV_PLATFORM);

  if (staticExport) {
    return {
      output: "export",
      pageExtensions: ["tsx", "jsx"],
      images: { unoptimized: true },
    };
  }

  return {
    serverExternalPackages: ["@grpc/grpc-js", "@grpc/proto-loader"],
  };
}
