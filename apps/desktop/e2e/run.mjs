import { once } from "node:events";
import { spawn } from "node:child_process";
import { mkdtemp, rm } from "node:fs/promises";
import { createServer } from "node:net";
import { tmpdir } from "node:os";
import { join, resolve } from "node:path";
import { setTimeout as delay } from "node:timers/promises";
import { fileURLToPath } from "node:url";
import { writeDiskImages } from "./disk-images.mjs";

const desktopDir = fileURLToPath(new URL("../", import.meta.url));
const appsDir = resolve(desktopDir, "..");
const target = process.env.CARGO_TARGET_DIR
  ? resolve(process.env.CARGO_TARGET_DIR)
  : join(desktopDir, ".e2e-target");
const env = { ...process.env, CARGO_TARGET_DIR: target, NEXT_TELEMETRY_DISABLED: "1" };
const processes = new Set();
const children = new AbortController();

function launch(command, args, extraEnv = {}) {
  const child = spawn(command, args, {
    cwd: desktopDir,
    env: { ...env, ...extraEnv },
    stdio: "inherit",
    signal: children.signal,
  });
  processes.add(child);
  const done = new Promise((resolve, reject) => {
    child.once("error", (error) => {
      if (error.name !== "AbortError") reject(error);
    });
    child.once("close", (code, signal) => {
      processes.delete(child);
      resolve(code ?? (signal === "SIGINT" ? 130 : 1));
    });
  });
  // Server processes are inspected by the readiness check, not immediately awaited.
  void done.catch(() => {});
  return { child, done };
}

async function build(crate, bin) {
  const manifest = join(appsDir, crate, "Cargo.toml");
  const { done } = launch("cargo", ["build", "--manifest-path", manifest, "--bin", bin]);
  const code = await done;
  if (code !== 0) throw new Error(`cargo build for ${bin} exited with code ${code}`);
  return join(target, "debug", process.platform === "win32" ? `${bin}.exe` : bin);
}

async function freePort() {
  const server = createServer();
  server.listen(0, "127.0.0.1");
  await once(server, "listening");
  const { port } = server.address();
  await new Promise((resolve, reject) => server.close((error) => error ? reject(error) : resolve()));
  return port;
}

async function waitForHealth(baseURL, addr, servers) {
  const deadline = Date.now() + 90_000;
  let reason;
  while (Date.now() < deadline) {
    children.signal.throwIfAborted();
    for (const { child, done } of servers) {
      if (child.pid === undefined || child.exitCode !== null || child.signalCode !== null) {
        throw new Error(`${child.spawnfile} stopped before becoming ready (exit ${await done})`);
      }
    }
    try {
      const response = await fetch(`${baseURL}/api/health`, { signal: AbortSignal.timeout(10_000) });
      const health = await response.json();
      if (response.ok && health.daemon === "connected" && health.addr === addr && !health.log.length) return;
      reason = JSON.stringify(health);
    } catch (error) {
      reason = error.message;
    }
    await delay(100);
  }
  throw new Error(`Next.js did not connect to the test daemon at ${addr}: ${reason}`);
}

// freePort() releases the port before a server binds it, so another process
// can take it in between. A server that exits before becoming ready is
// retried on fresh ports.
async function startServers(serverEnv, nextBin, daemonBin, attempts = 3) {
  for (let attempt = 1; ; attempt++) {
    const addr = `127.0.0.1:${await freePort()}`;
    const webPort = await freePort();
    const baseURL = `http://127.0.0.1:${webPort}`;
    const servers = [
      launch(daemonBin, ["--listen", addr]),
      launch(process.execPath, [nextBin, "start", "--hostname", "127.0.0.1", "--port", String(webPort)], serverEnv(addr)),
    ];
    try {
      await waitForHealth(baseURL, addr, servers);
      return baseURL;
    } catch (error) {
      for (const { child } of servers) child.kill();
      await Promise.all(servers.map(({ done }) => done));
      if (attempt >= attempts || children.signal.aborted || !/stopped before becoming ready/.test(error.message)) throw error;
      console.error(`Retrying the web stack on new ports: ${error.message}`);
    }
  }
}

let fixtures;
function stop(signal) {
  process.exitCode = signal === "SIGINT" ? 130 : 143;
  children.abort();
}
process.once("SIGINT", stop);
process.once("SIGTERM", stop);

try {
  const daemonBin = await build("sutram-fsd", "sutramfsd");
  const cliBin = await build("sutram-cli", "sutramfs");
  fixtures = await mkdtemp(join(tmpdir(), "sutram-gui-e2e-"));
  await writeDiskImages(fixtures);

  const buildEnv = {
    SUTRAMFSD_BIN: daemonBin,
    SUTRAMFS_BIN: cliBin,
    SUTRAM_STATIC_EXPORT: "0",
    TAURI_ENV_PLATFORM: "",
  };
  const serverEnv = (addr) => ({ ...buildEnv, SUTRAMFSD_ADDR: addr });
  const nextBin = "node_modules/next/dist/bin/next";
  // The daemon address is read at request time, so one build serves any port.
  const buildCode = await launch(process.execPath, [nextBin, "build"], buildEnv).done;
  if (buildCode !== 0) throw new Error(`Next.js build exited with code ${buildCode}`);
  const baseURL = await startServers(serverEnv, nextBin, daemonBin);

  const playwright = launch(process.execPath, ["node_modules/@playwright/test/cli.js", "test", ...process.argv.slice(2)], {
    SUTRAM_E2E_URL: baseURL,
    SUTRAM_E2E_FIXTURES: fixtures,
  });
  const code = await playwright.done;
  process.exitCode ??= code;
} catch (error) {
  if (!children.signal.aborted) {
    console.error(error);
    process.exitCode = 1;
  }
} finally {
  const exits = [...processes].map((child) => once(child, "close").catch(() => {}));
  children.abort();
  await Promise.all(exits);
  if (fixtures) await rm(fixtures, { recursive: true, force: true });
}
