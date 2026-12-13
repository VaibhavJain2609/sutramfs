import { spawnSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { afterEach, describe, expect, it } from "vitest";

// The fake Cargo uses a POSIX executable script; Windows needs a separate launcher.
describe.skipIf(process.platform === "win32")("sidecar Cargo artifact discovery", () => {
  const temps: string[] = [];
  afterEach(() => { for (const temp of temps.splice(0)) fs.rmSync(temp, { recursive: true, force: true }); });

  function run(messages: unknown[], options: { exit?: number; target?: string | null } = {}) {
    const temp = fs.mkdtempSync(path.join(os.tmpdir(), "sidecar-test-"));
    temps.push(temp);
    const desktop = path.join(temp, "apps", "desktop");
    const scripts = path.join(desktop, "scripts");
    const daemon = path.join(temp, "apps", "sutram-fsd");
    const bin = path.join(temp, "bin");
    fs.mkdirSync(scripts, { recursive: true });
    fs.mkdirSync(daemon, { recursive: true });
    fs.mkdirSync(bin, { recursive: true });
    fs.copyFileSync(fileURLToPath(new URL("../scripts/prepare-sidecar.mjs", import.meta.url)), path.join(scripts, "prepare-sidecar.mjs"));
    const artifact = path.join(temp, "custom target", "daemon binary");
    fs.mkdirSync(path.dirname(artifact), { recursive: true });
    fs.writeFileSync(artifact, "synthetic daemon, never executed");
    const output = messages.map((message) => JSON.stringify(message === "ARTIFACT" ? {
      reason: "compiler-artifact", target: { name: "sutramfsd", kind: ["bin"] }, executable: artifact,
    } : message)).join("\n");
    const record = path.join(temp, "cargo-invocation.json");
    const fake = path.join(temp, "fake-cargo.cjs");
    fs.writeFileSync(fake, `require('node:fs').writeFileSync(process.env.RECORD, JSON.stringify({args:process.argv.slice(2),cwd:process.cwd(),target:process.env.CARGO_BUILD_TARGET})); process.stdout.write(${JSON.stringify(output + "\n")}); process.exitCode = ${options.exit ?? 0};\n`);
    const quote = (s: string) => `'${s.replace(/'/g, "'\\''")}'`;
    fs.writeFileSync(path.join(bin, "cargo"), `#!/bin/sh\nexec ${quote(process.execPath)} ${quote(fake)} "$@"\n`, { mode: 0o755 });
    fs.writeFileSync(path.join(bin, "rustc"), "#!/bin/sh\nprintf 'host: test-host\\n'\n", { mode: 0o755 });
    const target = options.target === undefined ? "test-target" : options.target;
    const args = [path.join(scripts, "prepare-sidecar.mjs"), "--release", ...(target ? ["--target", target] : [])];
    const result = spawnSync(process.execPath, args, {
      cwd: temp, encoding: "utf8", timeout: 5000,
      env: { PATH: bin, RECORD: record, CARGO_BUILD_TARGET: "wrong-inherited-target", NODE_ENV: "test" },
    });
    expect(result.error).toBeUndefined();
    const invocation = JSON.parse(fs.readFileSync(record, "utf8"));
    expect(invocation.args).toEqual([
      "build", "--manifest-path", path.join(fs.realpathSync(daemon), "Cargo.toml"), "--bin", "sutramfsd", "--message-format=json", "--release",
      ...(target ? ["--target", target] : []),
    ]);
    expect(fs.realpathSync(invocation.cwd)).toBe(fs.realpathSync(daemon));
    expect(invocation.target).toBe(target ? "wrong-inherited-target" : "test-host");
    const triple = target ?? "test-host";
    return { result, staged: path.join(desktop, "src-tauri", "binaries", `sutramfsd-${triple}${triple.includes("windows") ? ".exe" : ""}`) };
  }

  it("stages the matching executable reported by Cargo, not a guessed target path", () => {
    const { result, staged } = run([
      { reason: "compiler-artifact", target: { name: "other", kind: ["bin"] }, executable: "/not-the-daemon" },
      { reason: "compiler-artifact", target: { name: "sutramfsd", kind: ["lib"] }, executable: "/not-a-bin" },
      "ARTIFACT", { reason: "build-finished", success: true },
    ]);
    expect(result.status, result.stderr).toBe(0);
    expect(fs.readFileSync(staged, "utf8")).toBe("synthetic daemon, never executed");
  });

  it("sets the host target explicitly in Cargo's environment", () => {
    const { result, staged } = run(["ARTIFACT"], { target: null });
    expect(result.status, result.stderr).toBe(0);
    expect(fs.readFileSync(staged, "utf8")).toBe("synthetic daemon, never executed");
  });

  it("uses the Windows executable suffix for a Windows target", () => {
    const { result, staged } = run(["ARTIFACT"], { target: "x86_64-pc-windows-msvc" });
    expect(result.status, result.stderr).toBe(0);
    expect(fs.readFileSync(staged, "utf8")).toBe("synthetic daemon, never executed");
  });

  it("fails without a matching executable", () => {
    const { result, staged } = run([{ reason: "build-finished", success: true }]);
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("cargo did not report a sutramfsd executable");
    expect(fs.existsSync(staged)).toBe(false);
  });

  it("does not stage an artifact when Cargo fails", () => {
    const { result, staged } = run(["ARTIFACT"], { exit: 7 });
    expect(result.status).toBe(1);
    expect(result.stderr).toContain("cargo build failed (exit 7)");
    expect(fs.existsSync(staged)).toBe(false);
  });
});
