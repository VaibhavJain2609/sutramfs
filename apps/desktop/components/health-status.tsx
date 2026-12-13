"use client";

import { useCallback, useEffect, useState } from "react";
import { api } from "@/lib/api";
import type { Health } from "@/lib/types";
import Modal from "./modal";
import { Button, KeyVal } from "./ui";

// Footer engine indicator + diagnostics dialog (daemon address, binaries, log).
export default function HealthStatus() {
  const [health, setHealth] = useState<Health | null>(null);
  const [failed, setFailed] = useState(false);
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);

  const check = useCallback(async () => {
    setBusy(true);
    try {
      setHealth(await api.health());
      setFailed(false);
    } catch {
      setHealth(null);
      setFailed(true);
    } finally {
      setBusy(false);
    }
  }, []);

  useEffect(() => {
    void check();
    const t = setInterval(check, 15000);
    return () => clearInterval(t);
  }, [check]);

  const ready = health?.daemon === "connected";
  const dot = ready ? "var(--color-success-dot)" : health || failed ? "var(--color-mismatch)" : "var(--color-dot)";
  const label = ready
    ? "Engine ready"
    : health
      ? `Engine ${health.daemon}`
      : failed
        ? "Engine unreachable"
        : "Checking engine…";

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        className="flex cursor-pointer items-center gap-1.5 border-0 bg-transparent p-0 text-[12px] text-[var(--color-muted)] hover:text-[var(--color-ink)]"
        aria-label={`${label}. Show engine diagnostics`}
      >
        <span aria-hidden className={ready ? "" : "pulse-dot"} style={{ color: dot }}>●</span>
        {label}
      </button>
      <Modal
        open={open}
        onClose={() => setOpen(false)}
        title="Engine diagnostics"
        footer={
          <div className="flex justify-end">
            <Button icon="refresh" onClick={check} disabled={busy}>
              {busy ? "Checking…" : "Check again"}
            </Button>
          </div>
        }
      >
        <div className="flex flex-col gap-4 p-4">
          <div className="flex items-center gap-2 font-semibold">
            <span aria-hidden style={{ color: dot }}>●</span>
            {label}
          </div>
          {health ? (
            <>
              <KeyVal
                labelWidth={120}
                rows={[
                  ["Daemon address", health.addr, { mono: true }],
                  ["Daemon binary", health.sutramfsd || "not found", { mono: true }],
                  ["CLI binary", health.sutramfs || "not found", { mono: true }],
                ]}
              />
              <div>
                <div className="mb-1.5 text-[12px] font-semibold text-[var(--color-muted)]">Daemon log</div>
                <div className="mono max-h-48 overflow-auto rounded-[10px] bg-[var(--color-bg)] p-3 text-[11.5px] leading-[1.6] text-[var(--color-ink-2)]">
                  {health.log.length ? (
                    health.log.map((l, i) => (
                      <div key={i} className="whitespace-pre-wrap break-all">{l}</div>
                    ))
                  ) : (
                    <span className="text-[var(--color-muted)]">No log lines yet.</span>
                  )}
                </div>
              </div>
            </>
          ) : (
            <p className="m-0 text-[var(--color-ink-2)]">
              The GUI could not reach sutramfsd. Build it with <span className="mono">cargo build --release</span> in{" "}
              <span className="mono">apps/sutram-fsd/</span>, or start it yourself and set <span className="mono">SUTRAMFSD_ADDR</span>.
            </p>
          )}
        </div>
      </Modal>
    </>
  );
}
