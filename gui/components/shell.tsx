"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { useMounts } from "@/lib/mounts";
import { useActivity } from "@/lib/activity";
import { api } from "@/lib/api";
import { Icon, type IconName } from "@/lib/icons";
import { Panel, Kbd, iconBtn } from "./ui";
import type { Health } from "@/lib/types";

const NAV: { href: string; label: string; icon: IconName }[] = [
  { href: "/", label: "Image", icon: "hard-drive" },
  { href: "/browse", label: "Browse", icon: "folder" },
  { href: "/timeline", label: "Timeline", icon: "activity" },
  { href: "/journal", label: "Journal", icon: "clock" },
  { href: "/carve", label: "Carve", icon: "pickaxe" },
  { href: "/recovery", label: "Recovery", icon: "recycle" },
  { href: "/report", label: "Report", icon: "file-text" },
];

function HealthStatus() {
  const [health, setHealth] = useState<Health | null>(null);
  const [open, setOpen] = useState(false);
  const [busy, setBusy] = useState(false);

  useEffect(() => {
    let live = true;
    const check = async () => {
      setBusy(true);
      try {
        const h = await api.health();
        if (live) setHealth(h);
      } catch {
        if (live) setHealth(null);
      } finally {
        if (live) setBusy(false);
      }
    };
    check();
    const t = setInterval(check, 15000);
    return () => {
      live = false;
      clearInterval(t);
    };
  }, []);

  const connected = health?.daemon === "connected";
  const color =
    health == null
      ? "var(--color-dim)"
      : connected
        ? "var(--color-live)"
        : "var(--color-deleted)";
  const label = health == null ? "checking…" : connected ? "connected" : health.daemon;

  return (
    <span className="flex items-center gap-1.5">
      <button
        className="flex items-center gap-1.5 rounded px-1 py-0.5 text-[11px] text-[var(--color-dim)] hover:bg-[var(--color-panel3)] hover:text-[var(--color-fg)]"
        onClick={() => setOpen(true)}
        disabled={busy}
      >
        <span
          className="inline-block h-2 w-2 rounded-full pulse-dot"
          style={{ background: color }}
        />
        sutramfsd
        <span className="max-w-48 truncate">{label}</span>
      </button>

      {open && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 no-print"
          onClick={() => setOpen(false)}
        >
          <div
            className="w-[480px] rounded-lg border border-[var(--color-edge)] bg-[var(--color-panel)] p-1 shadow-[0_1px_2px_rgba(0,0,0,0.3)]"
            onClick={(e) => e.stopPropagation()}
          >
            <Panel
              title="Daemon status"
              right={
                <button
                  className={iconBtn}
                  onClick={async () => {
                    setBusy(true);
                    try {
                      setHealth(await api.health());
                    } catch {
                      setHealth(null);
                    } finally {
                      setBusy(false);
                    }
                  }}
                  title="refresh"
                >
                  <Icon name="refresh" size={14} />
                </button>
              }
              pad
            >
              <div className="space-y-3 text-[12px]">
                <div className="flex items-center gap-2">
                  <span
                    className="inline-block h-2 w-2 rounded-full"
                    style={{ background: color }}
                  />
                  <span className="font-medium">{label}</span>
                </div>
                {health && (
                  <>
                    <div className="text-[var(--color-dim)]">
                      address: <span className="mono text-[var(--color-fg)]">{health.addr}</span>
                    </div>
                    <div className="text-[var(--color-dim)]">
                      daemon binary: <span className="mono break-all text-[var(--color-fg)]">{health.sutramfsd}</span>
                    </div>
                    <div className="text-[var(--color-dim)]">
                      CLI binary: <span className="mono break-all text-[var(--color-fg)]">{health.sutramfs}</span>
                    </div>
                    <div className="max-h-40 overflow-auto rounded border border-[var(--color-edge)] bg-[var(--color-bg)] p-2 font-mono text-[11px]">
                      {health.log.length ? (
                        health.log.map((l, i) => (
                          <div key={i} className="whitespace-pre-wrap">{l}</div>
                        ))
                      ) : (
                        <span className="text-[var(--color-faint)]">no logs yet</span>
                      )}
                    </div>
                  </>
                )}
              </div>
            </Panel>
          </div>
        </div>
      )}
    </span>
  );
}

const SHORTCUTS: [string, string][] = [
  ["j / k", "move selection in tables"],
  ["enter", "open detail pane"],
  ["esc", "close pane / modal"],
  ["/", "focus search filter"],
];

export default function Shell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname();
  const { mounts } = useMounts();
  const { status } = useActivity();
  const [collapsed, setCollapsed] = useState(false);
  const [help, setHelp] = useState(false);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "?" && !(e.target instanceof HTMLInputElement) && !(e.target instanceof HTMLTextAreaElement)) {
        setHelp((h) => !h);
      }
      if (e.key === "Escape") setHelp(false);
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  return (
    <div className="flex h-screen overflow-hidden">
      <aside
        className="no-print flex shrink-0 flex-col border-r border-[var(--color-edge)] bg-[var(--color-panel)] transition-all"
        style={{ width: collapsed ? 52 : 176 }}
      >
        <div className="flex items-center gap-2 border-b border-[var(--color-edge)] px-3 py-3">
          <Icon name="shield" size={17} className="shrink-0 text-[var(--color-accent)]" />
          {!collapsed && (
            <span className="text-[13px] font-bold tracking-tight">
              sutram<span className="text-[var(--color-accent)]">fs</span>
            </span>
          )}
        </div>
        <nav className="flex-1 space-y-0.5 p-2">
          {NAV.map((n) => {
            const active = pathname === n.href;
            return (
              <Link
                key={n.href}
                href={n.href}
                title={collapsed ? n.label : undefined}
                className={`flex items-center gap-2.5 rounded-md px-2.5 py-2 text-[12.5px] transition-colors ${
                  active
                    ? "bg-[var(--color-accent)]/15 text-[var(--color-accent)] font-medium"
                    : "text-[var(--color-dim)] hover:bg-[var(--color-panel3)] hover:text-[var(--color-fg)]"
                }`}
              >
                <Icon name={n.icon} size={15} className="shrink-0" />
                {!collapsed && n.label}
              </Link>
            );
          })}
        </nav>
        <div className="border-t border-[var(--color-edge)] p-2 space-y-0.5">
          <button
            className={`${iconBtn} w-full ${collapsed ? "" : "justify-start gap-2.5 px-2.5"} `}
            onClick={() => setHelp(true)}
            title="keyboard shortcuts"
          >
            <Icon name="keyboard" size={15} />
            {!collapsed && <span className="text-[12.5px]">shortcuts</span>}
          </button>
          <button
            className={`${iconBtn} w-full ${collapsed ? "" : "justify-start gap-2.5 px-2.5"}`}
            onClick={() => setCollapsed((c) => !c)}
            title={collapsed ? "expand" : "collapse"}
          >
            <Icon name={collapsed ? "chevron-right" : "chevron-left"} size={15} />
            {!collapsed && <span className="text-[12.5px]">collapse</span>}
          </button>
        </div>
      </aside>

      <div className="flex min-w-0 flex-1 flex-col">
        <main className="flex min-h-0 flex-1 flex-col overflow-auto">{children}</main>
        <footer className="no-print flex items-center gap-4 border-t border-[var(--color-edge)] bg-[var(--color-panel)] px-3 py-1.5 text-[11px] text-[var(--color-dim)]">
          <HealthStatus />
          <span className="flex items-center gap-1.5">
            <Icon name="hard-drive" size={11} />
            {mounts.length} mount{mounts.length === 1 ? "" : "s"}
          </span>
          <span className="ml-auto flex items-center gap-2 truncate">
            {status && (
              <>
                <span className="pulse-dot inline-block h-1.5 w-1.5 rounded-full bg-[var(--color-accent)]" />
                {status}
              </>
            )}
          </span>
        </footer>
      </div>

      {help && (
        <div
          className="fixed inset-0 z-50 flex items-center justify-center bg-black/60 no-print"
          onClick={() => setHelp(false)}
        >
          <div
            className="w-80 rounded-lg border border-[var(--color-edge)] bg-[var(--color-panel)] p-4"
            onClick={(e) => e.stopPropagation()}
          >
            <h3 className="mb-3 text-[13px] font-semibold">Keyboard shortcuts</h3>
            <table className="w-full">
              <tbody>
                {SHORTCUTS.map(([k, d]) => (
                  <tr key={k}>
                    <td className="py-1 pr-3"><Kbd>{k}</Kbd></td>
                    <td className="text-[var(--color-dim)] text-[12px]">{d}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </div>
      )}
    </div>
  );
}
