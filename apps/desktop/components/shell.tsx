"use client";

import Link from "next/link";
import { usePathname } from "next/navigation";
import { useEffect, useState } from "react";
import { useMounts, mountTitle } from "@/lib/mounts";
import { useActivity } from "@/lib/activity";
import { useWorkspace } from "@/lib/workspace";
import { basename, fmtCount } from "@/lib/format";
import { Icon } from "@/lib/icons";
import { Kbd } from "./ui";
import HealthStatus from "./health-status";
import CommandPalette from "./command-palette";
import { NAV } from "@/lib/nav";


function Logo() {
  return (
    <svg width="24" height="24" viewBox="0 0 24 24" aria-hidden>
      <rect width="24" height="24" rx="6" fill="var(--color-accent)" />
      <path
        d="M6 8.5c3.5-2 8.5-2 12 0M6 12.5c3.5-2 8.5-2 12 0M6 16.5c3.5-2 8.5-2 12 0"
        fill="none"
        stroke="#fff"
        strokeWidth="1.8"
      />
    </svg>
  );
}

function normalize(p: string) {
  return p.length > 1 ? p.replace(/\/$/, "") : p;
}

export default function Shell({ children }: { children: React.ReactNode }) {
  const pathname = normalize(usePathname() || "/");
  const { mounts } = useMounts();
  const { status } = useActivity();
  const { walks, volume, setVolume, bookmarks, carve, remnants } = useWorkspace();
  const [palette, setPalette] = useState(false);
  const [help, setHelp] = useState(false);

  const current = mounts.find((m) => m.id === volume);
  const page = NAV.find((n) => n.href === pathname)?.label ?? "";
  const images = [...new Set(mounts.map((m) => m.image))];

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement;
      const typing = t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT";
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
        e.preventDefault();
        setPalette((p) => !p);
      } else if (e.key === "?" && !typing) {
        setHelp((h) => !h);
      } else if (e.key === "Escape") {
        setHelp(false);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, []);

  const counts: Record<string, string> = {
    "/browse": current && walks[current.id]?.entries.length ? fmtCount(walks[current.id].entries.length) : "",
    "/carve": carve ? fmtCount(carve.hits.length + (remnants?.records.length ?? 0)) : remnants ? fmtCount(remnants.records.length) : "",
    "/report": bookmarks.length ? String(bookmarks.length) : "",
    "/": mounts.length ? String(mounts.length) : "",
  };

  return (
    <div className="flex min-h-screen flex-col bg-[var(--color-bg)] text-[var(--color-ink)]">
      <a
        href="#main"
        className="sr-only focus:not-sr-only focus:absolute focus:left-2 focus:top-2 focus:z-50 focus:rounded focus:bg-white focus:p-2"
      >
        Skip to content
      </a>
      <header className="no-print sticky top-0 z-30 flex flex-wrap items-center gap-3.5 border-b border-[var(--color-line)] bg-[var(--color-surface)] px-5 py-2.5">
        <Link href="/overview" className="flex items-center gap-2 border-r border-[var(--color-line)] pr-3.5 text-[var(--color-ink)] no-underline hover:text-[var(--color-ink)]">
          <Logo />
          <span className="font-bold tracking-[0.04em]">SUTRAM</span>
        </Link>
        <nav aria-label="Breadcrumb" className="flex min-w-0 flex-wrap items-center gap-1.5 text-[var(--color-muted)]">
          <span title="Case management is not available yet; this is a working session">Session</span>
          {current && (
            <>
              <span aria-hidden>/</span>
              <span className="mono max-w-[220px] truncate" title={current.image}>
                {basename(current.image)}
              </span>
              <span aria-hidden>/</span>
              <span className="truncate">{mountTitle(current)}</span>
            </>
          )}
          {page && (
            <>
              <span aria-hidden>/</span>
              <span className="font-semibold text-[var(--color-ink)]" aria-current="page">{page}</span>
            </>
          )}
        </nav>
        <span className="flex-1" />
        <button
          type="button"
          onClick={() => setPalette(true)}
          className="flex min-h-[36px] min-w-[260px] cursor-pointer items-center gap-2.5 rounded-lg border border-[var(--color-line)] bg-[var(--color-bg)] px-3 text-[13px] text-[var(--color-muted)] hover:border-[var(--color-line-hover)]"
        >
          <Icon name="search" size={14} />
          Search files and pages
          <span className="mono ml-auto rounded border border-[var(--color-line-strong)] bg-white px-1.5 text-[11px]">⌘K</span>
        </button>
        <span
          className="inline-flex items-center gap-1.5 rounded-full bg-[var(--color-success-bg)] px-2.5 py-1.5 text-[12.5px] font-semibold text-[var(--color-success)]"
          title="SUTRAM opens evidence through read-only handles and never writes to it. This is software protection, not a hardware write blocker."
        >
          <Icon name="lock" size={12} strokeWidth={2.5} />
          Read-only
        </span>
        <Link
          href="/report"
          className="inline-flex min-h-[36px] items-center rounded-lg bg-[var(--color-accent)] px-4 font-semibold text-white no-underline hover:bg-[var(--color-accent-hover)] hover:text-white"
        >
          Build report
        </Link>
      </header>

      <div className="flex flex-1 flex-col lg:flex-row">
        <div className="no-print shrink-0 border-b border-[var(--color-line)] bg-[var(--color-sidebar)] lg:w-[248px] lg:border-r lg:border-b-0">
        <aside className="flex flex-col gap-5 px-3.5 py-4.5 lg:sticky lg:top-[57px] lg:max-h-[calc(100vh-57px)] lg:overflow-y-auto">
          <div className="rounded-[10px] border border-[var(--color-line)] bg-[var(--color-surface)] p-3.5">
            <div className="flex items-center justify-between text-[11.5px] text-[var(--color-muted)]">
              Session
              <span title="Named cases with an examiner are not supported yet" className="rounded border border-dashed border-[var(--color-line-strong)] px-1 text-[10.5px]">
                Cases soon
              </span>
            </div>
            <div className="mt-0.5 font-semibold">
              {images.length ? `${images.length} evidence item${images.length > 1 ? "s" : ""}` : "No evidence yet"}
            </div>
            {current ? (
              <div className="mt-2.5 flex items-center gap-2">
                <span className="flex h-7 w-7 shrink-0 items-center justify-center rounded-md bg-[var(--color-sel)] text-[var(--color-accent)]">
                  <Icon name="hard-drive" size={16} />
                </span>
                <div className="min-w-0">
                  <div className="mono truncate text-[12.5px]" title={current.image}>{basename(current.image)}</div>
                  <div className="text-[11.5px] text-[var(--color-muted)]" title="Image hash verification against an acquisition hash is not available yet">
                    Integrity not verified
                  </div>
                </div>
              </div>
            ) : (
              <Link href="/" className="mt-2 inline-block text-[12.5px] font-medium">
                + Add evidence
              </Link>
            )}
          </div>

          <nav aria-label="Workspace" className="flex flex-row flex-wrap gap-0.5 lg:flex-col">
            {NAV.map((n) => {
              const on = pathname === n.href;
              return (
                <Link
                  key={n.href}
                  href={n.href}
                  aria-current={on ? "page" : undefined}
                  className="flex min-h-[36px] items-center gap-2.5 rounded-lg px-2.5 no-underline"
                  style={{
                    color: on ? "var(--color-ink)" : "var(--color-ink-2)",
                    background: on ? "var(--color-live-bg)" : "transparent",
                    fontWeight: on ? 600 : 400,
                  }}
                >
                  <span aria-hidden className="h-1.5 w-1.5 rounded-full" style={{ background: on ? "var(--color-accent)" : "var(--color-dot)" }} />
                  {n.label}
                  {counts[n.href] && (
                    <span className="ml-auto text-[12px] font-normal text-[var(--color-muted)]">{counts[n.href]}</span>
                  )}
                </Link>
              );
            })}
          </nav>

          <div>
            <div className="px-2.5 pb-1.5 text-[11.5px] font-semibold text-[var(--color-muted)]">Volumes</div>
            {mounts.length === 0 ? (
              <p className="m-0 px-2.5 text-[12.5px] text-[var(--color-muted)]">Nothing mounted yet.</p>
            ) : (
              <ul className="m-0 flex list-none flex-col gap-0.5 p-0 text-[13px]">
                {mounts.map((m) => {
                  const on = m.id === volume;
                  const w = walks[m.id];
                  return (
                    <li key={m.id}>
                      <button
                        type="button"
                        onClick={() => setVolume(m.id)}
                        aria-pressed={on}
                        title={`${m.image}\n${m.id}`}
                        className="flex w-full cursor-pointer items-center gap-1.5 rounded-md border-0 px-2.5 py-1.5 text-left"
                        style={{
                          background: on ? "var(--color-sel)" : "transparent",
                          color: on ? "var(--color-accent-hover)" : "var(--color-ink-2)",
                          fontWeight: on ? 500 : 400,
                        }}
                      >
                        <span className="min-w-0 flex-1 truncate">
                          {mountTitle(m)}
                          {images.length > 1 && <span className="text-[var(--color-muted)]"> · {basename(m.image)}</span>}
                        </span>
                        {w?.running && <span className="pulse-dot h-1.5 w-1.5 rounded-full bg-[var(--color-accent)]" aria-label="walking" />}
                      </button>
                    </li>
                  );
                })}
              </ul>
            )}
          </div>
        </aside>
        </div>

        <main id="main" className="flex min-w-0 flex-1 flex-col">
          {children}
        </main>
      </div>

      <footer className="no-print flex flex-wrap items-center gap-5 border-t border-[var(--color-line)] bg-[var(--color-surface)] px-5 py-2 text-[12px] text-[var(--color-muted)]">
        <HealthStatus />
        <span>{mounts.length} volume{mounts.length === 1 ? "" : "s"} mounted</span>
        <span title="The session log is kept in this browser tab only; a signed audit log is not available yet">
          Actions are listed in the session log (not a signed audit log)
        </span>
        {status && (
          <span className="flex items-center gap-2 text-[var(--color-ink-2)]" role="status">
            <span className="pulse-dot inline-block h-1.5 w-1.5 rounded-full bg-[var(--color-accent)]" />
            {status}
          </span>
        )}
        <button type="button" onClick={() => setHelp(true)} className="ml-auto cursor-pointer border-0 bg-transparent text-[12px] text-[var(--color-muted)] hover:text-[var(--color-ink)]">
          Keyboard shortcuts <Kbd>?</Kbd>
        </button>
      </footer>

      <CommandPalette open={palette} onClose={() => setPalette(false)} />

      {help && (
        <div className="no-print fixed inset-0 z-50 flex items-center justify-center bg-[rgba(22,27,34,0.35)]" onClick={() => setHelp(false)}>
          <div
            role="dialog"
            aria-modal="true"
            aria-label="Keyboard shortcuts"
            className="w-80 rounded-[14px] border border-[var(--color-line)] bg-white p-5 shadow-[0_8px_32px_rgba(22,27,34,0.18)]"
            onClick={(e) => e.stopPropagation()}
          >
            <h2 className="m-0 mb-3 text-[15px] font-semibold">Keyboard shortcuts</h2>
            <table className="w-full text-[13px]">
              <tbody>
                {[
                  ["⌘ K", "Search files and pages"],
                  ["j / k", "Move selection in the Files table"],
                  ["/", "Focus the Files filter"],
                  ["Esc", "Close panel or dialog"],
                  ["?", "Show this list"],
                ].map(([k, d]) => (
                  <tr key={k}>
                    <td className="py-1 pr-3"><Kbd>{k}</Kbd></td>
                    <td className="text-[var(--color-ink-2)]">{d}</td>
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
