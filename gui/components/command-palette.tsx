"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { NAV } from "@/lib/nav";
import { useMounts, mountTitle } from "@/lib/mounts";
import { useWorkspace } from "@/lib/workspace";
import { walkEntries } from "@/lib/walk-snapshot";
import { basename } from "@/lib/format";
import { entryState } from "@/lib/findings";
import { rowKey } from "@/lib/selection";
import { Icon } from "@/lib/icons";
import { StatePill } from "./ui";

interface Item {
  id: string;
  group: string;
  label: string;
  detail?: string;
  right?: React.ReactNode;
  go: () => void;
}

// ⌘K: jump to a page, a volume, or any walked file by name or path.
export default function CommandPalette({ open, onClose }: { open: boolean; onClose: () => void }) {
  const router = useRouter();
  const { mounts } = useMounts();
  const { setVolume, walks } = useWorkspace();
  const [q, setQ] = useState("");
  const [idx, setIdx] = useState(0);
  const inputRef = useRef<HTMLInputElement>(null);

  useEffect(() => {
    if (open) {
      setQ("");
      setIdx(0);
      requestAnimationFrame(() => inputRef.current?.focus());
    }
  }, [open]);

  const items = useMemo<Item[]>(() => {
    if (!open) return [];
    const f = q.trim().toLowerCase();
    const out: Item[] = [];
    for (const n of NAV) {
      if (!f || n.label.toLowerCase().includes(f) || n.hint.toLowerCase().includes(f))
        out.push({ id: "p" + n.href, group: "Pages", label: n.label, detail: n.hint, go: () => router.push(n.href) });
    }
    for (const m of mounts) {
      const t = `${mountTitle(m)} ${m.image}`;
      if (!f || t.toLowerCase().includes(f))
        out.push({
          id: "v" + m.id,
          group: "Volumes",
          label: mountTitle(m),
          detail: m.image,
          go: () => {
            setVolume(m.id);
            router.push("/browse");
          },
        });
    }
    if (f.length >= 2) {
      let n = 0;
      for (const walk of Object.values(walks)) {
        for (const e of walkEntries(walk.entries)) {
          if (!e.path.toLowerCase().includes(f)) continue;
          n++;
          out.push({
            id: `f${e.mount}${e.path}${n}`,
            group: "Files",
            label: e.name || basename(e.path) || e.path,
            detail: e.path,
            right: <StatePill state={entryState(e)} />,
            go: () => {
              if (e.mount) setVolume(e.mount);
              router.push(`/browse?${new URLSearchParams({ focus: e.path, record: rowKey(e) })}`);
            },
          });
          if (n === 40) return out;
        }
      }
    }
    return out;
  }, [open, q, mounts, walks, router, setVolume]);

  useEffect(() => setIdx(0), [q]);

  if (!open) return null;

  const pick = (it: Item) => {
    onClose();
    it.go();
  };

  let lastGroup = "";
  return (
    <div className="no-print fixed inset-0 z-50 flex items-start justify-center bg-[rgba(22,27,34,0.35)] px-4 pt-[12vh]" onClick={onClose}>
      <div
        role="dialog"
        aria-modal="true"
        aria-label="Search"
        className="fadein w-full max-w-[600px] overflow-hidden rounded-[14px] border border-[var(--color-line)] bg-white shadow-[0_8px_32px_rgba(22,27,34,0.18)]"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2.5 border-b border-[var(--color-line)] px-4">
          <span className="text-[var(--color-muted)]"><Icon name="search" size={16} /></span>
          <input
            ref={inputRef}
            value={q}
            onChange={(e) => setQ(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "ArrowDown") {
                e.preventDefault();
                setIdx((i) => Math.min(i + 1, items.length - 1));
              } else if (e.key === "ArrowUp") {
                e.preventDefault();
                setIdx((i) => Math.max(i - 1, 0));
              } else if (e.key === "Enter" && items[idx]) {
                pick(items[idx]);
              } else if (e.key === "Escape") {
                onClose();
              }
            }}
            aria-label="Search files and pages"
            placeholder="Search pages, volumes, or walked file paths"
            className="min-h-[48px] flex-1 border-0 bg-transparent text-[14px] outline-none placeholder:text-[var(--color-muted)]"
            style={{ outline: "none" }}
          />
        </div>
        <ul role="listbox" aria-label="Results" className="m-0 max-h-[55vh] list-none overflow-auto p-1.5">
          {items.map((it, i) => {
            const head = it.group !== lastGroup;
            lastGroup = it.group;
            return (
              <li key={it.id} role="presentation">
                {head && <div className="px-2.5 pt-2.5 pb-1 text-[11.5px] font-semibold text-[var(--color-muted)]">{it.group}</div>}
                <button
                  type="button"
                  role="option"
                  aria-selected={i === idx}
                  onMouseEnter={() => setIdx(i)}
                  onClick={() => pick(it)}
                  className="flex w-full cursor-pointer items-center gap-3 rounded-lg border-0 px-2.5 py-2 text-left"
                  style={{ background: i === idx ? "var(--color-sel)" : "transparent" }}
                >
                  <span className="min-w-0 flex-1">
                    <span className="block truncate font-medium text-[var(--color-ink)]">{it.label}</span>
                    {it.detail && <span className="mono block truncate text-[12px] text-[var(--color-muted)]">{it.detail}</span>}
                  </span>
                  {it.right}
                </button>
              </li>
            );
          })}
          {items.length === 0 && (
            <li className="px-3 py-6 text-center text-[13px] text-[var(--color-muted)]">
              Nothing matches. File search covers volumes that have been walked on the Files page.
            </li>
          )}
        </ul>
        <div className="border-t border-[var(--color-line)] px-4 py-2 text-[11.5px] text-[var(--color-muted)]">
          Hash and keyword search inside file content is not available yet.
        </div>
      </div>
    </div>
  );
}
