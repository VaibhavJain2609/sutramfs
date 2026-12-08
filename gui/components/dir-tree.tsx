"use client";

import { useMemo, useState } from "react";
import { Icon } from "@/lib/icons";
import type { FsEntry } from "@/lib/types";

interface DirNode {
  path: string;
  name: string;
  children: Map<string, DirNode>;
  deleted: number;
  files: number;
}

// Directory tree built client-side from walked entry paths. Clicking a node
// scopes the table (and re-walk prefix) to that subtree.
export default function DirTree({
  entries,
  selected,
  onSelect,
}: {
  entries: FsEntry[];
  selected: string;
  onSelect: (prefix: string) => void;
}) {
  const [open, setOpen] = useState<Set<string>>(new Set(["/"]));

  const root = useMemo(() => {
    const r: DirNode = { path: "/", name: "Volume root", children: new Map(), deleted: 0, files: 0 };
    for (const e of entries) {
      // Only folders become tree nodes; files count toward their parent.
      const all = e.path.split("/").filter(Boolean);
      const parts = e.kind === "directory" ? all : all.slice(0, -1);
      let node = r;
      let acc = "";
      for (let i = 0; i < parts.length; i++) {
        acc += "/" + parts[i];
        let child = node.children.get(parts[i]);
        if (!child) {
          child = { path: acc, name: parts[i], children: new Map(), deleted: 0, files: 0 };
          node.children.set(parts[i], child);
        }
        node = child;
      }
      // annotate the full path's node; propagate counts to ancestors
      if (e.status === "deleted") node.deleted++;
      if (e.kind === "file") node.files++;
    }
    // aggregate counts upward
    const agg = (n: DirNode): [number, number] => {
      let d = n.deleted,
        f = n.files;
      for (const c of n.children.values()) {
        const [cd, cf] = agg(c);
        d += cd;
        f += cf;
      }
      n.deleted = d;
      n.files = f;
      return [d, f];
    };
    agg(r);
    return r;
  }, [entries]);

  const toggle = (p: string) => {
    const next = new Set(open);
    next.has(p) ? next.delete(p) : next.add(p);
    setOpen(next);
  };

  const render = (n: DirNode, depth: number): React.ReactNode => {
    const kids = [...n.children.values()].sort((a, b) =>
      a.name.localeCompare(b.name),
    );
    const isOpen = open.has(n.path);
    const isSel = (selected || "/") === n.path || selected === n.path + "/";
    return (
      <li key={n.path} role="treeitem" aria-expanded={kids.length ? isOpen : undefined} aria-selected={isSel}>
        <div
          className="flex items-center gap-1 rounded-md pr-1.5"
          style={{
            paddingLeft: 4 + depth * 12,
            background: isSel ? "var(--color-sel)" : undefined,
            color: isSel ? "var(--color-accent-hover)" : "var(--color-ink-2)",
          }}
        >
          <button
            type="button"
            aria-label={isOpen ? `Collapse ${n.name}` : `Expand ${n.name}`}
            className="flex h-6 w-5 shrink-0 cursor-pointer items-center justify-center border-0 bg-transparent text-[var(--color-muted)]"
            onClick={() => toggle(n.path)}
            disabled={kids.length === 0}
            tabIndex={kids.length ? 0 : -1}
          >
            {kids.length > 0 && <Icon name={isOpen ? "chevron-down" : "chevron-right"} size={12} />}
          </button>
          <button
            type="button"
            onClick={() => onSelect(n.path === "/" ? "" : n.path)}
            className="flex min-w-0 flex-1 cursor-pointer items-center gap-1.5 border-0 bg-transparent py-1 text-left text-[13px]"
            style={{ color: "inherit", fontWeight: isSel ? 500 : 400 }}
          >
            <Icon name={isOpen ? "folder-open" : "folder"} size={13} className="shrink-0" />
            <span className="min-w-0 flex-1 truncate">{n.name}</span>
            {n.deleted > 0 && (
              <span className="text-[11.5px] text-[var(--color-deleted)]" title={`${n.deleted} deleted`}>{n.deleted}</span>
            )}
          </button>
        </div>
        {isOpen && kids.length > 0 && <ul role="group" className="m-0 list-none p-0">{kids.map((k) => render(k, depth + 1))}</ul>}
      </li>
    );
  };

  if (entries.length === 0) return null;
  return <ul role="tree" aria-label="Folders" className="m-0 list-none p-0 py-1">{render(root, 0)}</ul>;
}
