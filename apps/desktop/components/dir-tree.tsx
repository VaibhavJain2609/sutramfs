"use client";

import { useState } from "react";
import { Icon } from "@/lib/icons";
import { directoryProjection, SYNTHETIC_RECOVERY, SYNTHETIC_RECOVERY_LABEL, type DirectorySelection, type DirNode } from "@/lib/directory-index";
import { indexRange } from "@/lib/ordered-index";
import type { WalkSnapshot } from "@/lib/walk-snapshot";
import { useWalkProjection } from "@/lib/workspace";

// The folder tree uses walked entry paths, but synthetic recovery records
// are selected as a separate metadata-based group.
export default function DirTree({
  entries,
  selected,
  onSelect,
}: {
  entries: WalkSnapshot;
  selected: DirectorySelection;
  onSelect: (selection: DirectorySelection) => void;
}) {
  const [open, setOpen] = useState<Set<string>>(new Set(["/"]));

  const root = useWalkProjection(entries, directoryProjection);

  const toggle = (p: string) => {
    const next = new Set(open);
    next.has(p) ? next.delete(p) : next.add(p);
    setOpen(next);
  };

  const render = (n: DirNode, depth: number): React.ReactNode => {
    const hasKids = n.children !== null;
    const isOpen = open.has(n.path);
    const isSel = (selected || "/") === n.path || selected === n.path + "/";
    return (
      <li key={n.path} role="treeitem" aria-expanded={hasKids ? isOpen : undefined} aria-selected={isSel}>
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
            disabled={!hasKids}
            tabIndex={hasKids ? 0 : -1}
          >
            {hasKids && <Icon name={isOpen ? "chevron-down" : "chevron-right"} size={12} />}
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
        {isOpen && hasKids && <ul role="group" className="m-0 list-none p-0">{Array.from(indexRange(n.children), (k) => render(k, depth + 1))}</ul>}
      </li>
    );
  };

  if (entries.length === 0) return null;
  const syntheticSelected = selected === SYNTHETIC_RECOVERY;
  return (
    <ul role="tree" aria-label="Folders" className="m-0 list-none p-0 py-1">
      {render(root, 0)}
      {root.synthetic > 0 && (
        <li role="treeitem" aria-selected={syntheticSelected}>
          <button
            type="button"
            onClick={() => onSelect(SYNTHETIC_RECOVERY)}
            className="flex w-full cursor-pointer items-center gap-1.5 rounded-md border-0 bg-transparent py-1 pl-[29px] pr-1.5 text-left text-[13px]"
            style={{ background: syntheticSelected ? "var(--color-sel)" : undefined, color: "var(--color-orphan)" }}
          >
            <Icon name="folder" size={13} className="shrink-0" />
            <span className="min-w-0 flex-1 truncate">{SYNTHETIC_RECOVERY_LABEL}</span>
            <span className="text-[11.5px]" title={`${root.synthetic} synthetic recovery records`}>{root.synthetic}</span>
          </button>
        </li>
      )}
    </ul>
  );
}
