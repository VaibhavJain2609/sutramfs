"use client";

import { useCallback, useEffect, useRef, useState } from "react";
import { api } from "@/lib/api";
import { Icon } from "@/lib/icons";
import { errMsg, fmtBytes, fmtCount } from "@/lib/format";
import type { DirListing } from "@/lib/api";
import Modal from "./modal";
import { Button, Err, IconButton, inputCls } from "./ui";

// Browser for image files on this machine (the engine runs locally).
export default function FilePicker({
  open,
  onPick,
  onClose,
}: {
  open: boolean;
  onPick: (path: string) => void;
  onClose: () => void;
}) {
  const [dir, setDir] = useState("");
  const [parent, setParent] = useState("");
  const [entries, setEntries] = useState<DirListing["entries"]>([]);
  const [cap, setCap] = useState<{ total: number; shown: number } | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [filter, setFilter] = useState("");
  const [manual, setManual] = useState("");
  const [loading, setLoading] = useState(false);
  const filterRef = useRef<HTMLInputElement>(null);

  const load = useCallback(async (p?: string) => {
    setLoading(true);
    try {
      const data = await api.listDir(p);
      setDir(data.path);
      setParent(data.parent);
      setEntries(data.entries);
      setCap(data.truncated ? { total: data.total ?? data.entries.length, shown: data.entries.length } : null);
      setErr(null);
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    if (open) {
      setFilter("");
      setManual("");
      void load(dir || undefined).then(() => filterRef.current?.focus());
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, load]);

  const visible = filter
    ? entries.filter((e) => e.name.toLowerCase().includes(filter.toLowerCase()))
    : entries;

  const go = (p: string) => {
    setFilter("");
    void load(p);
  };

  return (
    <Modal
      open={open}
      onClose={onClose}
      title="Choose an evidence image"
      width={600}
      footer={
        <div className="flex gap-2">
          <input
            className={`${inputCls} mono`}
            aria-label="Full path to an image or device"
            placeholder="Or type a full path, e.g. /dev/rdisk4"
            value={manual}
            onChange={(e) => setManual(e.target.value)}
            onKeyDown={(e) => {
              if (e.key === "Enter" && manual.trim()) onPick(manual.trim());
            }}
          />
          <Button variant="primary" disabled={!manual.trim()} onClick={() => onPick(manual.trim())}>
            Open
          </Button>
        </div>
      }
    >
      <div className="flex items-center gap-2 border-b border-[var(--color-line)] px-3 py-2">
        <IconButton label="Up one folder" icon="arrow-left" onClick={() => go(parent)} disabled={!parent || parent === dir} />
        <span className="mono min-w-0 flex-1 truncate text-[12.5px] text-[var(--color-ink-2)]" title={dir}>
          {dir || "…"}
        </span>
        {loading && <span className="text-[12px] text-[var(--color-muted)]">Loading…</span>}
      </div>
      <div className="border-b border-[var(--color-line)] px-3 py-2">
        <input
          ref={filterRef}
          className={inputCls}
          aria-label="Filter this folder"
          placeholder="Filter this folder"
          value={filter}
          onChange={(e) => setFilter(e.target.value)}
        />
      </div>
      {cap && (
        <div role="status" className="border-b border-[var(--color-line)] bg-[var(--color-deleted-bg)] px-3 py-2 text-[12.5px] text-[var(--color-deleted-ink)]">
          Showing the first {fmtCount(cap.shown)} of {fmtCount(cap.total)} items (folders first, then by name). Type
          the full path below to open an item that is not listed.
        </div>
      )}
      <ul className="m-0 h-[45vh] list-none overflow-auto p-1.5">
        {visible.map((e, i) => (
          <li key={`${i}:${e.path}`}>
            <button
              type="button"
              disabled={e.non_utf8}
              title={
                e.non_utf8
                  ? "This name is not valid UTF-8 and is shown with replacement characters; it cannot be opened from here."
                  : e.error
              }
              onClick={() => (e.dir ? go(e.path) : onPick(e.path))}
              className="flex w-full cursor-pointer items-center gap-2.5 rounded-lg border-0 bg-transparent px-2.5 py-2 text-left text-[13px] hover:bg-[var(--color-hover)] disabled:cursor-not-allowed disabled:opacity-70"
            >
              <span className={e.dir ? "text-[var(--color-accent)]" : "text-[var(--color-muted)]"}>
                <Icon name={e.dir ? "folder" : "file"} size={15} />
              </span>
              <span className="min-w-0 flex-1 truncate text-[var(--color-ink)]">{e.name}</span>
              {e.non_utf8 && (
                <span className="rounded-[5px] bg-[var(--color-mismatch-bg)] px-1.5 py-px text-[11px] font-medium text-[var(--color-mismatch-ink)]">
                  non-UTF-8 name
                </span>
              )}
              {e.error && !e.non_utf8 && <span className="text-[11.5px] text-[var(--color-mismatch-ink)]">unreadable</span>}
              {!e.dir && !e.error && <span className="mono text-[12px] text-[var(--color-muted)]">{fmtBytes(e.size)}</span>}
            </button>
          </li>
        ))}
        {!err && !loading && visible.length === 0 && (
          <li className="px-3 py-8 text-center text-[var(--color-muted)]">
            {filter ? "Nothing in this folder matches the filter." : "This folder is empty."}
          </li>
        )}
        {err && (
          <li className="p-2">
            <Err msg={err} />
          </li>
        )}
      </ul>
    </Modal>
  );
}
