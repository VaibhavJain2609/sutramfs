"use client";

import { Suspense, useMemo, useRef, useState } from "react";
import { streamNdjson } from "@/lib/api";
import { useMounts } from "@/lib/mounts";
import { useActivity } from "@/lib/activity";
import { fmtBytes, fmtHex, fmtTs, statusColor, statusLabel } from "@/lib/format";
import type { FsEntry } from "@/lib/types";
import { Badge, Button, Empty, Err, input, Panel, select, Spinner } from "@/components/ui";
import MountPicker from "@/components/mount-picker";

const PAGE = 400;

function JournalInner() {
  const { mounts } = useMounts();
  const { setStatus } = useActivity();
  const [mount, setMount] = useState("");
  const [entries, setEntries] = useState<FsEntry[]>([]);
  const [running, setRunning] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [kind, setKind] = useState("all");
  const [search, setSearch] = useState("");
  const [shown, setShown] = useState(PAGE);
  const abortRef = useRef<AbortController | null>(null);

  const run = async () => {
    if (!mount) return;
    abortRef.current?.abort();
    const ac = new AbortController();
    abortRef.current = ac;
    setEntries([]);
    setErr(null);
    setShown(PAGE);
    setRunning(true);
    try {
      let n = 0;
      await streamNdjson(`/api/journal?handle=${encodeURIComponent(mount)}`, {
        signal: ac.signal,
        onEntry: (e) => {
          n++;
          if (n % 25 === 0) setStatus(`reading journal… ${n.toLocaleString()} entries`);
          setEntries((prev) => [...prev, { ...e, mount }]);
        },
        onError: setErr,
      });
      setStatus("");
    } catch (e: any) {
      if (e.name !== "AbortError") setErr(e.message);
    } finally {
      setRunning(false);
      setStatus("");
    }
  };

  const filtered = useMemo(() => {
    let list = entries;
    if (kind !== "all") list = list.filter((e) => e.kind === kind);
    if (search) {
      const f = search.toLowerCase();
      list = list.filter(
        (e) =>
          e.path.toLowerCase().includes(f) ||
          Object.entries(e.meta).some(
            ([k, v]) => `${k}=${v}`.toLowerCase().includes(f),
          ),
      );
    }
    return list;
  }, [entries, kind, search]);

  const visible = filtered.slice(0, shown);

  const exportJson = () => {
    const data = JSON.stringify(filtered, null, 2);
    const url = URL.createObjectURL(new Blob([data], { type: "application/json" }));
    const a = document.createElement("a");
    a.href = url;
    a.download = "sutramfs-journal.json";
    a.click();
    URL.revokeObjectURL(url);
  };

  return (
    <div className="flex min-h-0 flex-1 flex-col">
      <div className="flex flex-wrap items-center gap-2 border-b border-[var(--color-edge)] bg-[var(--color-panel)] px-3 py-2">
        <MountPicker value={mount} onChange={setMount} />
        {running ? (
          <Button icon="stop" onClick={() => abortRef.current?.abort()}>stop</Button>
        ) : (
          <Button variant="primary" icon="clock" onClick={run} disabled={!mount}>
            read journal
          </Button>
        )}
        <select className={select} value={kind} onChange={(e) => setKind(e.target.value)}>
          <option value="all">any kind</option>
          <option value="file">file</option>
          <option value="directory">dir</option>
          <option value="symlink">symlink</option>
          <option value="other">other</option>
        </select>
        <input
          className={`${input} w-56`}
          placeholder="filter paths or metadata…"
          value={search}
          onChange={(e) => setSearch(e.target.value)}
        />
        {filtered.length > 0 && <Button icon="export" onClick={exportJson}>json</Button>}
        <span className="ml-auto text-[11px] text-[var(--color-dim)]">
          {filtered.length.toLocaleString()} entries
        </span>
      </div>
      <Err msg={err} />

      <div className="min-h-0 flex-1 overflow-auto">
        <table className="w-full text-left text-[12px]">
          <thead className="sticky top-0 bg-[var(--color-panel)] text-[var(--color-faint)]">
            <tr className="border-b border-[var(--color-edge)]">
              <th className="px-3 py-1.5 font-medium">path</th>
              <th className="w-20 px-1 py-1.5 font-medium">kind</th>
              <th className="w-24 px-1 py-1.5 font-medium">status</th>
              <th className="w-28 px-1 py-1.5 font-medium">disk offset</th>
              <th className="w-24 px-1 py-1.5 font-medium">size</th>
              <th className="w-40 px-1 py-1.5 font-medium">modified</th>
              <th className="px-1 py-1.5 font-medium">journal metadata</th>
            </tr>
          </thead>
          <tbody>
            {visible.map((e, i) => (
              <tr key={i} className="border-b border-[var(--color-edge)]/40 hover:bg-[var(--color-panel2)]">
                <td className="mono max-w-0 truncate px-3 py-1" title={e.path}>{e.path}</td>
                <td className="px-1 py-1 text-[var(--color-dim)]">{e.kind}</td>
                <td className="px-1 py-1">
                  <Badge color={statusColor(e.status, e.recovery)}>{statusLabel(e.status, e.recovery)}</Badge>
                </td>
                <td className="mono px-1 py-1">{fmtHex(e.disk_offset)}</td>
                <td className="mono px-1 py-1">{fmtBytes(e.size)}</td>
                <td className="mono px-1 py-1">
                  {fmtTs(e.timestamps.modified.unix_nanos, e.timestamps.modified.has_value)}
                </td>
                <td className="px-1 py-1">
                  <div className="flex flex-wrap gap-1">
                    {Object.entries(e.meta).slice(0, 4).map(([k, v]) => (
                      <span
                        key={k}
                        className="rounded border border-[var(--color-edge)] bg-[var(--color-panel2)] px-1 py-0.5 text-[10px] text-[var(--color-dim)]"
                        title={v}
                      >
                        {k}
                      </span>
                    ))}
                    {Object.keys(e.meta).length > 4 && (
                      <span className="text-[10px] text-[var(--color-faint)]">
                        +{Object.keys(e.meta).length - 4}
                      </span>
                    )}
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
        {filtered.length > shown && (
          <button
            className="m-3 rounded-md border border-[var(--color-edge)] px-3 py-1.5 text-[12px] text-[var(--color-dim)] cursor-pointer"
            onClick={() => setShown((s) => s + PAGE)}
          >
            show more ({(filtered.length - shown).toLocaleString()} remaining)
          </button>
        )}
        {!running && entries.length === 0 && (
          <Empty
            icon="clock"
            title="no journal entries"
            hint="pick a mount and read the journal — ext4 jbd2, NTFS $UsnJrnl, XFS xlog, HFS+ journal"
          />
        )}
        {running && entries.length === 0 && (
          <div className="flex items-center gap-2 p-6 text-[var(--color-dim)]">
            <Spinner /> reading journal…
          </div>
        )}
      </div>
    </div>
  );
}

export default function JournalPage() {
  return (
    <Suspense>
      <JournalInner />
    </Suspense>
  );
}
