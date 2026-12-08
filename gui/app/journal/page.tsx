"use client";

import { Suspense, useCallback, useEffect, useMemo, useRef, useState } from "react";
import { streamJournal } from "@/lib/api";
import { useMounts } from "@/lib/mounts";
import { useWorkspace } from "@/lib/workspace";
import { saveBlob } from "@/lib/download";
import { errMsg, fmtCount, fmtDuration, fmtHex, fmtTs, isAbort } from "@/lib/format";
import type { FsEntry } from "@/lib/types";
import {
  Button, Card, Empty, Err, inputCls, LinkButton, Notice, PageHeader, Spinner, Tabs, Tag,
  th, thFirst, theadRow,
} from "@/components/ui";
import MountPicker from "@/components/mount-picker";

const PAGE = 500;

type Change = "Created" | "Renamed" | "Written" | "Deleted" | "Security" | "Redo" | "Undo" | "Other";
const TONE: Record<Change, [string, string]> = {
  Created: ["var(--color-carved-bg)", "var(--color-carved)"],
  Renamed: ["var(--color-orphan-bg)", "var(--color-orphan)"],
  Written: ["var(--color-live-bg)", "var(--color-live)"],
  Deleted: ["var(--color-deleted-bg)", "var(--color-deleted)"],
  Security: ["var(--color-live-bg)", "var(--color-live)"],
  Redo: ["var(--color-live-bg)", "var(--color-live)"],
  Undo: ["var(--color-deleted-bg)", "var(--color-deleted)"],
  Other: ["var(--color-subtle)", "var(--color-ink-2)"],
};

function source(e: FsEntry): string {
  if (e.path.startsWith("/$USN_JRNL/")) return "$UsnJrnl";
  if (e.path.startsWith("/$LOGFILE/")) return "$LogFile";
  return e.meta.journal ? `${e.meta.journal}` : "journal";
}

function change(e: FsEntry): Change {
  const r = e.meta.usn_reason_names ?? "";
  if (r) {
    if (/DELETE/.test(r)) return "Deleted";
    if (/RENAME/.test(r)) return "Renamed";
    if (/CREATE/.test(r)) return "Created";
    if (/DATA|EXTEND|OVERWRITE|TRUNCATION/.test(r)) return "Written";
    if (/SECURITY|EA_CHANGE|BASIC_INFO/.test(r)) return "Security";
    return "Other";
  }
  if (e.meta.op || e.meta.lsn) return e.meta.undo_op_name && !e.meta.op ? "Undo" : "Redo";
  return "Other";
}

function fileOf(e: FsEntry): string {
  const m = e.meta;
  if (m.op) return [m.op_detail || m.op, m.target_file_name || m.target_name].filter(Boolean).join(" · ");
  return e.name || e.path;
}

function idOf(e: FsEntry): string {
  const m = e.meta;
  if (m.usn) return `USN ${fmtHex(Number(m.usn))}`;
  if (m.lsn) return `LSN ${m.lsn}`;
  if (m.transaction_id) return `TX ${m.transaction_id}`;
  return fmtHex(e.disk_offset);
}

function when(e: FsEntry): number {
  const t = e.timestamps;
  for (const k of ["changed", "modified", "created"] as const) if (t[k].has_value) return t[k].unix_nanos;
  return 0;
}

function JournalInner() {
  const { mounts } = useMounts();
  const { volume, setVolume, addLog } = useWorkspace();
  const mount = mounts.find((m) => m.id === volume);
  // Identifies this exact mount: a remount under the same id gets a fresh
  // expiry, so its journal is re-read instead of showing the old records.
  const mountSig = mount ? `${mount.id}\u0000${mount.image}\u0000${mount.offset}\u0000${mount.expires_at_unix}` : "";
  const [entries, setEntries] = useState<FsEntry[]>([]);
  const [running, setRunning] = useState(false);
  const [readFor, setReadFor] = useState("");
  const [err, setErr] = useState<string | null>(null);
  const [tab, setTab] = useState("");
  const [search, setSearch] = useState("");
  const [sel, setSel] = useState<FsEntry | null>(null);
  const [shown, setShown] = useState(PAGE);
  const abortRef = useRef<AbortController | null>(null);

  const run = useCallback(async () => {
    if (!volume) return;
    abortRef.current?.abort();
    const ac = new AbortController();
    abortRef.current = ac;
    setEntries([]);
    setSel(null);
    setErr(null);
    setRunning(true);
    setReadFor(mountSig);
    const buf: FsEntry[] = [];
    const errs: string[] = [];
    // A newer run replaced this one: none of its results may land.
    const current = () => abortRef.current === ac;
    const timer = setInterval(() => {
      if (current()) setEntries(buf.slice());
    }, 300);
    try {
      await streamJournal(volume, {
        signal: ac.signal,
        onEntry: (e) => buf.push({ ...e, mount: volume }),
        onError: (m) => errs.push(m),
      });
      if (!current()) return;
      if (errs.length) setErr(errs.join("\n"));
      addLog(`Read ${fmtCount(buf.length)} journal records`);
    } catch (e) {
      if (current() && !isAbort(e)) setErr(errMsg(e));
    } finally {
      clearInterval(timer);
      if (current()) {
        setEntries(buf.slice());
        setRunning(false);
      }
    }
  }, [volume, mountSig, addLog]);

  useEffect(() => {
    if (mountSig && readFor !== mountSig) void run();
  }, [mountSig, readFor, run]);

  // The volume was unmounted: drop its records (and stop a running read).
  useEffect(() => {
    if (mountSig) return;
    abortRef.current?.abort();
    abortRef.current = null;
    setEntries([]);
    setSel(null);
    setRunning(false);
    setReadFor("");
  }, [mountSig]);

  useEffect(() => () => abortRef.current?.abort(), []);

  const groups = useMemo(() => {
    const m = new Map<string, FsEntry[]>();
    for (const e of entries) {
      const s = source(e);
      if (!m.has(s)) m.set(s, []);
      m.get(s)!.push(e);
    }
    return m;
  }, [entries]);
  const tabs = [...groups.keys()];
  const cur = tabs.includes(tab) ? tab : tabs[0] ?? "";

  const rows = useMemo(() => {
    let list = groups.get(cur) ?? [];
    if (search) {
      const f = search.toLowerCase();
      list = list.filter(
        (e) => e.path.toLowerCase().includes(f) || Object.entries(e.meta).some(([k, v]) => `${k}=${v}`.toLowerCase().includes(f)),
      );
    }
    return list;
  }, [groups, cur, search]);

  useEffect(() => setShown(PAGE), [cur, search]);

  // History of the selected record's file reference (USN) or MFT record ($LogFile).
  const story = useMemo(() => {
    if (!sel) return [];
    const ref = sel.meta.file_ref;
    const rec = sel.meta.target_mft_record;
    const list = entries.filter((e) => (ref && e.meta.file_ref === ref) || (rec && e.meta.target_mft_record === rec));
    return list.sort((a, b) => when(a) - when(b));
  }, [sel, entries]);

  if (!mount) {
    return (
      <div className="px-7 py-6">
        <PageHeader title="Journal" />
        <Card className="mt-5">
          <Empty icon="clock" title="No volume mounted" hint="Mount a volume to read its journal." action={<LinkButton href="/" variant="primary">Add evidence</LinkButton>} />
        </Card>
      </div>
    );
  }

  const isUsn = rows[0]?.meta.usn !== undefined;
  const span = story.length > 1 ? when(story[story.length - 1]) - when(story[0]) : 0;
  const storyChanges = new Set(story.map(change));

  return (
    <div className="flex flex-col gap-4.5 px-7 py-6">
      <PageHeader
        title="Journal"
        sub="Journals are read as evidence and never replayed onto the volume."
        right={
          <>
            <MountPicker value={volume} onChange={setVolume} />
            {running ? (
              <Button icon="stop" onClick={() => abortRef.current?.abort()}>Stop</Button>
            ) : (
              <Button icon="refresh" onClick={run}>Read again</Button>
            )}
            {rows.length > 0 && (
              <Button icon="export" onClick={() => saveBlob(`sutram-journal-${cur.replace(/\W/g, "")}.json`, JSON.stringify(rows, null, 2), "application/json")}>
                Export JSON
              </Button>
            )}
          </>
        }
      />

      {tabs.length > 0 && (
        <Tabs
          label="Journal sources"
          gap={22}
          value={cur}
          onChange={(v) => {
            setTab(v);
            setSel(null);
          }}
          tabs={tabs.map((t) => ({ id: t, label: t, count: `${fmtCount(groups.get(t)!.length)} records` }))}
        />
      )}

      <Err msg={err} />
      {running && (
        <div className="flex items-center gap-2 text-[12.5px] text-[var(--color-muted)]" role="status">
          <Spinner size={12} /> Reading journal · {fmtCount(entries.length)} records
        </div>
      )}

      <div className="flex flex-wrap items-start gap-5">
        <section aria-label="Journal records" className="min-w-0 flex-[999_1_520px] overflow-hidden rounded-xl border border-[var(--color-line)] bg-white">
          <div className="flex flex-wrap items-center gap-2 border-b border-[var(--color-line)] px-4 py-3">
            <input aria-label="Filter records" className={`${inputCls} w-64`} placeholder="Filter names or metadata" value={search} onChange={(e) => setSearch(e.target.value)} />
            <span className="ml-auto text-[12.5px] text-[var(--color-muted)]">{fmtCount(rows.length)} records</span>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full min-w-[600px] border-collapse">
              <thead>
                <tr className={theadRow}>
                  <th className={thFirst}>Time (UTC)</th>
                  <th className={th}>Change</th>
                  <th className={th}>File</th>
                  <th className={th}>{isUsn ? "Record" : "Log sequence"}</th>
                </tr>
              </thead>
              <tbody>
                {rows.slice(0, shown).map((e, i) => {
                  const c = change(e);
                  const on = sel === e;
                  const t = when(e);
                  return (
                    <tr
                      key={i}
                      onClick={() => setSel(on ? null : e)}
                      aria-selected={on}
                      className="cursor-pointer border-t border-[var(--color-line-soft)] hover:bg-[var(--color-hover)]"
                      style={{ background: on ? "var(--color-sel)" : undefined, boxShadow: on ? "inset 3px 0 0 var(--color-accent)" : undefined }}
                    >
                      <td className="mono px-4 py-2.5 text-[12.5px] whitespace-nowrap text-[var(--color-ink-2)]">{t ? fmtTs(t, true) : "-"}</td>
                      <td className="px-2 py-2.5"><Tag bg={TONE[c][0]} color={TONE[c][1]}>{c}</Tag></td>
                      <td className="max-w-[360px] truncate px-2 py-2.5 font-medium" title={e.path}>
                        <button type="button" className="w-full cursor-pointer truncate border-0 bg-transparent p-0 text-left font-medium text-[var(--color-ink)]" onClick={(ev) => { ev.stopPropagation(); setSel(on ? null : e); }}>
                          {fileOf(e)}
                        </button>
                      </td>
                      <td className="mono px-2 py-2.5 pr-4 text-[12.5px] text-[var(--color-muted)]">{idOf(e)}</td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
          {rows.length > shown && (
            <div className="border-t border-[var(--color-line-soft)] p-3 text-center">
              <Button size="sm" onClick={() => setShown((s) => s + PAGE)}>Show more ({fmtCount(rows.length - shown)} remaining)</Button>
            </div>
          )}
          {!running && entries.length === 0 && !err && (
            <Empty icon="clock" title="No journal records" hint="This volume has no readable journal, or its filesystem does not keep one. Supported: NTFS $UsnJrnl and $LogFile, ext4 jbd2, XFS log, HFS+ journal." />
          )}
        </section>

        <aside aria-label="Record details" className="flex flex-[1_1_320px] flex-col gap-3 rounded-[14px] border border-[var(--color-line)] bg-white p-4.5 lg:max-w-[380px]">
          {!sel ? (
            <p className="m-0 text-[var(--color-muted)]">Select a record to see the history of its file and every field the journal kept.</p>
          ) : (
            <>
              <div>
                <div className="text-[12px] font-semibold text-[var(--color-muted)]">
                  {sel.meta.file_ref ? "History of file reference" : sel.meta.target_mft_record ? "History of MFT record" : "Record"}
                </div>
                <div className="mono mt-1 text-[13px]">
                  {sel.meta.file_ref
                    ? `MFT #${Number(BigInt(sel.meta.file_ref) & BigInt("0xFFFFFFFFFFFF"))} · seq ${Number(BigInt(sel.meta.file_ref) >> BigInt(48))}`
                    : sel.meta.target_mft_record
                      ? `MFT #${sel.meta.target_mft_record}`
                      : idOf(sel)}
                </div>
              </div>
              {story.length > 1 && (
                <ol className="m-0 flex list-none flex-col p-0">
                  {story.slice(0, 30).map((s, i) => {
                    const c = change(s);
                    return (
                      <li key={i} className="flex gap-3">
                        <span className="flex flex-col items-center">
                          <span className="h-3 w-3 rounded-full border-2 bg-white" style={{ borderColor: TONE[c][1] }} />
                          {i < Math.min(story.length, 30) - 1 && <span className="min-h-[26px] w-0.5 flex-1 bg-[var(--color-line)]" />}
                        </span>
                        <span className="pb-3.5">
                          <span className="font-semibold">{c}{s === sel ? " (selected)" : ""}</span> <span className="text-[var(--color-ink-2)]">{fileOf(s)}</span>
                          <br />
                          <span className="mono text-[12px] text-[var(--color-muted)]">{when(s) ? fmtTs(when(s), true) : "-"}</span>
                        </span>
                      </li>
                    );
                  })}
                </ol>
              )}
              {story.length > 1 && (
                <Notice tone={storyChanges.has("Deleted") && storyChanges.has("Renamed") ? "danger" : "info"}>
                  {story.length} journal records for this file over {fmtDuration(span / 1e6)}
                  {storyChanges.has("Renamed") ? ", including a rename" : ""}
                  {storyChanges.has("Deleted") ? ", ending in deletion" : ""}.
                </Notice>
              )}
              <details open={story.length <= 1}>
                <summary className="cursor-pointer text-[12.5px] font-semibold text-[var(--color-ink-2)]">All fields ({Object.keys(sel.meta).length})</summary>
                <dl className="m-0 mt-2 grid gap-x-3 gap-y-1 text-[12px]" style={{ gridTemplateColumns: "auto minmax(0,1fr)" }}>
                  <dt className="text-[var(--color-muted)]">path</dt>
                  <dd className="mono m-0 break-all">{sel.path}</dd>
                  <dt className="text-[var(--color-muted)]">disk offset</dt>
                  <dd className="mono m-0">{fmtHex(sel.disk_offset)}</dd>
                  {Object.entries(sel.meta).map(([k, v]) => (
                    <div key={k} className="contents">
                      <dt className="text-[var(--color-muted)]">{k}</dt>
                      <dd className="mono m-0 break-all">{v}</dd>
                    </div>
                  ))}
                </dl>
              </details>
              {(sel.meta.target_file_name || sel.name) && (
                <LinkButton href={`/browse?q=${encodeURIComponent(sel.meta.target_file_name || sel.name)}`} size="sm" className="self-start">
                  Find in Files
                </LinkButton>
              )}
            </>
          )}
        </aside>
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
