"use client";

import { Suspense, useEffect, useMemo, useRef, useState } from "react";
import { useRouter } from "next/navigation";
import { streamJournal } from "@/lib/api";
import { useMounts } from "@/lib/mounts";
import { useWalk, useWorkspace } from "@/lib/workspace";
import { csvCell, saveBlob } from "@/lib/download";
import { errMsg, fmtCount, fmtDay, fmtShortDay, fmtTime, fmtTs, isAbort } from "@/lib/format";
import { hasSiFn, isDisguised, isGone, isStomped } from "@/lib/findings";
import type { FsEntry } from "@/lib/types";
import {
  Button, Card, Check, Empty, Err, inputCls, LinkButton, PageHeader, ProgressBar, Spinner, Tag,
} from "@/components/ui";
import MountPicker from "@/components/mount-picker";
import { WalkNotice } from "@/components/walk-notice";

type K = "M" | "A" | "C" | "B" | "D";
const KINDS: { k: K; label: string; field: keyof FsEntry["timestamps"] }[] = [
  { k: "M", label: "Modified", field: "modified" },
  { k: "A", label: "Accessed", field: "accessed" },
  { k: "C", label: "Changed", field: "changed" },
  { k: "B", label: "Born", field: "created" },
  { k: "D", label: "Deleted", field: "deleted" },
];
const DAY = 86_400e9;
const HOUR = 3_600e9;
const PAGE = 600;

interface Ev {
  nanos: number;
  k: K;
  what: string;
  path: string;
  src: string;
  deleted: boolean;
  flag: string;
  journal: boolean;
}

function journalSource(e: FsEntry): string {
  if (e.path.startsWith("/$USN_JRNL/")) return "$UsnJrnl";
  if (e.path.startsWith("/$LOGFILE/")) return "$LogFile";
  return e.meta.journal ? `${e.meta.journal} journal` : "journal";
}

function journalWhat(e: FsEntry): string {
  if (e.meta.usn_reason_names) return e.meta.usn_reason_names.split(",").map((r) => r.replace(/_/g, " ").toLowerCase()).join(", ");
  if (e.meta.op) return e.meta.op;
  return "Journal record";
}

function TimelineInner() {
  const router = useRouter();
  const { mounts } = useMounts();
  const { volume, setVolume, ensureWalk } = useWorkspace();
  const mount = mounts.find((m) => m.id === volume);
  const walk = useWalk(volume);

  const [on, setOn] = useState<Record<K, boolean>>({ M: true, A: false, C: true, B: true, D: true });
  const [delOnly, setDelOnly] = useState(false);
  const [text, setText] = useState("");
  const [day, setDay] = useState<number | null>(null);
  const [shown, setShown] = useState(PAGE);
  const [withJournal, setWithJournal] = useState(false);
  const [journal, setJournal] = useState<FsEntry[]>([]);
  const [jState, setJState] = useState<{ running: boolean; err: string | null }>({ running: false, err: null });
  const jAbort = useRef<AbortController | null>(null);

  useEffect(() => {
    if (volume) ensureWalk(volume);
  }, [volume, ensureWalk]);

  useEffect(() => {
    jAbort.current?.abort();
    setJournal([]);
    setJState({ running: false, err: null });
    setDay(null);
    if (!withJournal || !volume) return;
    const ac = new AbortController();
    jAbort.current = ac;
    const buf: FsEntry[] = [];
    setJState({ running: true, err: null });
    streamJournal(volume, {
      signal: ac.signal,
      onEntry: (e) => buf.push(e),
      onError: (m) => setJState((s) => ({ ...s, err: m })),
    })
      .then(() => setJournal(buf))
      .catch((e) => {
        if (!isAbort(e)) setJState((s) => ({ ...s, err: errMsg(e) }));
      })
      .finally(() => !ac.signal.aborted && setJState((s) => ({ ...s, running: false })));
    return () => ac.abort();
  }, [withJournal, volume]);

  const events = useMemo(() => {
    const out: Ev[] = [];
    for (const e of walk.entries) {
      const src = hasSiFn(e) ? "$SI" : (mount?.fs_type ?? "").toUpperCase() || "metadata";
      const flag = isStomped(e) ? "$SI earlier than $FN" : isDisguised(e) ? "Disguised" : "";
      for (const { k, label, field } of KINDS) {
        const t = e.timestamps[field];
        if (t?.has_value && Number.isFinite(t.unix_nanos))
          out.push({ nanos: t.unix_nanos, k, what: label, path: e.path, src, deleted: isGone(e), flag, journal: false });
      }
    }
    for (const e of journal) {
      const t = e.timestamps.changed.has_value ? e.timestamps.changed : e.timestamps.modified;
      if (!t.has_value || !Number.isFinite(t.unix_nanos)) continue;
      const parent = e.meta.parent_name ? `${e.meta.parent_name}/` : "";
      const name = e.meta.target_file_name || e.meta.target_name || e.name;
      const deleted = /delete/i.test(e.meta.usn_reason_names ?? "");
      out.push({ nanos: t.unix_nanos, k: deleted ? "D" : "C", what: journalWhat(e), path: parent + name, src: journalSource(e), deleted, flag: "", journal: true });
    }
    return out.sort((a, b) => b.nanos - a.nanos);
  }, [walk.entries, journal, mount?.fs_type]);

  const base = useMemo(() => {
    const f = text.toLowerCase();
    return events.filter((e) => on[e.k] && (!delOnly || e.deleted) && (!f || e.path.toLowerCase().includes(f)));
  }, [events, on, delOnly, text]);

  // Bucket per day, or per hour when everything happened within two days.
  const step = useMemo(() => {
    if (!base.length) return DAY;
    let lo = Infinity, hi = 0;
    for (const e of base) {
      if (e.nanos < lo) lo = e.nanos;
      if (e.nanos > hi) hi = e.nanos;
    }
    return hi - lo <= 2 * DAY ? HOUR : DAY;
  }, [base]);

  const filtered = useMemo(
    () => (day === null ? base : base.filter((e) => e.nanos >= day && e.nanos < day + step)),
    [base, day, step],
  );

  // Event counts per bucket (capped at the last 120 buckets with data).
  const days = useMemo(() => {
    if (!base.length) return [];
    const m = new Map<number, number>();
    for (const e of base) {
      const d = Math.floor(e.nanos / step) * step;
      m.set(d, (m.get(d) ?? 0) + 1);
    }
    const keys = [...m.keys()].sort((a, b) => a - b);
    const last = keys[keys.length - 1];
    const first = Math.max(keys[0], last - 119 * step);
    const out: { d: number; n: number }[] = [];
    for (let d = first; d <= last; d += step) out.push({ d, n: m.get(d) ?? 0 });
    return out;
  }, [base, step]);
  const unit = step === HOUR ? "hour" : "day";
  const bucketLabel = (n: number) => (step === HOUR ? `${fmtShortDay(n)} ${fmtTime(n).slice(0, 5)}` : fmtShortDay(n));
  const peak = days.reduce((a, b) => (b.n > a.n ? b : a), { d: 0, n: 0 });

  useEffect(() => setShown(PAGE), [on, delOnly, text, day]);

  const exportCsv = () => {
    const rows = filtered.map((e) =>
      [new Date(e.nanos / 1e6).toISOString(), e.k, e.what, e.src, e.deleted ? "yes" : "", e.flag, e.path].map(csvCell).join(","),
    );
    saveBlob("sutram-timeline.csv", "time_utc,macb,event,source,deleted,flag,path\n" + rows.join("\n"), "text/csv");
  };

  if (!mount) {
    return (
      <div className="px-7 py-6">
        <PageHeader title="Timeline" />
        <Card className="mt-5">
          <Empty icon="activity" title="No volume mounted" hint="Mount a volume to build its timeline." action={<LinkButton href="/" variant="primary">Add evidence</LinkButton>} />
        </Card>
      </div>
    );
  }

  const visible = filtered.slice(0, shown);
  let lastDay = "";

  return (
    <div className="flex flex-col gap-4.5 px-7 py-6">
      <PageHeader
        title="Timeline"
        sub={`File metadata${withJournal ? " and journal records" : ""} merged in UTC`}
        right={
          <>
            <MountPicker value={volume} onChange={setVolume} />
            {filtered.length > 0 && <Button icon="export" onClick={exportCsv}>Export CSV</Button>}
          </>
        }
      />

      <div className="flex flex-wrap items-center gap-2.5">
        <span className="mono inline-flex min-h-[34px] items-center rounded-lg border border-[var(--color-line-strong)] bg-white px-3 text-[13px]">
          {days.length ? `${fmtTs(days[0].d, true).slice(0, 10)} → ${fmtTs(days[days.length - 1].d, true).slice(0, 10)}` : "No dates yet"}
        </span>
        <div role="group" aria-label="Event types" className="inline-flex flex-wrap gap-1.5">
          {KINDS.map(({ k, label }) => (
            <button
              key={k}
              type="button"
              aria-pressed={on[k]}
              onClick={() => setOn({ ...on, [k]: !on[k] })}
              className="min-h-[34px] cursor-pointer rounded-lg border px-3 font-medium"
              style={{
                background: on[k] ? "var(--color-sel)" : "#fff",
                borderColor: on[k] ? "var(--color-accent)" : "var(--color-line-strong)",
                color: on[k] ? "var(--color-accent-hover)" : "var(--color-muted)",
              }}
            >
              <span className="mono font-semibold">{k}</span> {label}
            </button>
          ))}
        </div>
        <input
          aria-label="Filter paths"
          className={`${inputCls} w-52`}
          placeholder="Filter paths"
          value={text}
          onChange={(e) => setText(e.target.value)}
        />
        <div className="ml-auto flex flex-wrap items-center gap-4">
          <Check checked={withJournal} onChange={setWithJournal} label="Include journal records" />
          <Check checked={delOnly} onChange={setDelOnly} label="Deleted files only" />
        </div>
      </div>

      {walk.running && (
        <div className="flex items-center gap-3 text-[12.5px] text-[var(--color-muted)]" role="status">
          <ProgressBar indeterminate className="max-w-[240px]" label="Walking volume" />
          Walking the volume · {fmtCount(walk.entries.length)} entries
        </div>
      )}
      {jState.running && (
        <div className="flex items-center gap-2 text-[12.5px] text-[var(--color-muted)]" role="status">
          <Spinner size={12} /> Reading journal…
        </div>
      )}
      <WalkNotice id={volume} walk={walk} />
      <Err msg={jState.err} />

      {days.length > 0 && (
        <Card>
          <div className="flex flex-wrap items-baseline gap-2">
            <span className="font-semibold">Events per {unit}</span>
            <span className="text-[12.5px] text-[var(--color-muted)]">
              {bucketLabel(peak.d)} has the most activity ({fmtCount(peak.n)}). Select a bar to focus on that {unit}.
            </span>
            {day !== null && (
              <Button size="sm" variant="ghost" className="ml-auto" onClick={() => setDay(null)}>
                Show all
              </Button>
            )}
          </div>
          <div className="mt-3.5 flex h-[110px] items-end gap-[3px]">
            {days.map((d) => (
              <button
                key={d.d}
                type="button"
                aria-label={`${bucketLabel(d.d)}: ${d.n} events`}
                aria-pressed={day === d.d}
                title={`${bucketLabel(d.d)}: ${d.n} events`}
                disabled={d.n === 0}
                onClick={() => setDay(day === d.d ? null : d.d)}
                className="min-w-0 flex-1 cursor-pointer rounded-t border-0 p-0 disabled:cursor-default"
                style={{
                  height: `${Math.max(3, Math.round((d.n / Math.max(peak.n, 1)) * 100))}px`,
                  background: day === d.d || (day === null && d.d === peak.d) ? "var(--color-accent)" : "var(--color-accent-soft)",
                }}
              />
            ))}
          </div>
          <div className="mono mt-1.5 flex justify-between text-[11.5px] text-[var(--color-muted)]">
            <span>{bucketLabel(days[0].d)}</span>
            {days.length > 2 && <span>{bucketLabel(days[Math.floor(days.length / 2)].d)}</span>}
            <span>{bucketLabel(days[days.length - 1].d)}</span>
          </div>
        </Card>
      )}

      <section aria-label="Events" className="overflow-hidden rounded-xl border border-[var(--color-line)] bg-white">
        <div className="border-b border-[var(--color-line)] px-4 py-2.5 text-[12.5px] text-[var(--color-muted)]">
          {fmtCount(filtered.length)} events{day !== null ? ` in ${bucketLabel(day)}` : ""}
        </div>
        {visible.map((e, i) => {
          const dl = fmtDay(e.nanos);
          const head = dl !== lastDay;
          lastDay = dl;
          return (
            <div key={i}>
              {head && (
                <div className="border-t border-[var(--color-line-soft)] bg-[var(--color-sidebar)] px-4 py-2.5 text-[12.5px] font-semibold text-[var(--color-ink-2)]">
                  {dl}
                </div>
              )}
              <button
                type="button"
                disabled={e.journal}
                onClick={() => router.push(`/browse?focus=${encodeURIComponent(e.path)}`)}
                className="flex w-full flex-wrap items-center gap-3.5 border-0 border-t border-[var(--color-line-soft)] bg-transparent px-4 py-2.5 text-left hover:bg-[var(--color-hover)] disabled:cursor-default disabled:hover:bg-transparent"
                style={{ cursor: e.journal ? "default" : "pointer" }}
                title={e.journal ? undefined : "Open in Files"}
              >
                <span className="mono w-[70px] shrink-0 text-[var(--color-muted)]">{fmtTime(e.nanos)}</span>
                <span className="mono flex w-[96px] shrink-0 gap-[3px]" aria-label={`Event type ${e.what}`}>
                  {(["M", "A", "C", "B", "D"] as K[]).map((l) => (
                    <span
                      key={l}
                      aria-hidden
                      className="flex h-[18px] w-4 items-center justify-center rounded-[3px] text-[11px] font-semibold"
                      style={{ background: l === e.k ? "var(--color-accent)" : "var(--color-subtle)", color: l === e.k ? "#fff" : "var(--color-muted)" }}
                    >
                      {l}
                    </span>
                  ))}
                </span>
                <span className="min-w-0 flex-[1_1_280px]">
                  <span className="font-medium text-[var(--color-ink)]">{e.what}</span>{" "}
                  <span className="mono text-[12.5px] break-all text-[var(--color-muted)]">{e.path}</span>
                </span>
                <Tag>{e.src}</Tag>
                {e.deleted && !e.journal && <Tag color="var(--color-deleted)" bg="var(--color-deleted-bg)">Deleted file</Tag>}
                {e.flag && <Tag color={e.flag === "Disguised" ? "var(--color-mismatch)" : "var(--color-deleted)"} bg={e.flag === "Disguised" ? "var(--color-mismatch-bg)" : "var(--color-deleted-bg)"} bold>{e.flag}</Tag>}
              </button>
            </div>
          );
        })}
        {filtered.length > shown && (
          <div className="border-t border-[var(--color-line-soft)] p-3 text-center">
            <Button size="sm" onClick={() => setShown((s) => s + PAGE)}>Show more ({fmtCount(filtered.length - shown)} remaining)</Button>
          </div>
        )}
        {!walk.running && filtered.length === 0 && (
          <Empty icon="activity" title="No events" hint={events.length ? "No events match the selected types and filters." : "This volume has no timestamps to plot yet."} />
        )}
      </section>
    </div>
  );
}

export default function TimelinePage() {
  return (
    <Suspense>
      <TimelineInner />
    </Suspense>
  );
}
