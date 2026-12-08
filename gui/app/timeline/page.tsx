"use client";

import { Suspense, useEffect, useMemo, useState } from "react";
import { useRouter } from "next/navigation";
import { streamJournal } from "@/lib/api";
import { useMounts } from "@/lib/mounts";
import { useDerivedView, useWalk, useWalkProjection, useWorkspace } from "@/lib/workspace";
import { csvCell, saveBlob } from "@/lib/download";
import { errMsg, fmtCount, fmtDay, fmtShortDay, fmtTime, fmtTs, isAbort } from "@/lib/format";
import { HOUR, KINDS, indexJournal, timelineBuckets, timelineFilter, timelineFilterView, timelineProjection, timelineWindow, type K } from "@/lib/timeline-index";
import type { FsEntry } from "@/lib/types";
import {
  Button, Card, Check, Empty, Err, inputCls, LinkButton, PageHeader, ProgressBar, Spinner, Tag,
} from "@/components/ui";
import MountPicker from "@/components/mount-picker";
import { WalkNotice } from "@/components/walk-notice";

const PAGE = 600;
const NO_JOURNAL: readonly FsEntry[] = [];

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
  const [journal, setJournal] = useState({ scope: "", running: false, err: null as string | null, entries: NO_JOURNAL });
  const journalScope = withJournal && mount
    ? JSON.stringify([mount.id, mount.image, mount.partition, mount.offset, mount.expires_at_unix]) : "";
  const currentJournal = journal.scope === journalScope ? journal : null;

  useEffect(() => {
    if (volume) ensureWalk(volume);
  }, [volume, ensureWalk]);

  useEffect(() => {
    setDay(null);
    if (!journalScope) {
      setJournal({ scope: "", running: false, err: null, entries: NO_JOURNAL });
      return;
    }
    const ac = new AbortController();
    const buf: FsEntry[] = [];
    let err: string | null = null;
    setJournal({ scope: journalScope, running: true, err: null, entries: NO_JOURNAL });
    streamJournal(volume, {
      signal: ac.signal,
      onEntry: (e) => { if (!ac.signal.aborted) buf.push(e); },
      onError: (msg) => {
        if (ac.signal.aborted) return;
        err = msg;
        setJournal({ scope: journalScope, running: true, err, entries: NO_JOURNAL });
      },
    }).then(() => {
      if (!ac.signal.aborted) setJournal({ scope: journalScope, running: false, err, entries: buf.slice() });
    }).catch((e) => {
      if (!ac.signal.aborted) {
        setJournal({ scope: journalScope, running: false, err: isAbort(e) ? err : errMsg(e), entries: NO_JOURNAL });
      }
    });
    return () => ac.abort();
  }, [journalScope, volume]);

  const matches = useMemo(() => timelineFilter(on, delOnly, text), [on, delOnly, text]);
  const fsType = mount?.fs_type;
  // The chronological indexes ignore the filter; a filter change only rescans them.
  const projection = useMemo(() => timelineProjection(fsType), [fsType]);
  const metadataSource = useWalkProjection(walk.entries, projection);
  const journalEntries = currentJournal?.entries ?? NO_JOURNAL;
  const journalSource = useMemo(() => indexJournal(journalEntries), [journalEntries]);
  const filterView = useMemo(() => timelineFilterView(matches), [matches]);
  const metadata = useDerivedView(metadataSource, filterView);
  const journalEvents = useDerivedView(journalSource, filterView);
  const { step, days } = useMemo(() => timelineBuckets(metadata, journalEvents), [metadata, journalEvents]);
  const filtered = useMemo(() => timelineWindow(metadata, journalEvents, day, step), [metadata, journalEvents, day, step]);
  const visible = useMemo(() => [...filtered.events(shown)], [filtered, shown]);
  const unit = step === HOUR ? "hour" : "day";
  const bucketLabel = (n: number) => (step === HOUR ? `${fmtShortDay(n)} ${fmtTime(n).slice(0, 5)}` : fmtShortDay(n));
  const peak = days.reduce((a, b) => (b.n > a.n ? b : a), { d: 0, n: 0 });

  useEffect(() => setShown(PAGE), [on, delOnly, text, day]);

  const exportCsv = () => {
    const rows = Array.from(filtered.events(), (e) =>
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
      {currentJournal?.running && (
        <div className="flex items-center gap-2 text-[12.5px] text-[var(--color-muted)]" role="status">
          <Spinner size={12} /> Reading journal…
        </div>
      )}
      <WalkNotice id={volume} walk={walk} />
      <Err msg={currentJournal?.err ?? null} />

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
          <Empty icon="activity" title="No events" hint={metadata.total + journalEvents.total > 0 ? "No events match the selected types and filters." : "This volume has no timestamps to plot yet."} />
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
