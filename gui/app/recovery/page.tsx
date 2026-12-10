"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { api, isTauri, type ExportProgress, type RebuildRow } from "@/lib/api";
import { useMounts } from "@/lib/mounts";
import { useToast } from "@/lib/toast";
import { useWalk, useWorkspace } from "@/lib/workspace";
import { materializeWalk } from "@/lib/walk-snapshot";
import { useActivity } from "@/lib/activity";
import { csvCell, escapeLine, saveBlob } from "@/lib/download";
import { basename, dirname, errMsg, fmtBytes, fmtCount } from "@/lib/format";
import { entryState, isGone, recoverPct, recoveryBucket, recoveryLocation } from "@/lib/findings";
import { pruneSelection, rowKey, selectedVisible } from "@/lib/selection";
import { describeSkip, planPathExports, WALK_INCOMPLETE, walkProvesPaths, type SkippedExport } from "@/lib/export-paths";
import type { FsEntry } from "@/lib/types";
import {
  Button, Card, Check, Empty, Err, Field, inputCls, LinkButton, PageHeader, ProgressBar,
  Segmented, Spinner, Tag, th, thFirst, theadRow,
} from "@/components/ui";
import MountPicker from "@/components/mount-picker";
import { WalkNotice } from "@/components/walk-notice";

const PAGE = 300;
const TONE = { Intact: "var(--color-success-dot)", Partial: "var(--color-partial)", Lost: "var(--color-dot)", Unknown: "var(--color-line-strong)" };

const normalizeSearch = (value: string) => value.trim().toLowerCase();

function DeletedFiles() {
  const { mounts } = useMounts();
  const toast = useToast();
  const { volume, setVolume, ensureWalk, startWalk, addLog, addExport, caseId } = useWorkspace();
  const walk = useWalk(volume);
  const mount = mounts.find((m) => m.id === volume);
  const [sel, setSel] = useState<Set<string>>(new Set());
  const [manifest, setManifest] = useState(true);
  const [times, setTimes] = useState(true);
  const [only, setOnly] = useState<"all" | "Intact" | "Partial" | "Lost">("all");
  const [search, setSearch] = useState("");
  const [shown, setShown] = useState(PAGE);
  const [progress, setProgress] = useState<ExportProgress | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [lastSkipped, setLastSkipped] = useState<SkippedExport[]>([]);

  useEffect(() => {
    if (volume) ensureWalk(volume);
    setSel(new Set());
    setLastSkipped([]);
  }, [volume, ensureWalk]);

  const gone = useMemo(
    () =>
      materializeWalk(walk.entries)
        .filter((e) => isGone(e) && e.kind === "file" && !e.error)
        .sort((a, b) => (recoverPct(b) ?? -1) - (recoverPct(a) ?? -1) || b.size - a.size),
    [walk.entries],
  );
  const buckets = useMemo(() => {
    const b = { Intact: 0, Partial: 0, Lost: 0, Unknown: 0 };
    for (const e of gone) b[recoveryBucket(e)]++;
    return b;
  }, [gone]);
  const query = normalizeSearch(search);
  const rows = useMemo(() => {
    if (only === "all" && !query) return gone;
    const suffix = query.startsWith("*") ? query.slice(1) : null;
    return gone.filter((e) => {
      if (only !== "all" && recoveryBucket(e) !== only) return false;
      if (!query) return true;
      const name = (e.name || basename(e.path)).toLowerCase();
      return suffix === null ? name.includes(query) : name.endsWith(suffix);
    });
  }, [gone, only, query]);
  const visible = useMemo(() => rows.slice(0, shown), [rows, shown]);
  // "Select all" acts on the shown page; an export acts on every checked row
  // that passes the filter, and the button states that exact count.
  const recoverable = useMemo(() => visible.filter((e) => recoveryBucket(e) !== "Lost"), [visible]);
  const filteredRecoverable = useMemo(() => rows.filter((e) => recoveryBucket(e) !== "Lost"), [rows]);
  const selected = useMemo(() => selectedVisible(filteredRecoverable, sel), [filteredRecoverable, sel]);
  // Rows whose path also names another row cannot be read by path (FSS-665).
  const walkComplete = walkProvesPaths(walk);
  const plan = useMemo(
    () => planPathExports(selected, materializeWalk(walk.entries), walkComplete),
    [selected, walk.entries, walkComplete],
  );
  const chosen = plan.exportable;

  // Re-validate the selection when the filter changes, against every row it
  // keeps. Streaming rows re-sort the page and must not uncheck anything.
  const filteredRef = useRef(filteredRecoverable);
  filteredRef.current = filteredRecoverable;
  useEffect(() => {
    setSel((checked) => pruneSelection(checked, filteredRef.current));
  }, [only, query]);

  const recover = async () => {
    if (!chosen.length) return;
    const { skipped } = plan;
    // Record the export in the case it started in, even if it finishes later (BUG-022).
    const startCase = caseId;
    setErr(null);
    setLastSkipped([]);
    setProgress({ done: 0, total: chosen.length, current: "" });
    try {
      const res = await api.recoverEntries(volume, chosen, { manifest, onProgress: setProgress });
      if (!res) return;
      const failed = res.files.filter((f) => f.error);
      const protocolErrors = res.protocol_errors ?? [];
      const errors = [...failed.map((f) => `${f.source}: ${f.error}`), ...protocolErrors.map(escapeLine)];
      const exported: FsEntry[] = [];
      for (const [i, f] of res.files.entries()) {
        if (f.error) continue;
        // Result rows preserve request order, even for identical source paths.
        const e = chosen[i]?.path === f.source ? chosen[i] : undefined;
        if (e) exported.push(e);
        addExport({
          t: Date.now(), mount: volume, path: f.source, name: basename(f.source), bytes: f.bytes || e?.size || 0,
          sha256: f.sha256 ?? undefined,
          modified: e?.timestamps.modified.has_value ? e?.timestamps.modified.unix_nanos : undefined,
          created: e?.timestamps.created.has_value ? e?.timestamps.created.unix_nanos : undefined,
        }, startCase);
      }
      if (times) {
        const head = "path,state,recovery,size,created_utc,modified_utc,accessed_utc,changed_utc,deleted_utc\n";
        const body = exported
          .map((e) => {
            const t = e.timestamps;
            const iso = (x: typeof t.modified) => (x.has_value ? new Date(x.unix_nanos / 1e6).toISOString() : "");
            return [e.path, entryState(e), e.recovery, e.size, iso(t.created), iso(t.modified), iso(t.accessed), iso(t.changed), iso(t.deleted)].map(csvCell).join(",");
          })
          .join("\n");
        saveBlob("original-timestamps.csv", head + body, "text/csv");
      }
      const ok = res.files.length - failed.length;
      const protocolNote = protocolErrors.length ? " (batch protocol error)" : "";
      addLog(`Recovered ${ok} file${ok === 1 ? "" : "s"}${manifest ? " with a SHA-256 manifest" : ""}${res.dir ? ` to ${res.dir}` : ""}${skipped.length ? `; skipped ${skipped.length}` : ""}${protocolNote}`, startCase);
      for (const s of skipped) addLog(`Skipped ${describeSkip(s)}`, startCase);
      setLastSkipped(skipped);
      if (errors.length) setErr(errors.join("\n"));
      toast.push(
        `Recovered ${ok} of ${res.files.length} files${skipped.length ? ` · ${skipped.length} skipped` : ""}${protocolNote}`,
        errors.length || skipped.length ? "error" : "success",
      );
      setSel(new Set());
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setProgress(null);
    }
  };

  if (!mount)
    return (
      <Card>
        <Empty icon="recycle" title="No volume mounted" hint="Mount a volume to list its deleted files." action={<LinkButton href="/" variant="primary">Add evidence</LinkButton>} />
      </Card>
    );

  const total = gone.length || 1;
  return (
    <>
      <div className="flex flex-wrap items-center gap-3">
        <MountPicker value={volume} onChange={setVolume} />
        {walk.running && (
          <span className="flex items-center gap-2 text-[12.5px] text-[var(--color-muted)]" role="status">
            <Spinner size={12} /> Walking · {fmtCount(walk.entries.length)} entries
          </span>
        )}
      </div>
      <WalkNotice id={volume} walk={walk} />

      <Card>
        <div className="flex h-3.5 gap-0.5 overflow-hidden rounded-[7px]" role="img" aria-label="Recoverability of deleted files">
          {(["Intact", "Partial", "Lost", "Unknown"] as const).map((b) =>
            buckets[b] ? <div key={b} style={{ flex: buckets[b] / total, background: TONE[b] }} /> : null,
          )}
          {!gone.length && <div className="flex-1 bg-[var(--color-line-soft)]" />}
        </div>
        <div className="mt-2.5 flex flex-wrap gap-x-5.5 gap-y-2 text-[12.5px]">
          <span><span aria-hidden className="mr-1 inline-block h-2.5 w-2.5 rounded-[3px]" style={{ background: TONE.Intact }} /> Intact <b>{fmtCount(buckets.Intact)}</b> · every cluster still unallocated</span>
          <span><span aria-hidden className="mr-1 inline-block h-2.5 w-2.5 rounded-[3px]" style={{ background: TONE.Partial }} /> Partial <b>{fmtCount(buckets.Partial)}</b> · some clusters reused</span>
          <span><span aria-hidden className="mr-1 inline-block h-2.5 w-2.5 rounded-[3px]" style={{ background: TONE.Lost }} /> Lost <b>{fmtCount(buckets.Lost)}</b> · metadata only</span>
          {buckets.Unknown > 0 && <span><span aria-hidden className="mr-1 inline-block h-2.5 w-2.5 rounded-[3px]" style={{ background: TONE.Unknown }} /> Not assessed <b>{fmtCount(buckets.Unknown)}</b></span>}
        </div>
      </Card>

      <section aria-label="Deleted files" className="overflow-hidden rounded-xl border border-[var(--color-line)] bg-white">
        <div className="flex flex-wrap items-center gap-2.5 border-b border-[var(--color-line)] px-4 py-3">
          <Segmented
            label="Recoverability"
            value={only}
            onChange={(v) => {
              if (v === only) return;
              setOnly(v);
              setShown(PAGE);
            }}
            options={[
              { value: "all", label: "All" },
              { value: "Intact", label: "Intact" },
              { value: "Partial", label: "Partial" },
              { value: "Lost", label: "Lost" },
            ]}
          />
          <input
            aria-label="Filter deleted files"
            className={`${inputCls} w-48`}
            placeholder="Name or *.pdf"
            value={search}
            onChange={(e) => {
              setSearch(e.target.value);
              if (normalizeSearch(e.target.value) !== query) setShown(PAGE);
            }}
          />
          <Button size="sm" variant="ghost" disabled={!recoverable.length} onClick={() => setSel(new Set(recoverable.map(rowKey)))}>
            Select all recoverable
          </Button>
          <span className="ml-auto text-[12.5px] text-[var(--color-muted)]">{fmtCount(rows.length)} deleted files</span>
        </div>
        <div className="overflow-x-auto">
          <table className="w-full min-w-[680px] border-collapse">
            <thead>
              <tr className={theadRow}>
                <th className={thFirst} style={{ width: 28 }}><span className="sr-only">Select</span></th>
                <th className={th}>File</th>
                <th className={th}>Original location</th>
                <th className={th}>Size</th>
                <th className={th} style={{ minWidth: 170 }}>Recoverable</th>
              </tr>
            </thead>
            <tbody>
              {visible.map((e) => {
                const k = rowKey(e);
                const p = recoverPct(e);
                const b = recoveryBucket(e);
                const lost = b === "Lost";
                return (
                  <tr key={k} className="border-t border-[var(--color-line-soft)]" style={{ background: sel.has(k) ? "var(--color-sel-soft)" : undefined }}>
                    <td className="px-4 py-2.5">
                      <input
                        type="checkbox"
                        aria-label={`Select ${e.name}`}
                        disabled={lost}
                        className="h-4 w-4 accent-[var(--color-accent)] disabled:cursor-not-allowed"
                        checked={sel.has(k)}
                        onChange={() => {
                          const n = new Set(sel);
                          if (n.has(k)) n.delete(k);
                          else n.add(k);
                          setSel(n);
                        }}
                      />
                    </td>
                    <td className="max-w-[260px] truncate px-2 py-2.5 font-medium" title={e.path}>
                      {e.name || basename(e.path)}
                      {entryState(e) === "Orphan" && <span className="ml-1.5"><Tag color="var(--color-orphan)" bg="var(--color-orphan-bg)">orphan</Tag></span>}
                    </td>
                    <td className="mono max-w-[260px] truncate px-2 py-2.5 text-[12.5px] text-[var(--color-muted)]" title={dirname(e.path)}>
                      {recoveryLocation(e)}
                    </td>
                    <td className="mono px-2 py-2.5 text-[12.5px] text-[var(--color-muted)]">{fmtBytes(e.size)}</td>
                    <td className="px-2 py-2.5 pr-4">
                      <div className="flex items-center gap-2.5">
                        <ProgressBar value={p ?? 0} max={100} color={TONE[b]} label={`${e.name} recoverable`} />
                        <span className="mono min-w-[52px] text-[12px] text-[var(--color-ink-2)]">{p === null ? "unknown" : `${p}%`}</span>
                      </div>
                    </td>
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
        {!walk.running && gone.length === 0 && (
          <Empty icon="recycle" title="No deleted files found" hint="The walk found no deleted or orphaned files on this volume. Try the carving page for content in unallocated space." />
        )}
        <div className="flex flex-wrap items-center gap-x-5 gap-y-3.5 border-t border-[var(--color-line)] bg-[var(--color-sidebar)] px-4 py-3.5">
          <Field label="Save to">
            <span className="mono flex min-h-[34px] min-w-[260px] items-center rounded-lg border border-[var(--color-line-strong)] bg-[var(--color-subtle)] px-2.5 text-[12.5px] text-[var(--color-ink-2)]">
              {isTauri() ? "Chosen in a folder dialog when you recover" : "Your browser's download folder"}
            </span>
          </Field>
          <Check checked={manifest} onChange={setManifest} label="Write a SHA-256 manifest" />
          <Check checked={times} onChange={setTimes} label="Record original timestamps" />
          <Button variant="primary" className="ml-auto" onClick={recover} disabled={!chosen.length || !!progress}>
            {progress
              ? `Recovering ${progress.done} of ${progress.total}…`
              : chosen.length
                ? `Recover ${chosen.length} file${chosen.length === 1 ? "" : "s"}`
                : "Select files to recover"}
          </Button>
        </div>
        <SkippedRows label="Selected rows that will be skipped" rows={plan.skipped}>
          {plan.skipped.some((s) => s.reason === WALK_INCOMPLETE) && (
            <Button size="sm" className="mt-2" disabled={walk.running} onClick={() => void startWalk(volume)}>
              Finish the walk
            </Button>
          )}
        </SkippedRows>
        <SkippedRows label="Rows skipped from the last export" rows={lastSkipped} />
      </section>
      <Err msg={err} />
    </>
  );
}

function SkippedRows({ label, rows, children }: { label: string; rows: SkippedExport[]; children?: React.ReactNode }) {
  if (!rows.length) return null;
  return (
    <div className="border-t border-[var(--color-line)] px-4 py-3 text-[12.5px]">
      <div className="mb-1 font-semibold text-[var(--color-ink-2)]">
        {label} ({fmtCount(rows.length)}): exports read by path, and these paths do not name only the selected row.
      </div>
      <ul aria-label={label} className="m-0 list-disc pl-5 text-[var(--color-muted)]">
        {rows.map((s) => (
          <li key={rowKey(s.entry)} className="mono break-all">{describeSkip(s)}</li>
        ))}
      </ul>
      {children}
    </div>
  );
}

function RebuildTree() {
  const { mounts } = useMounts();
  const toast = useToast();
  const { setStatus } = useActivity();
  const { volume, remnants, addLog } = useWorkspace();
  const current = mounts.find((m) => m.id === volume);
  const images = [...new Set(mounts.map((m) => m.image))];
  const [image, setImage] = useState("");
  const [partition, setPartition] = useState("");
  const [under, setUnder] = useState("");
  const [busy, setBusy] = useState(false);
  const [plan, setPlan] = useState<RebuildRow[] | null>(null);
  const [log, setLog] = useState("");
  const [err, setErr] = useState<string | null>(null);

  useEffect(() => {
    if (!image && current) {
      setImage(current.image);
      if (current.partition !== undefined) setPartition(String(current.partition));
    }
  }, [current, image]);

  const useScan = !!remnants && remnants.done && remnants.image === image.trim() && remnants.records.length > 0;

  const run = async () => {
    setBusy(true);
    setErr(null);
    setPlan(null);
    setStatus("Rebuilding directory tree…");
    try {
      const res = await api.rebuild({
        image: image.trim(),
        partition,
        under: under || undefined,
        remnantsJsonl: useScan ? remnants!.records.map((r) => JSON.stringify(r)).join("\n") : undefined,
      });
      setPlan(res.plan);
      setLog(res.log);
      addLog(`Built a restore plan for ${basename(image)}: ${res.plan.length} rows`);
      toast.push(`${fmtCount(res.plan.length)} rows in the restore plan`, "success");
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setBusy(false);
      setStatus("");
    }
  };

  return (
    <Card title="Rebuild a damaged directory tree" right={<span className="text-[12px] text-[var(--color-muted)]">NTFS · from FILE / INDX remnants</span>}>
      <p className="m-0 mb-3 text-[12.5px] text-[var(--color-muted)]">
        Reconstructs the old folder structure from record remnants and matches live files back to their original paths.
        {useScan ? ` Uses the ${fmtCount(remnants!.records.length)} records from your last Carving scan.` : " Runs a fresh record scan first; a scan on the Carving page is reused if it covers this image."}
      </p>
      <div className="flex flex-wrap items-end gap-3">
        <Field label="Image" className="min-w-[280px] flex-1">
          <input className={`${inputCls} mono`} list="sutram-rebuild-images" value={image} onChange={(e) => setImage(e.target.value)} placeholder="/path/to/disk.img" />
          <datalist id="sutram-rebuild-images">{images.map((i) => <option key={i} value={i} />)}</datalist>
        </Field>
        <Field label="Partition"><input className={`${inputCls} w-24`} value={partition} onChange={(e) => setPartition(e.target.value)} /></Field>
        <Field label="Rebuild under"><input className={`${inputCls} mono w-48`} value={under} onChange={(e) => setUnder(e.target.value)} placeholder="/" /></Field>
        <Button variant="primary" onClick={run} disabled={busy || !image.trim()}>{busy ? "Rebuilding…" : "Build restore plan"}</Button>
        {plan && plan.length > 0 && (
          <Button icon="export" onClick={() => saveBlob("sutram-restore-plan.jsonl", plan.map((r) => JSON.stringify(r)).join("\n"), "application/json")}>
            Export JSONL
          </Button>
        )}
      </div>
      <Err msg={err} className="mt-3" />
      {log && <pre className="mono m-0 mt-3 text-[12px] whitespace-pre-wrap text-[var(--color-muted)]">{log}</pre>}
      {plan && plan.length === 0 && <Empty icon="recycle" title="Nothing to rebuild" hint="No reconstructible folders were found in the remnants." />}
      {plan && plan.length > 0 && (
        <div className="mt-3 max-h-[420px] overflow-auto rounded-[10px] border border-[var(--color-line)]">
          <table className="w-full min-w-[640px] border-collapse">
            <thead className="sticky top-0">
              <tr className={theadRow}>
                <th className={thFirst}>Original path</th>
                <th className={th}>Live file</th>
                <th className={th}>Size</th>
                <th className={th}>Records</th>
              </tr>
            </thead>
            <tbody>
              {plan.slice(0, 2000).map((r, i) => (
                <tr key={i} className="border-t border-[var(--color-line-soft)]">
                  <td className="mono max-w-[320px] truncate px-4 py-2 text-[12.5px]" title={r.restore ?? r.raw}>{r.restore ?? r.raw}</td>
                  <td className="mono max-w-[260px] truncate px-2 py-2 text-[12.5px] text-[var(--color-ink-2)]" title={r.live}>{r.live || "–"}</td>
                  <td className="mono px-2 py-2 text-[12.5px] text-[var(--color-muted)]">{r.size !== undefined ? fmtBytes(r.size) : ""}</td>
                  <td className="mono px-2 py-2 pr-4 text-[12px] text-[var(--color-muted)]">
                    {r.old_recno !== undefined ? `#${r.old_recno} → #${r.live_recno}` : ""}
                    {r.ambiguous && <span className="ml-1.5"><Tag color="var(--color-deleted)" bg="var(--color-deleted-bg)">ambiguous</Tag></span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </Card>
  );
}

export default function RecoveryPage() {
  return (
    <div className="flex flex-col gap-4.5 px-7 py-6">
      <PageHeader title="Recovery" sub="Deleted and orphaned files, ranked by how much of their content survives" />
      <DeletedFiles />
      <RebuildTree />
    </div>
  );
}
