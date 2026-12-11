"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { api, streamRemnants } from "@/lib/api";
import { useMounts } from "@/lib/mounts";
import { useToast } from "@/lib/toast";
import { useWorkspace } from "@/lib/workspace";
import { useActivity } from "@/lib/activity";
import { basename, errMsg, fmtBytes, fmtCount, fmtHex, isAbort } from "@/lib/format";
import { CARVE_STYLE, carveExt, carveGroup, type CarveGroup } from "@/lib/findings";
import { remnantDetail, remnantKind, remnantName, remnantOffset } from "@/lib/remnants";
import type { CarveHit, RemnantRecord } from "@/lib/types";
import {
  Button, Card, Check, Chip, ComingSoon, Empty, Err, Field, inputCls, PageHeader, ProgressBar,
  selectCls, Tag,
} from "@/components/ui";
import Modal from "@/components/modal";
import HexView from "@/components/hex-view";

const PARSERS = ["", "fat", "exfat", "ext4", "btrfs", "f2fs", "xfs", "hfs", "ntfs", "apfs"];
const GROUPS: (CarveGroup | "All")[] = ["All", "Images", "Documents", "Archives", "Programs", "Media", "Other", "Records"];
const TILE_PAGE = 200;

type Tile =
  | { type: "hit"; hit: CarveHit; group: CarveGroup }
  | { type: "rec"; rec: RemnantRecord; group: "Records" };

function useElapsed(running: boolean) {
  const [s, setS] = useState(0);
  useEffect(() => {
    if (!running) return;
    const t0 = Date.now();
    setS(0);
    const t = setInterval(() => setS(Math.round((Date.now() - t0) / 1000)), 1000);
    return () => clearInterval(t);
  }, [running]);
  return s;
}

export default function CarvingPage() {
  const { mounts } = useMounts();
  const toast = useToast();
  const { setStatus } = useActivity();
  const { volume, carve, claimCarve, remnants, claimRemnants, addLog } = useWorkspace();
  const current = mounts.find((m) => m.id === volume);
  const images = [...new Set(mounts.map((m) => m.image))];

  const [image, setImage] = useState("");
  const [partition, setPartition] = useState("");
  const [type, setType] = useState("");
  const [mode, setMode] = useState<"unallocated" | "range" | "all">("unallocated");
  const [offset, setOffset] = useState("");
  const [len, setLen] = useState("");
  const [align, setAlign] = useState("512");
  const [alignedOnly, setAlignedOnly] = useState(false);
  const [excludeLive, setExcludeLive] = useState(true);
  const [carving, setCarving] = useState(false);
  const [scanning, setScanning] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [group, setGroup] = useState<CarveGroup | "All">("All");
  const [shown, setShown] = useState(TILE_PAGE);
  const [open, setOpen] = useState<Tile | null>(null);
  const abortRef = useRef<AbortController | null>(null);
  const carveElapsed = useElapsed(carving);
  const scanElapsed = useElapsed(scanning);

  useEffect(() => {
    if (!image && current) {
      setImage(current.image);
      if (current.partition !== undefined) setPartition(String(current.partition));
    }
  }, [current, image]);

  const runCarve = async () => {
    if (!image.trim()) return;
    const img = image.trim();
    const part = partition.trim();
    // Only the newest run may write its result, and only if the selected
    // volume and mounts did not change while it ran (BUG-016).
    const write = claimCarve();
    setCarving(true);
    setErr(null);
    setStatus("Carving by signature…");
    try {
      const res = await api.carve({
        image: image.trim(),
        partition,
        type,
        unallocated: mode === "unallocated",
        offset: mode === "range" ? offset : undefined,
        len: mode === "range" ? len : undefined,
        align,
      });
      if (!write({ image: img, partition: part, baseOffset: res.base_offset ?? 0, hits: res.hits, log: res.log, at: Date.now() })) {
        toast.push(`Discarded the carve of ${basename(img)}: the volume or mounts changed while it ran`, "error");
        return;
      }
      addLog(`Carved ${basename(image)}${partition ? ` partition ${partition}` : ""} (${mode}): ${res.hits.length} signature hits`);
      toast.push(`${fmtCount(res.hits.length)} signature hits`, "success");
    } catch (e) {
      setErr(errMsg(e));
    } finally {
      setCarving(false);
      setStatus("");
    }
  };

  const runRemnants = async () => {
    if (!image.trim()) return;
    abortRef.current?.abort();
    const ac = new AbortController();
    abortRef.current = ac;
    setScanning(true);
    setErr(null);
    const records: RemnantRecord[] = [];
    const log: string[] = [];
    const img = image.trim();
    const part = partition.trim();
    const write = claimRemnants();
    // A newer scan replaced this one: none of its results may land.
    const current = () => abortRef.current === ac;
    const push = (done: boolean) => {
      if (!current()) return;
      if (!write({ image: img, partition: part, records: records.slice(), log: log.slice(-200), at: Date.now(), done })) ac.abort();
    };
    push(false);
    const timer = setInterval(() => push(false), 500);
    try {
      await streamRemnants(
        {
          image: image.trim(),
          partition,
          offset: mode === "range" ? offset : undefined,
          len: mode === "range" ? len : undefined,
          aligned_only: alignedOnly,
          exclude_live_mft: excludeLive,
        },
        {
          signal: ac.signal,
          onEntry: (r) => records.push(r as unknown as RemnantRecord),
          onLog: (l) => log.push(l),
          onError: (m) => {
            if (current()) setErr(m);
          },
        },
      );
      if (current()) {
        addLog(`Scanned ${basename(image)} for record remnants: ${records.length} found`);
        toast.push(`${fmtCount(records.length)} record remnants`, "success");
      }
    } catch (e) {
      if (current() && !isAbort(e)) setErr(errMsg(e));
    } finally {
      clearInterval(timer);
      if (current()) {
        push(true);
        setScanning(false);
      }
    }
  };

  const tiles = useMemo<Tile[]>(() => {
    const out: Tile[] = [];
    for (const h of carve?.hits ?? []) out.push({ type: "hit", hit: h, group: carveGroup(h.kind) });
    for (const r of remnants?.records ?? []) out.push({ type: "rec", rec: r, group: "Records" });
    return out;
  }, [carve, remnants]);

  const counts = useMemo(() => {
    const m = new Map<string, number>();
    for (const t of tiles) m.set(t.group, (m.get(t.group) ?? 0) + 1);
    return m;
  }, [tiles]);

  const visible = group === "All" ? tiles : tiles.filter((t) => t.group === group);
  useEffect(() => setShown(TILE_PAGE), [group, tiles.length]);

  const scanImage = carve?.image ?? remnants?.image ?? image;
  const baseOffset = carve?.baseOffset ?? 0;
  // Remnant offsets are relative to the partition the scan ran on (recorded
  // with the result); resolve its start from a mounted partition of the
  // same image when one exists.
  const recPart = remnants?.partition ?? "";
  const recBase = recPart
    ? mounts.find((m) => m.image === (remnants?.image ?? scanImage) && String(m.partition) === recPart)?.offset ??
      (carve && carve.image === remnants?.image && carve.partition === recPart ? carve.baseOffset : 0)
    : 0;

  return (
    <div className="flex flex-col gap-4.5 px-7 py-6">
      <PageHeader title="Carving" sub="Files and filesystem records recovered from unallocated space by signature" />

      <Card>
        <div className="grid grid-cols-1 gap-3 md:grid-cols-4">
          <Field label="Image" className="md:col-span-4">
            <input className={`${inputCls} mono`} list="sutram-images" placeholder="/path/to/disk.img" value={image} onChange={(e) => setImage(e.target.value)} />
            <datalist id="sutram-images">
              {images.map((i) => <option key={i} value={i} />)}
            </datalist>
          </Field>
          <Field label="Partition" hint="0-based; blank for the whole image">
            <input className={inputCls} inputMode="numeric" value={partition} onChange={(e) => setPartition(e.target.value)} />
          </Field>
          <Field label="Filesystem">
            <select className={selectCls} value={type} onChange={(e) => setType(e.target.value)}>
              {PARSERS.map((p) => <option key={p} value={p}>{p || "Automatic"}</option>)}
            </select>
          </Field>
          <Field label="Region">
            <select className={selectCls} value={mode} onChange={(e) => setMode(e.target.value as typeof mode)}>
              <option value="unallocated">Unallocated space</option>
              <option value="range">Byte range</option>
              <option value="all">Whole image</option>
            </select>
          </Field>
          <Field label="Alignment (bytes)">
            <input className={inputCls} inputMode="numeric" value={align} onChange={(e) => setAlign(e.target.value)} />
          </Field>
          {mode === "range" && (
            <>
              <Field label="Offset"><input className={inputCls} value={offset} onChange={(e) => setOffset(e.target.value)} placeholder="0" /></Field>
              <Field label="Length"><input className={inputCls} value={len} onChange={(e) => setLen(e.target.value)} placeholder="to end" /></Field>
            </>
          )}
        </div>
        <div className="mt-4 flex flex-wrap items-center gap-x-6 gap-y-3 border-t border-[var(--color-line-soft)] pt-4">
          <Button variant="primary" onClick={runCarve} disabled={carving || !image.trim()}>
            {carving ? "Carving…" : "Carve by signature"}
          </Button>
          {scanning ? (
            <Button icon="stop" onClick={() => abortRef.current?.abort()}>Stop record scan</Button>
          ) : (
            <Button onClick={runRemnants} disabled={!image.trim()}>Scan for record remnants</Button>
          )}
          <Check checked={excludeLive} onChange={setExcludeLive} label="Skip the live $MFT" />
          <Check checked={alignedOnly} onChange={setAlignedOnly} label="Aligned records only" />
        </div>
      </Card>

      {(carving || scanning) && (
        <Card>
          <div className="flex flex-wrap items-baseline gap-x-6 gap-y-2">
            <span className="font-semibold">
              {carving ? "Carving" : "Scanning for records"} · {basename(image)}
              {partition ? ` · Partition ${partition}` : ""}
            </span>
            <span className="text-[var(--color-muted)]">{carving ? carveElapsed : scanElapsed} s elapsed</span>
            {scanning && remnants && <span className="mono text-[var(--color-muted)]">{fmtCount(remnants.records.length)} records so far</span>}
            <span className="text-[12px] text-[var(--color-muted)]">
              Pausing a carve <ComingSoon>not available</ComingSoon>
            </span>
          </div>
          <ProgressBar indeterminate height={8} className="mt-3" label="Scan in progress" />
          <div className="mt-2.5 text-[12.5px] text-[var(--color-muted)]">
            {scanning
              ? remnants?.log[remnants.log.length - 1] ?? "Looking for FILE / INDX records and other filesystem remnants, which can restore names and timestamps of overwritten entries."
              : "The engine does not report carve progress, so no estimate is shown."}
          </div>
        </Card>
      )}

      <Err msg={err} />
      {carve?.log && !carving && <p className="mono m-0 text-[12px] text-[var(--color-muted)]">{carve.log}</p>}
      {remnants && !scanning && remnants.log.length > 0 && (
        <details>
          <summary className="cursor-pointer text-[12.5px] font-medium text-[var(--color-ink-2)]">Record scan log ({remnants.log.length} lines)</summary>
          <pre className="mono m-0 mt-2 max-h-40 overflow-auto rounded-[10px] bg-white p-3 text-[12px] text-[var(--color-ink-2)]">{remnants.log.join("\n")}</pre>
        </details>
      )}

      {tiles.length > 0 && (
        <div className="flex flex-wrap items-center gap-2" role="group" aria-label="Result type">
          {GROUPS.filter((g) => g === "All" || counts.get(g)).map((g) => (
            <Chip key={g} on={group === g} onClick={() => setGroup(g)} count={g === "All" ? fmtCount(tiles.length) : fmtCount(counts.get(g) ?? 0)}>
              {g}
            </Chip>
          ))}
        </div>
      )}

      {tiles.length === 0 && !carving && !scanning ? (
        <Card>
          <Empty icon="pickaxe" title="No carving results yet" hint="Carve by signature to find files in unallocated space, or scan for record remnants to recover names and timestamps of overwritten entries." />
        </Card>
      ) : (
        <ul className="m-0 grid list-none grid-cols-2 gap-3.5 p-0 md:grid-cols-3 xl:grid-cols-4">
          {visible.slice(0, shown).map((t, i) => {
            const st = CARVE_STYLE[t.group];
            const label = t.type === "hit" ? (t.hit.ext ? t.hit.ext.toUpperCase().slice(0, 5) : carveExt(t.hit.kind)) : remnantKind(t.rec).replace(/_/g, " ").slice(0, 10);
            const off = t.type === "hit" ? t.hit.offset : remnantOffset(t.rec);
            const name =
              t.type === "hit"
                ? `carved_${fmtHex(t.hit.offset)}.${(t.hit.ext || carveExt(t.hit.kind)).toLowerCase()}`
                : remnantName(t.rec);
            return (
              <li key={i}>
                <button
                  type="button"
                  onClick={() => setOpen(t)}
                  className="w-full cursor-pointer overflow-hidden rounded-xl border border-[var(--color-line)] bg-white p-0 text-left hover:border-[var(--color-line-hover)]"
                >
                  <div className="flex h-[92px] items-center justify-center text-[18px] font-bold tracking-[0.06em]" style={{ background: st.bg, color: st.ink }}>
                    {label}
                  </div>
                  <div className="p-3">
                    <div className="mono text-[12.5px] break-all text-[var(--color-ink)]">{name}</div>
                    <div className="mt-1 text-[12.5px] text-[var(--color-muted)]">
                      {t.type === "hit" ? `${fmtBytes(t.hit.len)} · ${t.hit.kind}` : remnantDetail(t.rec) || (off !== undefined ? `at ${fmtHex(off)}` : "")}
                    </div>
                    <span className="mt-2 inline-block">
                      {t.type === "hit" ? (t.hit.exact === undefined ? <Tag>Signature match</Tag> : t.hit.exact ? <Tag color="var(--color-success)" bg="var(--color-success-bg)">Exact signature</Tag> : <Tag color="var(--color-deleted)" bg="var(--color-deleted-bg)">Partial signature</Tag>) : <Tag color="var(--color-success)" bg="var(--color-success-bg)">Structure parsed</Tag>}
                    </span>
                  </div>
                </button>
              </li>
            );
          })}
        </ul>
      )}
      {visible.length > shown && (
        <div className="text-center">
          <Button size="sm" onClick={() => setShown((s) => s + TILE_PAGE)}>Show more ({fmtCount(visible.length - shown)} remaining)</Button>
        </div>
      )}

      <TileDetail tile={open} image={scanImage} base={baseOffset} recBase={recBase} onClose={() => setOpen(null)} />
    </div>
  );
}

function TileDetail({ tile, image, base, recBase, onClose }: { tile: Tile | null; image: string; base: number; recBase: number; onClose: () => void }) {
  const toast = useToast();
  const { addLog } = useWorkspace();
  const [bytes, setBytes] = useState<Uint8Array | null>(null);
  const [err, setErr] = useState<string | null>(null);

  const recOff = tile?.type === "rec" ? remnantOffset(tile.rec) : undefined;
  const abs = tile ? (tile.type === "hit" ? base + tile.hit.offset : recOff !== undefined ? recBase + recOff : undefined) : undefined;
  const len = tile?.type === "hit" ? tile.hit.len : 4096;

  useEffect(() => {
    setBytes(null);
    setErr(null);
    if (!tile || abs === undefined) return;
    let cancelled = false;
    api
      .readImageBytes(image, abs, Math.min(len, 2048))
      .then((b) => !cancelled && setBytes(b))
      .catch((e) => !cancelled && setErr(errMsg(e)));
    return () => {
      cancelled = true;
    };
  }, [tile, image, abs, len]);

  if (!tile) return null;
  const ext = tile.type === "hit" ? (tile.hit.ext || carveExt(tile.hit.kind)).toLowerCase() : "bin";
  const save = async () => {
    if (abs === undefined) return;
    try {
      const r = await api.saveImageRange(image, abs, Math.min(len, 8 * 1024 * 1024), `carved-${abs.toString(16)}.${ext}`);
      if (r) {
        addLog(`Saved carved bytes at ${fmtHex(abs)} (${fmtBytes(len)}) from ${basename(image)}${r.path ? ` to ${r.path}` : ""}`);
        if (r.path) toast.push(`Saved to ${r.path}${r.sha256 ? ` · SHA-256 ${r.sha256.slice(0, 16)}…` : ""}`, "success");
      }
    } catch (e) {
      toast.push(errMsg(e), "error");
    }
  };

  return (
    <Modal
      open
      onClose={onClose}
      width={680}
      title={tile.type === "hit" ? `${tile.hit.kind} at ${fmtHex(abs ?? 0)}` : `${remnantKind(tile.rec)} remnant`}
      footer={
        <div className="flex flex-wrap items-center gap-2">
          <span className="text-[12px] text-[var(--color-muted)]">
            {tile.type === "hit" && tile.hit.len > 8 * 1024 * 1024 ? "Saves the first 8 MiB." : "Bytes are copied from the image; the evidence is not modified."}
          </span>
          <Button variant="primary" className="ml-auto" icon="download" onClick={save} disabled={abs === undefined}>
            Save bytes
          </Button>
        </div>
      }
    >
      <div className="flex flex-col gap-3 p-4">
        {tile.type === "rec" && (
          <pre className="mono m-0 max-h-48 overflow-auto rounded-[10px] bg-[var(--color-bg)] p-3 text-[12px] text-[var(--color-ink-2)]">
            {JSON.stringify(tile.rec, null, 2)}
          </pre>
        )}
        {err && <p className="m-0 text-[var(--color-mismatch)]">{err}</p>}
        {bytes ? (
          <div className="max-h-72 overflow-auto rounded-[10px] bg-[var(--color-bg)] p-3">
            <HexView bytes={bytes} base={abs ?? 0} />
          </div>
        ) : (
          !err && abs !== undefined && <p className="m-0 text-[var(--color-muted)]">Reading…</p>
        )}
      </div>
    </Modal>
  );
}
