"use client";

import { useEffect, useMemo, useState } from "react";
import { api, entrySelector } from "@/lib/api";
import { useToast } from "@/lib/toast";
import { useWalk, useWorkspace } from "@/lib/workspace";
import { planPathExports, WALK_INCOMPLETE, walkProvesPaths } from "@/lib/export-paths";
import { materializeWalk } from "@/lib/walk-snapshot";
import { errMsg, fmtBytes, fmtHex, fmtTs, isEpochTs } from "@/lib/format";
import {
  disguiseWhy, entryState, isDisguised, isStomped, recoverLabel, siFn, STATE_STYLE,
} from "@/lib/findings";
import type { FsEntry, TimestampVal } from "@/lib/types";
import Preview from "../preview";
import { Button, Err, IconButton, KeyVal, Notice, Pill, Spinner, Tabs } from "../ui";

type Tab = "overview" | "times" | "hex";
const AUTO_HASH_LIMIT = 64 * 1024 * 1024;
const HASH_ORDER = ["sha256", "sha1", "md5", "sha512", "blake2b512"];

function Hashes({ mount, entry, source }: { mount: string; entry: FsEntry; source: string }) {
  const toast = useToast();
  const [h, setH] = useState<Record<string, string | number> | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const [want, setWant] = useState(entry.size <= AUTO_HASH_LIMIT);
  const [showAll, setShowAll] = useState(false);

  useEffect(() => {
    setH(null);
    setErr(null);
    setWant(entry.size <= AUTO_HASH_LIMIT);
  }, [mount, source, entry.size]);

  useEffect(() => {
    if (!want) return;
    let cancelled = false;
    setLoading(true);
    api
      .hash(mount, source)
      .then((r) => !cancelled && setH(r))
      .catch((e: unknown) => !cancelled && setErr(errMsg(e)))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [want, mount, source]);

  if (!want)
    return (
      <Button size="sm" onClick={() => setWant(true)}>
        Compute hashes ({fmtBytes(entry.size)})
      </Button>
    );
  if (loading)
    return (
      <span className="flex items-center gap-2 text-[var(--color-muted)]">
        <Spinner size={12} /> Hashing {fmtBytes(entry.size)}…
      </span>
    );
  if (err) return <span className="text-[var(--color-mismatch)]">{err}</span>;
  if (!h) return null;
  return (
    <div className="flex flex-col gap-1">
      {HASH_ORDER.filter((k) => typeof h[k] === "string" && (showAll || k === "sha256")).map((k) => (
        <div key={k} className="flex items-start gap-1">
          <span className="w-14 shrink-0 text-[11.5px] uppercase text-[var(--color-muted)]">{k}</span>
          <span className="mono min-w-0 flex-1 break-all text-[12px]">{h[k] as string}</span>
          <IconButton
            label={`Copy ${k}`}
            icon="copy"
            size={12}
            className="h-6 w-6"
            onClick={() => {
              void navigator.clipboard.writeText(h[k] as string);
              toast.push(`${k.toUpperCase()} copied`, "success");
            }}
          />
        </div>
      ))}
      <button
        type="button"
        onClick={() => setShowAll((v) => !v)}
        className="cursor-pointer self-start border-0 bg-transparent p-0 text-[12px] font-medium text-[var(--color-accent)]"
      >
        {showAll ? "Show SHA-256 only" : "Show SHA-1, MD5, SHA-512, BLAKE2"}
      </button>
      {typeof h.bytes === "number" && h.bytes !== entry.size && (
        <span className="text-[12px] text-[var(--color-deleted)]">
          Hashed {fmtBytes(h.bytes)} of {fmtBytes(entry.size)}: the rest could not be read.
        </span>
      )}
    </div>
  );
}

function ts(t: TimestampVal) {
  const s = fmtTs(t.unix_nanos, t.has_value);
  // A present-but-zero time is a classic wiped/zeroed indicator: say so.
  return isEpochTs(t.unix_nanos, t.has_value) ? `${s} · raw 0 (epoch)` : s;
}

function TimesTab({ entry }: { entry: FsEntry }) {
  const sf = siFn(entry);
  const t = entry.timestamps;
  return (
    <div className="flex flex-col gap-4">
      {sf ? (
        <>
          <div className="mono grid gap-2 text-[12px]" style={{ gridTemplateColumns: "74px 1fr 1fr" }}>
            <span />
            <span className="text-[var(--color-muted)]">$STANDARD_INFO</span>
            <span className="text-[var(--color-muted)]">$FILE_NAME</span>
            {(
              [
                ["Created", "created", "si_created<fn_created"],
                ["Modified", "modified", "si_modified<fn_modified"],
                ["Changed", "changed", "si_mft_changed<fn_mft_changed"],
                ["Accessed", "accessed", "si_accessed<fn_accessed"],
              ] as const
            ).map(([label, k, flag]) => {
              const bad = sf.suspect.includes(flag);
              return (
                <div key={k} className="contents">
                  <span className="text-[var(--color-muted)]">{label}</span>
                  <span style={{ color: bad ? "var(--color-deleted)" : undefined, fontWeight: bad ? 600 : 400 }}>
                    {fmtTs(sf.si[k], !!sf.si[k])}
                  </span>
                  <span>{fmtTs(sf.fn[k], !!sf.fn[k])}</span>
                </div>
              );
            })}
          </div>
          {sf.suspect.length > 0 && (
            <Notice tone="warn">
              {sf.suspect.length === 1 && sf.suspect[0] === "si_created<fn_created"
                ? "Created time in $STANDARD_INFO is earlier than in $FILE_NAME, which suggests the timestamp was altered."
                : `Times in $STANDARD_INFO are earlier than in $FILE_NAME (${sf.suspect.map((s) => s.split("<")[0].replace("si_", "")).join(", ")}), which suggests they were altered.`}
            </Notice>
          )}
        </>
      ) : (
        <p className="m-0 text-[12.5px] text-[var(--color-muted)]">
          This filesystem keeps one set of timestamps, so $SI / $FN comparison does not apply.
        </p>
      )}
      <table className="w-full text-[12px]">
        <thead>
          <tr className="text-left text-[var(--color-muted)]">
            <th className="pb-1.5 font-medium">Event</th>
            <th className="pb-1.5 font-medium">UTC</th>
            <th className="pb-1.5 font-medium">Encoding</th>
          </tr>
        </thead>
        <tbody>
          {(["modified", "accessed", "changed", "created", "deleted"] as const)
            .filter((k) => t[k].has_value)
            .map((k) => (
              <tr key={k} className="border-t border-[var(--color-line-soft)]">
                <td className="py-1.5 capitalize text-[var(--color-ink-2)]">{k}</td>
                <td className="mono py-1.5">{ts(t[k])}</td>
                <td className="py-1.5 text-[11.5px] text-[var(--color-muted)]">{t[k].raw_encoding}</td>
              </tr>
            ))}
        </tbody>
      </table>
    </div>
  );
}

export default function DetailPanel({ entry, onClose }: { entry: FsEntry; onClose: () => void }) {
  const toast = useToast();
  const { toggleBookmark, isBookmarked, addLog, addExport, caseId, startWalk } = useWorkspace();
  const [tab, setTab] = useState<Tab>("overview");
  const [saving, setSaving] = useState(false);
  const mount = entry.mount ?? "";
  const state = entryState(entry);
  const st = STATE_STYLE[state];
  const disguised = isDisguised(entry);
  const marked = isBookmarked(mount, entry.path);
  const isFile = entry.kind === "file";
  const walk = useWalk(mount);
  // Export, hashing and preview read this exact record through its pinned
  // selector. Only a row without exact identity falls back to its path, and
  // then a path that may name another row is refused (FSS-665).
  const selector = entrySelector(entry);
  const source = selector ?? entry.path;
  const walkComplete = walkProvesPaths(walk);
  const unreadable = useMemo(
    () => selector ? null : planPathExports([entry], materializeWalk(walk.entries), walkComplete).skipped[0]?.reason ?? null,
    [selector, entry, walk.entries, walkComplete],
  );

  const recover = async () => {
    if (unreadable) return;
    // Record the export in the case it started in, even if it finishes later (BUG-022).
    const startCase = caseId;
    setSaving(true);
    try {
      const res = await api.saveEntry(mount, source, entry.name || undefined);
      if (res === null) return;
      addExport({
        t: Date.now(), mount, path: entry.path, name: entry.name, bytes: res.bytes ?? entry.size, sha256: res.sha256 ?? undefined,
        modified: entry.timestamps.modified.has_value ? entry.timestamps.modified.unix_nanos : undefined,
        created: entry.timestamps.created.has_value ? entry.timestamps.created.unix_nanos : undefined,
      }, startCase);
      addLog(`Exported ${entry.path}${res.path ? ` to ${res.path}` : ""}`, startCase);
      if (res.path) toast.push(`Saved to ${res.path}${res.sha256 ? ` · SHA-256 ${res.sha256.slice(0, 16)}…` : ""}`, "success");
    } catch (e) {
      toast.push(errMsg(e), "error");
    } finally {
      setSaving(false);
    }
  };

  return (
    <aside
      aria-label="File details"
      className="fadein flex max-h-[calc(100vh-110px)] flex-col overflow-hidden rounded-[14px] border border-[var(--color-line)] bg-white shadow-[0_1px_3px_rgba(22,27,34,0.06)]"
    >
      <div className="px-4.5 pt-4.5">
        <div className="flex items-start gap-2">
          <Pill color={st.color} bg={st.bg}>
            {state} · {recoverLabel(entry)}
          </Pill>
          <IconButton label="Close details" icon="x" onClick={onClose} className="-mt-1 ml-auto" />
        </div>
        <div className="mt-2.5 text-[19px] font-semibold break-all">{entry.name || entry.path || "(unnamed record)"}</div>
        <div className="mono mt-0.5 text-[12px] text-[var(--color-muted)]">
          record #{entry.entry_id} · {fmtHex(entry.disk_offset)}
        </div>
        <Tabs
          label="File detail views"
          value={tab}
          onChange={setTab}
          className="mt-4"
          tabs={[
            { id: "overview", label: "Overview" },
            { id: "times", label: "Timestamps" },
            { id: "hex", label: isFile ? "Content" : "Raw" },
          ]}
        />
      </div>

      <div className="flex min-h-0 flex-1 flex-col gap-4 overflow-y-auto p-4.5">
        {entry.error && <Err msg={entry.error} />}
        {tab === "overview" && (
          <>
            {unreadable && isFile && (
              <Notice tone="warn" title="Cannot export this record by path">
                {`Export and hashing are unavailable: ${unreadable}.`}
                {unreadable === WALK_INCOMPLETE && (
                  <Button size="sm" className="mt-2" disabled={walk.running} onClick={() => void startWalk(mount)}>
                    Finish the walk
                  </Button>
                )}
              </Notice>
            )}
            {disguised && <Notice tone="danger" title="Disguised file">{disguiseWhy(entry)}</Notice>}
            {Object.entries(entry.meta)
              .filter(([k]) => k.startsWith("recovery_note"))
              .map(([k, v]) => (
                <Notice key={k} tone="warn">{v}</Notice>
              ))}
            {isStomped(entry) && (
              <Notice tone="warn" title="Altered timestamps">
                $STANDARD_INFO times precede $FILE_NAME. See the Timestamps tab.
              </Notice>
            )}
            <KeyVal
              rows={[
                ["Path", entry.path || "-", { mono: true }],
                ["Kind", entry.kind],
                ["Content", entry.magic.present ? entry.magic.detected || "Unrecognised" : "Not checked"],
                ["Size", fmtBytes(entry.size), { mono: true }],
                ...(state !== "Live" && entry.total_bytes > 0
                  ? [["Recoverable", `${fmtBytes(entry.recovered_bytes)} of ${fmtBytes(entry.total_bytes)}`, { mono: true }] as [string, string, { mono: boolean }]]
                  : []),
                ["Modified", ts(entry.timestamps.modified), { mono: true }],
                ...(isFile && !unreadable ? [["Hashes", <Hashes key="h" mount={mount} entry={entry} source={source} />] as [string, React.ReactNode]] : []),
              ]}
            />
            {entry.allocated_ranges.length > 0 && (
              <details>
                <summary className="cursor-pointer text-[12.5px] font-semibold text-[var(--color-ink-2)]">
                  Extents ({entry.allocated_ranges.length})
                </summary>
                <div className="mono mt-2 max-h-28 overflow-auto text-[12px] text-[var(--color-ink-2)]">
                  {entry.allocated_ranges.map((r, i) => (
                    <div key={i}>{fmtHex(r.offset)} + {fmtBytes(r.len)}</div>
                  ))}
                </div>
              </details>
            )}
            {Object.keys(entry.meta).length > 0 && (
              <details>
                <summary className="cursor-pointer text-[12.5px] font-semibold text-[var(--color-ink-2)]">
                  Filesystem metadata ({Object.keys(entry.meta).length})
                </summary>
                <dl className="m-0 mt-2 grid gap-x-3 gap-y-1 text-[12px]" style={{ gridTemplateColumns: "auto minmax(0,1fr)" }}>
                  {Object.entries(entry.meta).map(([k, v]) => (
                    <div key={k} className="contents">
                      <dt className="text-[var(--color-muted)]">{k}</dt>
                      <dd className="mono m-0 break-all">{v}</dd>
                    </div>
                  ))}
                </dl>
              </details>
            )}
            {entry.magic.present && entry.magic.reasons.length > 0 && !disguised && (
              <p className="m-0 text-[12.5px] text-[var(--color-ink-2)]">{entry.magic.reasons.join(" ")}</p>
            )}
          </>
        )}
        {tab === "times" && <TimesTab entry={entry} />}
        {tab === "hex" &&
          (isFile && unreadable ? (
            <p className="m-0 text-[var(--color-muted)]">{`Content preview is unavailable: ${unreadable}.`}</p>
          ) : isFile ? (
            <Preview mount={mount} path={entry.path} source={source} size={entry.size} />
          ) : (
            <p className="m-0 text-[var(--color-muted)]">Only files have content to preview.</p>
          ))}
      </div>

      <div className="flex flex-wrap gap-2 border-t border-[var(--color-line-soft)] px-4.5 py-3.5">
        <Button variant="primary" className="flex-1" size="lg" onClick={recover} disabled={!isFile || saving || !!unreadable}>
          {saving ? "Exporting…" : state === "Live" ? "Export" : "Recover & export"}
        </Button>
        <Button
          size="lg"
          className="flex-1"
          aria-pressed={marked}
          icon={marked ? "check" : "bookmark"}
          onClick={() => {
            toggleBookmark(mount, entry);
            addLog(`${marked ? "Removed" : "Bookmarked"} ${entry.path}${marked ? " from the report" : " for the report"}`);
            toast.push(marked ? "Removed from report" : "Added to report", "success");
          }}
        >
          {marked ? "In report" : "Add to report"}
        </Button>
      </div>
    </aside>
  );
}
