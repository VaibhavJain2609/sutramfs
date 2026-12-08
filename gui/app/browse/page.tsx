"use client";

import { Suspense, useEffect, useMemo, useRef, useState } from "react";
import { useSearchParams } from "next/navigation";
import { useMounts, mountTitle } from "@/lib/mounts";
import { useWalk, useWorkspace } from "@/lib/workspace";
import { basename, fmtBytes, fmtCount, fmtTs } from "@/lib/format";
import {
  entryState, isDisguised, isGone, isStomped, STATE_STYLE, summarize,
} from "@/lib/findings";
import { exportEntries, type ListFormat } from "@/lib/exports";
import type { FsEntry } from "@/lib/types";
import {
  Button, Card, Empty, FindingCard, IconButton, inputCls, LinkButton, PageHeader, Pill,
  ProgressBar, Segmented, selectCls, Spinner, th, thFirst, theadRow,
} from "@/components/ui";
import { Icon } from "@/lib/icons";
import DirTree from "@/components/dir-tree";
import DetailPanel from "@/components/files/detail-panel";
import { WalkNotice } from "@/components/walk-notice";
import { pruneSelection, rowKey, selectedVisible } from "@/lib/selection";

const PAGE = 400;
type Filter = "All" | "Live" | "Deleted" | "Disguised" | "Altered";
type SortKey = "name" | "size" | "mtime" | "state";


function FilesInner() {
  const params = useSearchParams();
  const focus = params.get("focus");
  const q = params.get("q");
  const { mounts } = useMounts();
  const { volume, startWalk, stopWalk, ensureWalk } = useWorkspace();
  const mount = mounts.find((m) => m.id === volume);
  const walk = useWalk(volume);

  const [filter, setFilter] = useState<Filter>("All");
  const [kind, setKind] = useState("all");
  const [dir, setDir] = useState("");
  const [search, setSearch] = useState("");
  const [regex, setRegex] = useState(false);
  const [sortKey, setSortKey] = useState<SortKey>("name");
  const [asc, setAsc] = useState(true);
  const [shown, setShown] = useState(PAGE);
  const [checked, setChecked] = useState<Set<string>>(new Set());
  const [selected, setSelected] = useState<FsEntry | null>(null);
  const [showTree, setShowTree] = useState(true);
  const searchRef = useRef<HTMLInputElement>(null);

  // A volume's walk is cached for the whole session; start it on first visit.
  useEffect(() => {
    if (volume) ensureWalk(volume);
  }, [volume, ensureWalk]);

  useEffect(() => {
    setSelected(null);
    setChecked(new Set());
    setDir("");
  }, [volume]);

  useEffect(() => {
    if (!focus || !walk.entries.length) return;
    const hit = walk.entries.find((e) => e.path === focus);
    if (hit) {
      setSelected(hit);
      setSearch(basename(focus));
    }
  }, [focus, walk.entries]);

  useEffect(() => {
    if (q) setSearch(q);
  }, [q]);

  const entries = walk.entries;
  const stats = useMemo(() => summarize(entries), [entries]);

  const scoped = useMemo(() => {
    if (!dir) return entries;
    return entries.filter((e) => e.path.startsWith(dir + "/"));
  }, [entries, dir]);

  const filtered = useMemo(() => {
    let list = scoped;
    if (filter === "Live") list = list.filter((e) => !isGone(e));
    else if (filter === "Deleted") list = list.filter(isGone);
    else if (filter === "Disguised") list = list.filter(isDisguised);
    else if (filter === "Altered") list = list.filter(isStomped);
    if (kind !== "all") list = list.filter((e) => e.kind === kind);
    if (search) {
      if (regex) {
        try {
          const re = new RegExp(search, "i");
          list = list.filter((e) => re.test(e.path));
        } catch {
          /* invalid regex: leave unfiltered, the input shows the error */
        }
      } else {
        const f = search.toLowerCase();
        list = list.filter((e) => e.path.toLowerCase().includes(f));
      }
    }
    const d = asc ? 1 : -1;
    return [...list].sort((a, b) => {
      switch (sortKey) {
        case "size":
          return (a.size - b.size) * d;
        case "mtime":
        {
          // Present timestamps (including a zeroed 1970 epoch) sort by value;
          // entries with no timestamp at all always go last.
          const am = a.timestamps.modified, bm = b.timestamps.modified;
          if (am.has_value !== bm.has_value) return am.has_value ? -1 : 1;
          return ((am.unix_nanos || 0) - (bm.unix_nanos || 0)) * d;
        }
        case "state":
          return entryState(a).localeCompare(entryState(b)) * d;
        default:
          return (a.name || a.path).localeCompare(b.name || b.path) * d;
      }
    });
  }, [scoped, filter, kind, search, regex, sortKey, asc]);

  const regexBad = useMemo(() => {
    if (!regex || !search) return false;
    try {
      new RegExp(search);
      return false;
    } catch {
      return true;
    }
  }, [regex, search]);

  const visible = filtered.slice(0, shown);

  // A filter/search/folder change drops checked rows that are now hidden.
  useEffect(() => {
    setChecked((c) => pruneSelection(c, filtered));
  }, [filtered]);
  const selIdx = selected ? filtered.indexOf(selected) : -1;

  useEffect(() => setShown(PAGE), [filter, kind, dir, search, regex]);

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      const t = e.target as HTMLElement;
      if (t.tagName === "INPUT" || t.tagName === "TEXTAREA" || t.tagName === "SELECT") return;
      if (e.metaKey || e.ctrlKey) return;
      if (e.key === "/") {
        e.preventDefault();
        searchRef.current?.focus();
      } else if ((e.key === "j" || e.key === "k") && filtered.length) {
        const next = e.key === "j" ? Math.min(selIdx + 1, filtered.length - 1) : Math.max(selIdx - 1, 0);
        setSelected(filtered[next]);
      } else if (e.key === "Escape") {
        setSelected(null);
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [filtered, selIdx]);

  const sortBy = (k: SortKey) => {
    if (sortKey === k) setAsc((a) => !a);
    else {
      setSortKey(k);
      setAsc(k === "name");
    }
  };
  const sortHead = (k: SortKey, label: string, first = false) => (
    <th className={first ? thFirst : th} aria-sort={sortKey === k ? (asc ? "ascending" : "descending") : "none"}>
      <button type="button" onClick={() => sortBy(k)} className="cursor-pointer border-0 bg-transparent p-0 font-medium text-inherit">
        {label}
        {sortKey === k ? (asc ? " ↑" : " ↓") : ""}
      </button>
    </th>
  );

  const pickCard = (f: Filter) => setFilter((cur) => (cur === f ? "All" : f));
  // Export only rows that are checked AND pass the current filter/search;
  // the selection is re-validated whenever the filter changes, so the
  // "N selected" count is exactly what an export writes.
  const toExport = useMemo(() => selectedVisible(filtered, checked), [filtered, checked]);

  if (!mount) {
    return (
      <div className="px-7 py-6">
        <PageHeader title="Files" />
        <Card className="mt-5">
          <Empty
            icon="hard-drive"
            title="No volume mounted"
            hint="Add an evidence image, confirm write protection, and mount a volume to browse its files."
            action={<LinkButton href="/" variant="primary">Add evidence</LinkButton>}
          />
        </Card>
      </div>
    );
  }

  const title = dir ? basename(dir) : mount.info?.label ? `${mount.info.label}` : "All files";
  const elapsed = walk.running ? Math.round((Date.now() - walk.startedAt) / 1000) : 0;

  return (
    <div className="flex flex-wrap items-start">
      <div className="flex min-w-0 flex-[999_1_560px] flex-col gap-5 px-7 py-6">
        <PageHeader
          title={title}
          sub={
            <>
              {mount.fs_type.toUpperCase()} · {mountTitle(mount)} · parsed by sutram-{mount.parser}
              {mount.options ? ` in ${mount.options.strict ? "strict" : "lenient"} mode` : ""}
              {dir && <span className="mono"> · {dir}</span>}
            </>
          }
          right={
            walk.running ? (
              <Button icon="stop" onClick={() => stopWalk(volume)}>Stop walk</Button>
            ) : (
              <Button icon="refresh" onClick={() => startWalk(volume)}>Walk again</Button>
            )
          }
        />

        {walk.running && (
          <div className="flex items-center gap-3 text-[12.5px] text-[var(--color-muted)]" role="status">
            <ProgressBar indeterminate className="max-w-[240px]" label="Walking volume" />
            Walking the volume · {fmtCount(entries.length)} entries · {elapsed} s
          </div>
        )}
        <WalkNotice id={volume} walk={walk} />

        <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-3">
          <FindingCard
            tone="var(--color-mismatch)"
            label="Disguised files"
            n={fmtCount(stats.disguised)}
            sub={mount.options?.check_magic === false ? "Content checks were off at mount" : "Extension does not match content"}
            active={filter === "Disguised"}
            onClick={() => pickCard("Disguised")}
          />
          <FindingCard
            tone="var(--color-deleted)"
            label="Deleted or orphaned"
            n={fmtCount(stats.deleted + stats.orphan + stats.remnant)}
            sub={`${fmtCount(stats.intact)} fully recoverable`}
            active={filter === "Deleted"}
            onClick={() => pickCard("Deleted")}
          />
          <FindingCard
            tone="var(--color-orphan)"
            label="Altered timestamps"
            n={stats.siFnAvailable ? fmtCount(stats.stomped) : "n/a"}
            sub={stats.siFnAvailable ? "$SI earlier than $FN" : `Needs $SI/$FN pairs; not available for ${mount.fs_type.toUpperCase()}`}
            active={filter === "Altered"}
            onClick={() => pickCard("Altered")}
            disabled={!stats.siFnAvailable}
          />
        </div>

        <div className="flex flex-wrap items-start gap-4">
          {showTree && entries.length > 0 && (
            <nav aria-label="Folders" className="max-h-[70vh] w-full shrink-0 overflow-auto rounded-xl border border-[var(--color-line)] bg-white p-2 md:w-[220px]">
              <div className="flex items-center justify-between px-1.5 pb-1 text-[11.5px] font-semibold text-[var(--color-muted)]">
                Folders
                {dir && (
                  <button type="button" onClick={() => setDir("")} className="cursor-pointer border-0 bg-transparent text-[12px] font-medium text-[var(--color-accent)]">
                    Show all
                  </button>
                )}
              </div>
              <DirTree entries={entries} selected={dir} onSelect={setDir} />
            </nav>
          )}

          <section aria-label="File list" className="min-w-0 flex-1 overflow-hidden rounded-xl border border-[var(--color-line)] bg-white">
            <div className="flex flex-wrap items-center gap-2.5 border-b border-[var(--color-line)] px-4 py-3">
              <IconButton label={showTree ? "Hide folders" : "Show folders"} icon="list" onClick={() => setShowTree((s) => !s)} />
              <Segmented<Filter>
                label="Filter"
                value={filter}
                onChange={setFilter}
                options={[
                  { value: "All", label: "All" },
                  { value: "Live", label: "Live" },
                  { value: "Deleted", label: "Deleted" },
                  { value: "Disguised", label: "Disguised" },
                ]}
              />
              <select aria-label="Kind" className={selectCls} value={kind} onChange={(e) => setKind(e.target.value)}>
                <option value="all">Any kind</option>
                <option value="file">Files</option>
                <option value="directory">Folders</option>
                <option value="symlink">Symlinks</option>
                <option value="other">Other</option>
              </select>
              <div className="flex items-center gap-1">
                <input
                  ref={searchRef}
                  aria-label="Filter paths"
                  aria-invalid={regexBad}
                  className={`${inputCls} w-48`}
                  placeholder="Filter paths  /"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  style={regexBad ? { borderColor: "var(--color-mismatch)" } : undefined}
                />
                <button
                  type="button"
                  aria-pressed={regex}
                  onClick={() => setRegex((r) => !r)}
                  title="Treat the filter as a regular expression"
                  className="mono min-h-[36px] cursor-pointer rounded-lg border px-2 text-[12px]"
                  style={{
                    borderColor: regex ? "var(--color-accent)" : "var(--color-line-strong)",
                    background: regex ? "var(--color-sel)" : "#fff",
                    color: regex ? "var(--color-accent-hover)" : "var(--color-muted)",
                  }}
                >
                  .*
                </button>
              </div>
              <span className="ml-auto text-[12.5px] text-[var(--color-muted)]">
                {fmtCount(filtered.length)} of {fmtCount(entries.length)} entries
              </span>
            </div>

            {toExport.length > 0 && (
              <div className="flex flex-wrap items-center gap-2 border-b border-[var(--color-line)] bg-[var(--color-sel-soft)] px-4 py-2 text-[12.5px]">
                <span className="font-semibold">{fmtCount(toExport.length)} selected</span>
                <span className="text-[var(--color-muted)]">Export list as</span>
                {(["csv", "json", "bodyfile"] as ListFormat[]).map((f) => (
                  <Button key={f} size="sm" onClick={() => exportEntries(toExport, f)}>
                    {f.toUpperCase()}
                  </Button>
                ))}
                <Button size="sm" variant="ghost" onClick={() => setChecked(new Set())} className="ml-auto">
                  Clear selection
                </Button>
              </div>
            )}

            <div className="overflow-x-auto">
              <table className="w-full min-w-[680px] border-collapse">
                <thead>
                  <tr className={theadRow}>
                    <th className={thFirst} style={{ width: 28 }}>
                      <input
                        type="checkbox"
                        aria-label="Select all shown entries"
                        className="h-4 w-4 accent-[var(--color-accent)]"
                        checked={visible.length > 0 && visible.every((e) => checked.has(rowKey(e)))}
                        onChange={(ev) => {
                          const next = new Set(checked);
                          for (const e of visible) {
                            if (ev.target.checked) next.add(rowKey(e));
                            else next.delete(rowKey(e));
                          }
                          setChecked(next);
                        }}
                      />
                    </th>
                    {sortHead("name", "Name")}
                    {sortHead("state", "Status")}
                    <th className={th}>Content</th>
                    {sortHead("size", "Size")}
                    {sortHead("mtime", "Modified (UTC)")}
                  </tr>
                </thead>
                <tbody>
                  {visible.map((e) => {
                    const k = rowKey(e);
                    const on = selected === e;
                    const st = entryState(e);
                    const s = STATE_STYLE[st];
                    const dis = isDisguised(e);
                    return (
                      <tr
                        key={k}
                        onClick={() => setSelected(on ? null : e)}
                        aria-selected={on}
                        className="cursor-pointer border-t border-[var(--color-line-soft)] hover:bg-[var(--color-hover)]"
                        style={{
                          background: on ? "var(--color-sel)" : undefined,
                          boxShadow: on ? "inset 3px 0 0 var(--color-accent)" : undefined,
                        }}
                      >
                        <td className="px-4 py-2.5" onClick={(ev) => ev.stopPropagation()}>
                          <input
                            type="checkbox"
                            aria-label={`Select ${e.name || e.path}`}
                            className="h-4 w-4 accent-[var(--color-accent)]"
                            checked={checked.has(k)}
                            onChange={() => {
                              const next = new Set(checked);
                              if (next.has(k)) next.delete(k);
                              else next.add(k);
                              setChecked(next);
                            }}
                          />
                        </td>
                        <td className="max-w-[300px] px-2 py-2.5">
                          <button
                            type="button"
                            className="block w-full cursor-pointer truncate border-0 bg-transparent p-0 text-left font-medium text-[var(--color-ink)]"
                            title={e.path}
                            onClick={(ev) => {
                              ev.stopPropagation();
                              setSelected(on ? null : e);
                            }}
                          >
                            {e.kind === "directory" && (
                              <Icon name="folder" size={13} className="mr-1.5 inline align-[-2px] text-[var(--color-muted)]" />
                            )}
                            {e.name || e.path || "(record)"}
                          </button>
                          {(search || filter !== "All") && (
                            <span className="mono block truncate text-[11.5px] text-[var(--color-muted)]">{e.path}</span>
                          )}
                        </td>
                        <td className="px-2 py-2.5">
                          {e.error ? (
                            <Pill color="var(--color-mismatch)" bg="var(--color-mismatch-bg)">Error</Pill>
                          ) : (
                            <Pill color={s.color} bg={s.bg}>{st}</Pill>
                          )}
                          {isStomped(e) && (
                            <span className="ml-1.5 text-[11.5px] font-semibold text-[var(--color-orphan)]" title={e.meta.timestomp_suspect}>
                              times altered
                            </span>
                          )}
                        </td>
                        <td
                          className="max-w-[170px] truncate px-2 py-2.5"
                          title={e.magic.detected}
                          style={{ color: dis ? "var(--color-mismatch)" : "var(--color-ink-2)", fontWeight: dis ? 600 : 400 }}
                        >
                          {e.magic.present ? (e.magic.detected || "Unrecognised") + (dis ? " · disguised" : "") : e.kind === "file" ? "-" : ""}
                        </td>
                        <td className="mono px-2 py-2.5 text-[12.5px] text-[var(--color-muted)]">
                          {e.kind === "directory" ? "" : fmtBytes(e.size)}
                        </td>
                        <td className="mono px-2 py-2.5 pr-4 text-[12.5px] whitespace-nowrap text-[var(--color-muted)]">
                          {fmtTs(e.timestamps.modified.unix_nanos, e.timestamps.modified.has_value)}
                        </td>
                      </tr>
                    );
                  })}
                </tbody>
              </table>
            </div>
            {filtered.length > shown && (
              <div className="border-t border-[var(--color-line-soft)] p-3 text-center">
                <Button size="sm" onClick={() => setShown((s) => s + PAGE * 2)}>
                  Show more ({fmtCount(filtered.length - shown)} remaining)
                </Button>
              </div>
            )}
            {!walk.running && entries.length === 0 && !walk.err && (
              <Empty icon="folder-open" title="No entries yet" hint="The walk has not produced any entries for this volume." />
            )}
            {walk.running && entries.length === 0 && (
              <div className="flex items-center justify-center gap-2 p-10 text-[var(--color-muted)]">
                <Spinner /> Reading the filesystem…
              </div>
            )}
            {entries.length > 0 && filtered.length === 0 && (
              <Empty
                icon="search"
                title="Nothing matches"
                hint="No entries match the current filter, kind and folder."
                action={
                  <Button size="sm" onClick={() => { setFilter("All"); setKind("all"); setSearch(""); setDir(""); }}>
                    Reset filters
                  </Button>
                }
              />
            )}
          </section>
        </div>
      </div>

      {selected && (
        <div className="w-full px-7 pb-6 xl:sticky xl:top-[81px] xl:mt-6 xl:mr-6 xl:w-auto xl:max-w-[400px] xl:flex-[1_1_340px] xl:px-0">
          <DetailPanel entry={selected} onClose={() => setSelected(null)} />
        </div>
      )}
    </div>
  );
}

export default function FilesPage() {
  return (
    <Suspense>
      <FilesInner />
    </Suspense>
  );
}
