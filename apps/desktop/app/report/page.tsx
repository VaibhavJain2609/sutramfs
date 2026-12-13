"use client";

import { useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import { useMounts, mountTitle } from "@/lib/mounts";
import { useAllEntries, useWorkspace, walkStatus } from "@/lib/workspace";
import { saveBlob } from "@/lib/download";
import { caseKey } from "@/lib/case";
import { errMsg, fmtBytes, fmtCount, fmtHex, fmtTs } from "@/lib/format";
import { disguiseWhy, entryState, isDisguised, isStomped, summarize } from "@/lib/findings";
import { reportHtml, type Block, type Section } from "@/lib/report";
import {
  Button, ComingSoon, Field, KeyVal, LinkButton, PageHeader, Segmented, selectCls, Spinner,
} from "@/components/ui";

type Fmt = "PDF" | "HTML" | "JSON";
const MAX_ROWS = 200;

function tsOf(n: number | undefined) {
  return n ? fmtTs(n, true) : "-";
}

export default function ReportPage() {
  const { mounts } = useMounts();
  const { walks, startWalk, bookmarks, exports, log, carve, remnants, addLog, caseId, clearCaseData } = useWorkspace();
  // Report notes are per case: keyed by a hash of the mounted image set.
  const SUMMARY_KEY = caseKey(caseId, "report-summary");
  const OFF_KEY = caseKey(caseId, "report-off");
  const entries = useAllEntries();
  const stats = useMemo(() => summarize(entries), [entries]);
  const [summary, setSummary] = useState("");
  const [off, setOff] = useState<Record<string, boolean>>({});
  const [fmt, setFmt] = useState<Fmt>("PDF");
  const [hashes, setHashes] = useState<Record<string, string>>({});
  const [hashing, setHashing] = useState(false);
  const [hashErr, setHashErr] = useState<string | null>(null);
  const [armClear, setArmClear] = useState(false);
  const today = useMemo(() => new Date().toISOString().slice(0, 10), []);

  useEffect(() => {
    setHashes({});
    if (!caseId) {
      setSummary("");
      setOff({});
      return;
    }
    setSummary(localStorage.getItem(SUMMARY_KEY) ?? "");
    try {
      setOff(JSON.parse(localStorage.getItem(OFF_KEY) ?? "{}"));
    } catch {
      setOff({});
    }
  }, [caseId, SUMMARY_KEY, OFF_KEY]);

  const saveSummary = (v: string) => {
    setSummary(v);
    if (!caseId) return;
    try {
      localStorage.setItem(SUMMARY_KEY, v);
    } catch {
      /* ignore */
    }
  };
  const toggle = (k: string) => {
    const next = { ...off, [k]: !off[k] };
    setOff(next);
    if (!caseId) return;
    try {
      localStorage.setItem(OFF_KEY, JSON.stringify(next));
    } catch {
      /* ignore */
    }
  };

  // A stopped or failed walk is "incomplete" (partial counts), not "not started".
  const notStarted = mounts.filter((m) => walkStatus(walks[m.id]) === "not-started");
  const incomplete = mounts.filter((m) => walkStatus(walks[m.id]) === "incomplete");
  const unwalked = [...notStarted, ...incomplete];
  const incompleteN = incomplete.length;
  const walking = mounts.some((m) => walks[m.id]?.running);

  const hashBookmarks = async () => {
    setHashing(true);
    setHashErr(null);
    const out: Record<string, string> = { ...hashes };
    // One unreadable item must not stop the rest: record each failure and go on.
    const failed: string[] = [];
    let ok = 0;
    try {
      for (const b of bookmarks) {
        if (b.entry.kind !== "file" || out[b.key]) continue;
        try {
          const h = await api.hash(b.mount, b.path);
          if (typeof h.sha256 === "string") {
            out[b.key] = h.sha256 + (h.bytes !== b.entry.size ? ` (${fmtBytes(h.bytes)} of ${fmtBytes(b.entry.size)} readable)` : "");
            ok++;
          }
        } catch (e) {
          failed.push(`${b.name}: ${errMsg(e)}`);
        }
        setHashes({ ...out });
      }
      addLog(`Hashed ${ok} bookmarked items for the report${failed.length ? ` (${failed.length} failed)` : ""}`);
      if (failed.length) setHashErr(`${failed.length} could not be hashed. ${failed.slice(0, 3).join(" · ")}${failed.length > 3 ? " …" : ""}`);
    } finally {
      setHashing(false);
    }
  };

  const sections = useMemo<Section[]>(() => {
    const images = [...new Set(mounts.map((m) => m.image))];
    const findings: Block[] = [];
    if (entries.length) {
      findings.push({
        kind: "kv",
        rows: [
          ["Entries examined", incompleteN ? `${fmtCount(stats.total)} (partial: ${incompleteN} walk${incompleteN > 1 ? "s" : ""} incomplete)` : fmtCount(stats.total)],
          ["Deleted or orphaned", `${fmtCount(stats.deleted + stats.orphan + stats.remnant)} (${fmtCount(stats.intact)} fully recoverable)`],
          ["Disguised files", fmtCount(stats.disguised)],
          ["Altered timestamps", stats.siFnAvailable ? fmtCount(stats.stomped) : "not applicable (no $SI/$FN pairs)"],
          ...(carve ? [["Signature carve hits", fmtCount(carve.hits.length)] as [string, string]] : []),
          ...(remnants ? [["Record remnants", fmtCount(remnants.records.length)] as [string, string]] : []),
        ],
      });
    } else
      findings.push({
        kind: "p",
        text: incompleteN
          ? "Walks were stopped or failed before reading any entries, so no counts are available."
          : "No volume has been walked yet, so no counts are available.",
        muted: true,
      });
    if (bookmarks.length) {
      findings.push({
        kind: "table",
        head: ["Item", "State", "Observation", "Location"],
        rows: bookmarks.map((b) => [
          b.path,
          entryState(b.entry),
          isDisguised(b.entry) ? disguiseWhy(b.entry) : isStomped(b.entry) ? "$SI timestamps earlier than $FN" : b.entry.magic.detected || b.entry.kind,
          `${fmtHex(b.entry.disk_offset)} · record #${b.entry.entry_id}`,
        ]),
      });
    } else findings.push({ kind: "p", text: "No items bookmarked. Use “Add to report” on the Files page.", muted: true });
    const disguised = entries.filter(isDisguised);
    if (disguised.length)
      findings.push({
        kind: "table",
        head: ["Disguised file", "Named as", "Content is", "Severity"],
        rows: disguised.slice(0, MAX_ROWS).map((e) => [e.path, e.magic.declared, e.magic.detected, e.magic.severity]),
        more: Math.max(0, disguised.length - MAX_ROWS),
      });

    const tl = bookmarks
      .flatMap((b) =>
        (["created", "modified", "changed", "deleted"] as const)
          .filter((k) => b.entry.timestamps[k].has_value)
          .map((k) => ({ t: b.entry.timestamps[k].unix_nanos, what: k, path: b.path })),
      )
      .sort((a, b) => a.t - b.t);

    return [
      {
        k: "sum",
        label: "Summary",
        note: "Written by you",
        blocks: [{ kind: "p", text: summary.trim() || "[Add your conclusions in the summary box.]", muted: !summary.trim() }],
      },
      {
        k: "coc",
        label: "Evidence and chain of custody",
        note: "Required",
        locked: true,
        blocks: images.length
          ? [
              {
                kind: "table",
                head: ["Evidence", "Volume", "Filesystem", "Window"],
                rows: mounts.map((m) => [m.image, mountTitle(m), `${m.fs_type} (${m.parser})`, `offset ${m.offset}, length ${m.length || "to end"}`]),
              },
              { kind: "p", text: "Evidence was opened through read-only handles (software protection; no hardware write blocker is recorded). Image integrity was not verified against an acquisition hash: that check is not available in this version.", muted: true },
            ]
          : [{ kind: "p", text: "No evidence mounted.", muted: true }],
      },
      {
        k: "meth",
        label: "Method",
        note: "Required",
        locked: true,
        blocks: [
          {
            kind: "p",
            text: `Parsed read-only with SUTRAM-FS (${[...new Set(mounts.map((m) => `sutram-${m.parser}`))].join(", ") || "no parser yet"}). ${
              mounts.some((m) => m.options)
                ? mounts.map((m) => `${mountTitle(m)}: ${m.options?.strict ? "strict" : "lenient"} mode, content checks ${m.options?.check_magic === false ? "off" : "on"}, orphans ${m.options?.include_orphans === false ? "excluded" : "included"}.`).join(" ")
                : ""
            } Journals were read as evidence, not replayed.`,
          },
        ],
      },
      { k: "find", label: "Findings", note: `${bookmarks.length} bookmark${bookmarks.length === 1 ? "" : "s"}`, blocks: findings },
      {
        k: "tl",
        label: "Timeline excerpt",
        note: tl.length ? `${tsOf(tl[0].t).slice(0, 16)} to ${tsOf(tl[tl.length - 1].t).slice(0, 16)}` : "From bookmarks",
        blocks: tl.length
          ? [{ kind: "table", head: ["Time (UTC)", "Event", "Item"], rows: tl.slice(0, MAX_ROWS).map((e) => [tsOf(e.t), e.what, e.path]), more: Math.max(0, tl.length - MAX_ROWS) }]
          : [{ kind: "p", text: "Bookmark items to include their timestamps here.", muted: true }],
      },
      {
        k: "rec",
        label: "Recovered files",
        note: `${exports.length} file${exports.length === 1 ? "" : "s"} exported`,
        blocks: exports.length
          ? [{ kind: "table", head: ["File", "Bytes", "SHA-256", "Exported"], rows: exports.map((x) => [x.path, fmtCount(x.bytes), x.sha256 ?? "see manifest", new Date(x.t).toISOString().replace("T", " ").slice(0, 19)]) }]
          : [{ kind: "p", text: "No files exported in this session.", muted: true }],
      },
      {
        k: "app",
        label: "Appendix: hashes",
        note: "Generated",
        blocks: bookmarks.some((b) => hashes[b.key]) || exports.some((x) => x.sha256)
          ? [
              {
                kind: "table",
                head: ["Item", "SHA-256"],
                rows: [
                  ...bookmarks.filter((b) => hashes[b.key]).map((b) => [b.path, hashes[b.key]]),
                  ...exports.filter((x) => x.sha256).map((x) => [x.path, x.sha256!]),
                ],
              },
            ]
          : [{ kind: "p", text: "Compute hashes of bookmarked items with the button on the right.", muted: true }],
      },
      {
        k: "log",
        label: "Session log",
        note: `${log.length} actions`,
        blocks: log.length
          ? [{ kind: "table", head: ["Time", "Action"], rows: [...log].reverse().map((l) => [new Date(l.t).toISOString().replace("T", " ").slice(0, 19), l.what]) }]
          : [{ kind: "p", text: "No actions recorded.", muted: true }],
      },
    ];
  }, [mounts, entries, stats, bookmarks, summary, exports, hashes, log, carve, remnants, incompleteN]);

  const included = sections.filter((s) => s.locked || !off[s.k]);
  const title = `Examination report · ${today}`;
  const sub = `Prepared with SUTRAM-FS · ${today} · examiner not recorded`;

  const doExport = () => {
    addLog(`Exported the report as ${fmt}`);
    if (fmt === "PDF") window.print();
    else if (fmt === "HTML") saveBlob(`sutram-report-${today}.html`, reportHtml(title, sub, included), "text/html");
    else saveBlob(`sutram-report-${today}.json`, JSON.stringify({ title, generated: new Date().toISOString(), sections: included, bookmarks, exports }, null, 2), "application/json");
  };

  return (
    <div className="flex flex-wrap items-start gap-5 px-7 py-6">
      <section aria-label="Report contents" className="no-print flex flex-[0_1_260px] flex-col gap-2.5">
        <PageHeader title="Report" sub="Choose what goes in. The preview updates as you go." />
        {unwalked.length > 0 && (
          <Button size="sm" onClick={() => unwalked.forEach((m) => void startWalk(m.id))} disabled={walking}>
            {notStarted.length > 0 && `Analyse ${notStarted.length} volume${notStarted.length > 1 ? "s" : ""}`}
            {notStarted.length > 0 && incomplete.length > 0 && " · "}
            {incomplete.length > 0 && `Finish ${incomplete.length} incomplete walk${incomplete.length > 1 ? "s" : ""}`}
            {" for counts"}
          </Button>
        )}
        {walking && <span className="flex items-center gap-2 text-[12px] text-[var(--color-muted)]"><Spinner size={11} /> Walking…</span>}
        {sections.map((s) => {
          const on = s.locked || !off[s.k];
          return (
            <label
              key={s.k}
              className="flex cursor-pointer items-center gap-2.5 rounded-[10px] border bg-white px-3 py-2.5"
              style={{ borderColor: on ? "var(--color-accent-soft)" : "var(--color-line)", cursor: s.locked ? "default" : "pointer" }}
            >
              <input type="checkbox" checked={on} disabled={s.locked} onChange={() => toggle(s.k)} className="h-4 w-4 accent-[var(--color-accent)]" />
              <span className="flex flex-col">
                <span className="font-medium">{s.label}</span>
                <span className="text-[12px] text-[var(--color-muted)]">{s.locked ? "Required" : s.note}</span>
              </span>
            </label>
          );
        })}
        <Field label="Summary (your conclusions)" className="mt-2">
          <textarea
            value={summary}
            onChange={(e) => saveSummary(e.target.value)}
            rows={6}
            className="rounded-lg border border-[var(--color-line-strong)] bg-white p-2.5 text-[13px] text-[var(--color-ink)] outline-none focus:border-[var(--color-accent)]"
            placeholder="What happened, in your words."
          />
        </Field>
      </section>

      <section
        aria-label="Preview"
        className="print-area min-w-0 flex-[1_1_440px] rounded border border-[var(--color-line)] bg-white px-12 py-11 leading-[1.6] shadow-[0_4px_16px_rgba(22,27,34,0.08)]"
        style={{ fontFamily: "var(--font-serif)" }}
      >
        <div className="text-[11.5px] tracking-[0.1em] text-[var(--color-muted)]" style={{ fontFamily: "var(--font-sans)" }}>
          FORENSIC EXAMINATION REPORT
        </div>
        <div className="mt-1.5 text-[24px] font-semibold">{title}</div>
        <div className="mt-1 text-[13px] text-[var(--color-ink-2)]">{sub}</div>
        <div className="my-5 h-px bg-[var(--color-line)]" />
        {included.map((s, i) => (
          <div key={s.k} className="mb-4.5">
            <div className="text-[15px] font-semibold">{i + 1}. {s.label}</div>
            <div className="mt-1 flex flex-col gap-2 text-[13px] text-[var(--color-ink-2)]">
              {s.blocks.map((b, j) =>
                b.kind === "p" ? (
                  <p key={j} className="m-0 whitespace-pre-wrap" style={{ color: b.muted ? "var(--color-muted)" : undefined }}>{b.text}</p>
                ) : b.kind === "kv" ? (
                  <KeyVal key={j} labelWidth={180} rows={b.rows.map(([k, v]) => [k, v])} className="text-[13px]" />
                ) : (
                  <div key={j} className="overflow-x-auto">
                    <table className="w-full border-collapse text-[12px]" style={{ fontFamily: "var(--font-sans)" }}>
                      <thead>
                        <tr>{b.head.map((h) => <th key={h} className="border-b border-[var(--color-line)] px-2 py-1 text-left font-medium text-[var(--color-muted)]">{h}</th>)}</tr>
                      </thead>
                      <tbody>
                        {b.rows.map((r, k) => (
                          <tr key={k}>{r.map((c, l) => <td key={l} className="mono border-b border-[var(--color-line-soft)] px-2 py-1 align-top [overflow-wrap:anywhere]">{c}</td>)}</tr>
                        ))}
                      </tbody>
                    </table>
                    {b.more ? <p className="m-0 mt-1 text-[12px] text-[var(--color-muted)]">…and {fmtCount(b.more)} more (full list in the JSON export)</p> : null}
                  </div>
                ),
              )}
            </div>
          </div>
        ))}
      </section>

      <aside aria-label="Export" className="no-print flex flex-[0_1_270px] flex-col gap-3.5 rounded-[14px] border border-[var(--color-line)] bg-white p-4.5">
        <div className="text-[15px] font-semibold">Export</div>
        <KeyVal
          labelWidth={90}
          className="text-[12.5px]"
          rows={[
            ["Audit trail", <span key="a" className="inline-flex items-center gap-1.5 text-[var(--color-muted)]">Session log only <ComingSoon>signed soon</ComingSoon></span>],
            ["Entries", `${log.length} actions`],
            ["Bookmarks", String(bookmarks.length)],
          ]}
        />
        <Button size="sm" onClick={hashBookmarks} disabled={hashing || !bookmarks.length}>
          {hashing ? "Hashing…" : "Compute hashes of bookmarks"}
        </Button>
        {hashErr && <span className="text-[12px] text-[var(--color-mismatch)]">{hashErr}</span>}
        <Button
          size="sm"
          variant="ghost"
          title="Removes this case's bookmarks, report summary, section choices and the recent-images list from this computer"
          onBlur={() => setArmClear(false)}
          onClick={() => {
            // Two-step confirm (native confirm() is not reliable in the webview).
            if (!armClear) {
              setArmClear(true);
              return;
            }
            setArmClear(false);
            clearCaseData();
            setSummary("");
            setOff({});
            setHashes({});
            addLog("Cleared stored case data");
          }}
        >
          {armClear ? "Click again to clear case data" : "Clear case data"}
        </Button>
        <Field label="Signing key" hint="Report signing is not available yet.">
          <select className={selectCls} disabled value="">
            <option value="">No signing keys</option>
          </select>
        </Field>
        <Segmented<Fmt>
          label="Format"
          value={fmt}
          onChange={setFmt}
          className="w-full"
          options={[{ value: "PDF", label: "PDF" }, { value: "HTML", label: "HTML" }, { value: "JSON", label: "JSON" }]}
        />
        <Button variant="primary" size="lg" onClick={doExport} disabled={!mounts.length}>
          Export {fmt}
        </Button>
        <p className="m-0 text-[12px] leading-[1.5] text-[var(--color-muted)]">
          {fmt === "PDF" ? "Opens the print dialog; choose “Save as PDF”." : fmt === "HTML" ? "A standalone HTML file of the preview." : "Every section plus bookmarks and export records as data."}{" "}
          The export is not signed, so later changes are not detectable.
        </p>
        {!mounts.length && <LinkButton href="/" size="sm">Add evidence first</LinkButton>}
      </aside>
    </div>
  );
}
