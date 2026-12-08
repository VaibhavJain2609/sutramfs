"use client";

import { useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import { useMounts, mountTitle } from "@/lib/mounts";
import { useAllEntries, useWorkspace, walkStatus } from "@/lib/workspace";
import { basename, errMsg, fmtBytes, fmtCount } from "@/lib/format";
import { summarize } from "@/lib/findings";
import type { Partition } from "@/lib/types";
import {
  Button, Card, ComingSoon, Empty, FindingCard, LinkButton, PageHeader, selectCls, Spinner,
  th, thFirst, theadRow, tr,
} from "@/components/ui";
import { DiskLayout } from "@/components/evidence/probe-results";

function fmtClock(t: number) {
  return new Date(t).toLocaleTimeString("en-GB", { hour: "2-digit", minute: "2-digit" });
}

export default function OverviewPage() {
  const { mounts } = useMounts();
  const { walks, startWalk, log, carve, remnants } = useWorkspace();
  const entries = useAllEntries();
  const stats = useMemo(() => summarize(entries), [entries]);

  const images = useMemo(() => [...new Set(mounts.map((m) => m.image))], [mounts]);
  const [layoutImage, setLayoutImage] = useState("");
  const [parts, setParts] = useState<Partition[] | null>(null);
  const [partsErr, setPartsErr] = useState<string | null>(null);
  const [partsLoading, setPartsLoading] = useState(false);

  useEffect(() => {
    if (!layoutImage && images.length) setLayoutImage(images[0]);
  }, [images, layoutImage]);

  useEffect(() => {
    if (!layoutImage) return;
    let cancelled = false;
    setPartsLoading(true);
    setPartsErr(null);
    api
      .parts(layoutImage)
      .then((r) => !cancelled && setParts(r.partitions))
      .catch((e) => !cancelled && setPartsErr(errMsg(e)))
      .finally(() => !cancelled && setPartsLoading(false));
    return () => {
      cancelled = true;
    };
  }, [layoutImage]);

  // A stopped or failed walk is "incomplete" (partial counts), not "not started".
  const notStarted = mounts.filter((m) => walkStatus(walks[m.id]) === "not-started");
  const incomplete = mounts.filter((m) => walkStatus(walks[m.id]) === "incomplete");
  const unwalked = [...notStarted, ...incomplete];
  const walking = mounts.some((m) => walks[m.id]?.running);
  const anyWalked = mounts.some((m) => walks[m.id]?.entries.length);
  const carved = (carve?.hits.length ?? 0) + (remnants?.records.length ?? 0);
  const pending = anyWalked ? undefined : "Walk volumes to count";

  return (
    <div className="flex flex-col gap-5 px-7 py-6">
      <PageHeader
        title="Session overview"
        sub={
          <span className="inline-flex flex-wrap items-center gap-2">
            Examiner and case details <ComingSoon />
          </span>
        }
        right={
          <>
            {unwalked.length > 0 && (
              <Button onClick={() => unwalked.forEach((m) => void startWalk(m.id))} disabled={walking}>
                {notStarted.length > 0 && `Analyse ${notStarted.length} volume${notStarted.length > 1 ? "s" : ""}`}
                {notStarted.length > 0 && incomplete.length > 0 && " · "}
                {incomplete.length > 0 && `Finish ${incomplete.length} incomplete walk${incomplete.length > 1 ? "s" : ""}`}
              </Button>
            )}
            <LinkButton href="/">+ Add evidence</LinkButton>
          </>
        }
      />

      {walking && (
        <div className="flex items-center gap-2 text-[12.5px] text-[var(--color-muted)]" role="status">
          <Spinner size={12} /> Walking volumes · {fmtCount(entries.length)} entries so far
        </div>
      )}

      <div className="grid grid-cols-1 gap-3.5 sm:grid-cols-2 xl:grid-cols-4">
        <FindingCard
          tone="var(--color-mismatch)"
          label="Disguised files"
          n={anyWalked ? fmtCount(stats.disguised) : "–"}
          sub={pending ?? "Extension does not match content"}
          href="/browse"
        />
        <FindingCard
          tone="var(--color-deleted)"
          label="Deleted entries"
          n={anyWalked ? fmtCount(stats.deleted + stats.orphan + stats.remnant) : "–"}
          sub={pending ?? `${fmtCount(stats.intact)} fully recoverable`}
          href="/recovery"
        />
        <FindingCard
          tone="var(--color-orphan)"
          label="Altered timestamps"
          n={anyWalked ? (stats.siFnAvailable ? fmtCount(stats.stomped) : "n/a") : "–"}
          sub={pending ?? (stats.siFnAvailable ? "$SI earlier than $FN" : "Needs NTFS $SI/$FN pairs")}
          href="/timeline"
        />
        <FindingCard
          tone="var(--color-carved)"
          label="Carved remnants"
          n={carve || remnants ? fmtCount(carved) : "–"}
          sub={carve || remnants ? "From the last carving scans" : "No carving scan yet"}
          href="/carve"
        />
      </div>

      <Card title="Evidence" pad={false}>
        {images.length === 0 ? (
          <Empty
            icon="hard-drive"
            title="No evidence in this session"
            hint="Add an image or device to start. Everything on this page is derived from what you mount."
            action={<LinkButton href="/" variant="primary">Add evidence</LinkButton>}
          />
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full min-w-[640px] border-collapse">
              <thead>
                <tr className={theadRow}>
                  <th className={thFirst}>Item</th>
                  <th className={th}>Filesystems</th>
                  <th className={th}>Entries walked</th>
                  <th className={th}>Integrity</th>
                  <th className={th}>Volumes</th>
                </tr>
              </thead>
              <tbody>
                {images.map((img) => {
                  const ms = mounts.filter((m) => m.image === img);
                  const walked = ms.reduce((a, m) => a + (walks[m.id]?.entries.length ?? 0), 0);
                  return (
                    <tr key={img} className={tr}>
                      <td className="mono px-4 py-3" title={img}>{basename(img)}</td>
                      <td className="px-2 py-3">{[...new Set(ms.map((m) => m.fs_type.toUpperCase()))].join(", ")}</td>
                      <td className="mono px-2 py-3 text-[var(--color-muted)]">
                        {walked ? fmtCount(walked) : "–"}
                        {ms.some((m) => walkStatus(walks[m.id]) === "incomplete") && (
                          <span className="ml-1.5 font-sans text-[11px] font-semibold text-[var(--color-partial)]">partial</span>
                        )}
                      </td>
                      <td className="min-w-[180px] px-2 py-3">
                        <span className="font-medium text-[var(--color-muted)]">Not verified</span>
                        <div className="text-[11.5px] text-[var(--color-muted)]">Acquisition-hash check not available yet</div>
                      </td>
                      <td className="px-2 py-3 pr-4 text-[var(--color-ink-2)]">
                        {ms.map((m) => mountTitle(m)).join("; ")}
                      </td>
                    </tr>
                  );
                })}
              </tbody>
            </table>
          </div>
        )}
      </Card>

      <div className="flex flex-wrap gap-5">
        <Card
          className="flex-[1_1_420px]"
          title={layoutImage ? `${basename(layoutImage)} · disk layout` : "Disk layout"}
          right={
            images.length > 1 && (
              <select aria-label="Image" className={selectCls} value={layoutImage} onChange={(e) => setLayoutImage(e.target.value)}>
                {images.map((i) => (
                  <option key={i} value={i}>{basename(i)}</option>
                ))}
              </select>
            )
          }
        >
          {!layoutImage ? (
            <p className="m-0 text-[var(--color-muted)]">Mount an image to see its partitions.</p>
          ) : partsLoading ? (
            <span className="flex items-center gap-2 text-[var(--color-muted)]"><Spinner size={12} /> Reading partition table…</span>
          ) : partsErr ? (
            <p className="m-0 text-[var(--color-mismatch)]">{partsErr}</p>
          ) : parts && parts.length ? (
            <DiskLayout parts={parts} />
          ) : (
            <p className="m-0 text-[var(--color-muted)]">
              No partition table: the image is a single filesystem
              {mounts.find((m) => m.image === layoutImage)?.info?.total_blocks
                ? ` (${fmtBytes(
                    (mounts.find((m) => m.image === layoutImage)?.info?.total_blocks ?? 0) *
                      (mounts.find((m) => m.image === layoutImage)?.info?.block_size ?? 0),
                  )})`
                : ""}
              .
            </p>
          )}
        </Card>

        <Card
          className="flex-[1_1_420px]"
          title="Session log"
          right={<span className="text-[12px] text-[var(--color-muted)]">Signed audit log <ComingSoon>soon</ComingSoon></span>}
        >
          {log.length === 0 ? (
            <p className="m-0 text-[var(--color-muted)]">Actions you take in this session appear here.</p>
          ) : (
            <ol className="m-0 flex max-h-64 list-none flex-col gap-2.5 overflow-auto p-0">
              {log.slice(0, 50).map((l, i) => (
                <li key={i} className="flex gap-3 text-[13px]">
                  <span className="mono w-12 shrink-0 text-[var(--color-muted)]">{fmtClock(l.t)}</span>
                  <span>{l.what}</span>
                </li>
              ))}
            </ol>
          )}
        </Card>
      </div>
    </div>
  );
}
