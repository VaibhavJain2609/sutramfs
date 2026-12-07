"use client";

import { useMemo, useState } from "react";
import { fmtBytes, fmtHex } from "@/lib/format";
import type { AndroidLayout, Detection, Partition } from "@/lib/types";
import HexView from "../hex-view";
import { Button, Card, Check, Field, Notice, ProgressBar, selectCls, Tag, th, thFirst, theadRow, tr } from "../ui";

const CONF: Record<string, { v: number; color: string; label: string }> = {
  certain: { v: 100, color: "var(--color-success-dot)", label: "Certain" },
  high: { v: 80, color: "var(--color-success-dot)", label: "High" },
  medium: { v: 55, color: "var(--color-partial)", label: "Medium" },
  low: { v: 25, color: "var(--color-muted)", label: "Low" },
  none: { v: 0, color: "var(--color-line)", label: "No match" },
};

export const PART_COLORS = ["#2451D6", "#7A3FD1", "#8FB1F2", "#17653D", "#A44B00", "#1C55B8", "#B42318"];

export interface MountOpts {
  parser: string;
  strict: boolean;
  checkMagic: boolean;
  orphans: boolean;
}

export function DiskLayout({ parts, title }: { parts: Partition[]; title?: string }) {
  const total = parts.reduce((a, p) => Math.max(a, p.offset + p.size), 0);
  return (
    <div>
      {title && <div className="font-semibold">{title}</div>}
      <div className="mt-3.5 flex h-9 gap-0.5 overflow-hidden rounded-lg" role="img" aria-label="Partition layout">
        {parts.map((p, i) => (
          <div
            key={p.index}
            title={`Partition ${p.index} · ${p.label || p.kind} · ${fmtBytes(p.size)}`}
            style={{ flex: Math.max(p.size / Math.max(total, 1), 0.015), minWidth: 14, background: PART_COLORS[i % PART_COLORS.length] }}
          />
        ))}
      </div>
      <div className="mt-3 flex flex-wrap gap-x-4.5 gap-y-2 text-[12.5px]">
        {parts.map((p, i) => (
          <span key={p.index} className="inline-flex items-center gap-1.5">
            <span aria-hidden className="h-2.5 w-2.5 rounded-[3px]" style={{ background: PART_COLORS[i % PART_COLORS.length] }} />
            Partition {p.index}
            {p.label ? ` · ${p.label}` : ""}
            <span className="mono text-[var(--color-muted)]">{fmtBytes(p.size)}</span>
          </span>
        ))}
      </div>
    </div>
  );
}

export default function ProbeResults({
  detections,
  parts,
  android,
  hexPeek,
  opts,
  onOpts,
  busy,
  onMountWhole,
  onMountParts,
}: {
  detections: Detection[] | null;
  parts: Partition[] | null;
  android: AndroidLayout | null;
  hexPeek: Uint8Array | null;
  opts: MountOpts;
  onOpts: (o: MountOpts) => void;
  busy: boolean;
  onMountWhole: () => void;
  onMountParts: (ps: Partition[]) => void;
}) {
  const [sel, setSel] = useState<Set<number>>(new Set());
  const [showHex, setShowHex] = useState(false);

  const sorted = useMemo(
    () => [...(detections ?? [])].sort((a, b) => (CONF[b.confidence]?.v ?? 0) - (CONF[a.confidence]?.v ?? 0)),
    [detections],
  );
  const matches = sorted.filter((d) => d.confidence !== "none");

  const toggle = (i: number) =>
    setSel((s) => {
      const n = new Set(s);
      if (n.has(i)) n.delete(i);
      else n.add(i);
      return n;
    });

  return (
    <div className="flex flex-col gap-5">
      {detections && (
        <Card title="Filesystems found">
          {matches.length === 0 ? (
            <Notice tone="warn" title="No filesystem recognised at offset 0">
              If the image has a partition table, mount a partition below. You can also try carving on the Carving page.
            </Notice>
          ) : (
            <ul className="m-0 flex list-none flex-col gap-2 p-0">
              {sorted.map((d) => {
                const c = CONF[d.confidence] ?? CONF.none;
                if (d.confidence === "none") return null;
                return (
                  <li key={d.parser} className="flex items-center gap-3">
                    <span className="mono w-16 text-[12.5px]">{d.parser}</span>
                    <ProgressBar value={c.v} max={100} color={c.color} className="flex-1" label={`${d.parser} confidence`} />
                    <span className="w-20 text-right text-[12.5px] text-[var(--color-ink-2)]">{c.label}</span>
                  </li>
                );
              })}
            </ul>
          )}
          {sorted.some((d) => d.confidence === "none") && (
            <p className="m-0 mt-2 text-[12px] text-[var(--color-muted)]">
              No match: {sorted.filter((d) => d.confidence === "none").map((d) => d.parser).join(", ")}
            </p>
          )}

          <div className="mt-4 flex flex-wrap items-end gap-x-6 gap-y-3 border-t border-[var(--color-line-soft)] pt-4">
            <Field label="Parser">
              <select className={selectCls} value={opts.parser} onChange={(e) => onOpts({ ...opts, parser: e.target.value })}>
                <option value="">Automatic</option>
                {matches.map((d) => (
                  <option key={d.parser} value={d.parser}>{d.parser}</option>
                ))}
              </select>
            </Field>
            <Check checked={!opts.strict} onChange={(v) => onOpts({ ...opts, strict: !v })} label="Lenient parsing" help="Keep going past damaged structures" />
            <Check checked={opts.checkMagic} onChange={(v) => onOpts({ ...opts, checkMagic: v })} label="Check file content" help="Flag disguised files" />
            <Check checked={opts.orphans} onChange={(v) => onOpts({ ...opts, orphans: v })} label="Include orphans" help="Entries whose parent is lost" />
            <Button variant="primary" className="ml-auto" onClick={onMountWhole} disabled={busy}>
              Mount whole image
            </Button>
          </div>
        </Card>
      )}

      {parts && parts.length > 0 && (
        <Card
          title={`Partitions (${parts.length})`}
          pad={false}
          right={
            <Button
              variant="primary"
              size="sm"
              disabled={busy || sel.size === 0}
              onClick={() => onMountParts(parts.filter((p) => sel.has(p.index)))}
            >
              Mount selected{sel.size ? ` (${sel.size})` : ""}
            </Button>
          }
        >
          <div className="px-4 pt-1 pb-4">
            <DiskLayout parts={parts} />
          </div>
          <div className="overflow-x-auto border-t border-[var(--color-line)]">
            <table className="w-full min-w-[640px] border-collapse">
              <thead>
                <tr className={theadRow}>
                  <th className={thFirst} style={{ width: 28 }}>
                    <input
                      type="checkbox"
                      aria-label="Select all partitions"
                      className="h-4 w-4 accent-[var(--color-accent)]"
                      checked={sel.size === parts.length}
                      onChange={() => setSel(sel.size === parts.length ? new Set() : new Set(parts.map((p) => p.index)))}
                    />
                  </th>
                  <th className={th}>Partition</th>
                  <th className={th}>Offset</th>
                  <th className={th}>Size</th>
                  <th className={th}>Table</th>
                  <th className={th}>Type</th>
                  <th className={th}><span className="sr-only">Actions</span></th>
                </tr>
              </thead>
              <tbody>
                {parts.map((p, i) => (
                  <tr key={p.index} className={tr} style={{ background: sel.has(p.index) ? "var(--color-sel-soft)" : undefined }}>
                    <td className="px-4 py-2.5">
                      <input
                        type="checkbox"
                        aria-label={`Select partition ${p.index}`}
                        className="h-4 w-4 accent-[var(--color-accent)]"
                        checked={sel.has(p.index)}
                        onChange={() => toggle(p.index)}
                      />
                    </td>
                    <td className="px-2 py-2.5 font-medium">
                      <span aria-hidden className="mr-2 inline-block h-2.5 w-2.5 rounded-[3px] align-middle" style={{ background: PART_COLORS[i % PART_COLORS.length] }} />
                      {p.index}
                      {p.label ? ` · ${p.label}` : ""}
                    </td>
                    <td className="mono px-2 py-2.5 text-[12.5px] text-[var(--color-muted)]" title={`${p.offset} bytes`}>{fmtHex(p.offset)}</td>
                    <td className="mono px-2 py-2.5 text-[12.5px] text-[var(--color-muted)]">{fmtBytes(p.size)}</td>
                    <td className="px-2 py-2.5">{p.table}</td>
                    <td className="mono max-w-[220px] truncate px-2 py-2.5 text-[12px] text-[var(--color-muted)]" title={p.kind}>{p.kind}</td>
                    <td className="px-4 py-2 text-right">
                      <Button size="sm" disabled={busy} onClick={() => onMountParts([p])}>
                        Mount
                      </Button>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Card>
      )}

      {android && (
        <Card title={`Android layout · ${android.container || "unknown container"}`}>
          <div className="flex flex-col gap-2">
            {android.crypto.map((c, i) => (
              <Notice key={i} tone="warn" title={`${c.kind} on ${c.partition}`}>{c.note}</Notice>
            ))}
            {android.warnings.map((w, i) => (
              <Notice key={i} tone="warn">{w}</Notice>
            ))}
          </div>
          {android.partitions.length > 0 && (
            <div className="mt-3 overflow-x-auto">
              <table className="w-full min-w-[480px] border-collapse">
                <thead>
                  <tr className={theadRow}>
                    <th className={thFirst}>Name</th>
                    <th className={th}>Size</th>
                    <th className={th}>Role</th>
                    <th className={th}>Group</th>
                  </tr>
                </thead>
                <tbody>
                  {android.partitions.map((p) => (
                    <tr key={p.name} className={tr}>
                      <td className="mono px-4 py-2">{p.name}</td>
                      <td className="mono px-2 py-2 text-[var(--color-muted)]">{fmtBytes(p.size)}</td>
                      <td className="px-2 py-2"><Tag>{p.role}</Tag>{p.readonly && <span className="ml-1.5 text-[12px] text-[var(--color-muted)]">read-only</span>}</td>
                      <td className="px-2 py-2 text-[var(--color-ink-2)]">{p.group}</td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Card>
      )}

      {hexPeek && (
        <Card
          title="First sector"
          right={
            <Button size="sm" onClick={() => setShowHex((s) => !s)} aria-expanded={showHex}>
              {showHex ? "Hide" : "Show"} hex
            </Button>
          }
          pad={showHex}
        >
          {showHex ? (
            <div className="max-h-64 overflow-auto rounded-[10px] bg-[var(--color-bg)] p-3">
              <HexView bytes={hexPeek} />
            </div>
          ) : (
            <p className="m-0 px-4 py-3 text-[12.5px] text-[var(--color-muted)]">512 bytes at offset 0, read to check the boot sector and partition table.</p>
          )}
        </Card>
      )}
    </div>
  );
}
