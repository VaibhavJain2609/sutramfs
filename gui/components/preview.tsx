"use client";

import { useEffect, useMemo, useState } from "react";
import { api } from "@/lib/api";
import { errMsg, isTextPreview } from "@/lib/format";
import HexView from "./hex-view";
import { Segmented, Spinner } from "./ui";

const IMG_EXT = /\.(png|jpe?g|gif|bmp|webp|ico)$/i;
const IMG_MAGIC: [number[], string][] = [
  [[0x89, 0x50, 0x4e, 0x47], "image/png"],
  [[0xff, 0xd8, 0xff], "image/jpeg"],
  [[0x47, 0x49, 0x46], "image/gif"],
  [[0x42, 0x4d], "image/bmp"],
];

type Tab = "auto" | "hex" | "text" | "image";
const PREVIEW_LEN = 64 * 1024;

// Content viewer for a walked file: first 64 KiB as hex / text / image.
// `source` is what is read (an entry selector, or the path itself); `path`
// names the file.
export default function Preview({
  mount,
  path,
  source = path,
  size,
}: {
  mount: string;
  path: string;
  source?: string;
  size: number;
}) {
  const [tab, setTab] = useState<Tab>("auto");
  const [bytes, setBytes] = useState<Uint8Array | null>(null);
  const [err, setErr] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    setBytes(null);
    setErr(null);
    setTab("auto");
    if (size === 0) return;
    let cancelled = false;
    setLoading(true);
    api
      .readBytes(mount, source, { preview: true, len: PREVIEW_LEN })
      .then((b) => !cancelled && setBytes(b))
      .catch((e) => !cancelled && setErr(errMsg(e)))
      .finally(() => !cancelled && setLoading(false));
    return () => {
      cancelled = true;
    };
  }, [mount, source, size]);

  const imgMime = useMemo(() => {
    if (!bytes || bytes.length < 4) return null;
    const hit = IMG_MAGIC.find(([sig]) => sig.every((b, i) => bytes[i] === b));
    if (hit) return hit[1];
    return IMG_EXT.test(path) ? "image/png" : null;
  }, [bytes, path]);

  const textLike = bytes ? isTextPreview(bytes) : false;
  const effective: Tab = tab === "auto" ? (imgMime ? "image" : textLike ? "text" : "hex") : tab;

  const blobUrl = useMemo(() => {
    if (!bytes || effective !== "image") return null;
    return URL.createObjectURL(new Blob([bytes as BlobPart], { type: imgMime ?? "image/png" }));
  }, [bytes, effective, imgMime]);

  useEffect(
    () => () => {
      if (blobUrl) URL.revokeObjectURL(blobUrl);
    },
    [blobUrl],
  );

  if (size === 0) return <p className="m-0 text-[var(--color-muted)]">This file is empty.</p>;

  return (
    <div className="flex flex-col gap-2.5">
      <div className="flex items-center gap-2">
        <Segmented
          label="View as"
          value={tab === "auto" ? effective : tab}
          onChange={(v) => setTab(v)}
          options={[
            { value: "hex", label: "Hex" },
            { value: "text", label: "Text" },
            { value: "image", label: "Image", disabled: !imgMime },
          ]}
        />
        {bytes && bytes.length >= PREVIEW_LEN && (
          <span className="text-[12px] text-[var(--color-muted)]">first 64 KiB</span>
        )}
      </div>
      {loading && (
        <div className="flex items-center gap-2 text-[var(--color-muted)]">
          <Spinner size={12} /> Reading…
        </div>
      )}
      {err && <p className="m-0 text-[13px] text-[var(--color-mismatch)]">{err}</p>}
      {bytes && bytes.length === 0 && (
        <p className="m-0 text-[var(--color-muted)]">No recoverable bytes; the clusters were reused.</p>
      )}
      {bytes && bytes.length > 0 && (
        <div className="max-h-80 overflow-auto rounded-[10px] bg-[var(--color-bg)] p-3">
          {effective === "image" && blobUrl ? (
            // eslint-disable-next-line @next/next/no-img-element
            <img src={blobUrl} alt={`Preview of ${path}`} className="max-w-full" />
          ) : effective === "text" ? (
            <pre className="mono m-0 whitespace-pre-wrap break-all text-[12px] leading-[1.6] text-[var(--color-ink-2)]">
              {new TextDecoder().decode(bytes)}
            </pre>
          ) : (
            <HexView bytes={bytes} />
          )}
        </div>
      )}
    </div>
  );
}
