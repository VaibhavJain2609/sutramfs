"use client";

import Link from "next/link";
import { useMounts, mountTitle } from "@/lib/mounts";
import { basename } from "@/lib/format";
import { selectCls } from "./ui";

// Volume selector used by pages that work on one mounted volume.
export default function MountPicker({
  value,
  onChange,
  label = "Volume",
}: {
  value: string;
  onChange: (id: string) => void;
  label?: string;
}) {
  const { mounts } = useMounts();
  if (mounts.length === 0) {
    return (
      <Link href="/" className="text-[13px] font-medium">
        No volume mounted. Add evidence first.
      </Link>
    );
  }
  return (
    <select
      aria-label={label}
      className={selectCls}
      value={value}
      onChange={(e) => onChange(e.target.value)}
    >
      {!value && <option value="">Choose a volume…</option>}
      {mounts.map((m) => (
        <option key={m.id} value={m.id}>
          {mountTitle(m)} · {basename(m.image)}
        </option>
      ))}
    </select>
  );
}
