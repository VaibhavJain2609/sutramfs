"use client";

import { useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { api } from "@/lib/api";
import { mountTitle, ttlLeft, useMounts } from "@/lib/mounts";
import { useToast } from "@/lib/toast";
import { useWorkspace } from "@/lib/workspace";
import type { MountInfo } from "@/lib/types";
import { basename } from "@/lib/format";
import { Button, Card, Empty, IconButton } from "../ui";

function Ttl({ m }: { m: MountInfo }) {
  const [, tick] = useState(0);
  useEffect(() => {
    const t = setInterval(() => tick((n) => n + 1), 1000);
    return () => clearInterval(t);
  }, []);
  const left = ttlLeft(m);
  const mm = Math.floor(left / 60);
  const ss = String(left % 60).padStart(2, "0");
  return (
    <span
      className="mono text-[12px]"
      style={{ color: left < 120 ? "var(--color-mismatch)" : "var(--color-muted)" }}
      title="Time until the engine releases this volume handle if unused"
    >
      {left > 0 ? `expires in ${mm}:${ss}` : "expired"}
    </span>
  );
}

// Mounted volumes with their engine-side TTL, open/unmount actions.
export default function MountedList() {
  const router = useRouter();
  const { mounts, remove } = useMounts();
  const { setVolume, addLog } = useWorkspace();
  const toast = useToast();

  const unmount = async (m: MountInfo) => {
    try {
      await api.unmount(m.id);
    } catch {
      /* the handle may already have expired */
    }
    remove(m.id);
    addLog(`Unmounted ${mountTitle(m)} of ${basename(m.image)}`);
    toast.push(`Unmounted ${mountTitle(m)}`, "info");
  };

  return (
    <Card title={`Mounted volumes (${mounts.length})`} pad={false}>
      {mounts.length === 0 ? (
        <Empty icon="hard-drive" title="Nothing mounted yet" hint="Attach a source above, then mount the whole image or a partition." />
      ) : (
        <ul className="m-0 grid list-none grid-cols-1 gap-3 p-4 md:grid-cols-2">
          {mounts.map((m) => (
            <li key={m.id} className="fadein rounded-xl border border-[var(--color-line)] p-3.5">
              <div className="flex items-start gap-2">
                <div className="min-w-0 flex-1">
                  <div className="font-semibold">{mountTitle(m)}</div>
                  <div className="mono truncate text-[12px] text-[var(--color-muted)]" title={m.image}>{m.image}</div>
                </div>
                <IconButton label={`Unmount ${mountTitle(m)}`} icon="eject" onClick={() => unmount(m)} />
              </div>
              <div className="mt-1 flex flex-wrap items-center gap-x-3 text-[12px] text-[var(--color-muted)]">
                <span>parser {m.parser}</span>
                {m.info?.label && <span>label “{m.info.label}”</span>}
                <Ttl m={m} />
              </div>
              <div className="mt-3 flex gap-2">
                <Button
                  size="sm"
                  variant="primary"
                  onClick={() => {
                    setVolume(m.id);
                    router.push("/browse");
                  }}
                >
                  Open files
                </Button>
                <Button
                  size="sm"
                  onClick={() => {
                    setVolume(m.id);
                    router.push("/timeline");
                  }}
                >
                  Timeline
                </Button>
              </div>
            </li>
          ))}
        </ul>
      )}
    </Card>
  );
}
