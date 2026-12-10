"use client";

import {
  createContext,
  useCallback,
  useContext,
  useEffect,
  useState,
} from "react";
import { caseIdFor, rememberCaseRecent } from "./case";
import type { MountInfo } from "./types";

// Active mounts live in sessionStorage so a page refresh keeps them (until
// the daemon-side TTL evicts the handle).

interface MountsCtx {
  mounts: MountInfo[];
  add: (m: MountInfo) => void;
  remove: (id: string) => void;
  get: (id: string) => MountInfo | undefined;
}

const Ctx = createContext<MountsCtx>({
  mounts: [],
  add: () => {},
  remove: () => {},
  get: () => undefined,
});

const KEY = "sutramfs.mounts";

function persist(next: MountInfo[]) {
  try {
    sessionStorage.setItem(KEY, JSON.stringify(next));
  } catch {
    /* ignore */
  }
}

export function MountsProvider({ children }: { children: React.ReactNode }) {
  const [mounts, setMounts] = useState<MountInfo[]>([]);

  useEffect(() => {
    try {
      const raw = sessionStorage.getItem(KEY);
      if (raw) setMounts(JSON.parse(raw));
    } catch {
      /* ignore */
    }
  }, []);

  // Functional updates: several partitions can be mounted concurrently.
  const add = useCallback((m: MountInfo) => {
    setMounts((prev) => {
      const next = [
        ...prev.filter((x) => x.id !== m.id),
        { ...m, label: m.label ?? `${m.fs_type} @ ${m.image.split("/").pop()}` },
      ];
      persist(next);
      // Record successful mounts under the resulting case, not the case that
      // was open when the potentially asynchronous mount request started.
      // Most recent first: the new image, then the case's other images.
      const images = [m.image, ...next.map((x) => x.image)];
      rememberCaseRecent(caseIdFor(images), images);
      return next;
    });
  }, []);

  const remove = useCallback((id: string) => {
    setMounts((prev) => {
      const next = prev.filter((x) => x.id !== id);
      persist(next);
      return next;
    });
  }, []);

  const get = useCallback((id: string) => mounts.find((x) => x.id === id), [mounts]);

  return (
    <Ctx.Provider value={{ mounts, add, remove, get }}>
      {children}
    </Ctx.Provider>
  );
}

export function useMounts() {
  return useContext(Ctx);
}

/** Seconds until the daemon evicts this mount handle. */
export function ttlLeft(m: MountInfo): number {
  return Math.max(0, m.expires_at_unix - Math.floor(Date.now() / 1000));
}

export function mountTitle(m: MountInfo): string {
  const part = m.partition !== undefined ? `Partition ${m.partition}` : "Whole image";
  return `${part} · ${m.fs_type.toUpperCase()}`;
}
