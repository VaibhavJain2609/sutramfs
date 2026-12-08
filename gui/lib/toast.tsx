"use client";

import { createContext, useCallback, useContext, useRef, useState } from "react";
import { Icon } from "./icons";

type Kind = "info" | "success" | "error";
interface Toast {
  id: number;
  kind: Kind;
  msg: string;
}

const Ctx = createContext<{ push: (msg: string, kind?: Kind) => void }>({
  push: () => {},
});

export function useToast() {
  return useContext(Ctx);
}

const STYLE: Record<Kind, { color: string; bg: string; icon: "info" | "check" | "alert-triangle" }> = {
  info: { color: "var(--color-accent)", bg: "var(--color-surface)", icon: "info" },
  success: { color: "var(--color-success)", bg: "var(--color-surface)", icon: "check" },
  error: { color: "var(--color-mismatch)", bg: "var(--color-surface)", icon: "alert-triangle" },
};

export function ToastProvider({ children }: { children: React.ReactNode }) {
  const [toasts, setToasts] = useState<Toast[]>([]);
  const nextId = useRef(1);

  const push = useCallback((msg: string, kind: Kind = "info") => {
    const id = nextId.current++;
    setToasts((t) => [...t, { id, kind, msg }].slice(-5));
    setTimeout(
      () => setToasts((t) => t.filter((x) => x.id !== id)),
      kind === "error" ? 8000 : 4000,
    );
  }, []);

  return (
    <Ctx.Provider value={{ push }}>
      {children}
      <div
        className="no-print fixed bottom-12 right-4 z-50 flex w-80 flex-col gap-2"
        role="status"
        aria-live="polite"
      >
        {toasts.map((t) => {
          const s = STYLE[t.kind];
          return (
            <div
              key={t.id}
              className="fadein flex items-start gap-2.5 rounded-[10px] border border-[var(--color-line)] p-3 text-[13px] shadow-[0_4px_16px_rgba(22,27,34,0.10)]"
              style={{ background: s.bg, boxShadow: `inset 3px 0 0 ${s.color}, 0 4px 16px rgba(22,27,34,0.10)` }}
            >
              <span style={{ color: s.color }} className="mt-0.5 shrink-0">
                <Icon name={s.icon} size={14} />
              </span>
              <span className="break-words text-[var(--color-ink)]">{t.msg}</span>
            </div>
          );
        })}
      </div>
    </Ctx.Provider>
  );
}
