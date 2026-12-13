"use client";

import { useEffect, useRef } from "react";
import { IconButton } from "./ui";

export default function Modal({
  open,
  onClose,
  title,
  children,
  width = 520,
  footer,
}: {
  open: boolean;
  onClose: () => void;
  title: React.ReactNode;
  children: React.ReactNode;
  width?: number;
  footer?: React.ReactNode;
}) {
  const ref = useRef<HTMLDivElement>(null);
  useEffect(() => {
    if (!open) return;
    const prev = document.activeElement as HTMLElement | null;
    const onKey = (e: KeyboardEvent) => {
      if (e.key === "Escape") onClose();
    };
    window.addEventListener("keydown", onKey);
    requestAnimationFrame(() => {
      const first = ref.current?.querySelector<HTMLElement>("input, button, [tabindex]");
      first?.focus();
    });
    return () => {
      window.removeEventListener("keydown", onKey);
      prev?.focus?.();
    };
  }, [open, onClose]);

  if (!open) return null;
  return (
    <div
      className="no-print fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-[rgba(22,27,34,0.35)] px-4 pt-[10vh] pb-8"
      onClick={onClose}
    >
      <div
        ref={ref}
        role="dialog"
        aria-modal="true"
        aria-label={typeof title === "string" ? title : undefined}
        className="fadein flex max-h-[80vh] w-full flex-col overflow-hidden rounded-[14px] border border-[var(--color-line)] bg-white shadow-[0_8px_32px_rgba(22,27,34,0.18)]"
        style={{ maxWidth: width }}
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-center gap-2 border-b border-[var(--color-line)] px-4 py-3">
          <h2 className="m-0 min-w-0 flex-1 truncate text-[15px] font-semibold">{title}</h2>
          <IconButton label="Close" icon="x" onClick={onClose} />
        </div>
        <div className="min-h-0 flex-1 overflow-auto">{children}</div>
        {footer && <div className="border-t border-[var(--color-line)] px-4 py-3">{footer}</div>}
      </div>
    </div>
  );
}
