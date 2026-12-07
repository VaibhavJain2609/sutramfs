import React from "react";
import Link from "next/link";
import { Icon, type IconName } from "@/lib/icons";
import { STATE_STYLE, type EntryState } from "@/lib/findings";

// ---- layout ------------------------------------------------------------------

export function PageHeader({
  title,
  sub,
  right,
}: {
  title: React.ReactNode;
  sub?: React.ReactNode;
  right?: React.ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-end gap-3">
      <div className="min-w-0">
        <h1 className="m-0 text-[24px] font-semibold leading-tight text-[var(--color-ink)]">{title}</h1>
        {sub && <div className="mt-1 text-[var(--color-muted)]">{sub}</div>}
      </div>
      {right && <div className="ml-auto flex flex-wrap items-center gap-2">{right}</div>}
    </div>
  );
}

export function Card({
  title,
  right,
  children,
  className = "",
  pad = true,
  as: As = "section",
  label,
}: {
  title?: React.ReactNode;
  right?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
  pad?: boolean;
  as?: "section" | "div" | "aside";
  label?: string;
}) {
  return (
    <As
      aria-label={label}
      className={`rounded-xl border border-[var(--color-line)] bg-[var(--color-surface)] ${className}`}
    >
      {title && (
        <header className="flex flex-wrap items-center gap-2 border-b border-[var(--color-line)] px-4 py-3">
          <h2 className="m-0 text-[13.5px] font-semibold">{title}</h2>
          {right && <div className="ml-auto flex flex-wrap items-center gap-2">{right}</div>}
        </header>
      )}
      <div className={pad ? "p-4" : ""}>{children}</div>
    </As>
  );
}

// ---- buttons -----------------------------------------------------------------

type Variant = "primary" | "secondary" | "ghost" | "danger";

const VARIANT: Record<Variant, string> = {
  primary:
    "border-0 bg-[var(--color-accent)] text-white font-semibold hover:bg-[var(--color-accent-hover)] disabled:bg-[var(--color-accent-disabled)]",
  secondary:
    "border border-[var(--color-line-strong)] bg-[var(--color-surface)] text-[var(--color-ink)] font-medium hover:border-[var(--color-line-hover)] hover:bg-[var(--color-hover)] disabled:text-[var(--color-muted)]",
  ghost:
    "border-0 bg-transparent text-[var(--color-ink-2)] font-medium hover:bg-[var(--color-subtle)] hover:text-[var(--color-ink)]",
  danger:
    "border border-[var(--color-mismatch-bg)] bg-[var(--color-mismatch-bg)] text-[var(--color-mismatch)] font-semibold hover:border-[var(--color-mismatch)]",
};

const SIZE = {
  sm: "min-h-[30px] px-2.5 text-[12.5px] rounded-md gap-1.5",
  md: "min-h-[36px] px-3.5 text-[13px] rounded-lg gap-2",
  lg: "min-h-[44px] px-4 text-[14px] rounded-[10px] gap-2",
};

export function btnClass(variant: Variant = "secondary", size: keyof typeof SIZE = "md", extra = "") {
  return `inline-flex items-center justify-center whitespace-nowrap transition-colors cursor-pointer disabled:cursor-not-allowed ${VARIANT[variant]} ${SIZE[size]} ${extra}`;
}

export function Button({
  icon,
  variant = "secondary",
  size = "md",
  className = "",
  children,
  type = "button",
  ...rest
}: React.ButtonHTMLAttributes<HTMLButtonElement> & {
  icon?: IconName;
  variant?: Variant;
  size?: keyof typeof SIZE;
}) {
  return (
    <button type={type} className={btnClass(variant, size, className)} {...rest}>
      {icon && <Icon name={icon} size={size === "sm" ? 13 : 14} />}
      {children}
    </button>
  );
}

export function LinkButton({
  href,
  variant = "secondary",
  size = "md",
  className = "",
  icon,
  children,
}: {
  href: string;
  variant?: Variant;
  size?: keyof typeof SIZE;
  className?: string;
  icon?: IconName;
  children: React.ReactNode;
}) {
  return (
    <Link href={href} className={`${btnClass(variant, size, className)} no-underline`} style={{ color: variant === "primary" ? "#fff" : undefined }}>
      {icon && <Icon name={icon} size={14} />}
      {children}
    </Link>
  );
}

export function IconButton({
  label,
  icon,
  onClick,
  size = 14,
  className = "",
  disabled,
}: {
  label: string;
  icon: IconName;
  onClick?: () => void;
  size?: number;
  className?: string;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      aria-label={label}
      title={label}
      onClick={onClick}
      disabled={disabled}
      className={`inline-flex h-8 w-8 items-center justify-center rounded-md text-[var(--color-muted)] transition-colors hover:bg-[var(--color-subtle)] hover:text-[var(--color-ink)] disabled:opacity-50 cursor-pointer ${className}`}
    >
      <Icon name={icon} size={size} />
    </button>
  );
}

// ---- form controls -----------------------------------------------------------

export const inputCls =
  "min-h-[36px] w-full rounded-lg border border-[var(--color-line-strong)] bg-[var(--color-surface)] px-3 text-[13px] text-[var(--color-ink)] outline-none transition-colors placeholder:text-[var(--color-muted)] focus:border-[var(--color-accent)] focus:ring-2 focus:ring-[var(--color-accent-soft)] disabled:bg-[var(--color-subtle)] disabled:text-[var(--color-muted)]";

export const selectCls =
  "min-h-[36px] rounded-lg border border-[var(--color-line-strong)] bg-[var(--color-surface)] px-2.5 text-[13px] text-[var(--color-ink)] outline-none focus:border-[var(--color-accent)] focus:ring-2 focus:ring-[var(--color-accent-soft)] cursor-pointer disabled:cursor-not-allowed disabled:bg-[var(--color-subtle)] disabled:text-[var(--color-muted)]";

export function Field({
  label,
  hint,
  children,
  className = "",
}: {
  label: string;
  hint?: React.ReactNode;
  children: React.ReactNode;
  className?: string;
}) {
  return (
    <label className={`flex flex-col gap-1 text-[12px] text-[var(--color-muted)] ${className}`}>
      <span className="font-medium">{label}</span>
      {children}
      {hint && <span className="text-[11.5px]">{hint}</span>}
    </label>
  );
}

export function Check({
  checked,
  onChange,
  label,
  help,
  disabled,
  boxed = false,
}: {
  checked: boolean;
  onChange?: (v: boolean) => void;
  label: React.ReactNode;
  help?: React.ReactNode;
  disabled?: boolean;
  boxed?: boolean;
}) {
  return (
    <label
      className={`flex items-start gap-3 ${boxed ? "rounded-[10px] p-3" : ""} ${disabled ? "cursor-not-allowed" : "cursor-pointer"}`}
      style={boxed ? { background: checked ? "var(--color-sel-soft)" : "var(--color-bg)" } : undefined}
    >
      <input
        type="checkbox"
        checked={checked}
        disabled={disabled}
        onChange={(e) => onChange?.(e.target.checked)}
        className="mt-0.5 h-4 w-4 shrink-0 cursor-pointer accent-[var(--color-accent)] disabled:cursor-not-allowed"
      />
      <span className="flex flex-col gap-0.5">
        <span className={`font-medium ${disabled ? "text-[var(--color-ink-2)]" : "text-[var(--color-ink)]"}`}>{label}</span>
        {help && <span className="text-[12.5px] leading-[1.45] text-[var(--color-muted)]">{help}</span>}
      </span>
    </label>
  );
}

export function Segmented<T extends string>({
  options,
  value,
  onChange,
  label,
  className = "",
}: {
  options: { value: T; label: React.ReactNode; disabled?: boolean }[];
  value: T;
  onChange: (v: T) => void;
  label: string;
  className?: string;
}) {
  return (
    <div role="group" aria-label={label} className={`inline-flex rounded-lg bg-[var(--color-subtle)] p-[3px] ${className}`}>
      {options.map((o) => {
        const on = o.value === value;
        return (
          <button
            key={o.value}
            type="button"
            aria-pressed={on}
            disabled={o.disabled}
            onClick={() => onChange(o.value)}
            className="min-h-[30px] flex-1 cursor-pointer rounded-md border-0 px-3 text-[12.5px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-60"
            style={{
              background: on ? "var(--color-surface)" : "transparent",
              color: on ? "var(--color-ink)" : "var(--color-muted)",
              boxShadow: on ? "0 1px 2px rgba(22,27,34,0.12)" : "none",
            }}
          >
            {o.label}
          </button>
        );
      })}
    </div>
  );
}

export function Tabs<T extends string>({
  tabs,
  value,
  onChange,
  label,
  gap = 18,
  className = "",
}: {
  tabs: { id: T; label: React.ReactNode; count?: React.ReactNode }[];
  value: T;
  onChange: (v: T) => void;
  label: string;
  gap?: number;
  className?: string;
}) {
  return (
    <div role="tablist" aria-label={label} className={`flex flex-wrap border-b border-[var(--color-line)] ${className}`} style={{ columnGap: gap }}>
      {tabs.map((t) => {
        const on = t.id === value;
        return (
          <button
            key={t.id}
            role="tab"
            type="button"
            aria-selected={on}
            onClick={() => onChange(t.id)}
            className="cursor-pointer border-0 bg-transparent pt-2 pb-2.5 text-[13px] font-semibold transition-colors"
            style={{
              color: on ? "var(--color-ink)" : "var(--color-muted)",
              boxShadow: on ? "inset 0 -2px 0 var(--color-accent)" : "none",
            }}
          >
            {t.label}
            {t.count !== undefined && (
              <span className="ml-1.5 font-normal text-[var(--color-muted)]">{t.count}</span>
            )}
          </button>
        );
      })}
    </div>
  );
}

export function Chip({
  on,
  onClick,
  children,
  count,
  disabled,
}: {
  on: boolean;
  onClick: () => void;
  children: React.ReactNode;
  count?: React.ReactNode;
  disabled?: boolean;
}) {
  return (
    <button
      type="button"
      aria-pressed={on}
      onClick={onClick}
      disabled={disabled}
      className="min-h-[32px] cursor-pointer rounded-full border px-3 text-[13px] font-medium transition-colors disabled:cursor-not-allowed disabled:opacity-60"
      style={{
        background: on ? "var(--color-sel)" : "var(--color-surface)",
        borderColor: on ? "var(--color-accent)" : "var(--color-line-strong)",
        color: on ? "var(--color-accent-hover)" : "var(--color-ink-2)",
      }}
    >
      {children}
      {count !== undefined && <span className="ml-1 font-normal text-[var(--color-muted)]">{count}</span>}
    </button>
  );
}

// ---- status ------------------------------------------------------------------

export function Pill({
  color,
  bg,
  children,
  dot = true,
  className = "",
  title,
}: {
  color: string;
  bg: string;
  children: React.ReactNode;
  dot?: boolean;
  className?: string;
  title?: string;
}) {
  return (
    <span
      title={title}
      className={`inline-flex items-center gap-1.5 whitespace-nowrap rounded-full px-[9px] py-[2px] text-[12px] font-medium ${className}`}
      style={{ color, background: bg }}
    >
      {dot && <span aria-hidden className="h-1.5 w-1.5 shrink-0 rounded-full" style={{ background: color }} />}
      {children}
    </span>
  );
}

export function StatePill({ state, extra }: { state: EntryState; extra?: string }) {
  const s = STATE_STYLE[state];
  return (
    <Pill color={s.color} bg={s.bg}>
      {state}
      {extra ? ` · ${extra}` : ""}
    </Pill>
  );
}

export function Tag({
  children,
  color = "var(--color-ink-2)",
  bg = "var(--color-subtle)",
  bold,
}: {
  children: React.ReactNode;
  color?: string;
  bg?: string;
  bold?: boolean;
}) {
  return (
    <span
      className={`inline-block whitespace-nowrap rounded-md px-2 py-[2px] text-[12px] ${bold ? "font-semibold" : "font-medium"}`}
      style={{ color, background: bg }}
    >
      {children}
    </span>
  );
}

export function ComingSoon({ children = "Coming soon" }: { children?: React.ReactNode }) {
  return (
    <span className="inline-flex items-center gap-1 whitespace-nowrap rounded-md border border-dashed border-[var(--color-line-strong)] bg-[var(--color-bg)] px-1.5 py-[1px] text-[11px] font-medium text-[var(--color-muted)]">
      {children}
    </span>
  );
}

export function FindingCard({
  tone,
  label,
  n,
  sub,
  active = false,
  onClick,
  href,
  disabled,
}: {
  tone: string;
  label: string;
  n: React.ReactNode;
  sub: React.ReactNode;
  active?: boolean;
  onClick?: () => void;
  href?: string;
  disabled?: boolean;
}) {
  const body = (
    <>
      <div className="flex items-center gap-2 text-[12.5px] font-semibold" style={{ color: tone }}>
        <span aria-hidden className="h-2 w-2 rounded-full" style={{ background: tone }} />
        {label}
      </div>
      <div className="mt-2 text-[28px] font-semibold leading-tight text-[var(--color-ink)]">{n}</div>
      <div className="mt-0.5 text-[12.5px] text-[var(--color-muted)]">{sub}</div>
    </>
  );
  const cls =
    "block rounded-xl border-[1.5px] bg-[var(--color-surface)] p-4 text-left text-[var(--color-ink)] no-underline transition-colors";
  const style = { borderColor: active ? "var(--color-accent)" : "var(--color-line)" };
  if (href)
    return (
      <Link href={href} className={`${cls} hover:border-[var(--color-line-hover)]`} style={style}>
        {body}
      </Link>
    );
  if (onClick)
    return (
      <button
        type="button"
        aria-pressed={active}
        disabled={disabled}
        onClick={onClick}
        className={`${cls} cursor-pointer hover:border-[var(--color-line-hover)] disabled:cursor-default disabled:hover:border-[var(--color-line)]`}
        style={style}
      >
        {body}
      </button>
    );
  return (
    <div className={cls} style={style}>
      {body}
    </div>
  );
}

export function Notice({
  tone = "info",
  title,
  children,
  className = "",
}: {
  tone?: "info" | "warn" | "danger" | "success";
  title?: React.ReactNode;
  children?: React.ReactNode;
  className?: string;
}) {
  const t = {
    info: { bg: "var(--color-sel)", ink: "var(--color-ink)", head: "var(--color-accent-hover)" },
    warn: { bg: "var(--color-deleted-bg)", ink: "var(--color-deleted-ink)", head: "var(--color-deleted)" },
    danger: { bg: "var(--color-mismatch-bg)", ink: "var(--color-mismatch-ink)", head: "var(--color-mismatch)" },
    success: { bg: "var(--color-success-bg)", ink: "var(--color-success)", head: "var(--color-success)" },
  }[tone];
  return (
    <div className={`rounded-[10px] px-3.5 py-3 leading-[1.5] ${className}`} style={{ background: t.bg, color: t.ink }}>
      {title && <div className="font-semibold" style={{ color: t.head }}>{title}</div>}
      {children && <div className={title ? "mt-1" : ""}>{children}</div>}
    </div>
  );
}

export function Spinner({ size = 14 }: { size?: number }) {
  return (
    <svg width={size} height={size} viewBox="0 0 24 24" fill="none" className="animate-spin" aria-hidden>
      <circle cx="12" cy="12" r="10" stroke="var(--color-line)" strokeWidth="3" />
      <path d="M12 2a10 10 0 0 1 10 10" stroke="var(--color-accent)" strokeWidth="3" strokeLinecap="round" />
    </svg>
  );
}

export function ProgressBar({
  value,
  max,
  color = "var(--color-accent)",
  height = 6,
  indeterminate = false,
  className = "",
  label,
}: {
  value?: number;
  max?: number;
  color?: string;
  height?: number;
  indeterminate?: boolean;
  className?: string;
  label?: string;
}) {
  const pct = !indeterminate && max && max > 0 ? Math.min(100, ((value ?? 0) / max) * 100) : 0;
  return (
    <div
      role="progressbar"
      aria-label={label}
      aria-valuemin={0}
      aria-valuemax={100}
      aria-valuenow={indeterminate ? undefined : Math.round(pct)}
      className={`w-full overflow-hidden bg-[var(--color-line-soft)] ${className}`}
      style={{ height, borderRadius: height / 2 }}
    >
      {indeterminate ? (
        <div className="indeterminate h-full w-2/5" style={{ background: color, borderRadius: height / 2 }} />
      ) : (
        <div className="h-full transition-all duration-300" style={{ width: `${pct}%`, background: color, borderRadius: height / 2 }} />
      )}
    </div>
  );
}

export function Empty({
  icon = "folder-open",
  title,
  hint,
  action,
}: {
  icon?: IconName;
  title: string;
  hint?: React.ReactNode;
  action?: React.ReactNode;
}) {
  return (
    <div className="flex flex-col items-center justify-center gap-2 px-6 py-12 text-center">
      <span className="flex h-10 w-10 items-center justify-center rounded-[10px] bg-[var(--color-sel)] text-[var(--color-accent)]">
        <Icon name={icon} size={20} />
      </span>
      <p className="m-0 mt-1 font-semibold text-[var(--color-ink)]">{title}</p>
      {hint && <p className="m-0 max-w-md text-[12.5px] leading-[1.5] text-[var(--color-muted)]">{hint}</p>}
      {action && <div className="mt-2">{action}</div>}
    </div>
  );
}

export function Err({ msg, className = "" }: { msg: string | null; className?: string }) {
  if (!msg) return null;
  return (
    <div
      role="alert"
      className={`fadein flex items-start gap-2 rounded-[10px] bg-[var(--color-mismatch-bg)] px-3.5 py-3 text-[13px] text-[var(--color-mismatch-ink)] ${className}`}
    >
      <span className="mt-0.5 shrink-0 text-[var(--color-mismatch)]">
        <Icon name="alert-triangle" size={14} />
      </span>
      <pre className="m-0 whitespace-pre-wrap break-words font-sans">{msg}</pre>
    </div>
  );
}

export function Kbd({ children }: { children: React.ReactNode }) {
  return (
    <kbd className="mono rounded border border-[var(--color-line-strong)] bg-[var(--color-surface)] px-1.5 py-[1px] text-[11px] text-[var(--color-muted)]">
      {children}
    </kbd>
  );
}

export function KeyVal({
  rows,
  labelWidth = 112,
  className = "",
}: {
  rows: [React.ReactNode, React.ReactNode, { mono?: boolean; color?: string }?][];
  labelWidth?: number;
  className?: string;
}) {
  return (
    <dl
      className={`m-0 grid gap-y-2.5 text-[13px] ${className}`}
      style={{ gridTemplateColumns: `${labelWidth}px minmax(0,1fr)` }}
    >
      {rows.map(([k, v, o], i) => (
        <React.Fragment key={i}>
          <dt className="text-[var(--color-muted)]">{k}</dt>
          <dd className={`m-0 min-w-0 break-words ${o?.mono ? "mono text-[12.5px]" : ""}`} style={{ color: o?.color }}>
            {v}
          </dd>
        </React.Fragment>
      ))}
    </dl>
  );
}

/** Table header cell / body cell class helpers matching the design. */
export const th = "px-2 py-2.5 text-left text-[12px] font-medium text-[var(--color-muted)]";
export const thFirst = "px-4 py-2.5 text-left text-[12px] font-medium text-[var(--color-muted)]";
export const theadRow = "bg-[var(--color-sidebar)]";
export const tr = "border-t border-[var(--color-line-soft)]";
