const BYTE_UNITS = ["B", "KiB", "MiB", "GiB", "TiB", "PiB", "EiB"];

/**
 * Binary-unit size. Picks the unit *after* rounding to one decimal so a
 * value never renders at an impossible boundary ("1024.0 KiB"); raw byte
 * counts are integers.
 */
export function fmtBytes(n: number): string {
  if (!Number.isFinite(n)) return "-";
  const sign = n < 0 ? "-" : "";
  const abs = Math.abs(n);
  if (abs < 1024) return `${sign}${Math.round(abs)} B`;
  let i = 0;
  let v = abs;
  while (i < BYTE_UNITS.length - 1 && v >= 1024) {
    v /= 1024;
    i++;
  }
  // Rounding may carry into the next unit (1023.95 KiB -> "1024.0").
  if (Number(v.toFixed(1)) >= 1024 && i < BYTE_UNITS.length - 1) {
    v /= 1024;
    i++;
  }
  return `${sign}${v.toFixed(1)} ${BYTE_UNITS[i]}`;
}

function isoFromNanos(nanos: number, has: boolean): string | null {
  // `has` is the source of truth: a present timestamp of 0 is the Unix
  // epoch (a classic zeroed/wiped time), not "no timestamp".
  if (!has || !Number.isFinite(nanos)) return null;
  const d = new Date(Math.floor(nanos / 1e6));
  if (Number.isNaN(d.getTime())) return null;
  return d.toISOString();
}

/** `YYYY-MM-DD HH:MM:SS` (UTC) from unix nanoseconds; "-" when unset. */
export function fmtTs(nanos: number, has: boolean): string {
  const iso = isoFromNanos(nanos, has);
  if (iso === null) return "-";
  return iso.replace("T", " ").replace(/\.\d+Z$/, "").replace("Z", "");
}

/** Full-precision variant (keeps milliseconds). */
export function fmtTsPrecise(nanos: number, has: boolean): string {
  const iso = isoFromNanos(nanos, has);
  if (iso === null) return "-";
  return iso.replace("T", " ").replace("Z", "");
}

/** True when a present timestamp is exactly the Unix epoch (zeroed time). */
export function isEpochTs(nanos: number, has: boolean): boolean {
  return has && nanos === 0;
}

export function fmtTime(nanos: number): string {
  return new Date(nanos / 1e6).toISOString().slice(11, 19);
}

/** "Sunday, Nov 2, 2026" (UTC). */
export function fmtDay(nanos: number): string {
  return new Date(nanos / 1e6).toLocaleDateString("en-US", {
    weekday: "long",
    month: "short",
    day: "numeric",
    year: "numeric",
    timeZone: "UTC",
  });
}

export function fmtShortDay(nanos: number): string {
  return new Date(nanos / 1e6).toLocaleDateString("en-US", {
    month: "short",
    day: "numeric",
    timeZone: "UTC",
  });
}

export function fmtHex(n: number): string {
  return "0x" + n.toString(16).toUpperCase();
}

export function fmtCount(n: number): string {
  return n.toLocaleString("en-US");
}

export function plural(n: number, one: string, many = one + "s"): string {
  return `${fmtCount(n)} ${n === 1 ? one : many}`;
}

export function fmtDuration(ms: number): string {
  const s = Math.round(ms / 1000);
  if (s < 60) return `${s} s`;
  const m = Math.floor(s / 60);
  if (m < 60) return `${m} min ${s % 60} s`;
  return `${Math.floor(m / 60)} h ${m % 60} min`;
}

export function basename(p: string): string {
  return p.split("/").filter(Boolean).pop() ?? p;
}

export function dirname(p: string): string {
  const i = p.lastIndexOf("/");
  return i <= 0 ? "/" : p.slice(0, i);
}

export function isTextPreview(bytes: Uint8Array): boolean {
  const n = Math.min(bytes.length, 512);
  let bad = 0;
  for (let i = 0; i < n; i++) {
    const b = bytes[i];
    if (b === 0) return false;
    if (b < 0x09 || (b > 0x0d && b < 0x20)) bad++;
  }
  return bad / Math.max(n, 1) < 0.05;
}

export function errMsg(e: unknown): string {
  if (e instanceof Error) return e.message;
  return String(e);
}

export function isAbort(e: unknown): boolean {
  return e instanceof Error && e.name === "AbortError";
}
