"use client";

export default function HexView({
  bytes,
  base = 0,
  className = "",
}: {
  bytes: Uint8Array;
  base?: number;
  className?: string;
}) {
  const rows: React.ReactNode[] = [];
  for (let off = 0; off < bytes.length; off += 16) {
    const chunk = bytes.slice(off, off + 16);
    const hex = Array.from(chunk)
      .map((b) => b.toString(16).padStart(2, "0").toUpperCase())
      .join(" ");
    const ascii = Array.from(chunk)
      .map((b) => (b >= 0x20 && b < 0x7f ? String.fromCharCode(b) : "."))
      .join("");
    rows.push(
      <div key={off} className="whitespace-pre">
        <span className="text-[var(--color-muted)]">{(base + off).toString(16).padStart(8, "0").toUpperCase()}</span>
        {"  "}
        <span className="text-[var(--color-ink-2)]">{hex.padEnd(47, " ")}</span>
        {"  "}
        <span className="text-[var(--color-ink)]">{ascii}</span>
      </div>,
    );
  }
  return <div className={`mono text-[12px] leading-[1.8] ${className}`}>{rows}</div>;
}
