"use client";

/** Save in-memory content (exports, manifests, reports) as a file download. */
export function saveBlob(name: string, content: BlobPart, mime = "application/octet-stream") {
  const url = URL.createObjectURL(new Blob([content], { type: mime }));
  const a = document.createElement("a");
  a.href = url;
  a.download = name;
  document.body.appendChild(a);
  a.click();
  a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 1000);
}

/**
 * One CSV cell. Values come from hostile images, so neutralise spreadsheet
 * formula injection (OWASP: prefix `= + - @ TAB CR` with `'`) and quote
 * anything that could break the row structure.
 */
export function csvCell(v: unknown): string {
  let s = v === undefined || v === null ? "" : String(v);
  if (typeof v !== "number" && /^[=+\-@\t\r]/.test(s)) s = `'${s}`;
  return /[",\r\n]/.test(s) ? `"${s.replace(/"/g, '""')}"` : s;
}

/**
 * Make an untrusted string safe to interpolate into a line-oriented text
 * file (manifests, logs): backslash plus every control character (C0, DEL,
 * C1, U+2028/2029, bidi embeddings/overrides/isolates, BOM) become escapes,
 * so a hostile name cannot start a new line or visually reorder one.
 */
export function escapeLine(v: unknown): string {
  const s = v === undefined || v === null ? "" : String(v);
  return s.replace(/[\\\u0000-\u001f\u007f-\u009f\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/g, (c) => {
    if (c === "\\") return "\\\\";
    if (c === "\n") return "\\n";
    if (c === "\r") return "\\r";
    if (c === "\t") return "\\t";
    const code = c.charCodeAt(0);
    return code < 0x100 ? `\\x${code.toString(16).padStart(2, "0")}` : `\\u${code.toString(16).padStart(4, "0")}`;
  });
}
