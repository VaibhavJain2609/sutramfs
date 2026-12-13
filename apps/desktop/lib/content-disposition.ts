// RFC 6266 Content-Disposition with an RFC 5987 `filename*` parameter.
//
// Header values must be Latin-1 (the Fetch Headers class throws otherwise),
// and evidence file names are attacker-controlled: they can hold CJK/emoji,
// quotes, backslashes, CR/LF, path separators and control characters. The
// ASCII `filename=` fallback keeps only safe printable ASCII; the exact name
// travels percent-encoded as UTF-8 in `filename*`.

/** Last path component with separators and control characters neutralised. */
export function cleanName(name: string): string {
  // Lone surrogates cannot be UTF-8 encoded; toWellFormed replaces them.
  const wf = typeof name.toWellFormed === "function" ? name.toWellFormed() : name;
  // Bidi/format hazards are dropped outright, as Tauri's safe_file_name and
  // is_line_hazard do: they can reorder how a name displays (U+202E turns
  // "invoice\u202Efdp.exe" into "invoiceexe.pdf"). Plain controls become '_'.
  const s = wf
    .replace(/[\u200e\u200f\u2028\u2029\u202a-\u202e\u2066-\u2069\ufeff]/g, "")
    // eslint-disable-next-line no-control-regex
    .replace(/[\u0000-\u001f\u007f-\u009f/\\]/g, "_")
    .trim();
  return s === "" || s === "." || s === ".." ? "file" : s;
}

/** Printable-ASCII fallback for user agents without RFC 5987 support. */
function asciiFallback(name: string): string {
  const s = name.replace(/[^\x20-\x7e]/g, "_").replace(/["%;]/g, "_");
  return s.replace(/^_*$/, "") ? s : "file";
}

/** RFC 5987 attr-char percent-encoding (stricter than encodeURIComponent). */
function encodeRfc5987(s: string): string {
  return encodeURIComponent(s).replace(
    /['()*!]/g,
    (c) => "%" + c.charCodeAt(0).toString(16).toUpperCase(),
  );
}

/** `attachment; filename="<ascii>"; filename*=UTF-8''<pct-encoded>` */
export function contentDisposition(name: string, type: "attachment" | "inline" = "attachment"): string {
  const clean = cleanName(name);
  return `${type}; filename="${asciiFallback(clean)}"; filename*=UTF-8''${encodeRfc5987(clean)}`;
}
