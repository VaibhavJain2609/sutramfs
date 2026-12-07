// Report model: plain data sections rendered to the on-screen preview, to a
// standalone HTML file, and to JSON. Everything comes from session data.

export type Block =
  | { kind: "p"; text: string; muted?: boolean }
  | { kind: "kv"; rows: [string, string][] }
  | { kind: "table"; head: string[]; rows: string[][]; more?: number };

export interface Section {
  k: string;
  label: string;
  note: string;
  locked?: boolean;
  blocks: Block[];
}

function esc(s: string): string {
  return s.replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]!);
}

export function reportHtml(title: string, sub: string, sections: Section[]): string {
  const body = sections
    .map((s, i) => {
      const blocks = s.blocks
        .map((b) => {
          if (b.kind === "p") return `<p${b.muted ? ' class="m"' : ""}>${esc(b.text)}</p>`;
          if (b.kind === "kv")
            return `<table class="kv">${b.rows.map(([k, v]) => `<tr><th>${esc(k)}</th><td>${esc(v)}</td></tr>`).join("")}</table>`;
          return `<table><thead><tr>${b.head.map((h) => `<th>${esc(h)}</th>`).join("")}</tr></thead><tbody>${b.rows
            .map((r) => `<tr>${r.map((c) => `<td>${esc(c)}</td>`).join("")}</tr>`)
            .join("")}</tbody></table>${b.more ? `<p class="m">…and ${b.more} more</p>` : ""}`;
        })
        .join("\n");
      return `<section><h2>${i + 1}. ${esc(s.label)}</h2>${blocks}</section>`;
    })
    .join("\n");
  return `<!doctype html><html lang="en"><head><meta charset="utf-8">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'; base-uri 'none'; form-action 'none'">
<title>${esc(title)}</title>
<style>
body{font-family:"IBM Plex Serif",Georgia,serif;color:#161B22;max-width:820px;margin:40px auto;padding:0 24px;line-height:1.6}
.k{font-family:"IBM Plex Sans",system-ui,sans-serif;font-size:11.5px;letter-spacing:.1em;color:#5A6472}
h1{font-size:24px;margin:6px 0 4px}h2{font-size:15px;margin:24px 0 6px}
.m{color:#5A6472}p{font-size:13px;color:#3D4651;margin:4px 0}
table{border-collapse:collapse;width:100%;font-size:12px;margin:6px 0}
th,td{text-align:left;padding:4px 8px;border-bottom:1px solid #E4E7EC;vertical-align:top}
td{font-family:"IBM Plex Mono",ui-monospace,monospace;word-break:break-all}
.kv th{width:180px;color:#5A6472;font-weight:500}
</style></head><body>
<div class="k">FORENSIC EXAMINATION REPORT</div><h1>${esc(title)}</h1><p class="m">${esc(sub)}</p><hr>
${body}
</body></html>`;
}
