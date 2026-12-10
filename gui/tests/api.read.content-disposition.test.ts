import { EventEmitter } from "node:events";
import { describe, expect, it, vi } from "vitest";
import { NextRequest } from "next/server";
import { cleanName, contentDisposition } from "@/lib/content-disposition";

const BYTES = new Uint8Array([0xde, 0xad, 0xbe, 0xef, 0x00, 0x0a]);

const { readRequest } = vi.hoisted(() => ({ readRequest: vi.fn() }));
vi.mock("@/lib/grpc", () => ({
  getClient: async () => ({
    read: (request: { path: string }) => {
      readRequest(request);
      const call = Object.assign(new EventEmitter(), { cancel: () => {} });
      setTimeout(() => {
        call.emit("data", { data: Buffer.from(BYTES) });
        call.emit("end");
      }, 0);
      return call;
    },
  }),
}));

const { GET } = await import("@/app/api/read/route");

function get(name: string) {
  const url = new URL("http://localhost/api/read");
  url.searchParams.set("handle", "h1");
  url.searchParams.set("path", `/docs/${name}`);
  url.searchParams.set("download", "1");
  return GET(new NextRequest(url));
}

describe("/api/read Content-Disposition (BUG-020)", () => {
  it.each(["日本語.txt", 'a"b', "a\r\nb", "emoji-😀.bin", "back\\slash", "per%cent;x.txt"])(
    "downloads %j with status 200, exact bytes and a valid header",
    async (name) => {
      const res = await get(name);
      expect(res.status).toBe(200);
      expect(new Uint8Array(await res.arrayBuffer())).toEqual(BYTES);
      const cd = res.headers.get("content-disposition")!;
      expect(cd).toMatch(/^attachment; filename="[\x20-\x7e]*"; filename\*=UTF-8''[A-Za-z0-9%\-._~]+$/);
      // eslint-disable-next-line no-control-regex
      expect(cd).not.toMatch(/[\r\n\u0000-\u001f\\/]/);
      const ascii = /filename="([^"]*)"/.exec(cd)![1];
      expect(ascii).not.toMatch(/["\\]/);
    },
  );

  it("uses the requested download name without changing the entry selector", async () => {
    const url = new URL("http://localhost/api/read?handle=h1&download=1");
    const selector = "entry:9223372036854775809:512:deleted:/docs/日本語.txt";
    url.searchParams.set("path", selector);
    url.searchParams.set("filename", "日本語.txt");
    const res = await GET(new NextRequest(url));
    expect(readRequest).toHaveBeenLastCalledWith(expect.objectContaining({ path: selector }));
    expect(new Uint8Array(await res.arrayBuffer())).toEqual(BYTES);
    expect(res.headers.get("content-disposition")).toBe(contentDisposition("日本語.txt"));
  });

  it("round-trips the exact UTF-8 name in filename*", () => {
    const cd = contentDisposition("日本語.txt");
    const enc = /filename\*=UTF-8''(.+)$/.exec(cd)![1];
    expect(decodeURIComponent(enc)).toBe("日本語.txt");
    expect(cd).toContain('filename="___.txt"');
  });

  it("neutralises CR/LF, quotes and path separators", () => {
    expect(contentDisposition("a\r\nb")).toBe(`attachment; filename="a__b"; filename*=UTF-8''a__b`);
    expect(contentDisposition('a"b')).toBe(`attachment; filename="a_b"; filename*=UTF-8''a%22b`);
    expect(contentDisposition("..")).toBe(`attachment; filename="file"; filename*=UTF-8''file`);
    expect(contentDisposition("a/b\\c")).toContain(`filename*=UTF-8''a_b_c`);
  });

  it("drops bidi and line-separator characters so a name cannot disguise its extension", () => {
    // U+202E (RIGHT-TO-LEFT OVERRIDE) renders "invoice\u202Efdp.exe" as "invoiceexe.pdf".
    expect(cleanName("invoice\u202Efdp.exe")).toBe("invoicefdp.exe");
    expect(contentDisposition("invoice\u202Efdp.exe")).toBe(
      `attachment; filename="invoicefdp.exe"; filename*=UTF-8''invoicefdp.exe`,
    );
    // The same set Tauri's is_line_hazard drops from host file names.
    const hazards = "\u200E\u200F\u2028\u2029\u202A\u202B\u202C\u202D\u202E\u2066\u2067\u2068\u2069\uFEFF";
    expect(cleanName(`a${hazards}b.txt`)).toBe("ab.txt");
    expect(cleanName(hazards)).toBe("file");
  });
});
