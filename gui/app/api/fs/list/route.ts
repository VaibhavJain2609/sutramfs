import { NextRequest, NextResponse } from "next/server";
import { readdir, stat } from "node:fs/promises";
import { homedir } from "node:os";
import path from "node:path";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

const MAX_LIST = 2000;

// Directory listing so the GUI can browse the *local* filesystem for disk
// images. Local-only tool — this intentionally exposes local paths.
export async function GET(req: NextRequest) {
  const dir = req.nextUrl.searchParams.get("path") || homedir();
  try {
    // Sort the whole directory before capping (dirs first needs a stat, so
    // sort by name here and stable-partition after the stat), and report
    // the cap instead of silently returning an arbitrary subset.
    const dirents = (await readdir(dir, { withFileTypes: true })).filter((d) => !d.name.startsWith("."));
    dirents.sort((a, b) => Number(b.isDirectory()) - Number(a.isDirectory()) || a.name.localeCompare(b.name));
    const total = dirents.length;
    const names = dirents.slice(0, MAX_LIST).map((d) => d.name);
    const entries = await Promise.all(
      names
        .map(async (name) => {
          const full = path.join(dir, name);
          try {
            const s = await stat(full);
            return {
              name,
              path: full,
              dir: s.isDirectory(),
              size: s.isDirectory() ? 0 : s.size,
              mtime: s.mtimeMs,
            };
          } catch {
            return null;
          }
        }),
    );
    const clean = entries
      .filter((e): e is NonNullable<typeof e> => e !== null)
      .sort((a, b) => Number(b.dir) - Number(a.dir) || a.name.localeCompare(b.name));
    return NextResponse.json({
      path: path.resolve(dir),
      parent: path.dirname(path.resolve(dir)),
      entries: clean,
      total,
      truncated: total > MAX_LIST,
    });
  } catch (e: any) {
    return NextResponse.json({ error: e.message }, { status: 500 });
  }
}
