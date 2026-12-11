import { expect, test, type Download, type Page } from "@playwright/test";
import { createHash } from "node:crypto";
import { downloadBytes, mountImage, openPage, reportPreview } from "./workstation";

const LIVE = "Collision live document";
const DELETED = ["Collision deleted shadow", "Collision deleted twin one", "Collision deleted twin two", "Collision deleted unique"];

// Recover every deleted row and check each download holds its own record's
// bytes (never the live file's or a twin's) and the manifest hashes exactly
// those downloads.
async function recoverAllDeleted(page: Page) {
  const deleted = page.getByRole("region", { name: "Deleted files" });
  await deleted.getByRole("button", { name: "Select all recoverable" }).click();
  await deleted.getByRole("checkbox", { name: "Record original timestamps" }).uncheck();
  const downloads: Download[] = [];
  page.on("download", (download) => downloads.push(download));
  await deleted.getByRole("button", { name: "Recover 4 files", exact: true }).click();
  await expect.poll(() => downloads.length).toBe(5);
  await expect(page.getByText("Recovered 4 of 4 files", { exact: true })).toBeVisible();

  const manifest = downloads.find((d) => d.suggestedFilename() === "SHA256SUMS.txt")!;
  const files = await Promise.all(downloads.filter((d) => d !== manifest).map(async (d) => {
    const bytes = await downloadBytes(d);
    return { name: d.suggestedFilename(), bytes, sha256: createHash("sha256").update(bytes).digest("hex") };
  }));
  const text = files.map((f) => f.bytes.toString());
  expect(text.some((t) => t.includes(LIVE))).toBe(false);
  expect(DELETED.map((marker) => text.filter((t) => t.includes(marker)).length)).toEqual([1, 1, 1, 1]);
  const shadow = files.find((f) => f.bytes.toString().includes(DELETED[0]))!;
  expect(shadow.name).toBe("collision.pdf");

  const lines = (await downloadBytes(manifest)).toString().trim().split("\n").filter((line) => !line.startsWith("#"));
  const source = (name: string) => `/${name.replace(/ \(\d+\)/, "")}`;
  expect(lines.sort()).toEqual(
    files.map((f) => `${f.sha256}  ${f.name}  # ${source(f.name)} (${f.bytes.length} bytes)`).sort(),
  );
}

// Deliver the first walk's rows except the live /collision.pdf, then keep the
// stream open, as if the deleted twin was read before the live file. Later
// walks run normally.
function holdBackLiveTwin() {
  const fetchFromServer = window.fetch.bind(window);
  let held = false;
  window.fetch = async (input, init) => {
    const response = await fetchFromServer(input, init);
    if (held || typeof input !== "string" || !input.startsWith("/api/walk?") || !response.ok) return response;
    held = true;
    const text = await response.text();
    const rows = text.split("\n").filter((line) => {
      if (!line.trim()) return false;
      const row = JSON.parse(line);
      return !row.__done && !(row.path === "/collision.pdf" && row.status === "live");
    });
    const body = new ReadableStream<Uint8Array>({
      start(controller) {
        controller.enqueue(new TextEncoder().encode(rows.join("\n") + "\n"));
        init?.signal?.addEventListener("abort", () => controller.error(init.signal?.reason), { once: true });
      },
    });
    return new Response(body, { status: response.status, headers: response.headers });
  };
}

test("FSS-665 Recovery exports each deleted row's own bytes when a live file or a twin shares its path", async ({ page }) => {
  await mountImage(page, "case-collision.img");
  await expect(page.getByRole("button", { name: "Walk again" })).toBeVisible();
  await openPage(page, "Recovery");
  await recoverAllDeleted(page);

  await openPage(page, "Report");
  await expect(reportPreview(page)).toContainText(/Recovered 4 files/);
});

test("FSS-665 Recovery exports each deleted row's own bytes after the walk is stopped before the live twin", async ({ page }) => {
  await page.addInitScript(holdBackLiveTwin);
  await mountImage(page, "case-collision.img");
  await expect(page.getByText(/Walking the volume · 5 entries/)).toBeVisible();
  await page.getByRole("button", { name: "Stop walk", exact: true }).click();
  await expect(page.getByTestId("walk-partial")).toHaveText("partial");

  // The live /collision.pdf was never read. Its deleted twin is still read
  // by its own record, so the live bytes cannot stand in for it.
  await openPage(page, "Recovery");
  await recoverAllDeleted(page);
});
