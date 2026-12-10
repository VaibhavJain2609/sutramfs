import { expect, test, type Download } from "@playwright/test";
import { createHash } from "node:crypto";
import { downloadBytes, mountImage, openPage, reportPreview } from "./workstation";

const LIVE_REASON = "a live file has the same path";
const TWIN_REASON = "2 deleted files share this path";
const INCOMPLETE_REASON = "walk incomplete — path uniqueness not proven";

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

test("FSS-665 Recovery skips deleted rows whose path is not unique and the manifest lists only exported bytes", async ({ page }) => {
  await mountImage(page, "case-collision.img");
  await expect(page.getByRole("button", { name: "Walk again" })).toBeVisible();
  await openPage(page, "Recovery");
  const deleted = page.getByRole("region", { name: "Deleted files" });
  await deleted.getByRole("button", { name: "Select all recoverable" }).click();

  // Before export: the deleted twin of the live file and both deleted
  // same-name rows are listed with their reasons and left out of the count.
  const pending = page.getByRole("list", { name: "Selected rows that will be skipped" }).getByRole("listitem");
  await expect(pending).toHaveCount(3);
  await expect(pending.filter({ hasText: "/collision.pdf" })).toContainText(LIVE_REASON);
  await expect(pending.filter({ hasText: "/twin.pdf" })).toHaveCount(2);
  for (const twin of await pending.filter({ hasText: "/twin.pdf" }).all()) await expect(twin).toContainText(TWIN_REASON);
  await deleted.getByRole("checkbox", { name: "Record original timestamps" }).uncheck();

  const downloads: Download[] = [];
  page.on("download", (download) => downloads.push(download));
  await deleted.getByRole("button", { name: "Recover 1 file", exact: true }).click();
  const skipped = page.getByRole("list", { name: "Rows skipped from the last export" }).getByRole("listitem");
  await expect(skipped).toHaveCount(3);
  await expect(skipped.filter({ hasText: "/collision.pdf" })).toContainText(LIVE_REASON);
  await expect.poll(() => downloads.length).toBe(2);

  const manifest = downloads.find((d) => d.suggestedFilename() === "SHA256SUMS.txt")!;
  const [file] = downloads.filter((d) => d !== manifest);
  expect(file.suggestedFilename()).toBe("collision-unique.pdf");
  const bytes = await downloadBytes(file);
  expect(bytes.toString()).toContain("Collision deleted unique");
  const sha256 = createHash("sha256").update(bytes).digest("hex");
  const lines = (await downloadBytes(manifest)).toString().trim().split("\n").filter((line) => !line.startsWith("#"));
  expect(lines).toEqual([`${sha256}  collision-unique.pdf  # /collision-unique.pdf (${bytes.length} bytes)`]);

  // The session log carries the same skip reasons into the report.
  await openPage(page, "Report");
  const preview = reportPreview(page);
  await expect(preview).toContainText(new RegExp(`Skipped /collision\\.pdf \\(record #\\d+\\).*${LIVE_REASON}`));
  await expect(preview).toContainText(/Recovered 1 file/);
});

test("FSS-665 Recovery exports no deleted row until a stopped walk is finished", async ({ page }) => {
  await page.addInitScript(holdBackLiveTwin);
  await mountImage(page, "case-collision.img");
  await expect(page.getByText(/Walking the volume · 5 entries/)).toBeVisible();
  await page.getByRole("button", { name: "Stop walk", exact: true }).click();
  await expect(page.getByTestId("walk-partial")).toHaveText("partial");

  await openPage(page, "Recovery");
  const deleted = page.getByRole("region", { name: "Deleted files" });
  await deleted.getByRole("button", { name: "Select all recoverable" }).click();
  // The live /collision.pdf was not read: by path, the deleted row would
  // export its bytes. Every deleted row waits for a finished walk.
  const pending = page.getByRole("list", { name: "Selected rows that will be skipped" }).getByRole("listitem");
  await expect(pending).toHaveCount(4);
  await expect(pending.filter({ hasText: "/collision.pdf" })).toContainText(INCOMPLETE_REASON);
  await expect(pending.filter({ hasText: "/collision-unique.pdf" })).toContainText(INCOMPLETE_REASON);
  await expect(deleted.getByRole("button", { name: "Select files to recover" })).toBeDisabled();

  await deleted.getByRole("button", { name: "Finish the walk" }).click();
  await expect(page.getByTestId("walk-partial")).toHaveCount(0);
  await deleted.getByRole("button", { name: "Select all recoverable" }).click();
  await expect(pending.filter({ hasText: "/collision.pdf" })).toContainText(LIVE_REASON);
  await expect(deleted.getByRole("button", { name: "Recover 1 file", exact: true })).toBeEnabled();
});
