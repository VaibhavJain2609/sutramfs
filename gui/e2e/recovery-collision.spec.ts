import { expect, test, type Download } from "@playwright/test";
import { createHash } from "node:crypto";
import { downloadBytes, mountImage, openPage, reportPreview } from "./workstation";

const LIVE_REASON = "a live file has the same path";
const TWIN_REASON = "2 deleted files share this path";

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
