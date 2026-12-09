import { expect, test, type Download } from "@playwright/test";
import { createHash } from "node:crypto";
import { downloadBytes, mountImage, openPage } from "./workstation";

const pdfs = ["case-a-deleted-alpha.pdf", "case-a-deleted-bravo.pdf"];
const nonPdf = "case-a-deleted-notes.txt";

test("FSS-665 Recovery exports exactly the visible selected PDFs and hashes them in the manifest", async ({ page }) => {
  await mountImage(page, "case-a.img");
  await expect(page.getByRole("button", { name: "Walk again" })).toBeVisible();
  await openPage(page, "Recovery");
  const deleted = page.getByRole("region", { name: "Deleted files" });
  const selectAll = deleted.getByRole("button", { name: "Select all recoverable" });
  const notes = deleted.getByRole("checkbox", { name: `Select ${nonPdf}`, exact: true });
  await expect(notes).toBeEnabled();
  await selectAll.click();
  await expect(notes).toBeChecked();
  const recoverability = deleted.getByRole("group", { name: "Recoverability" });
  const partial = deleted.getByRole("checkbox", { name: "Select case-a-deleted-partial.txt" });
  await expect(partial).toBeChecked();
  await recoverability.getByRole("button", { name: "Intact", exact: true }).click();
  await expect(partial).toHaveCount(0);
  await expect(deleted.getByRole("button", { name: "Recover 3 files", exact: true })).toBeVisible();
  await recoverability.getByRole("button", { name: "All", exact: true }).click();
  await expect(partial).not.toBeChecked();

  const filter = deleted.getByRole("textbox", { name: "Filter deleted files" });
  await filter.fill("*.pdf");
  await expect(notes).toHaveCount(0);
  const visibleRows = deleted.getByRole("row").filter({ has: deleted.getByRole("checkbox", { name: /^Select / }) });
  await expect(visibleRows).toHaveCount(pdfs.length);
  const visibleCount = await visibleRows.count();
  await expect(deleted.getByRole("button", { name: /^Recover \d+ files?$/ })).toHaveText(`Recover ${visibleCount} files`);

  // The hidden selection must not come back when the filter is removed.
  await filter.clear();
  await expect(notes).not.toBeChecked();
  await filter.fill("*.pdf");
  await selectAll.click();
  await deleted.getByRole("checkbox", { name: "Record original timestamps" }).uncheck();

  const downloads: Download[] = [];
  page.on("download", (download) => downloads.push(download));
  await deleted.getByRole("button", { name: `Recover ${visibleCount} files`, exact: true }).click();
  await expect(page.getByText(`Recovered ${visibleCount} of ${visibleCount} files`, { exact: true })).toBeVisible();
  await expect.poll(() => downloads.length).toBe(visibleCount + 1); // one extra for the manifest
  const manifest = downloads.find((d) => d.suggestedFilename() === "SHA256SUMS.txt");
  expect(manifest).toBeDefined();
  const files = downloads.filter((d) => d !== manifest);
  expect(files.map((d) => d.suggestedFilename()).sort()).toEqual(pdfs);
  const manifestText = (await downloadBytes(manifest!)).toString();
  expect(manifestText).not.toContain(nonPdf);
  const hashes = await Promise.all(files.map(async (file) => {
    const bytes = await downloadBytes(file);
    expect(bytes.toString()).toMatch(/^%PDF-/);
    const name = file.suggestedFilename();
    return `${createHash("sha256").update(bytes).digest("hex")}  ${name}  # /${name} (${bytes.length} bytes)`;
  }));
  expect(manifestText.trim().split("\n").filter((line) => !line.startsWith("#")).sort()).toEqual(hashes.sort());
});
