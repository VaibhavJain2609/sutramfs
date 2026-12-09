import { expect, test } from "@playwright/test";
import { fileRow, imagePath, mountImage, openPage } from "./workstation";

test("FSS-662 carving does not show case A hits after mounting case B", async ({ page }) => {
  await mountImage(page, "case-a.img");
  await openPage(page, "Carving");
  await expect(page.getByPlaceholder("/path/to/disk.img")).toHaveValue(imagePath("case-a.img"));
  await page.getByRole("combobox", { name: "Region", exact: true }).selectOption("all");
  await page.getByRole("button", { name: "Carve by signature", exact: true }).click();
  const pdfHit = page.getByRole("button", { name: /carved_.*\.pdf/i });
  await expect(pdfHit.first()).toBeVisible();

  // Keep A mounted, so unmount cleanup cannot mask a cross-volume leak.
  await mountImage(page, "case-b.img");
  await expect(fileRow(page, "case-b-notes.txt")).toBeVisible();
  await openPage(page, "Carving");
  await expect(page.getByPlaceholder("/path/to/disk.img")).toHaveValue(imagePath("case-b.img"));
  await expect(page.getByText("No carving results yet", { exact: true })).toBeVisible();
  await expect(pdfHit).toHaveCount(0);
  await expect(page.getByRole("group", { name: "Result type" })).toHaveCount(0);

  await openPage(page, "Files");
  for (let i = 0; i < 10; i++) {
    const a = i % 2 === 0;
    await page.getByRole("button", { name: a ? /case-a\.img/ : /case-b\.img/ }).click();
    await expect(fileRow(page, a ? "case-a-notes.txt" : "case-b-notes.txt")).toBeVisible();
    await expect(fileRow(page, a ? "case-b-notes.txt" : "case-a-notes.txt")).toHaveCount(0);
  }
});
