import { expect, test } from "@playwright/test";
import { downloadBytes, fileRow, mountImage, openPage, reportPreview, unmountOnlyImage } from "./workstation";

test("FSS-668 case B report preview excludes a file exported in case A", async ({ page }) => {
  await mountImage(page, "case-a.img");
  await fileRow(page, "case-a-live.pdf").getByRole("button", { name: "case-a-live.pdf", exact: true }).click();
  const downloaded = page.waitForEvent("download");
  await page.getByRole("complementary", { name: "File details" }).getByRole("button", { name: "Export", exact: true }).click();
  const exported = await downloaded;
  expect(exported.suggestedFilename()).toBe("case-a-live.pdf");
  expect((await downloadBytes(exported)).toString()).toMatch(/^%PDF-/);

  await openPage(page, "Report");
  const preview = reportPreview(page);
  await expect(preview.getByRole("cell", { name: "/case-a-live.pdf", exact: true }).first()).toBeVisible();
  await expect(preview.getByRole("cell", { name: "Exported /case-a-live.pdf", exact: true })).toBeVisible();

  await unmountOnlyImage(page);
  await mountImage(page, "case-b.img");
  await openPage(page, "Report");
  await expect(preview).toContainText("case-b.img");
  await expect(preview).toContainText("No files exported in this session.");
  await expect(preview).not.toContainText(/case-a-live\.pdf|case-a\.img/);
});
