import { expect, test } from "@playwright/test";
import { downloadBytes, fileRow, goToEvidence, mountImage, openPage, reportPreview, unmountOnlyImage } from "./workstation";

test("FSS-664 case B does not show or export case A bookmarks, notes, or recent images", async ({ page }) => {
  await mountImage(page, "case-a.img");
  await fileRow(page, "case-a-live.pdf").getByRole("button", { name: "case-a-live.pdf", exact: true }).click();
  await page.getByRole("button", { name: "Add to report", exact: true }).click();
  await openPage(page, "Report");
  const preview = reportPreview(page);
  const summary = page.getByRole("textbox", { name: "Summary (your conclusions)" });
  await summary.fill("Case A private note");
  await expect(preview.getByText("/case-a-live.pdf", { exact: true }).first()).toBeVisible();
  await expect(preview).toContainText("Case A private note");

  await unmountOnlyImage(page);
  await mountImage(page, "case-b.img");
  await openPage(page, "Report");
  await expect(preview).toContainText("case-b.img");
  const privateData = /case-a-(?:live\.pdf)|case-a\.img|Case A private note/;
  await expect(preview).not.toContainText(privateData);
  await expect(summary).toBeEmpty();
  await page.getByRole("button", { name: "JSON", exact: true }).click();
  const download = page.waitForEvent("download");
  await page.getByRole("button", { name: "Export JSON", exact: true }).click();
  const report = (await downloadBytes(await download)).toString();
  expect(JSON.parse(report).bookmarks).toEqual([]);
  expect(report).not.toMatch(privateData);

  await goToEvidence(page);
  await expect(page.getByRole("button", { name: "case-a.img", exact: true })).toHaveCount(0);
  await expect(page.getByRole("button", { name: "case-b.img", exact: true })).toBeVisible();
  await page.getByRole("button", { name: "Clear recent images" }).click();
  await expect(page.getByRole("button", { name: "case-b.img", exact: true })).toHaveCount(0);
});
