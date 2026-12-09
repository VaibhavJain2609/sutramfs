import { expect, test } from "@playwright/test";
import { fileRow, mountImage, openPage } from "./workstation";

test("FSS-659 shows an ext4 inode's zero mtime as the epoch and sorts it first", async ({ page }) => {
  await mountImage(page, "case-a.img");
  await expect(page.getByRole("button", { name: "Walk again" })).toBeVisible();
  const epoch = fileRow(page, "case-a-epoch.txt");
  await expect(epoch.getByRole("cell").last()).toHaveText(/^1970-01-01/);
  await epoch.getByRole("button", { name: "case-a-epoch.txt", exact: true }).click();
  await page.getByRole("tab", { name: "Timestamps", exact: true }).click();
  await expect(page.getByText(/1970-01-01.*raw 0 \(epoch\)/)).toBeVisible();

  await openPage(page, "Timeline");
  const events = page.getByRole("region", { name: "Events" }).getByRole("button");
  await expect(events.first()).toContainText(/Modified\s+\/case-a-epoch\.txt/);
  await expect(events.nth(1)).toBeVisible();

  await openPage(page, "Files");
  const fileList = page.getByRole("region", { name: "File list" });
  const modified = fileList.getByRole("button", { name: "Modified (UTC)", exact: true });
  for (let i = 0; i < 2; i++) {
    await modified.click();
    await expect(fileList.getByRole("row").nth(1)).toContainText("epoch.txt");
  }
});
