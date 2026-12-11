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
  // The label gains a sort arrow once active, so match its prefix.
  const sortLabel = { name: /^Modified \(UTC\)/ };
  const sortModified = fileList.getByRole("button", sortLabel);
  // `has` is resolved inside each header cell, so it must not repeat the region.
  const modified = fileList.locator("th").filter({ has: page.getByRole("button", sortLabel) });
  for (const direction of ["descending", "ascending"]) {
    await sortModified.click();
    await expect(modified).toHaveAttribute("aria-sort", direction);
    await expect(fileList.getByRole("row").nth(1)).toContainText("case-a-epoch.txt");
  }
});
