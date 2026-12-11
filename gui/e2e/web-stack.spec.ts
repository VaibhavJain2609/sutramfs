import { expect, test } from "@playwright/test";
import { fileRow, mountImage } from "./workstation";

test("mounts and walks a synthetic ext4 image through the web API", async ({ page }) => {
  await mountImage(page, "case-b.img");
  await expect(fileRow(page, "case-b-notes.txt")).toBeVisible();
});
