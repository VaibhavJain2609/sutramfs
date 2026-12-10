import { expect, type Download, type Page } from "@playwright/test";
import { readFile } from "node:fs/promises";
import { join } from "node:path";

export function imagePath(name: string) {
  const fixtures = process.env.SUTRAM_E2E_FIXTURES;
  if (!fixtures) throw new Error("Start the web harness with npm run test:e2e");
  return join(fixtures, name);
}

export async function openPage(page: Page, name: string) {
  await page.getByRole("navigation", { name: "Workspace" })
    .getByRole("link", { name: new RegExp(`^${name}(?: |$)`) }).click();
}

export async function goToEvidence(page: Page) {
  if (page.url() === "about:blank") await page.goto("/");
  else await openPage(page, "Evidence");
  await expect(page.getByRole("heading", { name: "Add evidence" })).toBeVisible();
}

export async function mountImage(page: Page, name: string) {
  await goToEvidence(page);
  await page.getByRole("textbox", { name: "Image or device path" }).fill(imagePath(name));
  await page.getByRole("button", { name: "Use path", exact: true }).click();
  await page.getByRole("checkbox", { name: "I understand software write blocking is not a hardware blocker" }).check();
  await page.getByRole("button", { name: "Attach read-only", exact: true }).click();
  await page.getByRole("button", { name: "Mount whole image", exact: true }).click();
  await expect(page).toHaveURL(/\/browse$/);
  await expect(page.getByRole("region", { name: "File list" })).toBeVisible();
}

export async function unmountOnlyImage(page: Page) {
  await goToEvidence(page);
  const unmount = page.getByRole("button", { name: /^Unmount / });
  await unmount.click();
  await expect(unmount).toHaveCount(0);
}

export function fileRow(page: Page, name: string) {
  return page.getByRole("region", { name: "File list" }).getByRole("row").filter({
    has: page.getByRole("cell", { name, exact: true }),
  });
}

export function reportPreview(page: Page) {
  return page.getByRole("region", { name: "Preview" });
}

export async function downloadBytes(download: Download) {
  return readFile(await download.path());
}
