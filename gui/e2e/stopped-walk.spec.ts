import { expect, test } from "@playwright/test";
import { mountImage, openPage } from "./workstation";

// Small fixture walks can finish before anyone can press Stop. Forward the
// real Next/gRPC response, but let the first consumer read only its first row
// and keep the body open until the browser aborts it. Later walks run normally.
function pauseFirstWalk() {
  const fetchFromServer = window.fetch.bind(window);
  let paused = false;
  window.fetch = async (input, init) => {
    const response = await fetchFromServer(input, init);
    if (paused || typeof input !== "string" || !input.startsWith("/api/walk?") || !response.ok || !response.body) return response;
    paused = true;
    const reader = response.body.getReader();
    const decoder = new TextDecoder();
    const body = new ReadableStream<Uint8Array>({
      async start(controller) {
        let text = "";
        while (!text.includes("\n")) {
          const { value, done } = await reader.read();
          if (done) throw new Error("Expected an NDJSON row from the daemon");
          text += decoder.decode(value, { stream: true });
        }
        controller.enqueue(new TextEncoder().encode(text.slice(0, text.indexOf("\n") + 1)));
        init?.signal?.addEventListener("abort", () => {
          controller.error(init.signal?.reason);
          void reader.cancel().catch(() => {});
        }, { once: true });
      },
      cancel: () => reader.cancel(),
    });
    return new Response(body, { status: response.status, headers: response.headers });
  };
}

test("FSS-658 keeps stopped Files entries on Timeline without another walk request", async ({ page }) => {
  const walkRequests: string[] = [];
  page.on("request", (request) => {
    if (new URL(request.url()).pathname === "/api/walk") walkRequests.push(request.url());
  });
  await page.addInitScript(pauseFirstWalk);
  await mountImage(page, "case-a.img");
  await expect(page.getByText(/Walking the volume · 1 entries/)).toBeVisible();
  await page.getByRole("button", { name: "Stop walk", exact: true }).click();
  const partialCount = page.getByText(/Showing 1 entry read so far; counts below are incomplete/);
  await expect(partialCount).toBeVisible();
  await expect(page.getByTestId("walk-partial")).toHaveText("partial");

  await openPage(page, "Timeline");
  await expect(page.getByRole("heading", { name: "Timeline" })).toBeVisible();
  await expect(partialCount).toBeVisible();
  await expect(page.getByTestId("walk-partial")).toHaveText("partial");
  await expect(page.getByRole("region", { name: "Events" }).getByRole("button").first()).toBeVisible();
  expect(walkRequests).toHaveLength(1);

  await openPage(page, "Report");
  await expect(page.getByRole("button", { name: "Finish 1 incomplete walk for counts" })).toBeVisible();
  await openPage(page, "Overview");
  await expect(page.getByRole("button", { name: /1 incomplete walk/ })).toBeVisible();
  expect(walkRequests).toHaveLength(1);

  await openPage(page, "Timeline");
  await page.getByRole("button", { name: "Start walk again" }).click();
  await expect(page.getByTestId("walk-partial")).toHaveCount(0);
  await expect.poll(() => walkRequests.length).toBe(2);
});
