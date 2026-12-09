// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import EvidencePage from "@/app/page";
import { caseIdFor, caseKey } from "@/lib/case";
import { MountsProvider } from "@/lib/mounts";
import { WorkspaceProvider } from "@/lib/workspace";
import { mount } from "./fixtures";

vi.mock("next/navigation", () => ({ useRouter: () => ({ push: vi.fn() }) }));
vi.mock("@/lib/api", async () => {
  const { streamWalk } = await import("./walk-mock");
  const { mount } = await import("./fixtures");
  return {
    streamWalk,
    api: {
      detect: async () => ({ results: [] }),
      parts: async () => ({ partitions: [] }),
      android: async () => ({}),
      readImageBytes: async () => new Uint8Array(),
      mount: async ({ path }: { path: string }) => ({ mount: mount(path, path) }),
      unmount: async () => ({}),
    },
  };
});

function renderEvidence() {
  return render(
    <MountsProvider>
      <WorkspaceProvider>
        <EvidencePage />
      </WorkspaceProvider>
    </MountsProvider>,
  );
}

async function attach(path: string) {
  fireEvent.change(screen.getByRole("textbox", { name: "Image or device path" }), { target: { value: path } });
  fireEvent.click(screen.getByRole("button", { name: "Use path" }));
  const ack = screen.getByRole<HTMLInputElement>("checkbox", { name: /^I understand software write blocking/ });
  if (!ack.checked) fireEvent.click(ack);
  fireEvent.click(screen.getByRole("button", { name: "Attach read-only" }));
  return screen.findByRole("button", { name: "Mount whole image" });
}

describe("Evidence page case-scoped recent images (BUG-018)", () => {
  beforeEach(() => {
    localStorage.clear();
    sessionStorage.clear();
  });
  afterEach(cleanup);

  it("does not disclose legacy recents or persist an attached-but-unmounted image", async () => {
    const old = "sutramfs.recent-images";
    localStorage.setItem(old, JSON.stringify(["/old/legacy.dd"]));
    renderEvidence();
    expect(screen.queryByRole("button", { name: "legacy.dd" })).toBeNull();
    expect(localStorage.getItem(old)).toBeNull();

    await attach("/cases/unmounted.dd");
    expect(screen.queryByRole("button", { name: "unmounted.dd" })).toBeNull();
    expect(Object.values(localStorage).join("\n")).not.toContain("/cases/unmounted.dd");
  });

  it("only displays the mounted case's recent images when opening two cases on the same page", async () => {
    const a = "/cases/A.dd";
    const b = "/cases/B.dd";
    renderEvidence();
    fireEvent.click(await attach(a));
    await screen.findByRole("button", { name: "A.dd" });

    fireEvent.click(screen.getByRole("button", { name: "Unmount Whole image · EXT4" }));
    await waitFor(() => expect(screen.queryByRole("button", { name: "Unmount Whole image · EXT4" })).toBeNull());
    expect(screen.queryByRole("button", { name: "A.dd" })).toBeNull();

    fireEvent.click(await attach(b));
    await screen.findByRole("button", { name: "B.dd" });
    expect(screen.queryByRole("button", { name: "A.dd" })).toBeNull();
    expect(localStorage.getItem(caseKey(caseIdFor([a]), "recent-images"))).toBe(JSON.stringify([a]));
    expect(localStorage.getItem(caseKey(caseIdFor([b]), "recent-images"))).toBe(JSON.stringify([b]));
    expect(localStorage.getItem("sutramfs.recent-images")).toBeNull();
  });

  it("loads an existing case's recent images without exposing them before its mounts are restored", async () => {
    const a = "/cases/A.dd";
    localStorage.setItem(caseKey(caseIdFor([a]), "recent-images"), JSON.stringify([a]));
    sessionStorage.setItem("sutramfs.mounts", JSON.stringify([mount("m1", a)]));
    renderEvidence();
    await screen.findByRole("button", { name: "A.dd" });
  });
});
