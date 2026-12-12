import { describe, expect, it } from "vitest";
import { fmtBytes } from "@/lib/format";

describe("fmtBytes (BUG-014)", () => {
  it.each([
    [0, "0 B"],
    [1023, "1023 B"],
    [1024, "1.0 KiB"],
    [1048575, "1.0 MiB"],
    [1048576, "1.0 MiB"],
    [2 ** 40 - 1, "1.0 TiB"],
    [2 ** 50, "1.0 PiB"],
    [2 ** 50 - 1, "1.0 PiB"],
    [2 ** 60, "1.0 EiB"],
  ])("fmtBytes(%d) = %s", (n, s) => {
    expect(fmtBytes(n)).toBe(s);
  });
  it("never renders an impossible unit boundary", () => {
    for (let e = 10; e <= 60; e += 10) {
      for (const d of [-1, 0, 1]) expect(fmtBytes(2 ** e + d)).not.toMatch(/^1024\.0 /);
    }
  });
  it("formats raw byte counts as integers", () => {
    expect(fmtBytes(12.7)).toBe("13 B");
    expect(fmtBytes(Number.NaN)).toBe("-");
  });
});
