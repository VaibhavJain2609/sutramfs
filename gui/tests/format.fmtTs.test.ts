import { describe, expect, it } from "vitest";
import { fmtTs, fmtTsPrecise, isEpochTs } from "@/lib/format";

describe("fmtTs (BUG-013)", () => {
  it("renders a present zero timestamp as the Unix epoch", () => {
    expect(fmtTs(0, true)).toBe("1970-01-01 00:00:00");
    expect(fmtTsPrecise(0, true)).toBe("1970-01-01 00:00:00.000");
    expect(isEpochTs(0, true)).toBe(true);
  });
  it("renders '-' for an absent timestamp whatever its value", () => {
    for (const n of [0, 1, 1_700_000_000_000_000_000]) {
      expect(fmtTs(n, false)).toBe("-");
      expect(fmtTsPrecise(n, false)).toBe("-");
      expect(isEpochTs(n, false)).toBe(false);
    }
  });
  it("formats ordinary times", () => {
    expect(fmtTs(1_000_000, true)).toBe("1970-01-01 00:00:00");
    expect(fmtTs(1_700_000_000 * 1e9, true)).toBe("2023-11-14 22:13:20");
    expect(isEpochTs(1, true)).toBe(false);
  });
});
