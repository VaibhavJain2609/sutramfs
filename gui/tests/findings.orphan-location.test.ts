import { describe, expect, it } from "vitest";
import { entryState, recoverLabel, recoveryLocation } from "@/lib/findings";
import { entry } from "./fixtures";

// FSS-663: orphan provenance and "parent lost" come from parser metadata only.
describe("orphan recovery location", () => {
  it("shows a parser-generated orphan location as parent lost", () => {
    const e = entry("/$ORPHANED/0x14", {
      status: "deleted",
      meta: { orphan: "true", synthetic_path: "true" },
    });
    expect(entryState(e)).toBe("Orphan");
    expect(recoveryLocation(e)).toBe("$ORPHANED (parent lost)");
    expect(recoverLabel(e)).toBe("parent folder lost");
  });

  it("keeps the known folder of a named orphan", () => {
    const e = entry("/home/pending.txt", {
      status: "deleted",
      recovery: "intact",
      meta: { orphan: "true" },
    });
    expect(entryState(e)).toBe("Orphan");
    expect(recoveryLocation(e)).toBe("/home");
    expect(recoverLabel(e)).toBe("fully recoverable");
  });

  it("treats a real folder named $ORPHANED as an ordinary folder", () => {
    const e = entry("/$ORPHANED/0x14", { status: "deleted", recovery: "intact" });
    expect(entryState(e)).toBe("Deleted");
    expect(recoveryLocation(e)).toBe("/$ORPHANED");
  });

  it("does not call a generated non-orphan location an orphan", () => {
    const e = entry("/$DELETED/a.txt", { status: "deleted", meta: { synthetic_path: "true" } });
    expect(recoveryLocation(e)).toBe("(recovered — location unknown)");
  });
});
