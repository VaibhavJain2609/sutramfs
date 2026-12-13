// @vitest-environment jsdom
import { describe, expect, it } from "vitest";
import { render, screen } from "@testing-library/react";
import ImageFormatsNote from "@/components/evidence/image-formats-note";
import { SUPPORTED_IMAGE_FORMATS, UNSUPPORTED_IMAGE_FORMATS } from "@/lib/image-formats";

// FSS-1074: the intake screen advertised Ex01, VMDK and AFF4 although
// sutram_io::open_image cannot open them.
describe("evidence intake format help (FSS-1074)", () => {
  it("does not advertise formats the image opener rejects", () => {
    const supported = SUPPORTED_IMAGE_FORMATS.join(" ");
    for (const f of ["Ex01", "VMDK", "AFF"]) expect(supported).not.toContain(f);
  });

  it("names the unsupported formats separately with a conversion hint", () => {
    const { container } = render(<ImageFormatsNote />);
    const text = container.textContent ?? "";
    expect(text).toContain("E01 (with .E02+ segments)");
    expect(text).toContain("VHD / VHDX");
    expect(text).toContain("QCOW2");
    // Android layouts are listed but their partitions cannot be mounted here.
    expect(text).toContain("Android sparse and super.img (partition layout only)");
    const note = screen.getByText(/Not supported yet:/);
    for (const f of UNSUPPORTED_IMAGE_FORMATS) expect(note.textContent).toContain(f);
    expect(note.textContent).toContain("Convert these to E01 or raw first");
  });
});
