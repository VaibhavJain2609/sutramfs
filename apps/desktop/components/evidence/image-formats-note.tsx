import { SUPPORTED_IMAGE_FORMATS, UNSUPPORTED_IMAGE_FORMATS } from "@/lib/image-formats";

/** Format help shown under "Browse for an image file". */
export default function ImageFormatsNote() {
  return (
    <>
      <span className="block">{SUPPORTED_IMAGE_FORMATS.join(", ")}</span>
      <span className="mt-1 block text-[12px] text-[var(--color-muted)]">
        Not supported yet: {UNSUPPORTED_IMAGE_FORMATS.join(", ")}. Convert these to E01 or raw first.
      </span>
    </>
  );
}
