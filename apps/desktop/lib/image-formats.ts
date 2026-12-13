/**
 * Disk-image formats the evidence intake can open, and recognisable
 * formats it cannot open yet.
 *
 * Keep this in step with `sutram_io::open_image` (crates/core/sutram-io/src/image.rs):
 * every intake path (native picker, typed path, recents) ends there, via the
 * daemon or the desktop engine. Formats in UNSUPPORTED are rejected there by
 * signature with a conversion hint, so they must not be advertised as
 * openable here. Move a format to SUPPORTED only when its reader is wired
 * into `open_image` and covered by a fixture.
 */
export const SUPPORTED_IMAGE_FORMATS = [
  "E01 (with .E02+ segments)",
  "raw .dd / .img / .raw",
  "split raw (.001, _aa)",
  "VHD / VHDX",
  "QCOW2",
  // sutram-part reads the layout (shown on the probe card), but its logical
  // partitions cannot be mounted from the intake yet.
  "Android sparse and super.img (partition layout only)",
] as const;

export const UNSUPPORTED_IMAGE_FORMATS = ["Ex01", "VMDK", "AFF", "AFF4"] as const;
