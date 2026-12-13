"use client";

import { useToast } from "@/lib/toast";
import { basename, fmtBytes } from "@/lib/format";
import type { DeviceInfo } from "@/lib/api";
import { Button, Check, ComingSoon, KeyVal, Notice } from "../ui";

function CopyCmd({ cmd }: { cmd: string }) {
  const toast = useToast();
  return (
    <button
      type="button"
      className="mono mt-1 inline-flex cursor-pointer items-center gap-1.5 rounded-md border border-[var(--color-line-strong)] bg-white px-2 py-0.5 text-[12px] text-[var(--color-accent)] hover:border-[var(--color-accent)]"
      onClick={() => {
        void navigator.clipboard.writeText(cmd);
        toast.push("Command copied", "success");
      }}
      aria-label={`Copy command: ${cmd}`}
    >
      {cmd}
    </button>
  );
}

export interface ProtectState {
  ack: boolean;
  mountedOverride: boolean;
}

/** Whether the examiner may attach the source with the current confirmations. */
export function protectReady(path: string, device: DeviceInfo | null, s: ProtectState): boolean {
  if (!path.trim() || !s.ack) return false;
  if (path.startsWith("/dev/")) {
    if (!device) return false;
    if (!device.readable) return false;
    if (device.device.mounted && !s.mountedOverride) return false;
  }
  return true;
}

// Write-protection checklist. Only what SUTRAM really enforces is shown as
// satisfied; the rest is a live status or clearly marked as not available.
export default function ProtectPanel({
  path,
  device,
  deviceLoading,
  state,
  onState,
  onRecheck,
  onUseRaw,
  onAttach,
  busy,
}: {
  path: string;
  device: DeviceInfo | null;
  deviceLoading: boolean;
  state: ProtectState;
  onState: (s: ProtectState) => void;
  onRecheck: () => void;
  onUseRaw: (p: string) => void;
  onAttach: () => void;
  busy: boolean;
}) {
  const isDev = path.startsWith("/dev/");
  const d = device?.device;
  const ready = protectReady(path, device, state);
  const node = d?.node ?? path;

  return (
    <section
      aria-label="Write protection"
      className="flex flex-[1_1_380px] flex-col gap-3.5 rounded-[14px] border border-[var(--color-line)] bg-white p-5"
    >
      <div>
        <h2 className="m-0 text-[16px] font-semibold">Write protection</h2>
        <div className="mt-0.5 text-[var(--color-muted)]">
          {path ? (
            <>
              {isDev ? d?.volume_name || d?.registry_name || "Block device" : "Image file"} ·{" "}
              <span className="mono">{isDev ? node : basename(path)}</span>
            </>
          ) : (
            "Choose a source first."
          )}
        </div>
      </div>

      {isDev && (
        <div className="flex flex-col gap-2">
          <Check
            boxed
            disabled
            checked={!!d && !d.mounted}
            label="Volume is not mounted by the operating system"
            help={
              deviceLoading ? (
                "Checking device…"
              ) : !d ? (
                "Device details are unavailable."
              ) : d.mounted ? (
                <>
                  Mounted at <span className="mono">{d.mount_point}</span>
                  {d.writable_volume ? " read-write" : ""}; the OS may write metadata. SUTRAM cannot unmount it for you yet.
                  Run this, then check again:
                  <br />
                  <CopyCmd cmd={`sudo diskutil unmount ${node}`} />
                </>
              ) : (
                "Not mounted, so the OS is not writing to it."
              )
            }
          />
          {d?.mounted && (
            <Check
              checked={state.mountedOverride}
              onChange={(v) => onState({ ...state, mountedOverride: v })}
              label="Continue with the volume mounted"
              help="The live filesystem may change while you examine it."
            />
          )}
          <Button size="sm" icon="refresh" onClick={onRecheck} className="self-start" disabled={deviceLoading}>
            Check device again
          </Button>
        </div>
      )}

      <Check
        boxed
        disabled
        checked={false}
        label={
          <span className="inline-flex flex-wrap items-center gap-2">
            Block automatic re-mounting <ComingSoon />
          </span>
        }
        help="SUTRAM cannot yet stop the OS from mounting the device again while you work."
      />

      <Check
        boxed
        disabled
        checked
        label="Open the source read-only"
        help="Enforced: every read goes through a read-only handle; SUTRAM has no write path."
      />

      <Check
        boxed
        checked={state.ack}
        onChange={(v) => onState({ ...state, ack: v })}
        label="I understand software write blocking is not a hardware blocker"
        help="Kept in this session's log. A signed audit log with your name is not available yet."
      />

      {isDev && device && !device.readable && (
        <Notice tone="danger" title="This process cannot read the device">
          macOS restricts raw devices to root. Grant read access, or run sutramfsd with sudo:
          <br />
          <CopyCmd cmd={`sudo chmod o+r ${device.raw_node}`} />
        </Notice>
      )}

      {isDev && device && !device.is_raw && (
        <Notice tone="info">
          Buffered block node. The raw node reads about ten times faster:{" "}
          <button
            type="button"
            className="mono cursor-pointer border-0 bg-transparent p-0 text-[var(--color-accent)] underline"
            onClick={() => onUseRaw(device.raw_node)}
          >
            use {device.raw_node}
          </button>
        </Notice>
      )}

      {isDev && d && (
        <KeyVal
          labelWidth={120}
          className="border-t border-[var(--color-line-soft)] pt-3 text-[12.5px]"
          rows={[
            ["Mount state", d.mounted ? `Mounted at ${d.mount_point}` : "Not mounted"],
            ["Connection", `${d.bus || "Unknown bus"}${d.internal ? " · internal" : " · external"}`],
            ["Link speed", <span key="ls" className="text-[var(--color-muted)]">Not reported by the OS probe</span>],
            ["Sector size", d.block_size ? `${d.block_size} B` : "Unknown", { mono: true }],
            ["Capacity", d.size ? fmtBytes(d.size) : "Unknown", { mono: true }],
            ...(d.fs_visible ? [["Filesystem", d.fs_visible] as [string, string]] : []),
          ]}
        />
      )}

      <Button variant="primary" size="lg" onClick={onAttach} disabled={!ready || busy}>
        {busy ? "Reading…" : ready ? "Attach read-only" : "Confirm the checks to continue"}
      </Button>
    </section>
  );
}
