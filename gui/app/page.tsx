"use client";

import { useCallback, useEffect, useState } from "react";
import { useRouter } from "next/navigation";
import { api } from "@/lib/api";
import { useMounts } from "@/lib/mounts";
import { useToast } from "@/lib/toast";
import { useActivity } from "@/lib/activity";
import { useWorkspace } from "@/lib/workspace";
import {
  caseRecentsKey, dismissLegacyRecentsNotice, legacyRecentsCleared, loadCaseRecents, migrateLegacyKeys, removeKeys,
} from "@/lib/case";
import { basename, errMsg, fmtBytes } from "@/lib/format";
import type { DeviceInfo } from "@/lib/api";
import type { AndroidLayout, Detection, MountInfo, Partition } from "@/lib/types";
import { Button, Err, inputCls, PageHeader } from "@/components/ui";
import { Icon } from "@/lib/icons";
import FilePicker from "@/components/file-picker";
import ProtectPanel, { protectReady, type ProtectState } from "@/components/evidence/protect-panel";
import ProbeResults, { type MountOpts } from "@/components/evidence/probe-results";
import MountedList from "@/components/evidence/mounted-list";
import ImageFormatsNote from "@/components/evidence/image-formats-note";

function useRecents(caseId: string, mounts: MountInfo[]): [string[], () => void, number, () => void] {
  const [loaded, setLoaded] = useState<{ caseId: string; images: string[] }>({ caseId: "", images: [] });
  const [cleared, setCleared] = useState(0);
  useEffect(() => {
    // Runs before the workspace's own (idempotent) migration on first load.
    migrateLegacyKeys(localStorage, sessionStorage);
    setCleared(legacyRecentsCleared());
  }, []);
  useEffect(() => {
    setLoaded({ caseId, images: loadCaseRecents(caseId) });
  }, [caseId, mounts]);
  const dismiss = () => {
    dismissLegacyRecentsNotice();
    setCleared(0);
  };
  const clear = () => {
    if (!caseId) return;
    removeKeys([caseRecentsKey(caseId)]);
    setLoaded({ caseId, images: [] });
  };
  // The previous case must not render while this case's storage is loading.
  return [loaded.caseId === caseId ? loaded.images : [], clear, cleared, dismiss];
}

const STEPS = ["Source", "Protect", "Identify", "Mount"];

function Steps({ at }: { at: number }) {
  return (
    <ol className="m-0 flex list-none flex-wrap gap-2 p-0" aria-label="Progress">
      {STEPS.map((l, i) => {
        const done = i < at;
        const cur = i === at;
        return (
          <li
            key={l}
            aria-current={cur ? "step" : undefined}
            className="flex items-center gap-2 rounded-full py-2 pr-3.5 pl-2 font-medium"
            style={{ background: cur ? "#fff" : "transparent", color: i <= at ? "var(--color-ink)" : "var(--color-muted)" }}
          >
            <span
              className="flex h-[22px] w-[22px] items-center justify-center rounded-full text-[12px] font-semibold"
              style={{
                background: done ? "var(--color-success-dot)" : cur ? "var(--color-accent)" : "var(--color-line)",
                color: i <= at ? "#fff" : "var(--color-muted)",
              }}
            >
              {done ? <Icon name="check" size={12} strokeWidth={3} /> : i + 1}
            </span>
            {l}
          </li>
        );
      })}
    </ol>
  );
}

export default function EvidencePage() {
  const router = useRouter();
  const { mounts, add } = useMounts();
  const toast = useToast();
  const { setStatus } = useActivity();
  const { setVolume, addLog, caseId } = useWorkspace();
  const [recents, clearRecents, legacyCleared, dismissLegacy] = useRecents(caseId, mounts);

  const [path, setPath] = useState("");
  const [draft, setDraft] = useState("");
  const [pickerOpen, setPickerOpen] = useState(false);
  const [device, setDevice] = useState<DeviceInfo | null>(null);
  const [deviceLoading, setDeviceLoading] = useState(false);
  const [protect, setProtect] = useState<ProtectState>({ ack: false, mountedOverride: false });
  const [busy, setBusy] = useState(false);
  const [err, setErr] = useState<string | null>(null);
  const [probed, setProbed] = useState(false);
  const [detections, setDetections] = useState<Detection[] | null>(null);
  const [parts, setParts] = useState<Partition[] | null>(null);
  const [android, setAndroid] = useState<AndroidLayout | null>(null);
  const [hexPeek, setHexPeek] = useState<Uint8Array | null>(null);
  const [opts, setOpts] = useState<MountOpts>({ parser: "", strict: false, checkMagic: true, orphans: true });

  const loadDevice = useCallback(async (p: string) => {
    if (!p.startsWith("/dev/")) {
      setDevice(null);
      return;
    }
    setDeviceLoading(true);
    try {
      setDevice(await api.deviceInfo(p));
    } catch (e) {
      setDevice(null);
      setErr(`Could not inspect ${p}: ${errMsg(e)}`);
    } finally {
      setDeviceLoading(false);
    }
  }, []);

  const choose = (p: string) => {
    const t = p.trim();
    if (!t) return;
    setPath(t);
    setDraft(t);
    setErr(null);
    setProbed(false);
    setDetections(null);
    setParts(null);
    setAndroid(null);
    setHexPeek(null);
    setProtect({ ack: protect.ack, mountedOverride: false });
    void loadDevice(t);
  };

  const openPicker = async () => {
    if (api.hasNativePicker()) {
      try {
        const p = await api.pickImage();
        if (p) choose(p);
      } catch (e) {
        setErr(errMsg(e));
      }
    } else {
      setPickerOpen(true);
    }
  };

  const attach = async () => {
    if (!protectReady(path, device, protect)) return;
    setBusy(true);
    setErr(null);
    setStatus(`Reading ${basename(path)}…`);
    try {
      const [d, pt, a, hx] = await Promise.allSettled([
        api.detect(path),
        api.parts(path),
        api.android(path),
        api.readImageBytes(path, 0, 512),
      ]);
      if (d.status === "fulfilled") {
        const results: Detection[] = d.value.results ?? [];
        setDetections(results);
        const best = results.find((r) => r.confidence !== "none");
        addLog(`Attached ${basename(path)} read-only${best ? `; detected ${best.parser} (${best.confidence})` : ""}`);
      } else {
        setErr(errMsg(d.reason));
      }
      setParts(pt.status === "fulfilled" ? pt.value.partitions ?? [] : null);
      if (a.status === "fulfilled") {
        const l: AndroidLayout | undefined = a.value.layout;
        setAndroid(
          l && (l.partitions.length || l.crypto.length || (l.container && !/^(raw|none|unknown)$/i.test(l.container))) ? l : null,
        );
      }
      setHexPeek(hx.status === "fulfilled" ? hx.value : null);
      setProbed(d.status === "fulfilled");
    } finally {
      setBusy(false);
      setStatus("");
    }
  };

  const mountOne = async (offset: number, length: number, partition?: number): Promise<MountInfo> => {
    const res = await api.mount({
      path,
      offset,
      length,
      parser: opts.parser,
      strict: opts.strict,
      check_magic: opts.checkMagic,
      include_orphans: opts.orphans,
    });
    const m: MountInfo = {
      ...res.mount,
      info: res.info,
      partition,
      options: { strict: opts.strict, check_magic: opts.checkMagic, include_orphans: opts.orphans },
      label: partition !== undefined ? `Partition ${partition}` : "Whole image",
    };
    add(m);
    addLog(
      `Mounted ${partition !== undefined ? `partition ${partition}` : "whole image"} of ${basename(path)} read-only as ${m.fs_type} (${opts.strict ? "strict" : "lenient"})`,
    );
    return m;
  };

  const mountWhole = async () => {
    setBusy(true);
    setErr(null);
    setStatus("Mounting…");
    try {
      const m = await mountOne(0, 0);
      toast.push(`Mounted ${m.fs_type.toUpperCase()} with ${m.parser}`, "success");
      setVolume(m.id);
      router.push("/browse");
    } catch (e) {
      setErr(errMsg(e));
      toast.push(errMsg(e), "error");
    } finally {
      setBusy(false);
      setStatus("");
    }
  };

  const mountParts = async (ps: Partition[]) => {
    if (!ps.length) return;
    setBusy(true);
    setErr(null);
    setStatus(`Mounting ${ps.length} partition${ps.length > 1 ? "s" : ""}…`);
    const ok: MountInfo[] = [];
    const fails: string[] = [];
    await Promise.all(
      ps.map(async (p) => {
        try {
          ok.push(await mountOne(p.offset, p.size, p.index));
        } catch (e) {
          fails.push(`Partition ${p.index}: ${errMsg(e)}`);
        }
      }),
    );
    setBusy(false);
    setStatus("");
    if (fails.length) {
      setErr(fails.join("\n"));
      toast.push(fails.join(" · "), "error");
    }
    if (ok.length) {
      toast.push(`Mounted ${ok.length} partition${ok.length > 1 ? "s" : ""}`, "success");
      setVolume(ok[0].id);
      router.push("/browse");
    }
  };

  const mountedHere = mounts.some((m) => m.image === path);
  const ready = protectReady(path, device, protect);
  const stepAt = !path ? 0 : probed ? (mountedHere ? 4 : 3) : ready ? 2 : 1;

  return (
    <div className="flex max-w-[1100px] flex-col gap-5.5 px-8 py-7">
      <PageHeader title="Add evidence" sub="Nothing is read from the source until you confirm how it is protected." />
      <Steps at={stepAt} />

      <div className="flex flex-wrap items-start gap-5">
        <section aria-label="Choose a source" className="flex flex-[1_1_420px] flex-col gap-3.5">
          <h2 className="m-0 text-[13.5px] font-semibold">Choose a source</h2>
          <button
            type="button"
            onClick={openPicker}
            className="cursor-pointer rounded-xl border-[1.5px] border-dashed border-[var(--color-dot)] bg-white p-5.5 text-center leading-[1.6] text-[var(--color-ink-2)] hover:border-[var(--color-accent)]"
          >
            <span className="block font-semibold text-[var(--color-ink)]">Browse for an image file</span>
            <ImageFormatsNote />
          </button>
          <form
            className="flex gap-2"
            onSubmit={(e) => {
              e.preventDefault();
              choose(draft);
            }}
          >
            <input
              className={`${inputCls} mono`}
              aria-label="Image or device path"
              placeholder="/path/to/disk.E01 or /dev/rdisk4"
              value={draft}
              onChange={(e) => setDraft(e.target.value)}
            />
            <Button type="submit" disabled={!draft.trim() || draft.trim() === path}>
              Use path
            </Button>
          </form>

          {legacyCleared > 0 && (
            <div role="status" aria-label="Recent images moved to cases" className="flex items-center justify-between gap-2 text-[12px] text-[var(--color-muted)]">
              <span>
                Recent images are now kept per case. The old shared list ({legacyCleared} recent image{legacyCleared === 1 ? "" : "s"}) was
                cleared because it could not tell which case each image belonged to.
              </span>
              <Button size="sm" variant="ghost" onClick={dismissLegacy}>Dismiss</Button>
            </div>
          )}

          {recents.length > 0 && (
            <div>
              <div className="mb-1.5 flex items-center justify-between gap-2">
                <div className="text-[12px] font-semibold text-[var(--color-muted)]">Recent in this case</div>
                <Button size="sm" variant="ghost" onClick={clearRecents}>Clear recent images</Button>
              </div>
              <div className="flex flex-wrap gap-1.5">
                {recents.map((r) => (
                  <button
                    key={r}
                    type="button"
                    onClick={() => choose(r)}
                    title={r}
                    className="mono max-w-64 cursor-pointer truncate rounded-md border border-[var(--color-line)] bg-white px-2 py-1 text-[12px] text-[var(--color-ink-2)] hover:border-[var(--color-accent)]"
                    style={r === path ? { borderColor: "var(--color-accent)", color: "var(--color-accent-hover)" } : undefined}
                  >
                    {basename(r)}
                  </button>
                ))}
              </div>
            </div>
          )}

          <div className="mt-1 text-[12px] font-semibold text-[var(--color-muted)]">Connected devices</div>
          {device ? (
            <div className="flex flex-col gap-1.5 rounded-xl border-[1.5px] border-[var(--color-accent)] bg-white px-4 py-3.5">
              <span className="flex items-center gap-2 font-semibold">
                {device.device.volume_name || device.device.registry_name || "Block device"}
                <span className="mono ml-auto text-[12px] font-normal text-[var(--color-muted)]">{device.device.node}</span>
              </span>
              <span className="text-[12.5px] text-[var(--color-muted)]">
                {[device.device.bus, device.device.size ? fmtBytes(device.device.size) : "", device.device.fs_visible, device.device.mounted ? `mounted at ${device.device.mount_point}` : "not mounted"]
                  .filter(Boolean)
                  .join(" · ")}
              </span>
            </div>
          ) : (
            <p className="m-0 rounded-xl border border-dashed border-[var(--color-line-strong)] bg-[var(--color-bg)] px-4 py-3 text-[12.5px] leading-[1.5] text-[var(--color-muted)]">
              Automatic device discovery is not available yet. Type a device path such as{" "}
              <span className="mono">/dev/rdisk4</span> above and its connection and mount state appear here.
            </p>
          )}
        </section>

        <ProtectPanel
          path={path}
          device={device}
          deviceLoading={deviceLoading}
          state={protect}
          onState={setProtect}
          onRecheck={() => void loadDevice(path)}
          onUseRaw={(p) => choose(p)}
          onAttach={attach}
          busy={busy}
        />
      </div>

      <Err msg={err} />

      {probed && (
        <ProbeResults
          detections={detections}
          parts={parts}
          android={android}
          hexPeek={hexPeek}
          opts={opts}
          onOpts={setOpts}
          busy={busy}
          onMountWhole={mountWhole}
          onMountParts={mountParts}
        />
      )}

      <MountedList />

      <FilePicker
        open={pickerOpen}
        onClose={() => setPickerOpen(false)}
        onPick={(p) => {
          setPickerOpen(false);
          choose(p);
        }}
      />
    </div>
  );
}
