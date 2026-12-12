"use client";

import { Button, Err, Notice } from "@/components/ui";
import { plural } from "@/lib/format";
import { useWorkspace, walkStatus, type WalkState } from "@/lib/workspace";

/**
 * Walk error / partial-result banner. A stopped or failed walk is never
 * restarted automatically (ensureWalk skips it); its partial entries stay
 * visible, labelled "partial", until the examiner explicitly resumes.
 */
export function WalkNotice({ id, walk }: { id: string; walk: WalkState }) {
  const { startWalk } = useWorkspace();
  if (walkStatus(walk) !== "incomplete") return <Err msg={walk.err} />;
  const n = walk.entries.length;
  return (
    <Notice
      tone={walk.stopped ? "warn" : "danger"}
      title={
        <span className="flex flex-wrap items-center gap-2">
          <span
            className="rounded-[5px] px-1.5 py-px text-[11px] font-semibold uppercase tracking-wide"
            style={{ background: "var(--color-partial)", color: "#fff" }}
            data-testid="walk-partial"
          >
            partial
          </span>
          {walk.stopped ? "Walk stopped before it finished" : "Walk failed before it finished"}
        </span>
      }
    >
      <div className="flex flex-wrap items-center justify-between gap-3 text-[13px]">
        <span>
          {n
            ? `Showing ${plural(n, "entry", "entries")} read so far; counts below are incomplete.`
            : "No entries were read before it ended."}{" "}
          Starting again re-reads the volume from the beginning.
          {!walk.stopped && walk.err ? <span className="mt-1 block whitespace-pre-wrap break-words">{walk.err}</span> : null}
        </span>
        <Button size="sm" icon="refresh" onClick={() => void startWalk(id)}>
          {walk.stopped ? "Start walk again" : "Retry walk"}
        </Button>
      </div>
    </Notice>
  );
}
