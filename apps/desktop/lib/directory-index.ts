import { hasSyntheticRecoveryPath } from "./findings";
import { compareText, lookup, put, type Index } from "./ordered-index";
import type { WalkProjection } from "./walk-snapshot";

// A symbol cannot collide with a path from the image, even if the folder has
// the same display label as the synthetic group.
export const SYNTHETIC_RECOVERY = Symbol("synthetic recovery");
export const SYNTHETIC_RECOVERY_LABEL = "Recovered (synthetic)";
export type DirectorySelection = string | typeof SYNTHETIC_RECOVERY;

export interface DirNode {
  readonly path: string;
  readonly name: string;
  /** Order of first discovery among siblings (for locale-equivalent names). */
  readonly order: number;
  readonly names: Index<{ name: string; order: number }>;
  readonly children: Index<DirNode>;
  readonly deleted: number;
  readonly files: number;
  /** Count of synthetic recovery records, stored on the volume root only. */
  readonly synthetic: number;
}

function folder(path: string, name: string, order: number): DirNode {
  return { path, name, order, names: null, children: null, deleted: 0, files: 0, synthetic: 0 };
}

const byName = (a: DirNode, b: DirNode) => a.name.localeCompare(b.name) || a.order - b.order;

export const directoryProjection: WalkProjection<DirNode> = {
  empty: folder("/", "Volume root", 0),
  append(root, entries, offset) {
    for (const [i, entry] of entries.entries()) {
      const deleted = Number(entry.status === "deleted");
      const files = Number(entry.kind === "file");
      if (hasSyntheticRecoveryPath(entry)) {
        root = { ...root, synthetic: root.synthetic + 1, deleted: root.deleted + deleted, files: root.files + files };
        continue;
      }
      const parts = entry.path.split("/").filter(Boolean);
      if (entry.kind !== "directory") parts.pop();
      // First descend by exact name. Then rebuild just the affected path,
      // adding this row's counts at every ancestor (no aggregation pass).
      const path = [root];
      for (const name of parts) {
        const parent = path[path.length - 1];
        const match = lookup(parent.names, (n) => compareText(name, n.name));
        const child = match && lookup(parent.children, (n) => name.localeCompare(n.name) || match.order - n.order);
        path.push(child ?? folder(`${parent.path === "/" ? "" : parent.path}/${name}`, name, offset + i));
      }
      let child: DirNode | undefined;
      for (let j = path.length - 1; j >= 0; j--) {
        const n = path[j];
        let { names, children } = n;
        if (child) {
          if (child.order === offset + i) {
            names = put(names, { name: child.name, order: child.order }, (a, b) => compareText(a.name, b.name));
          }
          children = put(children, child, byName);
        }
        child = { ...n, names, children, deleted: n.deleted + deleted, files: n.files + files };
      }
      root = child!;
    }
    return root;
  },
};
