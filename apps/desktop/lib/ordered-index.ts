// Persistent AVL index with rank/select. Inserts copy only the search path;
// readers (including an older React render) can safely keep their own root.
export type Index<T> = Node<T> | null;
export type Compare<T> = (a: T, b: T) => number;

interface Node<T> {
  readonly value: T;
  readonly left: Index<T>;
  readonly right: Index<T>;
  readonly height: number;
  readonly size: number;
}

export const indexSize = <T>(t: Index<T>) => t?.size ?? 0;
const height = <T>(t: Index<T>) => t?.height ?? 0;
const node = <T>(value: T, left: Index<T>, right: Index<T>): Node<T> => ({
  value, left, right,
  height: 1 + Math.max(height(left), height(right)),
  size: 1 + indexSize(left) + indexSize(right),
});

function balance<T>(value: T, left: Index<T>, right: Index<T>): Node<T> {
  if (left && left.height > height(right) + 1) {
    const mid = left.right;
    if (mid && mid.height > height(left.left)) {
      return node(mid.value, node(left.value, left.left, mid.left), node(value, mid.right, right));
    }
    return node(left.value, left.left, node(value, mid, right));
  }
  if (right && right.height > height(left) + 1) {
    const mid = right.left;
    if (mid && mid.height > height(right.right)) {
      return node(mid.value, node(value, left, mid.left), node(right.value, mid.right, right.right));
    }
    return node(right.value, node(value, left, mid), right.right);
  }
  return node(value, left, right);
}

/** Insert, or replace an item that compares equal. */
export function put<T>(t: Index<T>, value: T, compare: Compare<T>): Node<T> {
  if (!t) return node(value, null, null);
  const c = compare(value, t.value);
  if (c < 0) return balance(t.value, put(t.left, value, compare), t.right);
  if (c > 0) return balance(t.value, t.left, put(t.right, value, compare));
  return node(value, t.left, t.right);
}

/** Bulk build a balanced index from already sorted, distinct items. */
export function indexFromSorted<T>(values: readonly T[]): Index<T> {
  function build(start: number, end: number): Index<T> {
    if (start === end) return null;
    const mid = start + Math.floor((end - start) / 2);
    return node(values[mid], build(start, mid), build(mid + 1, end));
  }
  return build(0, values.length);
}

export function lookup<T>(t: Index<T>, compareTarget: (value: T) => number): T | undefined {
  while (t) {
    const c = compareTarget(t.value);
    if (!c) return t.value;
    t = c < 0 ? t.left : t.right;
  }
}

/** Count a prefix of the sort order, without enumerating it. */
export function countBefore<T>(t: Index<T>, before: (value: T) => boolean): number {
  let count = 0;
  while (t) {
    if (before(t.value)) {
      count += indexSize(t.left) + 1;
      t = t.right;
    } else {
      t = t.left;
    }
  }
  return count;
}

/** Iterate [start, end) by rank in O(log n + rows yielded). */
export function* indexRange<T>(t: Index<T>, start = 0, end = indexSize(t)): IterableIterator<T> {
  if (start >= end) return;
  const stack: Node<T>[] = [];
  let rank = start;
  while (t) {
    const i = indexSize(t.left);
    if (rank <= i) {
      stack.push(t);
      if (rank === i) break;
      t = t.left;
    } else {
      rank -= i + 1;
      t = t.right;
    }
  }
  while (stack.length && start++ < end) {
    const next = stack.pop()!;
    yield next.value;
    for (let child = next.right; child; child = child.left) stack.push(child);
  }
}

export function indexAt<T>(t: Index<T>, rank: number): T | undefined {
  if (rank < 0) return;
  while (t) {
    const i = indexSize(t.left);
    if (rank === i) return t.value;
    if (rank < i) t = t.left;
    else {
      rank -= i + 1;
      t = t.right;
    }
  }
}

export const compareText = (a: string, b: string) => a < b ? -1 : a > b ? 1 : 0;
