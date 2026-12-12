// Case scoping for data persisted in localStorage. Bookmarks (which embed
// full FsEntry records), report settings and recent images are keyed by
// a hash of the evidence image path(s), so opening a different case never
// shows (or exports) another case's notes. The raw path is not used as the
// key so it is not echoed into every storage key name.

const PREFIX = "sutramfs.case.";

/** Non-cryptographic 53-bit string hash (cyrb53). Only used for key scoping. */
export function caseHash(s: string): string {
  let h1 = 0xdeadbeef;
  let h2 = 0x41c6ce57;
  for (let i = 0; i < s.length; i++) {
    const c = s.charCodeAt(i);
    h1 = Math.imul(h1 ^ c, 2654435761);
    h2 = Math.imul(h2 ^ c, 1597334677);
  }
  h1 = Math.imul(h1 ^ (h1 >>> 16), 2246822507) ^ Math.imul(h2 ^ (h2 >>> 13), 3266489909);
  h2 = Math.imul(h2 ^ (h2 >>> 16), 2246822507) ^ Math.imul(h1 ^ (h1 >>> 13), 3266489909);
  return (4294967296 * (2097151 & h2) + (h1 >>> 0)).toString(36);
}

/** Case id for the set of mounted images ("" when nothing is mounted). */
export function caseIdFor(images: string[]): string {
  const uniq = [...new Set(images)].sort();
  return uniq.length ? caseHash(uniq.join("\u0000")) : "";
}

/** localStorage key for one image's bookmarks. */
export function imageBookmarksKey(image: string): string {
  return `${PREFIX}${caseHash(image)}.bookmarks`;
}

/** localStorage key for a per-case value (report summary, toggles). */
export function caseKey(caseId: string, name: string): string {
  return `${PREFIX}${caseId}.${name}`;
}

/** sessionStorage key for a case's activity log. */
export function sessionLogKey(caseId: string): string {
  return caseKey(caseId, "session-log");
}

/** sessionStorage key for a case's export records. */
export function sessionExportsKey(caseId: string): string {
  return caseKey(caseId, "exports");
}

/** localStorage key for the recent images of a mounted case. */
export function caseRecentsKey(caseId: string): string {
  return caseKey(caseId, "recent-images");
}

export function loadCaseRecents(caseId: string): string[] {
  if (!caseId) return [];
  try {
    const stored: unknown = JSON.parse(localStorage.getItem(caseRecentsKey(caseId)) ?? "[]");
    return Array.isArray(stored) ? stored.filter((path): path is string => typeof path === "string") : [];
  } catch {
    return [];
  }
}

/**
 * Record the images of a case as recent in that case, newest first. Every
 * mounted image is recorded, so a case that a second image joined lists both.
 */
export function rememberCaseRecent(caseId: string, images: string[]): void {
  if (!caseId) return;
  try {
    const next = [...new Set([...images, ...loadCaseRecents(caseId)])].slice(0, 8);
    localStorage.setItem(caseRecentsKey(caseId), JSON.stringify(next));
  } catch {
    /* ignore */
  }
}

const LEGACY_RECENTS_KEY = "sutramfs.recent-images";
const RECENTS_MIGRATION_KEY = "sutramfs.migrated.case-recents.v1";
/** Number of images in the removed global list, until the examiner dismisses the notice. */
const RECENTS_NOTICE_KEY = "sutramfs.notice.legacy-recents-cleared";

/** Images in the removed global recents list, or 0 once the notice is dismissed. */
export function legacyRecentsCleared(): number {
  try {
    return Number(localStorage.getItem(RECENTS_NOTICE_KEY)) || 0;
  } catch {
    return 0;
  }
}

export function dismissLegacyRecentsNotice(): void {
  removeKeys([RECENTS_NOTICE_KEY]);
}

/** Pre-scoping keys that leaked across cases; removed on load. */
export const LEGACY_KEYS = ["sutramfs.bookmarks", "sutramfs.report-summary", "sutramfs.report-off"];

/** Pre-scoping sessionStorage keys (global log and export records). */
export const LEGACY_SESSION_KEYS = ["sutramfs.session-log", "sutramfs.exports"];

/** Marker set once the legacy keys have been removed. */
export const MIGRATION_KEY = "sutramfs.migrated.case-scope.v1";

/**
 * Remove the legacy global keys exactly once per browser profile. Returns
 * true when the migration ran on this call.
 */
export function migrateLegacyKeys(local: Storage, session: Storage): boolean {
  try {
    // The session keys are per tab: always drop them, they hold another
    // case's paths and hashes.
    for (const k of LEGACY_SESSION_KEYS) session.removeItem(k);
    let migrated = false;
    if (!local.getItem(MIGRATION_KEY)) {
      for (const k of LEGACY_KEYS) local.removeItem(k);
      local.setItem(MIGRATION_KEY, "1");
      migrated = true;
    }
    // Profiles that already migrated their notes still have this global list.
    // It contains no case provenance, so it cannot be imported into a case.
    // Discard it, but keep its size (no paths) for a one-time notice.
    if (!local.getItem(RECENTS_MIGRATION_KEY)) {
      let cleared = 0;
      try {
        const old: unknown = JSON.parse(local.getItem(LEGACY_RECENTS_KEY) ?? "[]");
        cleared = Array.isArray(old) ? old.length : 0;
      } catch {
        cleared = 0;
      }
      if (cleared) local.setItem(RECENTS_NOTICE_KEY, String(cleared));
      local.removeItem(LEGACY_RECENTS_KEY);
      local.setItem(RECENTS_MIGRATION_KEY, "1");
      migrated = true;
    }
    return migrated;
  } catch {
    return false;
  }
}

export function removeKeys(keys: string[]) {
  for (const k of keys) {
    try {
      localStorage.removeItem(k);
    } catch {
      /* ignore */
    }
  }
}
