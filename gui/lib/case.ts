// Case scoping for data persisted in localStorage. Bookmarks (which embed
// full FsEntry records), the report summary and section toggles are keyed by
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

export const RECENTS_KEY = "sutramfs.recent-images";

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
    if (local.getItem(MIGRATION_KEY)) return false;
    for (const k of LEGACY_KEYS) local.removeItem(k);
    local.setItem(MIGRATION_KEY, "1");
    return true;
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
