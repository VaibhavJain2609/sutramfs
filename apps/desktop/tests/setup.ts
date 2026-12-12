// Node >= 22 defines its own (file-backed, here unconfigured and undefined)
// `localStorage`/`sessionStorage` globals, which shadow jsdom's. Point them
// at the jsdom window's storage for component tests.
const dom = (globalThis as { jsdom?: { window: Window } }).jsdom;
if (dom) {
  for (const k of ["localStorage", "sessionStorage"] as const) {
    Object.defineProperty(globalThis, k, { value: dom.window[k], configurable: true, writable: true });
  }
}
