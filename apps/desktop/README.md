# SUTRAM-FS GUI

## Browser regression tests

From `apps/desktop/`, with Node.js 24+, a stable Rust toolchain and `protoc` installed:

```sh
npm ci
npx playwright install chromium             # macOS
# npx playwright install --with-deps chromium  # Linux CI
npm run test:e2e
```

The runner builds `sutramfsd` and `sutramfs` into `apps/desktop/.e2e-target` (or an
explicit `CARGO_TARGET_DIR`), creates synthetic disk images in a temporary
directory, builds the production web app, and starts the daemon and Next.js
server on free IPv4 loopback ports. Chromium uses the web API routes: gRPC handles mounting, walking and
reading; the CLI handles carving. No desktop install or user disk images are
needed. The runner shuts down the servers and removes the images when it exits.

Pass Playwright arguments after `--`, for example `npm run test:e2e -- --grep FSS-658`.
To use an already-installed Google Chrome instead of downloading Chromium, run
`SUTRAM_E2E_BROWSER_CHANNEL=chrome npm run test:e2e`.
Failure traces and screenshots are saved under `apps/desktop/test-results/`.
