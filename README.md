<p align="left">
  <img src="assets/icon.svg" width="56" height="56" alt="Glassbox icon">
</p>

# Glassbox

Glassbox audits outbound HTTP/HTTPS telemetry from CLI tools and Electron/desktop apps in an isolated environment and compares changes across versions.

- **Capture:** Runs targets with an ephemeral root CA, a local loopback MITM proxy, isolated home/temp directories, and socket-to-PID attribution.
- **Decode & classify:** Unpacks compressed and structured request payloads, then labels contacted domains and transmitted fields by risk category.
- **Score:** Computes a `0–100` (`A`–`F`) privacy score for eligible runs with transparent deductions, provisional caps for partial captures, and score withholding on failed or uninspectable runs.
- **Diff & view:** Compares consecutive versions with run-health gating and publishes results to a desktop app (`glassbox-gui`), a local browser UI (`glassbox ui`), Markdown diff cards, and a static HTML site (`site/`).

![Glassbox desktop overview showing apps, privacy scores, and version diffs](assets/screenshot-overview.png)

## Quick Start

### 1. Browse Bundled Results (No Build Required)

The repository already includes decoded reports for `Prisma CLI` (`4.16.2`, `5.22.0`, `6.6.0`), `Astro CLI` (`5.5.0`, `5.7.0`), and `Node.js Runtime` (`24.19.0`), version diffs for Prisma and Astro, and a built static site:

- Open [site/index.html](site/index.html) directly in a browser.
- Inspect a sample Markdown diff card: [Prisma CLI 4.16.2 → 5.22.0](data/diffs/prisma-cli/4.16.2-to-5.22.0-3621fa7603b2da0c-rb4d6e27d.md).

### 2. Install or Build

#### One-command install from GitHub Releases (SHA-256 verified, adds `glassbox` + `glassbox-gui` to PATH)

```powershell
# Windows (PowerShell — installs to %LOCALAPPDATA%\Glassbox\bin, creates Start Menu shortcut, no admin required)
irm https://github.com/s66lem/glassbox/releases/latest/download/install.ps1 | iex
```

```bash
# macOS / Linux (installs to ~/.local/bin, no root required)
curl -fsSL https://github.com/s66lem/glassbox/releases/latest/download/install.sh | sh
```

#### Install locally from a clone

```powershell
.\scripts\install.ps1 -Local
```

```bash
./scripts/install.sh --local
```

#### Build from source

- **Rust:** Stable toolchain — Rust 1.92+ for the default GUI build (required by the `tao` and `wry` versions pinned in `Cargo.lock`).
- **Desktop GUI platform dependencies:**
  - **Windows:** WebView2 Runtime (preinstalled on Windows 11). Native file picker, DWM dark/rounded window chrome, and Snap Layouts integration are Windows-specific.
  - **macOS:** System `WKWebView` (no extra system packages).
  - **Linux:** GTK, WebKitGTK, X11, and D-Bus development libraries (`libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libx11-dev`, `libdbus-1-dev`). The GUI's current `wry` build path requires an X11 window handle (on Wayland, run under XWayland with an X11 backend).
- **Node.js / `npm` (optional):** Needed when auditing `node` commands or running any `npmPackage` profile (single- or multi-version). Packages are installed before the proxy starts with `--ignore-scripts`, so install traffic and lifecycle scripts are outside the audit.

```bash
# Build both the CLI (`glassbox`) and standalone desktop app (`glassbox-gui`)
cargo build --release --bins

# CLI-only build without desktop GUI dependencies (`tao`/`wry`)
cargo build --release --no-default-features
```

### 3. Run

> [!WARNING]
> Glassbox is **not a security sandbox**: audited binaries run with your current OS user privileges, so do not audit untrusted malware on a host machine. Raw captures (`data/captures/`) can retain credentials from request headers, URLs, or body prefixes, and generated `site/` / `data/diffs/` files can include decoded field samples.

**Workspace location:** Both `glassbox` and `glassbox-gui` resolve `data/`, `site/`, and `profiles/` in priority order: `--data-dir <DIR>` (CLI), `GLASSBOX_HOME`, the current directory if it already contains a Glassbox workspace (`profiles/` or `data/{captures,reports,diffs}`), up to 5 parent directories of the executable (`glassbox-gui` only), and otherwise the platform user data directory (`%LOCALAPPDATA%\Glassbox` on Windows, `~/Library/Application Support/Glassbox` on macOS, `${XDG_DATA_HOME:-~/.local/share}/glassbox` on Linux). You can also run from a clone via `cargo run --release -- <subcommand>`.

**Desktop GUI (Windows / macOS / Linux):**
Launch `.\target\release\glassbox-gui.exe` (Windows, no console window) or `./target/release/glassbox-gui` (macOS/Linux). Click **+ Check app** — or drop an executable onto the window to prefill the form — then click **Start check**. The report opens automatically when the audit completes.

**CLI — Windows (PowerShell):**

```powershell
# Start the local browser UI on http://127.0.0.1:4173 (use --port 0 for a free port)
.\target\release\glassbox.exe ui

# One-command audit of a local CLI (requires `node` on PATH; --ver defaults to "local")
.\target\release\glassbox.exe audit -- node -v

# Audit an Electron/Chromium app (holds for 12s, then forcibly terminates the contained process tree)
.\target\release\glassbox.exe audit --electron --hold-ms 12000 -- "C:\Program Files\App\App.exe"

# Run a multi-version profile and rebuild site/
.\target\release\glassbox.exe run-profile profiles\prisma-cli.json
```

**CLI — Linux / macOS (bash):**

```bash
./target/release/glassbox ui
./target/release/glassbox audit -- node -v
./target/release/glassbox audit --electron --hold-ms 12000 -- /path/to/electron-app
./target/release/glassbox run-profile profiles/prisma-cli.json
```

Example terminal output excerpt from `glassbox audit -- node -v` (starting from the bundled 6 reports and 3 diffs; `--ver` defaults to `"local"`):

```text
=== Auditing node vlocal ===
[decode] node vlocal [health=ok]: 0 reqs, 0 domains (0 telemetry), 0 fields -> data/reports/node/local.json
  Plain English [Quiet]: node did not contact any external servers during clean-room testing.
[site] Wrote 11 static HTML page(s) (Normal + Technical views) -> site/index.html
```

## How It Works

```text
target binary or profile
  -> [1. Capture]          src/capture/      ephemeral CA + loopback MITM proxy + isolated HOME + PID attribution
  -> [2. Decode & Score]   src/decoder/      chained decompression, JSON/NDJSON/Sentry/form/multipart/MsgPack/Protobuf
                           src/classifier/   domain & field classification (paths, samples, entropy) + 0-100 score
  -> [3. Diff]             src/diff/         v1 -> v2 domain, endpoint, field, volume, and score deltas
  -> [4. View & Publish]   src/ui/, src/site/ desktop GUI, loopback browser UI, Markdown cards, static HTML site
```

Views vary by output surface:
- **Live GUI (`glassbox-gui`, `glassbox ui`):** Instant **Plain / Technical** toggle, live request/failure preview during audits, and a decoded request inspector.
- **Static HTML site (`site/`):** **Normal / Technical** toggle on every page (persisted via `localStorage`, which may not carry across pages when opened over `file://`); technical tables include field samples and Shannon entropy.
- **Markdown diff cards (`data/diffs/`):** Fixed sections covering verdict, plain-English headline, highlights, and volume — plus a privacy score line for conclusive diffs when both scores exist, and domain/field sections when additions or removals occur.

Plain/Normal reports group findings into four buckets (**Personal Info**, **Your Computer & Hardware**, **Tracking IDs**, and **What You Did**), plus a fifth **Blocked Connections** bucket when TLS-blocked hosts are recorded.

![Glassbox app report view showing privacy score badge and deduction breakdown chips](assets/screenshot-report.png)

## Privacy Score

Eligible reports receive a `0–100` score and letter grade (`A` 90–100, `B` 75–89, `C` 55–74, `D` 35–54, `F` 0–34) in [src/classifier/disclosure.rs](src/classifier/disclosure.rs):

| Condition | Effect on score |
| --- | --- |
| Baseline | Starts at `100`. |
| Disclosed risk categories | Bounded deductions per category: `UserIdentity` (`28–40`), `DeviceFingerprint` (`18–24`), `SessionTracking` (`10–14`), `UsageBehavior` (`8–14`), `EnvironmentContext` (`4–7`). |
| Contacted domains & request volume | Telemetry servers (`8` each, cap `20`), other external servers (`3` each, cap `9`), and `inspected_requests > 5` (cap `6`). Domain counts cover hosts in records classified as inspected (which can include loopback destinations or upstream failures). |
| TLS-blocked hosts (`tlsBlockedHosts`) | Deducts `12`, caps at `<= 69`, and marks provisional (`*`). |
| Partial / degraded capture (`health: degraded`, truncated records, or interrupted `CONNECT`) | Deducts `8`, caps at `<= 79`, and marks provisional (`*`). Applied after TLS-blocked capping, so triggering both caps the score at `<= 61`. |
| Failed run, or `inspected_requests == 0` with truncation, interrupted `CONNECT`, TLS blocking, or `degraded` health | **Score withheld:** `normalSummary.privacyScore` is omitted from JSON and `normalSummary.privacyGrade` is `"—"`. |

- `normalSummary.scoreBreakdown` lists nominal deductions before caps and `0..=100` clamping, so listed values may not sum literally to the final score when capped or clamped.
- A profile with an empty `scenarios` array starts with `ok` scenario health (though truncation or interrupted `CONNECT` records can still degrade the report) and can score `100` with zero observations.
- **Version diffs ([src/diff/engine.rs](src/diff/engine.rs)):** Diff verdicts are `inconclusive` unless both snapshots have `health: "ok"` and identical sets of scenario names (names only — not arguments, fixtures, or platform). Structural deltas are still computed on `inconclusive` diffs, while `scoreDelta` is omitted from JSON and score delta badges/lines are hidden in UI, site, and Markdown output.

## CLI Reference

All subcommands accept `--data-dir <DIR>` (or `GLASSBOX_HOME`) to override the workspace directory.

| Command | Behavior & Defaults |
| --- | --- |
| `glassbox ui [--port 4173] [--no-open]` | Starts the loopback web UI on `127.0.0.1`, prints the launch URL containing the `#token=` session fragment, and opens the system browser unless `--no-open` is passed. `--port 0` selects a free OS port. |
| `glassbox audit [--name NAME] [--ver LABEL] [--electron] [--hold-ms MS] -- <CMD> [ARGS...]` | Captures a local command, decodes it into `data/reports/`, and rebuilds `site/`. Defaults `--name` to the executable file stem, `--ver` to `local`, and timeout to `30s` when `--hold-ms` is omitted. `--hold-ms` is capped at `300000` ms (5 min); at expiry, the contained process tree is forcibly terminated. |
| `glassbox run-profile <PROFILE.json>` | Captures each version in the profile, decodes reports, diffs adjacent pairs, and rebuilds `site/`. |
| `glassbox decode <MANIFEST.json>` | Decodes a manifest at any path by taking the basename of its `recordsFile` and resolving it beside the manifest (bundled captures live under `data/captures/<slug>/<version>/manifest.json`). |
| `glassbox diff <FROM.json> <TO.json>` | Computes JSON and Markdown diffs in `data/diffs/` from two `TelemetryReport` files. |
| `glassbox build-site` | Rebuilds `site/` from `data/reports/` and `data/diffs/`. |

### Declarative Profiles

Profiles deserialize into `TargetProfile` in [src/types.rs](src/types.rs). Working examples: [profiles/prisma-cli.json](profiles/prisma-cli.json) and [profiles/astro-cli.json](profiles/astro-cli.json).

| Scope | Required fields | Optional fields |
| --- | --- | --- |
| Profile | `slug`, `name`, `kind` (`cli` \| `desktop` \| `electron` \| `extension`), `description`, `versions`, `scenarios` | `homepage` |
| Version entry | `version` (plus `npmPackage` or non-empty `command` at runtime) | `npmPackage`, `bin`, `command`, `electron` (default `false`), `env` |
| Scenario entry | `name` | `command`, `args`, `timeoutMs`, `idleHoldMs`, `fixtureFiles` (relative path → contents map) |

**Illustrative npm-packaged CLI profile (replace placeholder package/bin names):**

```json
{
  "slug": "my-cli",
  "name": "My CLI",
  "kind": "cli",
  "description": "Compare outbound telemetry across two npm-installed CLI releases.",
  "versions": [
    { "version": "1.0.0", "npmPackage": "my-cli@1.0.0", "bin": "my-cli" },
    { "version": "2.0.0", "npmPackage": "my-cli@2.0.0", "bin": "my-cli" }
  ],
  "scenarios": [
    { "name": "version-check", "args": ["--version"], "timeoutMs": 20000 }
  ]
}
```

**Illustrative local desktop / Electron profile (`idleHoldMs` replaces `timeoutMs`):**

```json
{
  "slug": "my-electron-app",
  "name": "My Electron App",
  "kind": "electron",
  "description": "Audit startup traffic of a local Electron binary during a 12-second idle window.",
  "versions": [
    { "version": "1.2.0", "command": "/path/to/my-electron-app", "electron": true }
  ],
  "scenarios": [
    { "name": "idle-startup", "args": [], "idleHoldMs": 12000 }
  ]
}
```

### Optional `mitmproxy` Addon

To record captures externally with `mitmdump` using [scripts/mitmproxy_addon.py](scripts/mitmproxy_addon.py):

```bash
mitmdump -q -s scripts/mitmproxy_addon.py \
  --set glassbox_out=data/captures/my-app/1.0.0/records.jsonl \
  --set glassbox_scenario=idle
```

Pair the output with a `CaptureManifest` JSON (`manifest.json` in the same directory pointing `recordsFile` to `records.jsonl`), then run `glassbox decode <manifest.json>`.

## Architecture & Repository Layout

| Path | Role |
| --- | --- |
| [src/main.rs](src/main.rs) | CLI entry point (`clap` subcommands). |
| [src/bin/glassbox-gui.rs](src/bin/glassbox-gui.rs) | Frameless native desktop shell (`tao` + `wry`), drag-and-drop executable audit, and Windows 11 DWM / Snap Layouts / native Open File integration. |
| [src/capture/](src/capture/) | Ephemeral ECDSA P-256 CA (`ca.rs`), loopback HTTP/HTTPS MITM proxy (`proxy.rs`), clean-room runner and process-tree containment (`harness.rs`), and loopback socket-to-PID attribution (`process_map.rs`). |
| [src/decoder/](src/decoder/) | Chained `gzip`/`deflate`/`br`/`zstd` decompression (`decompress.rs`), payload decoders (`payload.rs`, `msgpack.rs`, `protobuf.rs`), and field normalization (`normalizer.rs`). |
| [src/classifier/](src/classifier/) | Single-pass `RegexSet` domain and field classification with sample-value and Shannon-entropy checks (`domains.rs`, `fields.rs`), plain-English summaries, and privacy scoring (`disclosure.rs`). |
| [src/diff/](src/diff/) | Run-health-gated `v1 -> v2` diff engine (`engine.rs`) and Markdown report generator (`markdown.rs`). |
| [src/site/mod.rs](src/site/mod.rs) | Content-addressed, generation-swapped static HTML site publisher and standalone SHA-256 HTML manifest verifier (`verify_published_site`). |
| [src/ui/](src/ui/) | Loopback HTTP API server (`mod.rs`) and embedded single-page frontend (`app.html`). |
| [scripts/mitmproxy_addon.py](scripts/mitmproxy_addon.py) | Optional `mitmdump` addon emitting Glassbox `CaptureRecord` JSONL. |
| [scripts/install.ps1](scripts/install.ps1), [scripts/install.sh](scripts/install.sh) | Local and GitHub Release installers (with SHA-256 verification) for Windows, macOS, and Linux. |
| [.github/workflows/release.yml](.github/workflows/release.yml) | Cross-platform release workflow building Windows, macOS (`arm64`/`x64`), and Linux archives with `SHA256SUMS.txt`. |
| `profiles/`, `data/`, `site/` | Bundled version profiles, captured manifests/reports/diffs, and generated static HTML output. |

## Security Model & Limitations

### Isolation & Containment

- **No OS trust-store changes:** Each capture generates an ephemeral ECDSA P-256 root CA in a temporary directory and passes its path only via child environment variables (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `npm_config_cafile`), which descendants inherit unless overridden. In `--electron` mode, those CA variables remain set alongside Chromium `--ignore-certificate-errors-spki-list` (leaf + root pins), a temporary Chromium user-data directory, disabled QUIC, and removal of Chromium's implicit loopback proxy bypass.
- **Best-effort clean-room environment:** Audited processes start from an allowlisted environment with isolated temporary `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, XDG, and temp directories. Profile `env` entries can override home, temp, proxy, and CA variables.
- **Process cleanup:** On Windows, audited processes spawn suspended and are assigned to a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` before execution. On Unix, they run in an isolated process group signaled via `kill(-pgid, SIGKILL)` (descendants that create a new process group are outside that signal).
- **Not a security sandbox:** Audited binaries still execute with the current user's OS privileges and filesystem permissions.

### Loopback UI Auth, Disk Exposure & Commits

- **Loopback-only API auth:** `glassbox ui` and `glassbox-gui` bind exclusively to `127.0.0.1`. `/api/*` requires a per-session `X-Glassbox-Token` (injected via Wry's initialization script in desktop mode, or `#token=` URL fragment in browser mode); the app shell (`/`) and icon are served without the token.
- **Host / CSRF / CSP checks:** All routes validate `Host`. API mutations additionally require a valid `Origin` (`http://127.0.0.1:<port>` or `http://localhost:<port>`) and reject any present, parseable `Sec-Fetch-Site` other than `same-origin`. The CSP blocks framing while permitting inline scripts and styles.
- **Disk exposure:** Raw captures under `data/captures/` can retain credentials in headers, URLs, or body prefixes, and generated HTML/Markdown files under `site/` and `data/diffs/` expose field samples without the live UI token.
- **Per-commit atomicity:** Reports use atomic file replacement; diffs write revisioned Markdown before committing JSON; `build-site` stages a generation directory and SHA-256 HTML manifest before atomically replacing `site/index.html`.
- **Sequential CLI stages & verifier scope:** CLI capture, report, diff, and site writes run sequentially, so an interruption between steps can leave newer `data/` alongside an older `site/`. `verify_published_site` is a standalone verifier exercised by tests (not run automatically during publication) and checks HTML pages listed in the manifest rather than every asset or data file.

### Capture, Decoder & UI Limits

| Subsystem | Limit / Behavior |
| --- | --- |
| Proxy request forwarding | Rejects request bodies `> 16 MiB`; retains up to a `2 MiB` request-body prefix by default (ordinary prefix clipping does not trigger provisional scoring; if the shared prefix memory budget is exhausted, the proxy forwards the request with zero retained body bytes and increments `truncatedRecords`, which can mark the score provisional). |
| Proxy response handling | Streams response bodies through and retains response status, headers, and body byte count. |
| Capture spool | Capped at `10,000` records or `32 MiB` serialized JSONL. |
| Decoder | Up to `4` chained decompression layers (`16 MiB` per layer); Protobuf wire decoding is schemaless. |
| Live UI | Job view polls every `450 ms` (up to `40` recent request/failure summaries per job); request inspector reads up to the first `200` lines of the capture JSONL file. |

### Known Limitations

- **Proxy-aware HTTP/1.1 & HTTPS only:** Programs that ignore proxy environment variables, open raw TCP/UDP/QUIC sockets, or enforce custom certificate pinning bypass inspection or appear in `tlsBlockedHosts`. Because `tlsBlockedHosts` also records TLS handshake timeouts and pre-request post-TLS protocol errors, an entry there does not prove certificate pinning.
- **Unauthenticated loopback proxy:** The capture proxy accepts local loopback connections without authenticating callers as members of the audited process tree.
- **Dynamic analysis scope:** A quiet score (`100/100`) reflects only traffic observed through the proxy during the configured scenarios or `--hold-ms` window (plus a brief post-scenario proxy drain of `750 ms` and up to `1.2 s` for in-flight requests); telemetry gated behind sign-in flows or longer timers will not appear unless triggered.
- **Socket-to-PID attribution:** Native loopback socket attribution uses `GetExtendedTcpTable` on Windows and `/proc/net/tcp` + `/proc/<pid>/fd` on Linux. Lookups fall back to the spawned root process hint when available (or `unknown` otherwise) on socket misses and on other Unix platforms such as macOS.

## Development

```bash
# Run unit and integration tests
cargo test

# Lint all targets (fail on warnings)
cargo clippy --all-targets -- -D warnings
```
