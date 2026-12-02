<div align="center">
  <img src="assets/icon.svg" width="76" height="76" alt="Glassbox logo">
  <h1>Glassbox</h1>
  <p>Inspect what CLI tools and desktop apps phone home before you install or upgrade them. Clean-room HTTP/HTTPS telemetry auditor, 0–100 privacy scorer, and version diff index.</p>
  <p>
    <a href="https://github.com/s66lem/glassbox/releases/latest"><img src="https://img.shields.io/github/v/release/s66lem/glassbox?style=flat-square&color=38bdf8" alt="Latest release"></a>
    <a href="https://github.com/s66lem/glassbox/actions/workflows/ci.yml"><img src="https://img.shields.io/github/actions/workflow/status/s66lem/glassbox/ci.yml?branch=master&style=flat-square&label=CI" alt="CI status"></a>
    <a href="https://github.com/s66lem/glassbox/actions/workflows/release.yml"><img src="https://img.shields.io/github/actions/workflow/status/s66lem/glassbox/release.yml?style=flat-square&label=release" alt="Release build status"></a>
    <a href="LICENSE"><img src="https://img.shields.io/badge/license-MIT-52525b?style=flat-square" alt="MIT License"></a>
    <img src="https://img.shields.io/badge/platforms-Windows%20%7C%20macOS%20%7C%20Linux-52525b?style=flat-square" alt="Windows, macOS, Linux">
  </p>
  <p>
    <a href="https://s66lem.github.io/glassbox/">Live Demo</a> &middot;
    <a href="#install">Install</a> &middot;
    <a href="#quick-start">Quick Start</a> &middot;
    <a href="docs/cli-and-profiles.md">CLI &amp; Profiles</a> &middot;
    <a href="docs/scoring-and-diffs.md">Scoring &amp; Diffs</a> &middot;
    <a href="docs/architecture-and-security.md">Architecture &amp; Security</a>
  </p>
</div>

<p align="center">
  <img src="assets/screenshot-overview.png" alt="Glassbox desktop overview showing apps, privacy scores, and version diffs">
</p>

## What Glassbox Does

| Stage | Behavior |
| --- | --- |
| **Capture** | Runs targets with an ephemeral root CA, a loopback HTTP/1.1 + HTTP/2 (ALPN) + WebSocket frame-inspecting MITM proxy, isolated home/temp directories (or optional `--sandbox docker\|podman` container), socket-to-PID attribution, and OS socket-table proxy-bypass detection. |
| **Decode & Classify** | Unpacks chained compression and structured payloads (JSON, NDJSON, GraphQL, OTLP JSON & binary Protobuf, gRPC framed messages, Sentry envelopes, form/query, multipart, MessagePack, CBOR, schemaless Protobuf), classifies domains and fields, verifies opt-outs (`--verify-opt-out`), and redacts credential samples. |
| **Score & Gate** | Assigns eligible runs a `0–100` (`A`–`F`) privacy score with itemized deductions, enforces `--min-score` / `--policy` guardrails, and exports SARIF 2.1.0 (for GitHub Code Scanning) and redacted HAR 1.2 (`glassbox export`). |
| **Diff & View** | Compares consecutive versions with run-health gating (`--fail-on-regression`), supports interactive recording (`--interactive`), reusable GitHub Actions (`action.yml`), and publishes to a native desktop app (`glassbox-gui`), local browser UI (`glassbox ui`), Markdown diff cards, and an interactive static HTML site (`site/`). |

## Install

Prebuilt release archives (`glassbox` + `glassbox-gui` + starter profiles) are verified against `SHA256SUMS.txt` and require no admin/root privileges:

**Windows (PowerShell)** — installs to `%LOCALAPPDATA%\Glassbox\bin`, adds to User `PATH`, and creates a Start Menu shortcut:

```powershell
irm https://github.com/s66lem/glassbox/releases/latest/download/install.ps1 | iex
```

**macOS / Linux** — installs to `~/.local/bin`:

```bash
curl -fsSL https://github.com/s66lem/glassbox/releases/latest/download/install.sh | sh

# Optional: pin a specific release tag
curl -fsSL https://github.com/s66lem/glassbox/releases/latest/download/install.sh | sh -s -- --version v0.2.3
```

<details>
<summary><strong>Build from source or install locally from a clone</strong></summary>

Requires Rust 1.92+ for the default GUI build (`tao`/`wry` in `Cargo.lock`). On Linux, the GUI build needs `libwebkit2gtk-4.1-dev`, `libgtk-3-dev`, `libx11-dev`, `libdbus-1-dev` and an X11 window handle (or XWayland). Windows uses preinstalled WebView2; macOS uses system `WKWebView`.

```bash
# Install directly from GitHub via Cargo
cargo install --git https://github.com/s66lem/glassbox

# Or build both CLI (`glassbox`) and desktop GUI (`glassbox-gui`) from a clone
cargo build --release --bins

# CLI-only build without desktop GUI dependencies
cargo build --release --no-default-features
```

Install from a clone (builds if needed, updates `PATH`, seeds `profiles/`):

```powershell
# Windows
.\scripts\install.ps1 -Local
```

```bash
# macOS / Linux
./scripts/install.sh --local
```

</details>

## Quick Start

> [!WARNING]
> Glassbox is **not a security sandbox**: audited binaries run with your OS user privileges, so do not audit untrusted malware on a host machine. Raw captures (`data/captures/`) can retain credentials from headers, URLs, or body prefixes, and generated `site/` / `data/diffs/` files can include decoded field samples.

**Desktop app:** Launch `glassbox-gui`, click **+ Check app** (or drop an executable onto the window to prefill the form), then click **Start check**. The report opens automatically when the audit finishes.

**CLI:**

```bash
# Launch the local browser UI on http://127.0.0.1:4173
glassbox ui

# One-command audit of a local CLI (requires `node` on PATH; --ver defaults to "local")
glassbox audit -- node -v

# CI privacy gate + SARIF 2.1.0 export for GitHub Code Scanning
glassbox audit --min-score 80 --policy policy.json --sarif results.sarif -- ./my-cli --version

# List all audited snapshots and privacy scores from the terminal (add --json for scripts)
glassbox list

# Audit an Electron/Chromium app (holds for 12s, then forcibly terminates the process tree)
glassbox audit --electron --hold-ms 12000 -- /path/to/electron-app

# Interactive recording (use the app, then press Enter or Ctrl+C to stop and analyze)
glassbox audit --interactive -- /path/to/app

# Verify whether standard opt-out env vars (DO_NOT_TRACK=1, etc.) silence telemetry (runs target twice)
glassbox audit --verify-opt-out --npm create-next-app -- --help

# One-command Python or Cargo subcommand audits
glassbox audit --uvx ruff -- --version
glassbox audit --cargo clippy -- --version

# Run inside an optional read-only Docker/Podman container sandbox (note: disables host PID-tree bypass watcher)
glassbox audit --sandbox docker --sandbox-image node:22-alpine --har out.har -- node -v

# Export any saved snapshot to redacted HAR 1.2
glassbox export prisma-cli 6.6.0 --format har -o prisma.har
```

**GitHub Actions (`action.yml`):**

```yaml
- uses: s66lem/glassbox@v0.3.0
  with:
    command: "./my-cli --version"   # or use npm / uvx / cargo
    min-score: "80"
    verify-opt-out: "true"
    sarif-file: "glassbox.sarif"
    upload-sarif: "true"
```

Outputs `score`, `grade`, `health`, `report-path`, and `sarif-path`, and writes a privacy summary to `$GITHUB_STEP_SUMMARY`.

```bash
# Capture, decode, diff, and rebuild site/ for a multi-version profile
glassbox run-profile profiles/prisma-cli.json

# Fail CI if a new version introduces a privacy regression (by app slug + versions, or two JSON paths)
glassbox diff --fail-on-regression prisma-cli 4.16.2 6.6.0
```

**Browse the live demo without installing:**
Explore the hosted static site at **[s66lem.github.io/glassbox](https://s66lem.github.io/glassbox/)** (or open [site/index.html](site/index.html) locally), and view a sample Markdown diff card: [Prisma CLI 4.16.2 → 5.22.0](data/diffs/prisma-cli/4.16.2-to-5.22.0-3621fa7603b2da0c-rb4d6e27d.md) (bundled reports cover `Prisma CLI` `4.16.2`/`5.22.0`/`6.6.0`, `Astro CLI` `5.5.0`/`5.7.0`, and `Node.js Runtime` `24.19.0`).

<p align="center">
  <img src="assets/screenshot-report.png" alt="Glassbox app report view showing privacy score badge and deduction breakdown chips">
</p>

## Documentation

| Guide | Covers |
| --- | --- |
| [CLI & Profiles](docs/cli-and-profiles.md) | All CLI subcommands and defaults, `--data-dir` / `GLASSBOX_HOME` workspace resolution, `TargetProfile` JSON schema + examples, and the optional `mitmproxy` addon. |
| [Privacy Scoring & Diffs](docs/scoring-and-diffs.md) | Full `0–100` (`A`–`F`) deduction rubric, provisional caps (`*`), score withholding (`—`), output views, and run-health diff gating. |
| [Architecture, Security & Limitations](docs/architecture-and-security.md) | Pipeline and module map, CA/clean-room isolation, loopback UI auth, per-commit atomicity, proxy/decoder/UI limits, known limitations, and dev checks. |
