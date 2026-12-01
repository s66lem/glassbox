# Architecture, Security & Limitations

## Pipeline

```text
target binary or profile
  -> [1. Capture]          src/capture/      ephemeral CA + loopback MITM proxy + isolated HOME + PID attribution
  -> [2. Decode & Score]   src/decoder/      chained decompression, JSON/NDJSON/Sentry/form/multipart/MsgPack/Protobuf
                           src/classifier/   domain & field classification (paths, samples, entropy) + 0-100 score
  -> [3. Diff]             src/diff/         v1 -> v2 domain, endpoint, field, volume, and score deltas
  -> [4. View & Publish]   src/ui/, src/site/ desktop GUI, loopback browser UI, Markdown cards, static HTML site
```

## Repository Layout

| Path | Role |
| --- | --- |
| [src/lib.rs](../src/lib.rs) | Crate root and standalone workspace directory resolver (`resolve_workspace_root`). |
| [src/main.rs](../src/main.rs) | CLI entry point (`clap` subcommands). |
| [src/bin/glassbox-gui.rs](../src/bin/glassbox-gui.rs) | Frameless native desktop shell (`tao` + `wry`), drag-and-drop executable audit, 64×64 native window icon, and Windows 11 DWM / Snap Layouts / native Open File integration. |
| [src/capture/](../src/capture/) | Ephemeral ECDSA P-256 CA with `h2`/`http/1.1` ALPN (`ca.rs`), loopback HTTP/1.1 + HTTP/2 + WebSocket MITM proxy (`proxy.rs`), clean-room runner and process-tree containment (`harness.rs`), and loopback socket-to-PID attribution (`process_map.rs`). |
| [src/decoder/](../src/decoder/) | Chained `gzip`/`deflate`/`br`/`zstd` decompression (`decompress.rs`), payload decoders (`payload.rs`, `msgpack.rs`, `protobuf.rs`), OTLP attribute flattening, and credential-redacting field normalization (`normalizer.rs`). |
| [src/classifier/](../src/classifier/) | Single-pass `RegexSet` domain and field classification with sample-value and Shannon-entropy checks (`domains.rs`, `fields.rs`), plain-English summaries, and privacy scoring (`disclosure.rs`). |
| [src/policy.rs](../src/policy.rs), [src/sarif.rs](../src/sarif.rs) | Fail-closed JSON privacy guardrail evaluator and SARIF 2.1.0 exporter for GitHub Code Scanning. |
| [src/diff/](../src/diff/) | Run-health-gated `v1 -> v2` diff engine (`engine.rs`) and Markdown report generator (`markdown.rs`). |
| [src/site/mod.rs](../src/site/mod.rs) | Content-addressed, generation-swapped static HTML site publisher (with live search & grade filters), embedded icon fallback, transactional snapshot deletion, and standalone SHA-256 HTML manifest verifier (`verify_published_site`). |
| [src/ui/](../src/ui/) | Loopback HTTP API server (`mod.rs`, including CSRF-protected `DELETE /api/reports/{slug}/{version}`) and embedded single-page frontend (`app.html`, with search, filters, Markdown/JSON export, and redacted `Copy curl`). |
| [scripts/install.ps1](../scripts/install.ps1), [scripts/install.sh](../scripts/install.sh) | Local and GitHub Release installers (with SHA-256 verification) for Windows, macOS, and Linux. |
| [scripts/mitmproxy_addon.py](../scripts/mitmproxy_addon.py) | Optional `mitmdump` addon emitting Glassbox `CaptureRecord` JSONL. |
| [.github/workflows/release.yml](../.github/workflows/release.yml) | Cross-platform release workflow building Windows, macOS (`arm64`/`x64`), and Linux archives with `SHA256SUMS.txt`. |
| `profiles/`, `data/`, `site/` | Bundled version profiles, captured manifests/reports/diffs, and generated static HTML output. |

## Security Model

### Isolation & Containment

- **No OS trust-store changes:** Each capture generates an ephemeral ECDSA P-256 root CA in a temporary directory and passes its path only via child environment variables (`NODE_EXTRA_CA_CERTS`, `SSL_CERT_FILE`, `REQUESTS_CA_BUNDLE`, `CURL_CA_BUNDLE`, `npm_config_cafile`), which descendants inherit unless overridden. In `--electron` mode, those CA variables remain set alongside Chromium `--ignore-certificate-errors-spki-list` (leaf + root pins), a temporary Chromium user-data directory, disabled QUIC, and removal of Chromium's implicit loopback proxy bypass.
- **Best-effort clean-room environment:** Audited processes start from an allowlisted environment with isolated temporary `HOME`, `USERPROFILE`, `APPDATA`, `LOCALAPPDATA`, XDG, and temp directories. Profile `env` entries can override home, temp, proxy, and CA variables.
- **Process cleanup:** On Windows, audited processes spawn suspended and are assigned to a Job Object with `JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE` before execution. On Unix, they run in an isolated process group signaled via `kill(-pgid, SIGKILL)` (descendants that create a new process group are outside that signal).
- **Not a security sandbox:** Audited binaries still execute with the current user's OS privileges and filesystem permissions. Do not audit untrusted malware on a host machine.

### Loopback UI Auth, Disk Exposure & Commits

- **Loopback-only API auth:** `glassbox ui` and `glassbox-gui` bind exclusively to `127.0.0.1`. `/api/*` requires a per-session `X-Glassbox-Token` (injected via Wry's initialization script in desktop mode, or `#token=` URL fragment in browser mode); the app shell (`/`) and icon are served without the token.
- **Host / CSRF / CSP checks:** All routes validate `Host`. API mutations additionally require a valid `Origin` (`http://127.0.0.1:<port>` or `http://localhost:<port>`) and reject any present, parseable `Sec-Fetch-Site` other than `same-origin`. The CSP blocks framing while permitting inline scripts and styles.
- **Disk exposure:** Raw captures under `data/captures/` can retain credentials in headers, URLs, or body prefixes, and generated HTML/Markdown files under `site/` and `data/diffs/` expose field samples without the live UI token.
- **Per-commit atomicity:** Reports use atomic file replacement; diffs write revisioned Markdown before committing JSON; `build-site` stages a generation directory and SHA-256 HTML manifest before atomically replacing `site/index.html`.
- **Sequential CLI stages & verifier scope:** CLI capture, report, diff, and site writes run sequentially, so an interruption between steps can leave newer `data/` alongside an older `site/`. `verify_published_site` is a standalone verifier exercised by tests (not run automatically during publication) and checks HTML pages listed in the manifest rather than every asset or data file.

## Capture, Decoder & UI Limits

| Subsystem | Limit / Behavior |
| --- | --- |
| Proxy request forwarding | Rejects request bodies `> 16 MiB`; retains up to a `2 MiB` request-body prefix by default (ordinary prefix clipping does not trigger provisional scoring; if the shared prefix memory budget is exhausted, the proxy forwards the request with zero retained body bytes and increments `truncatedRecords`, which can mark the score provisional). |
| Proxy response handling | Streams response bodies through and retains response status, headers, and body byte count. |
| Capture spool | Capped at `10,000` records or `32 MiB` serialized JSONL. |
| Decoder | Up to `4` chained decompression layers (`16 MiB` per layer); Protobuf wire decoding is schemaless. |
| Live UI | Job view polls every `450 ms` (up to `40` recent request/failure summaries per job); request inspector reads up to the first `200` lines of the capture JSONL file. |

## Known Limitations

- **Proxy-aware HTTP/1.1, HTTP/2 & WebSocket over HTTP/HTTPS only:** Programs that ignore proxy environment variables, open raw TCP/UDP/QUIC sockets, or enforce custom certificate pinning bypass inspection or appear in `tlsBlockedHosts`. Because `tlsBlockedHosts` also records TLS handshake timeouts and pre-request post-TLS protocol errors, an entry there does not prove certificate pinning.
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
