# CLI & Profiles Reference

## Workspace Resolution

Both `glassbox` and `glassbox-gui` resolve `data/`, `site/`, and `profiles/` in priority order (implemented in [src/lib.rs](../src/lib.rs)):

1. `--data-dir <DIR>` (CLI global flag)
2. `GLASSBOX_HOME` environment variable
3. Current working directory, if it already contains a Glassbox workspace (`profiles/` or `data/{captures,reports,diffs}`)
4. Up to 5 parent directories of the executable (`glassbox-gui` only)
5. Platform user data directory:
   - **Windows:** `%LOCALAPPDATA%\Glassbox`
   - **macOS:** `~/Library/Application Support/Glassbox`
   - **Linux / other Unix:** `${XDG_DATA_HOME:-~/.local/share}/glassbox`

## CLI Subcommands

All subcommands accept `--data-dir <DIR>` (or `GLASSBOX_HOME`) to override the workspace directory. Source: [src/main.rs](../src/main.rs).

| Command | Behavior & Defaults |
| --- | --- |
| `glassbox ui [--port 4173] [--no-open]` | Starts the loopback web UI on `127.0.0.1`, prints the launch URL containing the `#token=` session fragment, and opens the system browser unless `--no-open` is passed. `--port 0` selects a free OS port. |
| `glassbox audit [--name NAME] [--ver LABEL] [--electron] [--hold-ms MS] [--min-score 0..100] [--policy FILE] [--sarif OUT] -- <CMD> [ARGS...]` | Captures a local command, decodes it into `data/reports/`, and rebuilds `site/`. Defaults `--name` to the executable file stem, `--ver` to `local`, and timeout to `30s` when `--hold-ms` is omitted. `--hold-ms` is capped at `300000` ms (5 min); at expiry, the contained process tree is forcibly terminated. Writes `--sarif` (including policy/score violations) before exiting non-zero on `--policy` or `--min-score` failure. |
| `glassbox list [--json]` | Prints all deduplicated reports and privacy scores in `data/reports/` as a formatted table (or machine-readable JSON with `--json`). |
| `glassbox run-profile <PROFILE.json>` | Captures each version in the profile, decodes reports, diffs adjacent pairs, and rebuilds `site/`. |
| `glassbox decode [--min-score 0..100] [--policy FILE] [--sarif OUT] <MANIFEST.json>` | Decodes a manifest at any path by taking the basename of its `recordsFile` and resolving it beside the manifest, with optional score/policy gates and SARIF 2.1.0 export. |
| `glassbox diff [--fail-on-regression] [--fail-on-inconclusive] <FROM.json> <TO.json> \| <APP-SLUG> <FROM-VER> <TO-VER>` | Computes JSON and Markdown diffs in `data/diffs/` from two report JSON paths or a saved app slug and version pair. Optionally exits non-zero (after saving) when the verdict is `regression` or `inconclusive`. |
| `glassbox build-site` | Rebuilds `site/` from `data/reports/` and `data/diffs/`. |

### Privacy Policy Files (`--policy`) & SARIF 2.1.0 (`--sarif`)

Policy files deserialize strictly (`deny_unknown_fields`) into `PrivacyPolicy` in [src/policy.rs](../src/policy.rs). Example:

```json
{
  "minScore": 80,
  "requireHealthy": true,
  "denyTlsBlocked": true,
  "denyProvisional": false,
  "denyTelemetryDomains": true,
  "denyCategories": ["user_identity", "device_fingerprint"],
  "denyDomains": ["*.sentry.io"],
  "allowDomains": ["api.example.com", "*.example.com"],
  "maxRequests": 10,
  "maxUniqueDomains": 3
}
```

`--sarif <OUT>` writes SARIF 2.1.0 ([src/sarif.rs](../src/sarif.rs)) with deterministic rule IDs (`GB001`–`GB006`, `GB010` for policy violations), `region.startLine`, and `partialFingerprints` compatible with GitHub Code Scanning (`github/codeql-action/upload-sarif`).

### Example Terminal Output

Excerpt from `glassbox audit -- node -v` (starting from the bundled 6 reports and 3 diffs; `--ver` defaults to `"local"`):

```text
=== Auditing node (local) ===
[decode] node (local) [health=ok]: 0 reqs, 0 domains (0 telemetry), 0 fields -> data/reports/node/local.json
  Privacy Score: 100/100 (A) — No outbound network activity detected
  Plain English [Quiet]: node did not contact any external servers during clean-room testing.
[site] Wrote 11 static HTML page(s) (Plain + Technical views) -> site/index.html
```

## Declarative Profiles

Profiles deserialize into `TargetProfile` in [src/types.rs](../src/types.rs). Working examples: [profiles/prisma-cli.json](../profiles/prisma-cli.json) and [profiles/astro-cli.json](../profiles/astro-cli.json).

> Any `npmPackage` profile (single- or multi-version) requires `npm` on `PATH`. Packages are installed before the proxy starts with `--ignore-scripts`, so install-time network traffic and lifecycle scripts are outside the audit.

| Scope | Required fields | Optional fields |
| --- | --- | --- |
| Profile | `slug`, `name`, `kind` (`cli` \| `desktop` \| `electron` \| `extension`), `description`, `versions`, `scenarios` | `homepage` |
| Version entry | `version` (plus `npmPackage` or non-empty `command` at runtime) | `npmPackage`, `bin`, `command`, `electron` (default `false`), `env` |
| Scenario entry | `name` | `command`, `args`, `timeoutMs`, `idleHoldMs`, `fixtureFiles` (relative path → contents map) |

### Illustrative npm-Packaged CLI Profile

Replace placeholder package/bin names with a real npm package:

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

### Illustrative Local Desktop / Electron Profile

When `idleHoldMs` is set, it selects the hold branch (replacing `timeoutMs`):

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

## Optional `mitmproxy` Addon

To record captures externally with `mitmdump` using [scripts/mitmproxy_addon.py](../scripts/mitmproxy_addon.py):

```bash
mitmdump -q -s scripts/mitmproxy_addon.py \
  --set glassbox_out=data/captures/my-app/1.0.0/records.jsonl \
  --set glassbox_scenario=idle
```

Pair the output with a `CaptureManifest` JSON (`manifest.json` in the same directory pointing `recordsFile` to `records.jsonl`), then run `glassbox decode <manifest.json>`.
