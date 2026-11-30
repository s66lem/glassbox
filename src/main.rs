use anyhow::{bail, Context, Result};
use clap::{Parser, Subcommand};
use glassbox::capture::harness::{run_clean_room_capture, safe_path_segment};
use glassbox::classifier::disclosure::build_telemetry_report;
use glassbox::diff::engine::diff_telemetry_reports;
use glassbox::site::{build_static_site, publish_diff, publish_report};
use glassbox::types::{
    CaptureManifest, CaptureRecord, RunHealth, TargetKind, TargetProfile, TargetScenarioSpec,
    TargetVersionSpec, TelemetryReport,
};
use glassbox::ui::{open_in_browser, start_ui_server};
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};

#[derive(Parser)]
#[command(
    name = "glassbox",
    version,
    about = "Clean-room runtime telemetry X-Ray and version-to-version privacy diff index"
)]
struct Cli {
    /// Override the Glassbox workspace directory for data/ and site/ (also respects GLASSBOX_HOME)
    #[arg(long, global = true, value_name = "DIR")]
    data_dir: Option<PathBuf>,
    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Launch the interactive Glassbox local GUI (Normal + Technical views, 1-click audits, live diffs)
    Ui {
        /// Local port to bind on 127.0.0.1 (0 picks an open port automatically)
        #[arg(long, default_value_t = 4173)]
        port: u16,
        /// Do not auto-open the system browser
        #[arg(long)]
        no_open: bool,
    },
    /// One-command clean-room privacy X-Ray of any local CLI or Electron/desktop app
    Audit {
        /// Display name for the audited app (defaults to executable name)
        #[arg(long)]
        name: Option<String>,
        /// Version label for this snapshot (defaults to "local")
        #[arg(long, default_value = "local")]
        ver: String,
        /// Inject Chromium/Electron proxy + SPKI certificate pin flags
        #[arg(long)]
        electron: bool,
        /// Hold a GUI/Electron app open for this many milliseconds, then terminate cleanly
        #[arg(long)]
        hold_ms: Option<u64>,
        /// Command and arguments to run inside the clean-room sandbox (pass after `--`)
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    /// Run clean-room capture, payload decode, version diff, and static site build for a profile
    RunProfile { profile: PathBuf },
    /// Decode a capture manifest.json into a normalized TelemetryReport
    Decode { manifest: PathBuf },
    /// Compute a v1 -> v2 privacy diff (JSON + Markdown report card)
    Diff {
        from_report: PathBuf,
        to_report: PathBuf,
    },
    /// Rebuild the static HTML telemetry index in site/
    BuildSite,
}

fn read_records_jsonl_streaming(path: &Path) -> Result<Vec<CaptureRecord>> {
    let file = File::open(path)
        .with_context(|| format!("Failed to open records file {}", path.display()))?;
    let reader = BufReader::new(file);
    let mut records = Vec::new();
    for line in reader.lines() {
        let line = line?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        records.push(serde_json::from_str::<CaptureRecord>(trimmed)?);
    }
    Ok(records)
}

fn display_out_path(path: &Path) -> String {
    if let Ok(cwd) = std::env::current_dir() {
        if let Ok(rel) = path.strip_prefix(&cwd) {
            return rel.display().to_string();
        }
    }
    path.display().to_string()
}

fn save_report(root: &Path, report: &TelemetryReport) -> Result<PathBuf> {
    let out_path = publish_report(root, report, false, None)?;

    println!(
        "[decode] {} v{} [health={}]: {} reqs, {} domains ({} telemetry), {} fields -> {}",
        report.app_name,
        report.version,
        report.health.as_str(),
        report.summary.total_requests,
        report.summary.unique_domains,
        report.summary.telemetry_domains,
        report.summary.unique_fields,
        display_out_path(&out_path)
    );
    println!(
        "  Plain English [{}]: {}",
        report.normal_summary.grade_label, report.normal_summary.bottom_line
    );
    if report.health != RunHealth::Ok {
        for note in &report.health_notes {
            println!("  [warn] {note}");
        }
    }
    Ok(out_path)
}

fn save_diff(root: &Path, from_report: &TelemetryReport, to_report: &TelemetryReport) -> Result<()> {
    let diff = diff_telemetry_reports(from_report, to_report);
    let (_json_path, md_path) = publish_diff(root, &diff, false, None)?;

    println!(
        "[diff] {} {} -> {}: verdict={} (+{}/-{} fields) -> {}",
        diff.app_name,
        diff.from_version,
        diff.to_version,
        diff.verdict.as_str(),
        diff.fields.added.len(),
        diff.fields.removed.len(),
        display_out_path(&md_path)
    );
    println!("  Plain English: {}", diff.plain_headline);
    Ok(())
}

fn cmd_build_site(root: &Path) -> Result<()> {
    let (pages, index_path) = build_static_site(
        &root.join("data").join("reports"),
        &root.join("data").join("diffs"),
        &root.join("site"),
        &root.join("assets").join("icon.svg"),
    )?;
    println!(
        "[site] Wrote {pages} static HTML page(s) (Normal + Technical views) -> {}",
        display_out_path(&index_path)
    );
    Ok(())
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();
    let root = glassbox::resolve_workspace_root(cli.data_dir.as_deref(), false);

    match cli.command {
        Commands::Ui { port, no_open } => {
            let handle = start_ui_server(root, port).await?;
            println!("Glassbox GUI running at {}", handle.launch_url);
            println!("Press Ctrl+C to stop.");
            if !no_open {
                open_in_browser(&handle.launch_url);
            }
            handle.wait_until_ctrl_c().await?;
        }
        Commands::Audit {
            name,
            ver,
            electron,
            hold_ms,
            cmd,
        } => {
            if cmd.is_empty() {
                bail!("Provide a command to audit after `--`, e.g.: glassbox audit -- node -v");
            }
            let bin = &cmd[0];
            let args = cmd[1..].to_vec();
            let inferred_name = Path::new(bin)
                .file_stem()
                .map(|s| s.to_string_lossy().to_string())
                .unwrap_or_else(|| bin.clone());
            let app_name = name.unwrap_or(inferred_name);
            let slug = safe_path_segment(&app_name.to_ascii_lowercase().replace(' ', "-"));

            let capped_hold_ms = hold_ms.map(|h| h.min(300_000));
            let profile = TargetProfile {
                slug,
                name: app_name,
                kind: if electron {
                    TargetKind::Electron
                } else {
                    TargetKind::Cli
                },
                description: format!("Ad-hoc clean-room audit of {bin}"),
                homepage: None,
                versions: vec![TargetVersionSpec {
                    version: ver,
                    npm_package: None,
                    bin: None,
                    command: Some(bin.clone()),
                    electron,
                    env: BTreeMap::new(),
                }],
                scenarios: vec![TargetScenarioSpec {
                    name: if capped_hold_ms.is_some() {
                        "idle-hold".into()
                    } else {
                        "audit".into()
                    },
                    command: None,
                    args,
                    timeout_ms: Some(
                        capped_hold_ms
                            .map(|h| h.saturating_add(10_000))
                            .unwrap_or(30_000),
                    ),
                    idle_hold_ms: capped_hold_ms,
                    fixture_files: BTreeMap::new(),
                }],
            };

            let captures_dir = root.join("data").join("captures");
            println!("\n=== Auditing {} v{} ===", profile.name, profile.versions[0].version);
            let cap = run_clean_room_capture(&profile, &profile.versions[0], &captures_dir).await?;
            let report = build_telemetry_report(&cap.manifest, &cap.records);
            save_report(&root, &report)?;
            cmd_build_site(&root)?;
        }
        Commands::RunProfile { profile } => {
            let spec: TargetProfile = serde_json::from_str(
                &fs::read_to_string(&profile)
                    .with_context(|| format!("Failed to read profile {}", profile.display()))?,
            )?;
            let captures_dir = root.join("data").join("captures");
            let mut reports = Vec::with_capacity(spec.versions.len());

            for version_spec in &spec.versions {
                println!("\n=== Capturing {} v{} ===", spec.name, version_spec.version);
                let cap = run_clean_room_capture(&spec, version_spec, &captures_dir).await?;
                println!(
                    "[capture] Saved {} request(s) -> {}",
                    cap.records.len(),
                    display_out_path(&cap.manifest_path)
                );
                let report = build_telemetry_report(&cap.manifest, &cap.records);
                save_report(&root, &report)?;
                reports.push(report);
            }

            // Pass typed TelemetryReports directly in memory (zero redundant disk re-reads).
            for pair in reports.windows(2) {
                save_diff(&root, &pair[0], &pair[1])?;
            }

            cmd_build_site(&root)?;
        }
        Commands::Decode { manifest } => {
            let mf: CaptureManifest =
                serde_json::from_reader(BufReader::new(File::open(&manifest)?))?;
            let safe_records_file = Path::new(&mf.records_file)
                .file_name()
                .ok_or_else(|| anyhow::anyhow!("Invalid recordsFile in manifest"))?;
            let records_path = manifest
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(safe_records_file);
            let records = read_records_jsonl_streaming(&records_path)?;
            let report = build_telemetry_report(&mf, &records);
            save_report(&root, &report)?;
        }
        Commands::Diff {
            from_report,
            to_report,
        } => {
            let from: TelemetryReport =
                serde_json::from_reader(BufReader::new(File::open(&from_report)?))?;
            let to: TelemetryReport =
                serde_json::from_reader(BufReader::new(File::open(&to_report)?))?;
            save_diff(&root, &from, &to)?;
        }
        Commands::BuildSite => {
            cmd_build_site(&root)?;
        }
    }

    Ok(())
}
