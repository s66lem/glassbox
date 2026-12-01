use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use glassbox::capture::harness::{run_clean_room_capture, safe_path_segment};
use glassbox::classifier::disclosure::{build_telemetry_report, enforce_min_score};
use glassbox::diff::engine::diff_telemetry_reports;
use glassbox::policy::{evaluate_policy, load_policy, PrivacyPolicy};
use glassbox::sarif::write_sarif;
use glassbox::site::{
    build_static_site, load_deduplicated_reports, publish_diff, publish_report,
};
use glassbox::types::{
    CaptureManifest, CaptureRecord, DiffVerdict, RunHealth, TargetKind, TargetProfile,
    TargetScenarioSpec, TargetVersionSpec, TelemetryReport,
};
use glassbox::ui::{open_in_browser, start_ui_server};
use serde::Serialize;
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

#[derive(Args)]
struct ReportOptions {
    /// Enforce privacy guardrails from a JSON policy file
    #[arg(long, value_name = "FILE")]
    policy: Option<PathBuf>,
    /// Export findings as SARIF 2.1.0
    #[arg(long, value_name = "OUT")]
    sarif: Option<PathBuf>,
}

impl ReportOptions {
    fn load_policy(&self) -> Result<Option<PrivacyPolicy>> {
        self.policy.as_deref().map(load_policy).transpose()
    }

    fn export_and_enforce(
        &self,
        report: &TelemetryReport,
        policy: Option<&PrivacyPolicy>,
        min_score: Option<u8>,
    ) -> Result<()> {
        let mut evaluation = policy.map(|p| evaluate_policy(report, p));
        if let Some(threshold) = min_score {
            if let Err(err) = enforce_min_score(report, threshold) {
                let eval = evaluation.get_or_insert_with(|| glassbox::policy::PolicyEvaluation {
                    passed: true,
                    violations: Vec::new(),
                });
                let already_same = eval
                    .violations
                    .iter()
                    .any(|v| v.rule_id == "minScore" && v.message == err.to_string());
                if !already_same {
                    eval.violations.push(glassbox::policy::PolicyViolation {
                        rule_id: "minScore".to_string(),
                        message: err.to_string(),
                        host: None,
                        category: None,
                    });
                    eval.passed = false;
                }
            }
        }
        if let Some(path) = &self.sarif {
            write_sarif(path, report, evaluation.as_ref())?;
            println!("[sarif] Wrote {}", display_out_path(path));
        }
        if let Some(evaluation) = evaluation.filter(|evaluation| !evaluation.passed) {
            for violation in &evaluation.violations {
                eprintln!("[policy] {}: {}", violation.rule_id, violation.message);
            }
            bail!(
                "Privacy policy gate failed ({} violation(s))",
                evaluation.violations.len()
            );
        }
        Ok(())
    }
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
        /// Fail with non-zero exit code if privacy score is withheld or below this threshold (0..=100)
        #[arg(long, value_parser = clap::value_parser!(u8).range(0..=100))]
        min_score: Option<u8>,
        #[command(flatten)]
        report_options: ReportOptions,
        /// Command and arguments to run inside the clean-room sandbox (pass after `--`)
        #[arg(required = true, trailing_var_arg = true, allow_hyphen_values = true)]
        cmd: Vec<String>,
    },
    /// List audited app snapshots and privacy scores in the workspace
    List {
        /// Output machine-readable JSON
        #[arg(long)]
        json: bool,
    },
    /// Run clean-room capture, payload decode, version diff, and static site build for a profile
    RunProfile { profile: PathBuf },
    /// Decode a capture manifest.json into a normalized TelemetryReport
    Decode {
        manifest: PathBuf,
        #[command(flatten)]
        report_options: ReportOptions,
    },
    /// Compute a v1 -> v2 privacy diff (JSON + Markdown report card)
    Diff {
        from_report: PathBuf,
        to_report: PathBuf,
        /// Exit non-zero if the diff finds a privacy regression
        #[arg(long)]
        fail_on_regression: bool,
        /// Exit non-zero if the captures cannot be compared conclusively
        #[arg(long)]
        fail_on_inconclusive: bool,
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

fn format_score_compact(report: &TelemetryReport) -> String {
    let ns = &report.normal_summary;
    match ns.privacy_score {
        Some(score) => {
            let star = if ns.score_provisional { "*" } else { "" };
            format!("{score}{star}/100 ({})", ns.privacy_grade)
        }
        None => "— (withheld)".to_string(),
    }
}

fn save_report(root: &Path, report: &TelemetryReport) -> Result<PathBuf> {
    let out_path = publish_report(root, report, false, None)?;
    let ns = &report.normal_summary;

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
    if ns.score_breakdown.is_empty() {
        println!("  Privacy Score: {}", format_score_compact(report));
    } else {
        println!(
            "  Privacy Score: {} — {}",
            format_score_compact(report),
            ns.score_breakdown.join("; ")
        );
    }
    println!(
        "  Plain English [{}]: {}",
        ns.grade_label, ns.bottom_line
    );
    if report.health != RunHealth::Ok {
        for note in &report.health_notes {
            println!("  [warn] {note}");
        }
    }
    Ok(out_path)
}

fn save_diff(
    root: &Path,
    from_report: &TelemetryReport,
    to_report: &TelemetryReport,
) -> Result<DiffVerdict> {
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
    if diff.verdict != DiffVerdict::Inconclusive {
        if let (Some(fs), Some(ts), Some(delta)) = (diff.from_score, diff.to_score, diff.score_delta)
        {
            let sign = if delta > 0 { "+" } else { "" };
            println!("  Privacy Score: {fs}/100 -> {ts}/100 ({sign}{delta})");
        }
    }
    println!("  Plain English: {}", diff.plain_headline);
    Ok(diff.verdict)
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
struct ListRow<'a> {
    app_slug: &'a str,
    app_name: &'a str,
    version: &'a str,
    privacy_score: Option<u8>,
    privacy_grade: &'a str,
    score_provisional: bool,
    health: &'a str,
    verdict: &'a str,
    requests: usize,
    domains: usize,
    telemetry_domains: usize,
}

fn cmd_list(root: &Path, as_json: bool) -> Result<()> {
    let reports = load_deduplicated_reports(&root.join("data").join("reports"))?;
    if as_json {
        let rows: Vec<ListRow<'_>> = reports
            .iter()
            .map(|r| ListRow {
                app_slug: &r.app_slug,
                app_name: &r.app_name,
                version: &r.version,
                privacy_score: r.normal_summary.privacy_score,
                privacy_grade: &r.normal_summary.privacy_grade,
                score_provisional: r.normal_summary.score_provisional,
                health: r.health.as_str(),
                verdict: &r.normal_summary.grade_label,
                requests: r.summary.total_requests,
                domains: r.summary.unique_domains,
                telemetry_domains: r.summary.telemetry_domains,
            })
            .collect();
        println!("{}", serde_json::to_string_pretty(&rows)?);
        return Ok(());
    }

    if reports.is_empty() {
        println!(
            "No reports found in {}. Run `glassbox audit -- <cmd>` to audit an app.",
            root.join("data").join("reports").display()
        );
        return Ok(());
    }

    let app_w = reports
        .iter()
        .map(|r| r.app_name.len())
        .max()
        .unwrap_or(3)
        .max(3);
    let ver_w = reports
        .iter()
        .map(|r| r.version.len())
        .max()
        .unwrap_or(7)
        .max(7);
    let score_w = 13usize;
    let health_w = 8usize;

    println!(
        "{:<app_w$}  {:<ver_w$}  {:<score_w$}  {:<health_w$}  {:>7}  VERDICT",
        "APP", "VERSION", "SCORE", "HEALTH", "DOMAINS"
    );
    println!(
        "{}  {}  {}  {}  {}  {}",
        "-".repeat(app_w),
        "-".repeat(ver_w),
        "-".repeat(score_w),
        "-".repeat(health_w),
        "-".repeat(7),
        "-".repeat(24)
    );
    for r in &reports {
        let score_str = format_score_compact(r);
        println!(
            "{:<app_w$}  {:<ver_w$}  {:<score_w$}  {:<health_w$}  {:>7}  {}",
            r.app_name,
            r.version,
            score_str,
            r.health.as_str(),
            r.summary.unique_domains,
            r.normal_summary.grade_label
        );
    }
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
            min_score,
            report_options,
            cmd,
        } => {
            let policy = report_options.load_policy()?;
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
            report_options.export_and_enforce(&report, policy.as_ref(), min_score)?;
        }
        Commands::List { json } => {
            cmd_list(&root, json)?;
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
        Commands::Decode {
            manifest,
            report_options,
        } => {
            let policy = report_options.load_policy()?;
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
            report_options.export_and_enforce(&report, policy.as_ref(), None)?;
        }
        Commands::Diff {
            from_report,
            to_report,
            fail_on_regression,
            fail_on_inconclusive,
        } => {
            let from: TelemetryReport =
                serde_json::from_reader(BufReader::new(File::open(&from_report)?))?;
            let to: TelemetryReport =
                serde_json::from_reader(BufReader::new(File::open(&to_report)?))?;
            match save_diff(&root, &from, &to)? {
                DiffVerdict::PrivacyRegression if fail_on_regression => {
                    bail!("Diff gate failed (--fail-on-regression): privacy regression detected");
                }
                DiffVerdict::Inconclusive if fail_on_inconclusive => {
                    bail!("Diff gate failed (--fail-on-inconclusive): captures could not be compared conclusively");
                }
                _ => {}
            }
        }
        Commands::BuildSite => {
            cmd_build_site(&root)?;
        }
    }

    Ok(())
}
