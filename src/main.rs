use anyhow::{bail, Context, Result};
use clap::{Args, Parser, Subcommand};
use glassbox::capture::harness::{run_clean_room_capture, safe_path_segment};
use glassbox::classifier::disclosure::{build_telemetry_report, enforce_min_score};
use glassbox::diff::engine::diff_telemetry_reports;
use glassbox::policy::{evaluate_policy, load_policy, PrivacyPolicy};
use glassbox::sarif::write_sarif;
use glassbox::site::{
    build_static_site, load_deduplicated_reports_lenient, publish_diff, publish_report,
    resume_pending_deletions,
};
use glassbox::version_label;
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
    /// Fail with non-zero exit code if privacy score is withheld or below this threshold (0..=100)
    #[arg(long, value_parser = clap::value_parser!(u8).range(0..=100))]
    min_score: Option<u8>,
    /// Enforce privacy guardrails from a JSON policy file
    #[arg(long, value_name = "FILE")]
    policy: Option<PathBuf>,
    /// Export findings as SARIF 2.1.0
    #[arg(long, value_name = "OUT")]
    sarif: Option<PathBuf>,
}

#[cfg(unix)]
fn same_file_identity(a: &Path, b: &Path) -> bool {
    use std::os::unix::fs::MetadataExt;
    match (fs::metadata(a), fs::metadata(b)) {
        (Ok(ma), Ok(mb)) => ma.dev() == mb.dev() && ma.ino() == mb.ino(),
        _ => false,
    }
}

#[cfg(windows)]
fn same_file_identity(a: &Path, b: &Path) -> bool {
    use std::os::windows::io::AsRawHandle;
    use windows_sys::Win32::Storage::FileSystem::{
        GetFileInformationByHandle, BY_HANDLE_FILE_INFORMATION,
    };

    fn file_id(p: &Path) -> Option<(u32, u32, u32)> {
        let f = File::open(p).ok()?;
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        // SAFETY: valid handle for the duration of the call, `info` is stack-allocated.
        let ok = unsafe { GetFileInformationByHandle(f.as_raw_handle(), &mut info) };
        if ok != 0 {
            Some((
                info.dwVolumeSerialNumber,
                info.nFileIndexHigh,
                info.nFileIndexLow,
            ))
        } else {
            None
        }
    }

    match (file_id(a), file_id(b)) {
        (Some(ia), Some(ib)) => ia == ib,
        _ => false,
    }
}

#[cfg(not(any(unix, windows)))]
fn same_file_identity(_a: &Path, _b: &Path) -> bool {
    false
}

fn same_target_path(a: &Path, b: &Path) -> bool {
    if same_file_identity(a, b) {
        return true;
    }
    let normalize = |p: &Path| -> PathBuf {
        if let Ok(canon) = fs::canonicalize(p) {
            return canon;
        }
        let abs = if p.is_absolute() {
            p.to_path_buf()
        } else {
            std::env::current_dir()
                .map(|cwd| cwd.join(p))
                .unwrap_or_else(|_| p.to_path_buf())
        };
        if let (Some(parent), Some(name)) = (abs.parent(), abs.file_name()) {
            if let Ok(canon_parent) = fs::canonicalize(parent) {
                return canon_parent.join(name);
            }
        }
        abs
    };
    let na = normalize(a);
    let nb = normalize(b);
    if cfg!(windows) {
        na.to_string_lossy().eq_ignore_ascii_case(&nb.to_string_lossy())
    } else {
        na == nb
    }
}

impl ReportOptions {
    fn load_policy(&self) -> Result<Option<PrivacyPolicy>> {
        self.policy.as_deref().map(load_policy).transpose()
    }

    fn evaluate(
        &self,
        report: &TelemetryReport,
        policy: Option<&PrivacyPolicy>,
    ) -> Option<glassbox::policy::PolicyEvaluation> {
        let mut evaluation = policy.map(|p| evaluate_policy(report, p));
        if let Some(threshold) = self.min_score {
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
        evaluation
    }

    fn ensure_sarif_does_not_collide(&self, report_path: &Path) -> Result<()> {
        if let Some(path) = &self.sarif {
            if same_target_path(path, report_path) {
                bail!(
                    "Refusing to overwrite saved report JSON with --sarif at {}",
                    path.display()
                );
            }
        }
        Ok(())
    }

    fn write_sarif_if_requested(
        &self,
        report: &TelemetryReport,
        evaluation: Option<&glassbox::policy::PolicyEvaluation>,
        saved_report_path: Option<&Path>,
    ) -> Result<()> {
        if let Some(path) = &self.sarif {
            if let Some(report_path) = saved_report_path {
                self.ensure_sarif_does_not_collide(report_path)?;
            }
            write_sarif(path, report, evaluation)?;
            println!("[sarif] Wrote {}", display_out_path(path));
        }
        Ok(())
    }

    fn enforce(evaluation: Option<&glassbox::policy::PolicyEvaluation>) -> Result<()> {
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
    /// Launch the interactive Glassbox local GUI (Plain + Technical views, 1-click audits, live diffs)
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
    /// Compute a privacy diff: `<from.json> <to.json>` or `<app-slug> <from-ver> <to-ver>`
    Diff {
        /// Two report JSON paths (`from.json to.json`) or `<app-slug> <from-version> <to-version>`
        #[arg(required = true, num_args = 2..=3, value_name = "TARGET")]
        targets: Vec<String>,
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
    for (idx, line) in reader.lines().enumerate() {
        let line_no = idx + 1;
        let line = line.with_context(|| {
            format!("Failed to read line {line_no} of records file {}", path.display())
        })?;
        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }
        let rec = serde_json::from_str::<CaptureRecord>(trimmed).with_context(|| {
            format!("Invalid JSON on line {line_no} of records file {}", path.display())
        })?;
        records.push(rec);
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
        "[decode] {} {} [health={}]: {} reqs, {} domains ({} telemetry), {} fields -> {}",
        report.app_name,
        version_label(&report.version),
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
        version_label(&diff.from_version),
        version_label(&diff.to_version),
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
    let (reports, warnings) =
        load_deduplicated_reports_lenient(&root.join("data").join("reports"));
    for warn in warnings {
        eprintln!("[warn] {warn}");
    }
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
        .map(|r| r.app_name.chars().count())
        .max()
        .unwrap_or(3)
        .max(3);
    let ver_w = reports
        .iter()
        .map(|r| version_label(&r.version).chars().count())
        .max()
        .unwrap_or(7)
        .max(7);
    let score_w = reports
        .iter()
        .map(|r| format_score_compact(r).chars().count())
        .max()
        .unwrap_or(13)
        .max(13);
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
        let ver_str = version_label(&r.version);
        println!(
            "{:<app_w$}  {:<ver_w$}  {:<score_w$}  {:<health_w$}  {:>7}  {}",
            r.app_name,
            ver_str,
            score_str,
            r.health.as_str(),
            r.summary.unique_domains,
            r.normal_summary.grade_label
        );
    }
    Ok(())
}

fn cmd_build_site(root: &Path) -> Result<()> {
    if let Err(err) = resume_pending_deletions(root) {
        eprintln!("[warn] Pending deletion cleanup failed: {err:#}");
    }
    let (pages, index_path) = build_static_site(
        &root.join("data").join("reports"),
        &root.join("data").join("diffs"),
        &root.join("site"),
        &root.join("assets").join("icon.svg"),
    )?;
    println!(
        "[site] Wrote {pages} static HTML page(s) (Plain + Technical views) -> {}",
        display_out_path(&index_path)
    );
    Ok(())
}

fn resolve_diff_targets(root: &Path, targets: &[String]) -> Result<(TelemetryReport, TelemetryReport)> {
    match targets {
        [from_path, to_path] => {
            let from: TelemetryReport = serde_json::from_reader(BufReader::new(
                File::open(from_path)
                    .with_context(|| format!("Failed to open report {from_path}"))?,
            ))
            .with_context(|| format!("Failed to parse report JSON {from_path}"))?;
            let to: TelemetryReport = serde_json::from_reader(BufReader::new(
                File::open(to_path)
                    .with_context(|| format!("Failed to open report {to_path}"))?,
            ))
            .with_context(|| format!("Failed to parse report JSON {to_path}"))?;
            Ok((from, to))
        }
        [slug, from_ver, to_ver] => {
            let reports_dir = root.join("data").join("reports");
            let (reports, warnings) = load_deduplicated_reports_lenient(&reports_dir);
            for warn in warnings {
                eprintln!("[warn] {warn}");
            }
            let matching_app: Vec<&TelemetryReport> = reports
                .iter()
                .filter(|r| {
                    r.app_slug.eq_ignore_ascii_case(slug) || r.app_name.eq_ignore_ascii_case(slug)
                })
                .collect();
            if matching_app.is_empty() {
                bail!(
                    "No saved reports found for app '{slug}' in {}. Run `glassbox list` to see available snapshots.",
                    reports_dir.display()
                );
            }
            let find_version = |ver: &str| -> Result<TelemetryReport> {
                let stripped = ver.strip_prefix('v').or_else(|| ver.strip_prefix('V'));
                if let Some(rep) = matching_app
                    .iter()
                    .find(|r| r.version == ver)
                    .or_else(|| {
                        stripped.and_then(|s| matching_app.iter().find(|r| r.version == s))
                    })
                {
                    return Ok((*rep).clone());
                }
                let available: Vec<&str> = matching_app.iter().map(|r| r.version.as_str()).collect();
                bail!(
                    "Version '{ver}' not found for '{slug}'. Available versions: {}",
                    available.join(", ")
                );
            };
            Ok((find_version(from_ver)?, find_version(to_ver)?))
        }
        _ => bail!("Expected either `<from.json> <to.json>` or `<app-slug> <from-version> <to-version>`"),
    }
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

            let capped_hold_ms = hold_ms.map(|h| {
                if h > 300_000 {
                    eprintln!("[warn] --hold-ms capped at 300000 ms (5 minutes)");
                    300_000
                } else {
                    h
                }
            });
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
            println!(
                "\n=== Auditing {} {} ===",
                profile.name,
                version_label(&profile.versions[0].version)
            );
            let cap = run_clean_room_capture(&profile, &profile.versions[0], &captures_dir).await?;
            let report = build_telemetry_report(&cap.manifest, &cap.records);
            let expected_report_path = root
                .join("data")
                .join("reports")
                .join(safe_path_segment(&report.app_slug))
                .join(format!("{}.json", safe_path_segment(&report.version)));
            report_options.ensure_sarif_does_not_collide(&expected_report_path)?;
            let saved_report_path = save_report(&root, &report)?;
            let evaluation = report_options.evaluate(&report, policy.as_ref());
            report_options.write_sarif_if_requested(
                &report,
                evaluation.as_ref(),
                Some(&saved_report_path),
            )?;
            let site_result = cmd_build_site(&root);
            if let Err(ref err) = site_result {
                eprintln!("[site] warning: failed to rebuild static site: {err:#}");
            }
            ReportOptions::enforce(evaluation.as_ref())?;
            site_result?;
        }
        Commands::List { json } => {
            cmd_list(&root, json)?;
        }
        Commands::RunProfile { profile } => {
            let raw_profile = fs::read_to_string(&profile)
                .with_context(|| format!("Failed to read profile {}", profile.display()))?;
            let spec: TargetProfile = serde_json::from_str(&raw_profile)
                .with_context(|| format!("Failed to parse profile JSON {}", profile.display()))?;
            let captures_dir = root.join("data").join("captures");
            let mut reports = Vec::with_capacity(spec.versions.len());

            for version_spec in &spec.versions {
                println!(
                    "\n=== Capturing {} {} ===",
                    spec.name,
                    version_label(&version_spec.version)
                );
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
            let mf_file = File::open(&manifest)
                .with_context(|| format!("Failed to open manifest {}", manifest.display()))?;
            let mf: CaptureManifest = serde_json::from_reader(BufReader::new(mf_file))
                .with_context(|| format!("Failed to parse manifest JSON {}", manifest.display()))?;
            let safe_records_file = Path::new(&mf.records_file)
                .file_name()
                .ok_or_else(|| anyhow::anyhow!("Invalid recordsFile in manifest"))?;
            let records_path = manifest
                .parent()
                .unwrap_or_else(|| Path::new("."))
                .join(safe_records_file);
            let records = read_records_jsonl_streaming(&records_path)?;
            let report = build_telemetry_report(&mf, &records);
            let expected_report_path = root
                .join("data")
                .join("reports")
                .join(safe_path_segment(&report.app_slug))
                .join(format!("{}.json", safe_path_segment(&report.version)));
            report_options.ensure_sarif_does_not_collide(&expected_report_path)?;
            let saved_report_path = save_report(&root, &report)?;
            let evaluation = report_options.evaluate(&report, policy.as_ref());
            report_options.write_sarif_if_requested(
                &report,
                evaluation.as_ref(),
                Some(&saved_report_path),
            )?;
            ReportOptions::enforce(evaluation.as_ref())?;
        }
        Commands::Diff {
            targets,
            fail_on_regression,
            fail_on_inconclusive,
        } => {
            let (from, to) = resolve_diff_targets(&root, &targets)?;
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
