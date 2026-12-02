use crate::capture::harness::safe_path_segment;
use crate::diff::markdown::render_diff_markdown;
use crate::types::{
    DiffVerdict, FieldRiskCategory, RunHealth, TelemetryReport, TelemetryStatus, VersionDiff,
};
use anyhow::{bail, Context, Result};
use serde::de::DeserializeOwned;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::fmt::Write as _;
use std::fs::{self, OpenOptions};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex, OnceLock, Weak};
use std::time::{Duration, Instant};

struct WorkspaceMutex(Mutex<bool>);

struct WorkspaceMutexGuard {
    lock: Arc<WorkspaceMutex>,
}

impl WorkspaceMutex {
    fn try_acquire(self: &Arc<Self>) -> Option<WorkspaceMutexGuard> {
        let mut held = self.0.lock().unwrap_or_else(|p| p.into_inner());
        if *held {
            None
        } else {
            *held = true;
            Some(WorkspaceMutexGuard {
                lock: Arc::clone(self),
            })
        }
    }
}

impl Drop for WorkspaceMutexGuard {
    fn drop(&mut self) {
        let mut held = self.lock.0.lock().unwrap_or_else(|p| p.into_inner());
        *held = false;
    }
}

fn workspace_publish_mutex(lock_dir: &Path) -> Result<Arc<WorkspaceMutex>> {
    static LOCKS: OnceLock<Mutex<HashMap<PathBuf, Weak<WorkspaceMutex>>>> = OnceLock::new();
    let key = fs::canonicalize(lock_dir)
        .with_context(|| format!("Failed to canonicalize publish lock dir {}", lock_dir.display()))?;
    let map_lock = LOCKS.get_or_init(|| Mutex::new(HashMap::new()));
    let mut map = map_lock.lock().unwrap_or_else(|p| p.into_inner());
    map.retain(|_, weak| weak.strong_count() > 0);
    if let Some(existing) = map.get(&key).and_then(Weak::upgrade) {
        return Ok(existing);
    }
    let fresh = Arc::new(WorkspaceMutex(Mutex::new(false)));
    map.insert(key, Arc::downgrade(&fresh));
    Ok(fresh)
}

fn tuple_fingerprint(parts: &[&str]) -> String {
    let mut hasher = Sha256::new();
    for p in parts {
        hasher.update((p.len() as u64).to_le_bytes());
        hasher.update(p.as_bytes());
    }
    let digest = hasher.finalize();
    let mut hex = String::with_capacity(16);
    for b in &digest[..8] {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

pub fn diff_file_stem(d: &VersionDiff) -> String {
    let fp = tuple_fingerprint(&[
        d.effective_from_slug(),
        &d.from_version,
        &d.app_slug,
        &d.to_version,
    ]);
    let mut prefix = if d.is_cross_app() {
        format!(
            "{}-{}-to-{}-{}",
            safe_path_segment(d.effective_from_slug()),
            safe_path_segment(&d.from_version),
            safe_path_segment(&d.app_slug),
            safe_path_segment(&d.to_version)
        )
    } else {
        format!(
            "{}-to-{}",
            safe_path_segment(&d.from_version),
            safe_path_segment(&d.to_version)
        )
    };
    // Cap readable prefix well below NTFS/POSIX 255-byte component limits (max 120 + 1 + 16 = 137).
    if prefix.len() > 120 {
        prefix.truncate(120);
        if prefix.ends_with('~') {
            prefix.pop();
        } else if prefix.len() >= 2 && prefix.as_bytes()[prefix.len() - 2] == b'~' {
            prefix.truncate(prefix.len() - 2);
        }
        while prefix.ends_with('-') || prefix.ends_with('.') {
            prefix.pop();
        }
    }
    format!("{prefix}-{fp}")
}

fn push_esc(out: &mut String, s: &str) {
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#39;"),
            _ => out.push(ch),
        }
    }
}

fn format_bytes(bytes: usize) -> String {
    if bytes < 1024 {
        format!("{bytes} B")
    } else if bytes < 1024 * 1024 {
        format!("{:.1} KB", bytes as f64 / 1024.0)
    } else {
        format!("{:.2} MB", bytes as f64 / (1024.0 * 1024.0))
    }
}

fn score_badge_class(score: Option<u8>) -> &'static str {
    match score {
        Some(90..=100) => "badge-clean",
        Some(75..=89) => "badge-info",
        Some(55..=74) => "badge-warn",
        Some(_) => "badge-danger",
        None => "badge-muted",
    }
}

fn push_score_badge(out: &mut String, ns: &crate::types::NormalSummary) {
    let cls = score_badge_class(ns.privacy_score);
    match ns.privacy_score {
        Some(s) => {
            let star = if ns.score_provisional { "*" } else { "" };
            let _ = write!(
                out,
                "<span class=\"badge {cls} mono\" style=\"font-weight:700;\">{s}{star}/100"
            );
            if !ns.privacy_grade.is_empty() {
                out.push_str(" · ");
                push_esc(out, &ns.privacy_grade);
            }
            out.push_str("</span>");
        }
        None => {
            out.push_str("<span class=\"badge badge-muted mono\">—/100</span>");
        }
    }
}

fn push_diff_score_badge(out: &mut String, diff: &VersionDiff) {
    if diff.verdict == DiffVerdict::Inconclusive {
        return;
    }
    if let (Some(fs), Some(ts)) = (diff.from_score, diff.to_score) {
        let delta = diff.score_delta.unwrap_or(ts as i16 - fs as i16);
        // Hide 0-delta pills everywhere (redundant on `Unchanged` and contradictory on `Improved`/`PrivacyRegression`).
        if delta == 0 {
            return;
        }
        let cls = if delta > 0 {
            "badge-clean"
        } else {
            "badge-danger"
        };
        let sign = if delta > 0 {
            format!("+{delta}")
        } else {
            delta.to_string()
        };
        let _ = write!(
            out,
            "<span class=\"badge {cls} mono\">{fs} &rarr; {ts} ({sign})</span>"
        );
    }
}

fn status_badge_class(status: TelemetryStatus) -> &'static str {
    match status {
        TelemetryStatus::Silent => "badge-clean",
        TelemetryStatus::Incomplete => "badge-warn",
        TelemetryStatus::Minimal => "badge-info",
        TelemetryStatus::Active => "badge-warn",
        TelemetryStatus::Heavy => "badge-danger",
    }
}

fn grade_banner_class(level: &str) -> &'static str {
    match level {
        "safe" => "banner-safe",
        "watch" => "banner-watch",
        "concerning" => "banner-concerning",
        _ => "banner-inconclusive",
    }
}

fn disclosure_severity_class(severity: &str) -> &'static str {
    match severity {
        "high" => "disclosure-high",
        "medium" => "disclosure-medium",
        "low" => "disclosure-low",
        _ => "disclosure-info",
    }
}

fn normal_level_badge(level: &str) -> &'static str {
    match level {
        "safe" => "badge-clean",
        "watch" => "badge-warn",
        "concerning" => "badge-danger",
        _ => "badge-muted",
    }
}

fn verdict_badge_class(verdict: DiffVerdict) -> &'static str {
    match verdict {
        DiffVerdict::Inconclusive => "badge-muted",
        DiffVerdict::Clean | DiffVerdict::Improved => "badge-clean",
        DiffVerdict::Unchanged | DiffVerdict::MinorChange => "badge-info",
        DiffVerdict::NotableIncrease => "badge-warn",
        DiffVerdict::PrivacyRegression => "badge-danger",
    }
}

fn category_badge_class(cat: FieldRiskCategory) -> &'static str {
    match cat {
        FieldRiskCategory::UserIdentity | FieldRiskCategory::DeviceFingerprint => "badge-danger",
        FieldRiskCategory::SessionTracking => "badge-warn",
        FieldRiskCategory::UsageBehavior | FieldRiskCategory::EnvironmentContext => "badge-info",
        _ => "badge-muted",
    }
}

fn health_badge_class(health: RunHealth) -> &'static str {
    match health {
        RunHealth::Ok => "badge-clean",
        RunHealth::Degraded => "badge-warn",
        RunHealth::Failed => "badge-danger",
    }
}

const SHARED_CSS: &str = r#"
:root {
  --bg: #070d1f;
  --surface: #0e1933;
  --surface-alt: #132245;
  --border: #1e335c;
  --text: #e6eefc;
  --muted: #8fa6cc;
  --accent: #22d3ee;
  --accent-2: #38bdf8;
  --clean: #34d399;
  --warn: #fbbf24;
  --danger: #fb7185;
}
* { box-sizing: border-box; }
html[data-view="normal"] .view-tech { display: none !important; }
html[data-view="tech"] .view-normal { display: none !important; }
body {
  margin: 0;
  font-family: ui-sans-serif, system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
  background: radial-gradient(circle at top right, #112240 0%, var(--bg) 52%);
  color: var(--text);
  line-height: 1.55;
  min-height: 100vh;
}
a { color: var(--accent-2); text-decoration: none; }
a:hover { text-decoration: underline; }
code, .mono { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; font-size: 0.88em; }
.container { max-width: 1120px; margin: 0 auto; padding: 24px 20px 64px; }
header.nav {
  display: flex; align-items: center; justify-content: space-between; gap: 16px; flex-wrap: wrap;
  padding-bottom: 18px; border-bottom: 1px solid var(--border); margin-bottom: 26px;
}
.brand { display: flex; align-items: center; gap: 12px; color: var(--text); font-weight: 700; font-size: 1.15rem; }
.brand img { width: 34px; height: 34px; border-radius: 8px; }
.view-toggle {
  display: inline-flex; background: var(--surface); border: 1px solid var(--border);
  border-radius: 999px; padding: 3px; gap: 2px;
}
.view-btn {
  appearance: none; border: 0; background: transparent; color: var(--muted);
  padding: 6px 14px; border-radius: 999px; font-size: 0.84rem; font-weight: 600; cursor: pointer;
}
html[data-view="normal"] .view-btn[data-set-view="normal"],
html[data-view="tech"] .view-btn[data-set-view="tech"] {
  background: linear-gradient(135deg, var(--accent-2), var(--accent));
  color: #061024;
}
.subtitle { color: var(--muted); font-size: 0.92rem; margin: 4px 0 0; }
.grid { display: grid; gap: 16px; }
.grid-4 { grid-template-columns: repeat(auto-fit, minmax(190px, 1fr)); }
.grid-2 { grid-template-columns: repeat(auto-fit, minmax(310px, 1fr)); }
.card {
  background: rgba(14, 25, 51, 0.92);
  border: 1px solid var(--border);
  border-radius: 12px;
  padding: 18px 20px;
}
.banner {
  border-left: 4px solid var(--accent);
  background: rgba(19, 34, 69, 0.88);
}
.banner-safe { border-left-color: var(--clean); }
.banner-watch { border-left-color: var(--warn); }
.banner-concerning { border-left-color: var(--danger); }
.banner-inconclusive { border-left-color: var(--muted); }
.stat-label { color: var(--muted); font-size: 0.78rem; text-transform: uppercase; letter-spacing: 0.06em; }
.stat-value { font-size: 1.55rem; font-weight: 700; margin-top: 4px; color: var(--text); }
.badge {
  display: inline-block; padding: 3px 10px; border-radius: 999px;
  font-size: 0.74rem; font-weight: 600; letter-spacing: 0.03em; text-transform: uppercase;
  border: 1px solid transparent; white-space: nowrap;
}
.badge-clean { background: rgba(52, 211, 153, 0.14); color: var(--clean); border-color: rgba(52, 211, 153, 0.35); }
.badge-info { background: rgba(56, 189, 248, 0.14); color: var(--accent-2); border-color: rgba(56, 189, 248, 0.35); }
.badge-warn { background: rgba(251, 191, 36, 0.14); color: var(--warn); border-color: rgba(251, 191, 36, 0.35); }
.badge-danger { background: rgba(251, 113, 133, 0.14); color: var(--danger); border-color: rgba(251, 113, 133, 0.35); }
.badge-muted { background: rgba(143, 166, 204, 0.12); color: var(--muted); border-color: rgba(143, 166, 204, 0.28); }
table { width: 100%; border-collapse: collapse; font-size: 0.9rem; }
th, td { text-align: left; padding: 10px 12px; border-bottom: 1px solid var(--border); vertical-align: top; }
th { color: var(--muted); font-size: 0.75rem; text-transform: uppercase; letter-spacing: 0.06em; }
tr:last-child td { border-bottom: none; }
.section-title { font-size: 1.05rem; margin: 26px 0 12px; }
.disclosure-item {
  border-left: 3px solid var(--accent);
  padding: 12px 15px; background: var(--surface-alt); border-radius: 8px; margin-bottom: 10px;
}
.disclosure-high { border-left-color: var(--danger); }
.disclosure-medium { border-left-color: var(--warn); }
.disclosure-low { border-left-color: var(--accent-2); }
.controls { display: flex; align-items: center; gap: 10px; margin-top: 16px; flex-wrap: wrap; }
[hidden] { display: none !important; }
input[type="search"] {
  background: var(--surface); color: var(--text); border: 1px solid var(--border);
  border-radius: 8px; padding: 8px 12px; font-size: 0.9rem; width: min(280px, 100%);
}
.grade-filters { display: flex; gap: 4px; flex-wrap: wrap; }
.grade-filter {
  background: transparent; color: var(--muted); border: 1px solid var(--border);
  border-radius: 999px; padding: 4px 10px; font: inherit; font-size: 0.8rem; cursor: pointer;
}
.grade-filter:hover, .grade-filter[aria-pressed="true"] { background: var(--surface-alt); color: var(--text); }
.grade-filter:focus-visible, input[type="search"]:focus-visible { outline: 2px solid var(--accent); }
.diff-add { color: var(--danger); font-weight: 600; }
.diff-rem { color: var(--clean); font-weight: 600; }
.plain-list { margin: 8px 0 0; padding-left: 20px; }
.plain-list li { margin-bottom: 6px; }
footer { margin-top: 40px; padding-top: 16px; border-top: 1px solid var(--border); color: var(--muted); font-size: 0.82rem; }
"#;

const VIEW_INIT_SCRIPT: &str = r#"<script>try{var v=localStorage.getItem('glassbox-view');if(v==='tech'||v==='normal'){document.documentElement.dataset.view=v;}}catch(e){}</script>"#;

const VIEW_BIND_SCRIPT: &str = r#"<script>
document.querySelectorAll('[data-set-view]').forEach(function(btn){
  btn.addEventListener('click',function(){
    var mode=btn.getAttribute('data-set-view');
    document.documentElement.dataset.view=mode;
    try{localStorage.setItem('glassbox-view',mode);}catch(e){}
  });
});
</script>"#;

fn layout_html(title: &str, rel_root: &str, body: &str) -> String {
    layout_html_with_gen(title, rel_root, None, body)
}

fn layout_html_with_gen(title: &str, rel_root: &str, gen_id: Option<&str>, body: &str) -> String {
    let mut out = String::with_capacity(body.len() + SHARED_CSS.len() + 1450);
    out.push_str("<!doctype html>\n<html lang=\"en\" data-view=\"normal\">\n<head>\n  <meta charset=\"utf-8\">\n  <meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">\n");
    if let Some(gid) = gen_id {
        out.push_str("  <meta name=\"glassbox-generation\" content=\"");
        push_esc(&mut out, gid);
        out.push_str("\">\n");
    }
    out.push_str("  <title>");
    push_esc(&mut out, title);
    out.push_str(" — Glassbox</title>\n  <link rel=\"icon\" href=\"");
    out.push_str(rel_root);
    out.push_str("icon.svg\" type=\"image/svg+xml\">\n  ");
    out.push_str(VIEW_INIT_SCRIPT);
    out.push_str("\n  <style>");
    out.push_str(SHARED_CSS);
    out.push_str("</style>\n</head>\n<body>\n  <div class=\"container\">\n    <header class=\"nav\">\n      <a class=\"brand\" href=\"");
    out.push_str(rel_root);
    out.push_str("index.html\">\n        <img src=\"");
    out.push_str(rel_root);
    out.push_str("icon.svg\" alt=\"Glassbox\">\n        <span>Glassbox</span>\n      </a>\n      <div class=\"view-toggle\" role=\"group\" aria-label=\"View mode\">\n        <button type=\"button\" class=\"view-btn\" data-set-view=\"normal\">Normal</button>\n        <button type=\"button\" class=\"view-btn\" data-set-view=\"tech\">Technical</button>\n      </div>\n    </header>\n");
    out.push_str(body);
    out.push_str("\n    <footer>Clean-room isolated captures with zero real user data. Generated by Glassbox (Rust).</footer>\n  </div>\n  ");
    out.push_str(VIEW_BIND_SCRIPT);
    out.push_str("\n</body>\n</html>");
    out
}

fn render_report_page(report: &TelemetryReport, related_diffs: &[&VersionDiff]) -> String {
    let mut b = String::with_capacity(12_000);
    let ns = &report.normal_summary;

    // Header
    b.push_str("<div style=\"display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap;\"><div><h1 style=\"margin:0;\">");
    push_esc(&mut b, &report.app_name);
    b.push_str(" <code style=\"color:var(--accent);\">v");
    push_esc(&mut b, &report.version);
    b.push_str("</code></h1><p class=\"subtitle view-normal\">Clean-room privacy check (no personal data on test machine)</p><p class=\"subtitle view-tech\">Kind: ");
    push_esc(&mut b, report.app_kind.as_str());
    b.push_str(" · Platform: ");
    push_esc(&mut b, &report.platform);
    b.push('/');
    push_esc(&mut b, &report.arch);
    b.push_str(" · Health: ");
    push_esc(&mut b, report.health.as_str());
    b.push_str(" · Backend: ");
    push_esc(&mut b, &report.proxy_backend);
    b.push_str("</p></div>");

    // Top-right badge (score + Normal/Technical status labels)
    b.push_str("<div style=\"display:flex;align-items:center;gap:8px;flex-wrap:wrap;\">");
    push_score_badge(&mut b, ns);
    let _ = write!(
        b,
        "<span class=\"badge {} view-normal\" style=\"font-size:0.86rem;padding:6px 14px;\">",
        normal_level_badge(&ns.grade_level)
    );
    push_esc(&mut b, &ns.grade_label);
    let _ = write!(
        b,
        "</span><span class=\"badge {} view-tech\" style=\"font-size:0.85rem;padding:6px 14px;\">Telemetry: {}</span></div></div>",
        status_badge_class(report.summary.telemetry_status),
        report.summary.telemetry_status.as_str()
    );

    // ==================== NORMAL PERSON VIEW ====================
    b.push_str("\n<div class=\"view-normal\">");

    // Verdict banner
    let _ = write!(
        b,
        "<div class=\"card banner {}\" style=\"margin-top:18px;\"><div class=\"stat-label\">Bottom Line</div><p style=\"margin:6px 0 0;font-size:1.06rem;\">",
        grade_banner_class(&ns.grade_level)
    );
    push_esc(&mut b, &ns.bottom_line);
    b.push_str("</p>");
    if !ns.score_breakdown.is_empty() {
        b.push_str("<div style=\"display:flex;flex-wrap:wrap;gap:6px;margin-top:10px;\">");
        for reason in &ns.score_breakdown {
            b.push_str("<span class=\"badge badge-muted mono\" style=\"font-size:0.75rem;\">");
            push_esc(&mut b, reason);
            b.push_str("</span>");
        }
        b.push_str("</div>");
    }
    b.push_str("</div>");

    // Card 1: Who it talks to
    b.push_str("<h2 class=\"section-title\">Who It Talks To</h2>");
    if report.disclosures.is_empty() {
        if report.health == RunHealth::Ok && report.tls_blocked_hosts.is_empty() {
            b.push_str("<div class=\"card\" style=\"color:var(--clean);\">Did not talk to any outside servers during our test.</div>");
        } else {
            b.push_str("<div class=\"card\" style=\"color:var(--warn);\">No outbound requests could be inspected — capture was incomplete or blocked.</div>");
        }
    } else {
        for d in &report.disclosures {
            let bclass = match d.severity.as_str() {
                "high" => "badge-danger",
                "medium" => "badge-warn",
                _ => "badge-info",
            };
            let _ = write!(
                b,
                "<div class=\"disclosure-item {}\"><div style=\"display:flex;justify-content:space-between;gap:8px;margin-bottom:4px;\"><strong>",
                disclosure_severity_class(&d.severity)
            );
            push_esc(&mut b, &d.vendor);
            let _ = write!(b, "</strong><span class=\"badge {bclass}\">");
            push_esc(&mut b, d.category.as_str().replace('_', " ").as_str());
            b.push_str("</span></div><div>");
            let text = if d.plain_summary.is_empty() {
                &d.summary
            } else {
                &d.plain_summary
            };
            push_esc(&mut b, text);
            b.push_str("</div></div>");
        }
    }

    // Card 2: What it sends (4 human buckets)
    b.push_str("<h2 class=\"section-title\">What It Sends</h2><div class=\"grid grid-2\">");
    for bucket in &ns.buckets {
        b.push_str("<div class=\"card\"><div style=\"display:flex;justify-content:space-between;align-items:center;gap:8px;\"><strong>");
        push_esc(&mut b, &bucket.title);
        let _ = write!(b, "</strong><span class=\"badge {}\">", normal_level_badge(&bucket.level));
        push_esc(&mut b, &bucket.status);
        b.push_str("</span></div><p class=\"subtitle\" style=\"margin-top:8px;\">");
        push_esc(&mut b, &bucket.details);
        b.push_str("</p></div>");
    }
    b.push_str("</div>");

    // Card 3: What changed (linked diffs in plain English)
    if !related_diffs.is_empty() {
        b.push_str("<h2 class=\"section-title\">What Changed Between Versions</h2><div class=\"grid grid-2\">");
        for d in related_diffs {
            let href = format!(
                "../../diffs/{}/{}.html",
                safe_path_segment(&d.app_slug),
                diff_file_stem(d)
            );
            let _ = write!(
                b,
                "<a class=\"card\" style=\"display:block;color:inherit;\" href=\"{href}\"><div style=\"display:flex;justify-content:space-between;align-items:center;gap:8px;\"><strong>v"
            );
            push_esc(&mut b, &d.from_version);
            b.push_str(" &rarr; v");
            push_esc(&mut b, &d.to_version);
            let _ = write!(
                b,
                "</strong><span class=\"badge {}\">{}</span></div><p class=\"subtitle\" style=\"margin-top:8px;\">",
                verdict_badge_class(d.verdict),
                d.verdict.plain_badge()
            );
            let ph = if d.plain_headline.is_empty() {
                &d.headline
            } else {
                &d.plain_headline
            };
            push_esc(&mut b, ph);
            b.push_str("</p></a>");
        }
        b.push_str("</div>");
    }

    // What you can do
    b.push_str("<h2 class=\"section-title\">What You Can Do</h2><div class=\"card\">");
    push_esc(&mut b, &ns.what_you_can_do);
    b.push_str("</div></div>");

    // ==================== TECHNICAL PERSON VIEW ====================
    b.push_str("\n<div class=\"view-tech\">");

    let _ = write!(
        b,
        "<div class=\"grid grid-4\" style=\"margin-top:20px;\">\
<div class=\"card\"><div class=\"stat-label\">Requests</div><div class=\"stat-value\">{}</div></div>\
<div class=\"card\"><div class=\"stat-label\">Outbound Body Bytes</div><div class=\"stat-value\">{}</div></div>\
<div class=\"card\"><div class=\"stat-label\">Domains (Telemetry)</div><div class=\"stat-value\">{} ({})</div></div>\
<div class=\"card\"><div class=\"stat-label\">Decoded Fields</div><div class=\"stat-value\">{}</div></div>\
</div>",
        report.summary.total_requests,
        format_bytes(report.summary.total_request_bytes),
        report.summary.unique_domains,
        report.summary.telemetry_domains,
        report.summary.unique_fields
    );

    // Run health & scenario execution table
    b.push_str("<h2 class=\"section-title\">Capture Health &amp; Scenarios</h2><div class=\"card\" style=\"overflow-x:auto;\"><div style=\"margin-bottom:10px;\">Run Health: <span class=\"badge ");
    b.push_str(health_badge_class(report.health));
    b.push_str("\">");
    push_esc(&mut b, report.health.as_str());
    b.push_str("</span></div>");
    if !report.health_notes.is_empty() {
        b.push_str("<ul class=\"plain-list\" style=\"color:var(--warn);\">");
        for note in &report.health_notes {
            b.push_str("<li>");
            push_esc(&mut b, note);
            b.push_str("</li>");
        }
        b.push_str("</ul>");
    }
    b.push_str("<table><thead><tr><th>Scenario</th><th>Command</th><th>Exit Code</th><th>Duration</th></tr></thead><tbody>");
    for sc in &report.scenarios {
        b.push_str("<tr><td><code>");
        push_esc(&mut b, &sc.name);
        b.push_str("</code></td><td><code>");
        push_esc(&mut b, &sc.command);
        b.push_str("</code></td><td><code>");
        if sc.timed_out {
            b.push_str("TIMEOUT");
        } else if let Some(code) = sc.exit_code {
            let _ = write!(b, "{code}");
        } else {
            b.push_str("null");
        }
        let _ = write!(b, "</code></td><td>{} ms</td></tr>", sc.duration_ms);
    }
    b.push_str("</tbody></table></div>");

    // Technical disclosures
    b.push_str("<h2 class=\"section-title\">Technical Disclosures</h2>");
    if report.disclosures.is_empty() {
        if report.health == RunHealth::Ok && report.tls_blocked_hosts.is_empty() {
            b.push_str("<div class=\"card\" style=\"color:var(--clean);\">No outbound network requests observed.</div>");
        } else {
            b.push_str("<div class=\"card\" style=\"color:var(--warn);\">No outbound requests could be inspected (capture incomplete or blocked).</div>");
        }
    } else {
        for d in &report.disclosures {
            let bclass = match d.severity.as_str() {
                "high" => "badge-danger",
                "medium" => "badge-warn",
                _ => "badge-info",
            };
            let _ = write!(
                b,
                "<div class=\"disclosure-item {}\"><div style=\"display:flex;justify-content:space-between;gap:8px;margin-bottom:4px;\"><strong><code>",
                disclosure_severity_class(&d.severity)
            );
            push_esc(&mut b, &d.host);
            let _ = write!(b, "</code></strong><span class=\"badge {bclass}\">");
            push_esc(&mut b, d.category.as_str());
            b.push_str("</span></div><div>");
            push_esc(&mut b, &d.summary);
            b.push_str("</div></div>");
        }
    }

    // Related version diffs (technical)
    if !related_diffs.is_empty() {
        b.push_str("<h2 class=\"section-title\">Version Diffs</h2><div class=\"grid grid-2\">");
        for d in related_diffs {
            let href = format!(
                "../../diffs/{}/{}.html",
                safe_path_segment(&d.app_slug),
                diff_file_stem(d)
            );
            let _ = write!(
                b,
                "<a class=\"card\" style=\"display:block;color:inherit;\" href=\"{href}\"><div style=\"display:flex;justify-content:space-between;align-items:center;gap:8px;\"><strong>"
            );
            push_esc(&mut b, &d.from_version);
            b.push_str(" &rarr; ");
            push_esc(&mut b, &d.to_version);
            let _ = write!(
                b,
                "</strong><span class=\"badge {}\">{}</span></div><div class=\"subtitle\">",
                verdict_badge_class(d.verdict),
                d.verdict.badge()
            );
            push_esc(&mut b, &d.headline);
            b.push_str("</div></a>");
        }
        b.push_str("</div>");
    }

    // Contacted domains & endpoints
    let _ = write!(
        b,
        "<h2 class=\"section-title\">Contacted Domains ({})</h2><div class=\"card\" style=\"overflow-x:auto;\"><table><thead><tr><th>Host</th><th>Vendor</th><th>Category</th><th>Requests</th><th>Body</th><th>Fields</th></tr></thead><tbody>",
        report.domains.len()
    );
    if report.domains.is_empty() {
        b.push_str("<tr><td colspan=\"6\" style=\"color:var(--muted);\">None</td></tr>");
    } else {
        for d in &report.domains {
            b.push_str("<tr><td><code>");
            push_esc(&mut b, &d.host);
            b.push_str("</code><div style=\"color:var(--muted);font-size:0.8rem;\">");
            push_esc(&mut b, &d.purpose);
            b.push_str("</div></td><td>");
            push_esc(&mut b, &d.vendor);
            let _ = write!(
                b,
                "</td><td><span class=\"badge badge-info\">{}</span></td><td>{}</td><td>{}</td><td>{}</td></tr>",
                d.category.as_str(),
                d.requests,
                format_bytes(d.request_bytes),
                d.field_count
            );
        }
    }
    b.push_str("</tbody></table></div>");

    // Endpoints & process attribution
    let _ = write!(
        b,
        "<h2 class=\"section-title\">Endpoints &amp; Process Attribution ({})</h2><div class=\"card\" style=\"overflow-x:auto;\"><table><thead><tr><th>Endpoint</th><th>Formats / Encodings</th><th>Scenarios</th><th>Processes</th><th>Reqs</th></tr></thead><tbody>",
        report.endpoints.len()
    );
    if report.endpoints.is_empty() {
        b.push_str("<tr><td colspan=\"5\" style=\"color:var(--muted);\">None</td></tr>");
    } else {
        for ep in &report.endpoints {
            b.push_str("<tr><td><code>");
            push_esc(&mut b, &ep.key);
            b.push_str("</code></td><td><code>");
            let fmt_str = ep
                .formats
                .iter()
                .map(|f| format!("{f:?}").to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(", ");
            let enc_str = ep
                .encodings
                .iter()
                .map(|e| format!("{e:?}").to_ascii_lowercase())
                .collect::<Vec<_>>()
                .join(", ");
            push_esc(&mut b, &format!("{fmt_str} ({enc_str})"));
            b.push_str("</code></td><td><code>");
            push_esc(&mut b, &ep.scenarios.join(", "));
            b.push_str("</code></td><td><code>");
            push_esc(&mut b, &ep.processes.join(", "));
            let _ = write!(b, "</code></td><td>{}</td></tr>", ep.requests);
        }
    }
    b.push_str("</tbody></table></div>");

    // Normalized fields explorer
    let _ = write!(
        b,
        "<h2 class=\"section-title\">Normalized Payload &amp; Header Fields ({})</h2>\
<div class=\"controls\"><input type=\"search\" id=\"field-filter\" placeholder=\"Filter fields, categories, or hosts...\" style=\"min-width:280px;\"></div>\
<div class=\"card\" style=\"overflow-x:auto;\"><table>\
<thead><tr><th>Field Path</th><th>Category</th><th>Source</th><th>Types</th><th>Entropy</th><th>Clean-Room Sample</th></tr></thead>\
<tbody id=\"field-tbody\">",
        report.fields.len()
    );
    if report.fields.is_empty() {
        b.push_str("<tr><td colspan=\"6\" style=\"color:var(--muted);\">No decoded fields</td></tr>");
    } else {
        for f in &report.fields {
            let search = format!("{} {} {}", f.path, f.category.as_str(), f.hosts.join(" "))
                .to_ascii_lowercase();
            b.push_str("<tr data-field=\"");
            push_esc(&mut b, &search);
            b.push_str("\"><td><code>");
            push_esc(&mut b, &f.path);
            b.push_str("</code><div style=\"color:var(--muted);font-size:0.78rem;\">");
            push_esc(&mut b, &f.reason);
            let _ = write!(
                b,
                "</div></td><td><span class=\"badge {}\">{}</span></td><td><code>",
                category_badge_class(f.category),
                f.category.as_str()
            );
            push_esc(&mut b, &f.source);
            b.push_str("</code></td><td><code>");
            push_esc(&mut b, &f.types.join(", "));
            let _ = write!(b, "</code></td><td><code>{:.2}</code></td><td><code>", f.max_entropy);
            if let Some(sample) = f.sample_values.first() {
                push_esc(&mut b, sample);
            }
            b.push_str("</code></td></tr>");
        }
    }
    b.push_str("</tbody></table></div></div>");

    b.push_str("<script>(function(){var i=document.getElementById('field-filter');if(i){i.addEventListener('input',function(){var q=i.value.trim().toLowerCase();document.querySelectorAll('#field-tbody tr[data-field]').forEach(function(r){r.style.display=!q||r.dataset.field.indexOf(q)!==-1?'':'none';});});}})();</script>");

    layout_html(
        &format!(
            "{} {} X-Ray",
            report.app_name,
            crate::version_label(&report.version)
        ),
        "../../",
        &b,
    )
}

fn render_diff_page(
    diff: &VersionDiff,
    existing_reports: &BTreeSet<(String, String)>,
) -> String {
    let mut b = String::with_capacity(8_000);
    let from_slug = diff.effective_from_slug();
    let from_exists = existing_reports.contains(&(from_slug.to_string(), diff.from_version.clone()));
    let to_exists = existing_reports.contains(&(diff.app_slug.clone(), diff.to_version.clone()));
    let from_href = format!(
        "../../apps/{}/{}.html",
        safe_path_segment(from_slug),
        safe_path_segment(&diff.from_version)
    );
    let to_href = format!(
        "../../apps/{}/{}.html",
        safe_path_segment(&diff.app_slug),
        safe_path_segment(&diff.to_version)
    );

    b.push_str("<div style=\"display:flex;justify-content:space-between;align-items:flex-start;gap:16px;flex-wrap:wrap;\"><div><h1 style=\"margin:0;\">");
    if diff.is_cross_app() {
        push_esc(&mut b, diff.effective_from_name());
        b.push_str(" vs ");
        push_esc(&mut b, &diff.app_name);
        b.push_str(" Privacy Diff</h1><p class=\"subtitle\">");
        if from_exists {
            let _ = write!(b, "<a href=\"{from_href}\">");
            push_esc(&mut b, diff.effective_from_name());
            b.push_str(" v");
            push_esc(&mut b, &diff.from_version);
            b.push_str("</a>");
        } else {
            b.push_str("<span>");
            push_esc(&mut b, diff.effective_from_name());
            b.push_str(" v");
            push_esc(&mut b, &diff.from_version);
            b.push_str("</span>");
        }
        b.push_str(" &rarr; ");
        if to_exists {
            let _ = write!(b, "<a href=\"{to_href}\">");
            push_esc(&mut b, &diff.app_name);
            b.push_str(" v");
            push_esc(&mut b, &diff.to_version);
            b.push_str("</a>");
        } else {
            b.push_str("<span>");
            push_esc(&mut b, &diff.app_name);
            b.push_str(" v");
            push_esc(&mut b, &diff.to_version);
            b.push_str("</span>");
        }
        b.push_str("</p></div>");
    } else {
        push_esc(&mut b, &diff.app_name);
        b.push_str(" Privacy Diff</h1><p class=\"subtitle\">");
        if from_exists {
            let _ = write!(b, "<a href=\"{from_href}\">v");
            push_esc(&mut b, &diff.from_version);
            b.push_str("</a>");
        } else {
            b.push_str("<span>v");
            push_esc(&mut b, &diff.from_version);
            b.push_str("</span>");
        }
        b.push_str(" &rarr; ");
        if to_exists {
            let _ = write!(b, "<a href=\"{to_href}\">v");
            push_esc(&mut b, &diff.to_version);
            b.push_str("</a>");
        } else {
            b.push_str("<span>v");
            push_esc(&mut b, &diff.to_version);
            b.push_str("</span>");
        }
        b.push_str("</p></div>");
    }
    b.push_str("<div style=\"display:flex;align-items:center;gap:8px;flex-wrap:wrap;\">");
    push_diff_score_badge(&mut b, diff);
    let _ = write!(
        b,
        "<span class=\"badge {} view-normal\" style=\"font-size:0.86rem;padding:6px 14px;\">{}</span>\
<span class=\"badge {} view-tech\" style=\"font-size:0.85rem;padding:6px 14px;\">{}</span></div></div>",
        verdict_badge_class(diff.verdict),
        diff.verdict.plain_badge(),
        verdict_badge_class(diff.verdict),
        diff.verdict.badge()
    );

    // ==================== NORMAL PERSON VIEW ====================
    b.push_str("\n<div class=\"view-normal\">");
    let banner_cls = match diff.verdict {
        DiffVerdict::Clean | DiffVerdict::Improved => "banner-safe",
        DiffVerdict::Unchanged | DiffVerdict::MinorChange => "banner-watch",
        DiffVerdict::NotableIncrease | DiffVerdict::PrivacyRegression => "banner-concerning",
        DiffVerdict::Inconclusive => "banner-inconclusive",
    };
    let _ = write!(
        b,
        "<div class=\"card banner {banner_cls}\" style=\"margin-top:18px;\"><div class=\"stat-label\">What Changed</div><p style=\"margin:6px 0 0;font-size:1.06rem;\">"
    );
    let ph = if diff.plain_headline.is_empty() {
        &diff.headline
    } else {
        &diff.plain_headline
    };
    push_esc(&mut b, ph);
    b.push_str("</p><ul class=\"plain-list\">");
    let p_items = if diff.plain_highlights.is_empty() {
        &diff.highlights
    } else {
        &diff.plain_highlights
    };
    for h in p_items {
        b.push_str("<li>");
        push_esc(&mut b, h);
        b.push_str("</li>");
    }
    b.push_str("</ul></div>");

    b.push_str("<div class=\"grid grid-2\" style=\"margin-top:16px;\">");
    b.push_str("<div class=\"card\"><strong>New Services Contacted</strong>");
    if diff.domains.added.is_empty() {
        b.push_str("<p class=\"subtitle\">None — no new companies or servers were added.</p>");
    } else {
        b.push_str("<ul class=\"plain-list\">");
        for d in &diff.domains.added {
            b.push_str("<li class=\"diff-add\">");
            push_esc(&mut b, &d.vendor);
            b.push_str(" — ");
            push_esc(&mut b, &d.purpose);
            b.push_str("</li>");
        }
        b.push_str("</ul>");
    }
    b.push_str("</div><div class=\"card\"><strong>Services Stopped Contacting</strong>");
    if diff.domains.removed.is_empty() {
        b.push_str("<p class=\"subtitle\">None removed in this update.</p>");
    } else {
        b.push_str("<ul class=\"plain-list\">");
        for d in &diff.domains.removed {
            b.push_str("<li class=\"diff-rem\">");
            push_esc(&mut b, &d.vendor);
            b.push_str("</li>");
        }
        b.push_str("</ul>");
    }
    b.push_str("</div></div></div>");

    // ==================== TECHNICAL PERSON VIEW ====================
    b.push_str("\n<div class=\"view-tech\">");
    b.push_str("<div class=\"card\" style=\"margin-top:18px;\"><strong>");
    push_esc(&mut b, &diff.headline);
    b.push_str("</strong><ul class=\"plain-list\">");
    for h in &diff.highlights {
        b.push_str("<li>");
        push_esc(&mut b, h);
        b.push_str("</li>");
    }
    b.push_str("</ul></div>");

    let req_sign = if diff.volume.request_delta > 0 { "+" } else { "" };
    let byte_sign = if diff.volume.bytes_delta > 0 { "+" } else { "" };
    let _ = write!(
        b,
        "<div class=\"grid grid-4\" style=\"margin-top:16px;\">\
<div class=\"card\"><div class=\"stat-label\">Requests</div><div class=\"stat-value\">{} &rarr; {}</div><div class=\"subtitle\">{req_sign}{}</div></div>\
<div class=\"card\"><div class=\"stat-label\">Body Volume</div><div class=\"stat-value\">{} &rarr; {}</div><div class=\"subtitle\">{byte_sign}{} B</div></div>\
<div class=\"card\"><div class=\"stat-label\">Fields Added / Removed</div><div class=\"stat-value\">+{} / -{}</div></div>\
<div class=\"card\"><div class=\"stat-label\">Domains Added / Removed</div><div class=\"stat-value\">+{} / -{}</div></div>\
</div>",
        diff.volume.from_requests,
        diff.volume.to_requests,
        diff.volume.request_delta,
        format_bytes(diff.volume.from_bytes),
        format_bytes(diff.volume.to_bytes),
        diff.volume.bytes_delta,
        diff.fields.added.len(),
        diff.fields.removed.len(),
        diff.domains.added.len(),
        diff.domains.removed.len(),
    );

    b.push_str("<h2 class=\"section-title\">Domain Delta</h2><div class=\"card\" style=\"overflow-x:auto;\"><table><thead><tr><th>Change</th><th>Domain</th><th>Vendor</th><th>Category</th><th>Purpose</th></tr></thead><tbody>");
    if diff.domains.added.is_empty() && diff.domains.removed.is_empty() {
        let _ = write!(
            b,
            "<tr><td colspan=\"5\" style=\"color:var(--muted);\">No domain additions or removals ({} unchanged).</td></tr>",
            diff.domains.unchanged_count
        );
    } else {
        for d in &diff.domains.added {
            b.push_str("<tr><td class=\"diff-add\">+ Added</td><td><code>");
            push_esc(&mut b, &d.host);
            b.push_str("</code></td><td>");
            push_esc(&mut b, &d.vendor);
            let _ = write!(b, "</td><td><span class=\"badge badge-warn\">{}</span></td><td>", d.category.as_str());
            push_esc(&mut b, &d.purpose);
            b.push_str("</td></tr>");
        }
        for d in &diff.domains.removed {
            b.push_str("<tr><td class=\"diff-rem\">- Removed</td><td><code>");
            push_esc(&mut b, &d.host);
            b.push_str("</code></td><td>");
            push_esc(&mut b, &d.vendor);
            let _ = write!(b, "</td><td><span class=\"badge badge-clean\">{}</span></td><td>", d.category.as_str());
            push_esc(&mut b, &d.purpose);
            b.push_str("</td></tr>");
        }
    }
    b.push_str("</tbody></table></div>");

    b.push_str("<h2 class=\"section-title\">Collected Field Delta</h2><div class=\"card\" style=\"overflow-x:auto;\"><table><thead><tr><th>Change</th><th>Field Path</th><th>Source</th><th>Category</th><th>Sample (Clean-Room)</th></tr></thead><tbody>");
    if diff.fields.added.is_empty() && diff.fields.removed.is_empty() {
        b.push_str("<tr><td colspan=\"5\" style=\"color:var(--muted);\">No field schema changes detected.</td></tr>");
    } else {
        for f in &diff.fields.added {
            b.push_str("<tr><td class=\"diff-add\">+ Added</td><td><code>");
            push_esc(&mut b, &f.path);
            b.push_str("</code></td><td><code>");
            push_esc(&mut b, &f.source);
            let _ = write!(b, "</code></td><td><span class=\"badge {}\">{}</span></td><td><code>", category_badge_class(f.category), f.category.as_str());
            if let Some(s) = f.sample_values.first() {
                push_esc(&mut b, s);
            }
            b.push_str("</code></td></tr>");
        }
        for f in &diff.fields.removed {
            b.push_str("<tr><td class=\"diff-rem\">- Removed</td><td><code>");
            push_esc(&mut b, &f.path);
            b.push_str("</code></td><td><code>");
            push_esc(&mut b, &f.source);
            let _ = write!(b, "</code></td><td><span class=\"badge {}\">{}</span></td><td><code>", category_badge_class(f.category), f.category.as_str());
            if let Some(s) = f.sample_values.first() {
                push_esc(&mut b, s);
            }
            b.push_str("</code></td></tr>");
        }
    }
    b.push_str("</tbody></table></div></div>");

    layout_html(
        &format!("{} {} -> {} Diff", diff.app_name, diff.from_version, diff.to_version),
        "../../",
        &b,
    )
}

fn push_app_filter_attributes(out: &mut String, r: &TelemetryReport) {
    let ns = &r.normal_summary;
    let grade = match ns.privacy_grade.as_str() {
        grade @ ("A" | "B" | "C" | "D" | "F") if ns.privacy_score.is_some() => grade,
        _ => "—",
    };
    let search = format!(
        "{} {} {} {} {} {} {} {} {}",
        r.app_name,
        r.app_slug,
        r.version,
        r.app_kind.as_str(),
        r.health.as_str(),
        r.summary.telemetry_status.as_str(),
        ns.grade_label,
        ns.bottom_line,
        r.domains
            .iter()
            .map(|d| d.host.as_str())
            .collect::<Vec<_>>()
            .join(" ")
    );
    let _ = write!(out, " data-grade=\"{grade}\" data-row=\"");
    push_esc(out, &search.to_lowercase());
    out.push('"');
}

const APP_FILTER_SCRIPT: &str = r#"<script>
(function () {
  const input = document.getElementById('app-filter');
  const grades = document.querySelectorAll('[data-filter-grade]');
  const entries = document.querySelectorAll('[data-row][data-grade]');
  const empty = document.getElementById('app-filter-empty');
  let grade = '';
  function filter() {
    const terms = input.value.trim().toLowerCase().split(/\s+/);
    let any = false;
    entries.forEach(function (entry) {
      const match = (!grade || entry.dataset.grade === grade) &&
        terms.every(function (term) { return entry.dataset.row.includes(term); });
      entry.hidden = !match;
      any = any || match;
    });
    empty.hidden = any || !entries.length;
  }
  input.addEventListener('input', filter);
  grades.forEach(function (button) {
    button.addEventListener('click', function () {
      grade = button.dataset.filterGrade;
      grades.forEach(function (item) { item.setAttribute('aria-pressed', String(item === button)); });
      filter();
    });
  });
  filter();
})();
</script>"#;

fn render_index_page(
    reports: &[TelemetryReport],
    diffs: &[VersionDiff],
    gen_prefix: &str,
    gen_id: Option<&str>,
) -> String {
    let mut b = String::with_capacity(12_000);
    let unique_apps: BTreeSet<&str> = reports.iter().map(|r| r.app_slug.as_str()).collect();
    let total_fields: usize = reports.iter().map(|r| r.summary.unique_fields).sum();

    b.push_str("<div class=\"view-normal\">");
    b.push_str("<h1 style=\"margin:0 0 6px;\">What Does Your Software Send Home?</h1>");
    b.push_str("<p class=\"subtitle\">Plain-English privacy X-Rays from clean-room tests — zero jargon. Switch to <strong>Technical</strong> above for raw payloads and schemas.</p></div>");
    b.push_str("<div class=\"view-tech\"><h1 style=\"margin:0 0 6px;\">Runtime Telemetry X-Ray Index</h1><p class=\"subtitle\">Automated clean-room HTTPS MITM captures, normalized payload schemas, and version-to-version privacy diffs.</p></div>");
    b.push_str("<div class=\"controls\"><input type=\"search\" id=\"app-filter\" placeholder=\"Search apps...\" aria-label=\"Search apps\"><div class=\"grade-filters\" role=\"group\" aria-label=\"Privacy grade\">");
    for (value, label) in [
        ("", "All"),
        ("A", "A"),
        ("B", "B"),
        ("C", "C"),
        ("D", "D"),
        ("F", "F"),
        ("—", "—"),
    ] {
        let _ = write!(b, "<button type=\"button\" class=\"grade-filter\" data-filter-grade=\"{value}\" aria-pressed=\"{}\"{}>{label}</button>", value.is_empty(), if value == "—" { " aria-label=\"No grade\"" } else { "" });
    }
    b.push_str("</div></div><p id=\"app-filter-empty\" class=\"subtitle\" role=\"status\" hidden>No apps match these filters.</p>");

    // ==================== NORMAL PERSON VIEW ====================
    b.push_str("<div class=\"view-normal\">");
    b.push_str("<h2 class=\"section-title\">Checked Apps</h2><div class=\"grid grid-2\">");
    if reports.is_empty() {
        b.push_str("<div class=\"card\" style=\"color:var(--muted);\">No apps audited yet.</div>");
    } else {
        for r in reports {
            let href = format!(
                "{gen_prefix}apps/{}/{}.html",
                safe_path_segment(&r.app_slug),
                safe_path_segment(&r.version)
            );
            let _ = write!(
                b,
                "<a class=\"card\" style=\"display:block;color:inherit;\" href=\"{href}\""
            );
            push_app_filter_attributes(&mut b, r);
            b.push_str("><div style=\"display:flex;justify-content:space-between;align-items:center;gap:8px;\"><strong>");
            push_esc(&mut b, &r.app_name);
            b.push_str(" <code style=\"color:var(--accent);\">v");
            push_esc(&mut b, &r.version);
            let _ = write!(
                b,
                "</code></strong><span style=\"display:inline-flex;align-items:center;gap:6px;flex-wrap:wrap;\">"
            );
            push_score_badge(&mut b, &r.normal_summary);
            let _ = write!(
                b,
                "<span class=\"badge {}\">",
                normal_level_badge(&r.normal_summary.grade_level)
            );
            push_esc(&mut b, &r.normal_summary.grade_label);
            b.push_str("</span></span></div><p class=\"subtitle\" style=\"margin-top:8px;\">");
            push_esc(&mut b, &r.normal_summary.bottom_line);
            b.push_str("</p></a>");
        }
    }
    b.push_str("</div>");

    b.push_str("<h2 class=\"section-title\">What Changed In Updates</h2><div class=\"grid grid-2\">");
    if diffs.is_empty() {
        b.push_str("<div class=\"card\" style=\"color:var(--muted);\">No version comparisons yet.</div>");
    } else {
        for d in diffs {
            let href = format!(
                "{gen_prefix}diffs/{}/{}.html",
                safe_path_segment(&d.app_slug),
                diff_file_stem(d)
            );
            let _ = write!(
                b,
                "<a class=\"card\" style=\"display:block;color:inherit;\" href=\"{href}\"><div style=\"display:flex;justify-content:space-between;align-items:center;gap:8px;\"><strong>"
            );
            if d.is_cross_app() {
                push_esc(&mut b, d.effective_from_name());
                b.push_str(" v");
                push_esc(&mut b, &d.from_version);
                b.push_str(" &rarr; ");
                push_esc(&mut b, &d.app_name);
                b.push_str(" v");
                push_esc(&mut b, &d.to_version);
            } else {
                push_esc(&mut b, &d.app_name);
                b.push_str(": v");
                push_esc(&mut b, &d.from_version);
                b.push_str(" &rarr; v");
                push_esc(&mut b, &d.to_version);
            }
            let _ = write!(
                b,
                "</strong><span class=\"badge {}\">{}</span></div><p class=\"subtitle\" style=\"margin-top:8px;\">",
                verdict_badge_class(d.verdict),
                d.verdict.plain_badge()
            );
            let ph = if d.plain_headline.is_empty() {
                &d.headline
            } else {
                &d.plain_headline
            };
            push_esc(&mut b, ph);
            b.push_str("</p></a>");
        }
    }
    b.push_str("</div></div>");

    // ==================== TECHNICAL PERSON VIEW ====================
    b.push_str("<div class=\"view-tech\">");

    let _ = write!(
        b,
        "<div class=\"grid grid-4\" style=\"margin-top:20px;\">\
<div class=\"card\"><div class=\"stat-label\">Audited Apps</div><div class=\"stat-value\">{}</div></div>\
<div class=\"card\"><div class=\"stat-label\">Version Snapshots</div><div class=\"stat-value\">{}</div></div>\
<div class=\"card\"><div class=\"stat-label\">Version Diffs</div><div class=\"stat-value\">{}</div></div>\
<div class=\"card\"><div class=\"stat-label\">Total Decoded Fields</div><div class=\"stat-value\">{}</div></div>\
</div>",
        unique_apps.len(),
        reports.len(),
        diffs.len(),
        total_fields
    );

    b.push_str("<h2 class=\"section-title\">Latest Version Privacy Diffs</h2><div class=\"grid grid-2\">");
    if diffs.is_empty() {
        b.push_str("<div class=\"card\" style=\"color:var(--muted);\">No version diffs generated yet.</div>");
    } else {
        for d in diffs {
            let href = format!(
                "{gen_prefix}diffs/{}/{}.html",
                safe_path_segment(&d.app_slug),
                diff_file_stem(d)
            );
            let _ = write!(
                b,
                "<a class=\"card\" style=\"display:block;color:inherit;\" href=\"{href}\"><div style=\"display:flex;justify-content:space-between;align-items:center;gap:8px;\"><strong>"
            );
            if d.is_cross_app() {
                push_esc(&mut b, d.effective_from_name());
                b.push_str(" v");
                push_esc(&mut b, &d.from_version);
                b.push_str(" &rarr; ");
                push_esc(&mut b, &d.app_name);
                b.push_str(" v");
                push_esc(&mut b, &d.to_version);
            } else {
                push_esc(&mut b, &d.app_name);
                b.push_str(": v");
                push_esc(&mut b, &d.from_version);
                b.push_str(" &rarr; v");
                push_esc(&mut b, &d.to_version);
            }
            let _ = write!(
                b,
                "</strong><span class=\"badge {}\">{}</span></div><div class=\"subtitle\">",
                verdict_badge_class(d.verdict),
                d.verdict.badge()
            );
            push_esc(&mut b, &d.headline);
            let _ = write!(
                b,
                "</div><div style=\"color:var(--muted);font-size:0.8rem;margin-top:8px;\">Fields: +{} / -{} · Requests: {} &rarr; {}</div></a>",
                d.fields.added.len(),
                d.fields.removed.len(),
                d.volume.from_requests,
                d.volume.to_requests
            );
        }
    }
    b.push_str("</div>");

    b.push_str("<h2 class=\"section-title\">Audited App Snapshots</h2>\
<div class=\"card\" style=\"overflow-x:auto;\"><table>\
<thead><tr><th>Application</th><th>Kind</th><th>Health</th><th>Status</th><th>Domains</th><th>Fields</th><th>Traffic</th></tr></thead>\
<tbody>");
    if reports.is_empty() {
        b.push_str("<tr><td colspan=\"7\" style=\"color:var(--muted);\">No reports generated yet.</td></tr>");
    } else {
        for r in reports {
            let href = format!(
                "{gen_prefix}apps/{}/{}.html",
                safe_path_segment(&r.app_slug),
                safe_path_segment(&r.version)
            );
            b.push_str("<tr");
            push_app_filter_attributes(&mut b, r);
            let _ = write!(b, "><td><a href=\"{href}\"><strong>");
            push_esc(&mut b, &r.app_name);
            b.push_str("</strong></a> <code style=\"color:var(--accent);\">v");
            push_esc(&mut b, &r.version);
            let _ = write!(
                b,
                "</code></td><td>{}</td><td><span class=\"badge {}\">{}</span></td><td><span class=\"badge {}\">{}</span></td><td>{} ({} tel)</td><td>{}</td><td>{} ({})</td></tr>",
                r.app_kind.as_str(),
                health_badge_class(r.health),
                r.health.as_str(),
                status_badge_class(r.summary.telemetry_status),
                r.summary.telemetry_status.as_str(),
                r.summary.unique_domains,
                r.summary.telemetry_domains,
                r.summary.unique_fields,
                r.summary.total_requests,
                format_bytes(r.summary.total_request_bytes),
            );
        }
    }
    b.push_str("</tbody></table></div></div>");

    b.push_str(APP_FILTER_SCRIPT);

    layout_html_with_gen("Telemetry X-Ray Index", "./", gen_id, &b)
}

fn collect_json_files<T: DeserializeOwned>(dir: &Path) -> Result<Vec<T>> {
    let mut out = Vec::new();
    if !dir.exists() {
        return Ok(out);
    }
    let mut stack = vec![dir.to_path_buf()];
    while let Some(curr) = stack.pop() {
        for entry in fs::read_dir(&curr)? {
            let entry = entry?;
            let p = entry.path();
            let kind = entry.file_type()?;
            if kind.is_dir() {
                stack.push(p);
            } else if kind.is_file() && p.extension().and_then(|e| e.to_str()) == Some("json") {
                let file = fs::File::open(&p)?;
                let reader = std::io::BufReader::new(file);
                out.push(serde_json::from_reader(reader)?);
            }
        }
    }
    Ok(out)
}

struct PublishLockGuard {
    _proc_guard: WorkspaceMutexGuard,
    _file: fs::File,
}

/// Acquires both the per-workspace in-process mutex and a cross-process advisory file lock using
/// non-blocking `try_lock()` with a bounded deadline and shutdown cancellation so desktop exit can
/// never hang indefinitely waiting on another process's lock, while independent workspaces never
/// contend with each other.
fn acquire_publish_lock(lock_dir: &Path, cancel: Option<&AtomicBool>) -> Result<PublishLockGuard> {
    let deadline = Instant::now() + Duration::from_secs(5);
    create_dir_all_durable(lock_dir)?;
    let ws_mutex = workspace_publish_mutex(lock_dir)?;
    let proc_guard = loop {
        if cancel.map(|c| c.load(Ordering::SeqCst)).unwrap_or(false) {
            bail!("Publication cancelled during shutdown");
        }
        if let Some(g) = ws_mutex.try_acquire() {
            break g;
        }
        if Instant::now() >= deadline {
            bail!("Timed out waiting for in-process site publish lock");
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    let file = OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(lock_dir.join(".site.lock"))?;

    loop {
        if cancel.map(|c| c.load(Ordering::SeqCst)).unwrap_or(false) {
            bail!("Publication cancelled during shutdown");
        }
        match file.try_lock() {
            Ok(()) => {
                return Ok(PublishLockGuard {
                    _proc_guard: proc_guard,
                    _file: file,
                });
            }
            Err(fs::TryLockError::WouldBlock) => {
                if Instant::now() >= deadline {
                    bail!("Timed out waiting for cross-process site publish lock");
                }
                std::thread::sleep(Duration::from_millis(25));
            }
            Err(fs::TryLockError::Error(e)) => return Err(e.into()),
        }
    }
}

/// Flushes directory namespace metadata to stable storage on BOTH Unix and Windows:
/// - On Unix: opens the directory and calls `fsync` (`sync_all()`).
/// - On Windows: opens the directory with `FILE_WRITE_DATA | FILE_FLAG_BACKUP_SEMANTICS`
///   and calls `FlushFileBuffers` (`sync_all()`), flushing NTFS directory index (`$I30`)
///   metadata without requiring administrator privileges.
#[cfg(unix)]
pub(crate) fn sync_parent_dir(dir: &Path) -> Result<()> {
    let d = fs::File::open(dir)?;
    d.sync_all()?;
    Ok(())
}

#[cfg(windows)]
pub(crate) fn sync_parent_dir(dir: &Path) -> Result<()> {
    use std::os::windows::fs::OpenOptionsExt;
    use windows_sys::Win32::Storage::FileSystem::{FILE_FLAG_BACKUP_SEMANTICS, FILE_WRITE_DATA};

    let canon = fs::canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    let h = OpenOptions::new()
        .access_mode(FILE_WRITE_DATA)
        .share_mode(0x7) // FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS)
        .open(&canon)?;
    h.sync_all()?;
    Ok(())
}

#[cfg(windows)]
pub(crate) fn durable_move_dir(src: &Path, dest: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{MoveFileExW, MOVEFILE_WRITE_THROUGH};

    let src_parent = src
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let dest_parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_src_parent = fs::canonicalize(src_parent).unwrap_or_else(|_| src_parent.to_path_buf());
    let canon_dest_parent =
        fs::canonicalize(dest_parent).unwrap_or_else(|_| dest_parent.to_path_buf());
    let src_full = src
        .file_name()
        .map(|n| canon_src_parent.join(n))
        .unwrap_or_else(|| src.to_path_buf());
    let dest_full = dest
        .file_name()
        .map(|n| canon_dest_parent.join(n))
        .unwrap_or_else(|| dest.to_path_buf());

    let src_w: Vec<u16> = src_full.as_os_str().encode_wide().chain(Some(0)).collect();
    let dest_w: Vec<u16> = dest_full.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: both pointers reference null-terminated UTF-16 slices live for the duration of the call.
    let ok = unsafe { MoveFileExW(src_w.as_ptr(), dest_w.as_ptr(), MOVEFILE_WRITE_THROUGH) };
    if ok == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    sync_parent_dir(dest_parent)?;
    if src_parent != dest_parent {
        sync_parent_dir(src_parent)?;
    }
    Ok(())
}

#[cfg(not(windows))]
pub(crate) fn durable_move_dir(src: &Path, dest: &Path) -> Result<()> {
    fs::rename(src, dest)?;
    if let Some(src_parent) = src.parent().filter(|p| !p.as_os_str().is_empty()) {
        sync_parent_dir(src_parent)?;
    }
    let dest_parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    sync_parent_dir(dest_parent)?;
    Ok(())
}

/// Creates `dir` and all missing ancestor directories with per-directory crash durability on
/// BOTH Unix and Windows, flushing every newly created directory AND its parent chain (including
/// when `dir` already existed, closing the concurrent-creator race before its parent is flushed).
pub(crate) fn create_dir_all_durable(dir: &Path) -> Result<()> {
    if dir.as_os_str().is_empty() {
        return Ok(());
    }
    let abs = if dir.is_absolute() {
        dir.to_path_buf()
    } else {
        std::env::current_dir()?.join(dir)
    };
    let mut missing: Vec<PathBuf> = Vec::new();
    let mut curr = abs.as_path();
    while !curr.exists() {
        missing.push(curr.to_path_buf());
        match curr.parent() {
            Some(p) if !p.as_os_str().is_empty() => curr = p,
            _ => break,
        }
    }
    for target in missing.into_iter().rev() {
        let parent = target
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        match fs::create_dir(&target) {
            Ok(()) => {}
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && target.is_dir() => {}
            Err(e) => return Err(e.into()),
        }
        sync_parent_dir(&target)?;
        sync_parent_dir(parent)?;
    }
    // Always flush `dir` and its immediate workspace ancestor chain (up to 4 parent hops: e.g.
    // `<ver>` -> `<slug>` -> `captures` -> `data` -> `<root>`) even if `dir` already existed,
    // closing the race where a concurrent creator has not yet flushed a newly created parent.
    let mut anc: Option<&Path> = Some(abs.as_path());
    for depth in 0..5 {
        let Some(p) = anc else { break };
        if p.as_os_str().is_empty() || p.parent().is_none() {
            break;
        }
        if p.is_dir() {
            match sync_parent_dir(p) {
                Ok(()) => {}
                // Stop walking above the workspace if we reach a non-writable OS ancestor (e.g. `C:\Users`);
                // never ignore errors on `dir` itself (depth == 0) or non-permission I/O errors.
                Err(e)
                    if depth > 0
                        && e.downcast_ref::<std::io::Error>()
                            .map(|ioe| ioe.kind() == std::io::ErrorKind::PermissionDenied)
                            .unwrap_or(false) =>
                {
                    break;
                }
                Err(e) => return Err(e),
            }
        }
        anc = p.parent();
    }
    Ok(())
}

#[cfg(windows)]
fn atomic_rename_durable(tmp: &Path, dest: &Path) -> Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MoveFileExW, MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH,
    };

    // Canonicalize both parent directories so `MoveFileExW` receives verbatim `\\?\` paths
    // (supporting >260-char paths AND cross-directory renames cleanly).
    let tmp_parent = tmp
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let dest_parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let canon_tmp_parent = fs::canonicalize(tmp_parent).unwrap_or_else(|_| tmp_parent.to_path_buf());
    let canon_dest_parent =
        fs::canonicalize(dest_parent).unwrap_or_else(|_| dest_parent.to_path_buf());
    let tmp_full = tmp
        .file_name()
        .map(|n| canon_tmp_parent.join(n))
        .unwrap_or_else(|| tmp.to_path_buf());
    let dest_full = dest
        .file_name()
        .map(|n| canon_dest_parent.join(n))
        .unwrap_or_else(|| dest.to_path_buf());

    let tmp_w: Vec<u16> = tmp_full.as_os_str().encode_wide().chain(Some(0)).collect();
    let dest_w: Vec<u16> = dest_full.as_os_str().encode_wide().chain(Some(0)).collect();
    // SAFETY: both pointers reference null-terminated UTF-16 slices live for the duration of the call.
    let ok = unsafe {
        MoveFileExW(
            tmp_w.as_ptr(),
            dest_w.as_ptr(),
            MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH,
        )
    };
    if ok == 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    // Flush the renamed destination file AND its parent directory handle(s) via `FlushFileBuffers`.
    let dest_file = OpenOptions::new().write(true).open(&dest_full)?;
    dest_file.sync_all()?;
    sync_parent_dir(dest_parent)?;
    if tmp_parent != dest_parent {
        sync_parent_dir(tmp_parent)?;
    }
    Ok(())
}

#[cfg(not(windows))]
fn atomic_rename_durable(tmp: &Path, dest: &Path) -> Result<()> {
    fs::rename(tmp, dest)?;
    #[cfg(unix)]
    {
        let tmp_parent = tmp
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        let dest_parent = dest
            .parent()
            .filter(|p| !p.as_os_str().is_empty())
            .unwrap_or_else(|| Path::new("."));
        sync_parent_dir(dest_parent)?;
        if tmp_parent != dest_parent {
            sync_parent_dir(tmp_parent)?;
        }
    }
    Ok(())
}

/// Crash-durable atomic file write:
/// - On Windows, writes through `FILE_FLAG_WRITE_THROUGH` + `FlushFileBuffers` (`sync_all`),
///   atomically replaces `dest` with `MoveFileExW(..., MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH)`,
///   and flushes the destination handle (driving the NTFS `$LogFile` metadata journal past the
///   rename LSN without requiring administrator volume-handle privileges).
/// - On Unix, `sync_all()`s the temp file, renames it, and `sync_all()`s the parent directory.
pub(crate) fn atomic_write_file(dest: &Path, content: &[u8]) -> Result<()> {
    use std::io::Write as _;
    let parent = dest
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    create_dir_all_durable(parent)?;
    let tmp = parent.join(format!(".{}.tmp", uuid::Uuid::new_v4().simple()));
    let write_res = (|| -> std::io::Result<()> {
        let mut opts = OpenOptions::new();
        opts.create_new(true).write(true);
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_WRITE_THROUGH;
            opts.custom_flags(FILE_FLAG_WRITE_THROUGH);
        }
        let mut f = opts.open(&tmp)?;
        f.write_all(content)?;
        f.sync_all()?;
        Ok(())
    })();
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    if let Err(e) = atomic_rename_durable(&tmp, dest) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

/// Removes a superseded diff pair safely: only removes the `.md` sibling if removing the `.json`
/// succeeded, so a readable `.json` diff is never left without its Markdown counterpart.
fn remove_diff_pair(json_path: &Path) {
    if fs::remove_file(json_path).is_ok() {
        let md_path = json_path.with_extension("md");
        if md_path.exists() {
            let _ = fs::remove_file(&md_path);
        }
        if let Some(parent) = json_path.parent() {
            let _ = sync_parent_dir(parent);
        }
    }
}

/// Flushes every directory in `root` bottom-up on BOTH Unix (`fsync`) and Windows (`FlushFileBuffers`
/// on `FILE_WRITE_DATA | FILE_FLAG_BACKUP_SEMANTICS` directory handles).
fn sync_tree_dirs(root: &Path) -> Result<()> {
    let mut dirs = vec![root.to_path_buf()];
    let mut i = 0;
    while i < dirs.len() {
        for entry in fs::read_dir(&dirs[i])? {
            let p = entry?.path();
            if p.is_dir() {
                dirs.push(p);
            }
        }
        i += 1;
    }
    for dir in dirs.into_iter().rev() {
        sync_parent_dir(&dir)?;
    }
    Ok(())
}

fn sha256_hex(bytes: &[u8]) -> String {
    let digest = Sha256::digest(bytes);
    let mut hex = String::with_capacity(64);
    for b in &digest[..] {
        let _ = write!(hex, "{b:02x}");
    }
    hex
}

/// Content-addressed page writer: stores immutable page content once under
/// `site/objects/<sha256>.<ext>` (verifying existing object bytes before reuse so in-place
/// corruption self-heals on rebuild) and links it into each generation directory via a temp
/// hard link + `atomic_rename_durable` (falling back to `atomic_write_file` if hard-linking
/// is unsupported). Returns the 64-hex-char SHA-256 digest of `content`.
fn write_dedup_asset(objects_dir: &Path, out_path: &Path, ext: &str, content: &[u8]) -> Result<String> {
    let hex = sha256_hex(content);
    let obj_path = objects_dir.join(format!("{hex}.{ext}"));
    let obj_valid = fs::read(&obj_path)
        .map(|existing| existing == content)
        .unwrap_or(false);
    if !obj_valid {
        atomic_write_file(&obj_path, content)?;
    }
    let parent = out_path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    create_dir_all_durable(parent)?;
    let tmp_link = parent.join(format!(".link-{}", uuid::Uuid::new_v4().simple()));
    if fs::hard_link(&obj_path, &tmp_link).is_ok() {
        if let Err(e) = atomic_rename_durable(&tmp_link, out_path) {
            let _ = fs::remove_file(&tmp_link);
            return Err(e);
        }
    } else {
        atomic_write_file(out_path, content)?;
    }
    Ok(hex)
}

fn compare_timestamps(a: &str, b: &str) -> std::cmp::Ordering {
    match (
        chrono::DateTime::parse_from_rfc3339(a),
        chrono::DateTime::parse_from_rfc3339(b),
    ) {
        (Ok(ta), Ok(tb)) => ta.cmp(&tb),
        _ => a.cmp(b),
    }
}

/// Loads and deduplicates all `TelemetryReport` files under `reports_dir`.
pub fn load_deduplicated_reports(reports_dir: &Path) -> Result<Vec<TelemetryReport>> {
    Ok(deduplicate_reports(collect_json_files(reports_dir)?))
}

/// Leniently loads and deduplicates `TelemetryReport` files under `reports_dir`,
/// skipping symlinks, non-regular files (e.g., FIFOs), and malformed JSON with warnings.
pub fn load_deduplicated_reports_lenient(
    reports_dir: &Path,
) -> (Vec<TelemetryReport>, Vec<String>) {
    let mut reports = Vec::new();
    let mut warnings = Vec::new();
    let canon_root = match reports_dir.canonicalize() {
        Ok(p) => p,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return (reports, warnings),
        Err(err) => {
            warnings.push(format!("Could not access {}: {err}", reports_dir.display()));
            return (reports, warnings);
        }
    };
    let mut stack = vec![canon_root.clone()];
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(err) => {
                warnings.push(format!("Could not read {}: {err}", dir.display()));
                continue;
            }
        };
        for entry_res in entries {
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    warnings.push(format!("Could not read entry in {}: {err}", dir.display()));
                    continue;
                }
            };
            let p = entry.path();
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(err) => {
                    warnings.push(format!("Could not stat {}: {err}", p.display()));
                    continue;
                }
            };
            if ft.is_symlink() {
                warnings.push(format!("Skipped symlink {}", p.display()));
                continue;
            }
            if ft.is_dir() {
                match p.canonicalize() {
                    Ok(cp) if cp.starts_with(&canon_root) => stack.push(cp),
                    Ok(_) => warnings.push(format!(
                        "Skipped directory outside reports root: {}",
                        p.display()
                    )),
                    Err(err) => {
                        warnings.push(format!("Skipped unreadable directory {}: {err}", p.display()))
                    }
                }
            } else if ft.is_file() && p.extension().and_then(|e| e.to_str()) == Some("json") {
                match p.canonicalize() {
                    Ok(cp) if cp.starts_with(&canon_root) => match fs::read_to_string(&cp) {
                        Ok(content) => match serde_json::from_str::<TelemetryReport>(&content) {
                            Ok(rep) => reports.push(rep),
                            Err(err) => warnings.push(format!(
                                "Skipped malformed report {}: {err}",
                                p.display()
                            )),
                        },
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                        Err(err) => warnings.push(format!(
                            "Skipped unreadable report {}: {err}",
                            p.display()
                        )),
                    },
                    Ok(_) => warnings.push(format!("Skipped report outside root: {}", p.display())),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => warnings.push(format!(
                        "Skipped unreadable report {}: {err}",
                        p.display()
                    )),
                }
            } else if !ft.is_file() && p.extension().and_then(|e| e.to_str()) == Some("json") {
                warnings.push(format!("Skipped non-regular file {}", p.display()));
            }
        }
    }
    (deduplicate_reports(reports), warnings)
}

/// Deduplicates loaded reports by canonical `(app_slug, version)`, keeping the newest `generated_at`.
pub fn deduplicate_reports(reports: Vec<TelemetryReport>) -> Vec<TelemetryReport> {
    let mut best: BTreeMap<(String, String), TelemetryReport> = BTreeMap::new();
    for r in reports {
        let key = (r.app_slug.clone(), r.version.clone());
        let replace = match best.get(&key) {
            None => true,
            Some(existing) => {
                compare_timestamps(&r.generated_at, &existing.generated_at)
                    == std::cmp::Ordering::Greater
            }
        };
        if replace {
            best.insert(key, r);
        }
    }
    let mut out: Vec<TelemetryReport> = best.into_values().collect();
    out.sort_by(|a, b| a.app_slug.cmp(&b.app_slug).then_with(|| b.version.cmp(&a.version)));
    out
}

/// Deduplicates loaded diffs by canonical logical pair `(from_slug, from_version, to_slug, to_version)`,
/// keeping the most recently generated entry (preferring structured `from_app_slug` metadata on ties)
/// so legacy un-fingerprinted diff files can never shadow or duplicate a newer comparison.
pub fn deduplicate_diffs(diffs: Vec<VersionDiff>) -> Vec<VersionDiff> {
    let mut best: BTreeMap<(String, String, String, String), VersionDiff> = BTreeMap::new();
    for d in diffs {
        let key = (
            d.effective_from_slug().to_string(),
            d.from_version.clone(),
            d.app_slug.clone(),
            d.to_version.clone(),
        );
        let replace = match best.get(&key) {
            None => true,
            Some(existing) => is_newer_diff(&d, existing),
        };
        if replace {
            best.insert(key, d);
        }
    }
    let mut out: Vec<VersionDiff> = best.into_values().collect();
    out.sort_by(|a, b| {
        a.app_slug
            .cmp(&b.app_slug)
            .then_with(|| b.to_version.cmp(&a.to_version))
            .then_with(|| a.effective_from_slug().cmp(b.effective_from_slug()))
            .then_with(|| a.from_version.cmp(&b.from_version))
    });
    out
}

fn is_newer_diff(candidate: &VersionDiff, existing: &VersionDiff) -> bool {
    match compare_timestamps(&candidate.generated_at, &existing.generated_at) {
        std::cmp::Ordering::Greater => true,
        std::cmp::Ordering::Less => false,
        std::cmp::Ordering::Equal => {
            candidate.from_app_slug.is_some() && existing.from_app_slug.is_none()
        }
    }
}

fn is_regular_file_no_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|m| m.file_type().is_file())
        .unwrap_or(false)
}

/// Monotonically commits a diff under the publish lock using immutable content-revisioned pairs
/// (`{stem}-r{rev8}.md` + `{stem}-r{rev8}.json`):
/// - Scans ALL matching `.json` files across `data/diffs/` first to find the single global newest
///   entry (never stopping at the first newer match).
/// - If a strictly newer diff already exists, repairs its `.md` sibling if missing/stale, prunes
///   older duplicates, and preserves it intact.
/// - Otherwise commits a brand-new immutable `{stem}-r{rev8}.md` first and `{stem}-r{rev8}.json`
///   second (never mutating any prior committed `.md` or `.json` in place, so a crash or error
///   between the two renames can never leave a mixed/torn pair on disk), then removes older
///   superseded pairs and any unreferenced orphan `.md` files.
fn commit_diff_locked(root: &Path, diff: &VersionDiff) -> Result<(PathBuf, PathBuf)> {
    let diffs_root = root.join("data").join("diffs");
    let out_dir = diffs_root.join(safe_path_segment(&diff.app_slug));
    let stem = diff_file_stem(diff);

    let json_bytes = serde_json::to_string_pretty(diff)?;
    let md_bytes = render_diff_markdown(diff);
    let rev_digest = Sha256::digest(json_bytes.as_bytes());
    let mut rev = String::with_capacity(8);
    for b in &rev_digest[..4] {
        let _ = write!(rev, "{b:02x}");
    }
    let json_path = out_dir.join(format!("{stem}-r{rev}.json"));
    let md_path = out_dir.join(format!("{stem}-r{rev}.md"));

    let target_key = (
        diff.effective_from_slug(),
        diff.from_version.as_str(),
        diff.app_slug.as_str(),
        diff.to_version.as_str(),
    );

    // 1. Scan ALL matching `.json` files across `data/diffs/` without following symlinks or opening FIFOs.
    let mut matching: Vec<(PathBuf, VersionDiff)> = Vec::new();
    if let Ok(canon_diffs_root) = diffs_root.canonicalize() {
        let mut stack = vec![canon_diffs_root.clone()];
        while let Some(curr) = stack.pop() {
            let Ok(entries) = fs::read_dir(&curr) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let p = entry.path();
                if ft.is_dir() {
                    if let Ok(cp) = p.canonicalize() {
                        if cp.starts_with(&canon_diffs_root) {
                            stack.push(cp);
                        }
                    }
                    continue;
                }
                if !ft.is_file() || p.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                let Ok(cp) = p.canonicalize() else {
                    continue;
                };
                if !cp.starts_with(&canon_diffs_root) {
                    continue;
                }
                let Some(existing) = fs::File::open(&cp)
                    .ok()
                    .and_then(|f| {
                        serde_json::from_reader::<_, VersionDiff>(std::io::BufReader::new(f)).ok()
                    })
                else {
                    continue;
                };
                if (
                    existing.effective_from_slug(),
                    existing.from_version.as_str(),
                    existing.app_slug.as_str(),
                    existing.to_version.as_str(),
                ) == target_key
                {
                    matching.push((cp, existing));
                }
            }
        }
    }

    let mut global_newest_idx: Option<usize> = None;
    for (i, (_, cand)) in matching.iter().enumerate() {
        let is_better = match global_newest_idx {
            None => true,
            Some(best_i) => is_newer_diff(cand, &matching[best_i].1),
        };
        if is_better {
            global_newest_idx = Some(i);
        }
    }

    // 2. If the single global newest copy on disk is strictly newer than `diff`, repair its `.md`
    //    if missing or stale, clean up older duplicates, and return it intact.
    if let Some(best_i) = global_newest_idx {
        if is_newer_diff(&matching[best_i].1, diff) {
            let (newest_path, newest_diff) = &matching[best_i];
            let newest_md = newest_path.with_extension("md");
            let expected_md = render_diff_markdown(newest_diff);
            let md_matches = is_regular_file_no_symlink(&newest_md)
                && fs::read_to_string(&newest_md)
                    .map(|cur| cur == expected_md)
                    .unwrap_or(false);
            if !md_matches {
                atomic_write_file(&newest_md, expected_md.as_bytes())?;
            }
            for (i, (old_json, _)) in matching.iter().enumerate() {
                if i != best_i {
                    remove_diff_pair(old_json);
                }
            }
            return Ok((newest_path.clone(), newest_md));
        }
    }

    // 3. Commit brand-new immutable `{stem}-r{rev}.md` first, then `{stem}-r{rev}.json` second.
    //    Prior committed pairs use different paths and are NEVER overwritten in place, and each
    //    file is `sync_all()`-flushed before rename, so a crash or error between renames can
    //    never produce a mismatched or half-written JSON/Markdown pair.
    create_dir_all_durable(&out_dir)?;
    let md_existed = md_path.exists();
    atomic_write_file(&md_path, md_bytes.as_bytes())?;
    if let Err(json_err) = atomic_write_file(&json_path, json_bytes.as_bytes()) {
        // Only remove staged Markdown if the JSON rename did NOT commit (a post-rename sync
        // error leaves `json_path` visible on disk, so its sibling Markdown must stay intact).
        if !md_existed && !json_path.exists() {
            if let Err(rm_err) = fs::remove_file(&md_path) {
                bail!(
                    "Failed to commit diff JSON ({json_err}); cleanup of staged Markdown also failed: {rm_err}"
                );
            }
        }
        return Err(json_err);
    }

    // 4. Prune older superseded pairs (removing `.md` ONLY after `.json` removal succeeds)
    //    and sweep any orphan `{stem}-r*.md` left by a prior hard crash.
    for (old_json, _) in &matching {
        if old_json != &json_path {
            remove_diff_pair(old_json);
        }
    }
    let rev_prefix = format!("{stem}-r");
    if let Ok(entries) = fs::read_dir(&out_dir) {
        for entry in entries.flatten() {
            let p = entry.path();
            if p.extension().and_then(|e| e.to_str()) != Some("md") || p == md_path {
                continue;
            }
            if let Some(s) = p.file_stem().and_then(|n| n.to_str()) {
                if s.starts_with(&rev_prefix) && !p.with_extension("json").exists() {
                    let _ = fs::remove_file(&p);
                }
            }
        }
    }

    Ok((json_path, md_path))
}

fn build_static_site_locked(
    reports_dir: &Path,
    diffs_dir: &Path,
    site_dir: &Path,
    icon_svg_path: &Path,
) -> Result<(usize, PathBuf)> {
    create_dir_all_durable(site_dir)?;
    let objects_dir = site_dir.join("objects");
    create_dir_all_durable(&objects_dir)?;

    let reports: Vec<TelemetryReport> = deduplicate_reports(collect_json_files(reports_dir)?);
    let diffs: Vec<VersionDiff> = deduplicate_diffs(collect_json_files(diffs_dir)?);

    // Publish into a staged generation directory deduplicated via content-addressed objects,
    // creating every descendant directory and linked page with per-entry durability barriers,
    // committing the generation directory durably into `site/gens/<gen_id>`, then flipping `site/index.html`.
    let gens_dir = site_dir.join("gens");
    create_dir_all_durable(&gens_dir)?;
    let gen_id = uuid::Uuid::new_v4().simple().to_string();
    let staging_dir = gens_dir.join(format!(".staging-{gen_id}"));
    let gen_dir = gens_dir.join(&gen_id);
    create_dir_all_durable(&staging_dir)?;

    let gen_result: Result<(usize, String)> = (|| {
        let icon_bytes: std::borrow::Cow<'_, [u8]> = if icon_svg_path.exists() {
            std::borrow::Cow::Owned(fs::read(icon_svg_path)?)
        } else {
            std::borrow::Cow::Borrowed(include_bytes!("../../assets/icon.svg"))
        };
        write_dedup_asset(&objects_dir, &staging_dir.join("icon.svg"), "svg", &icon_bytes)?;
        atomic_write_file(&site_dir.join("icon.svg"), &icon_bytes)?;

        let mut pages_written = 0usize;
        let mut expected_pages: Vec<String> = Vec::new();
        let mut page_digests: BTreeMap<String, String> = BTreeMap::new();
        let inner_index = render_index_page(&reports, &diffs, "", Some(&gen_id));
        let inner_sha = write_dedup_asset(
            &objects_dir,
            &staging_dir.join("index.html"),
            "html",
            inner_index.as_bytes(),
        )?;
        expected_pages.push("index.html".to_string());
        page_digests.insert("index.html".to_string(), inner_sha);
        pages_written += 1;

        for report in &reports {
            let slug_seg = safe_path_segment(&report.app_slug);
            let ver_seg = safe_path_segment(&report.version);
            let app_dir = staging_dir.join("apps").join(&slug_seg);
            create_dir_all_durable(&app_dir)?;
            let related: Vec<&VersionDiff> = diffs
                .iter()
                .filter(|d| {
                    (d.effective_from_slug() == report.app_slug && d.from_version == report.version)
                        || (d.app_slug == report.app_slug && d.to_version == report.version)
                })
                .collect();
            let out_path = app_dir.join(format!("{ver_seg}.html"));
            let html = render_report_page(report, &related);
            let sha = write_dedup_asset(&objects_dir, &out_path, "html", html.as_bytes())?;
            let rel = format!("apps/{slug_seg}/{ver_seg}.html");
            expected_pages.push(rel.clone());
            page_digests.insert(rel, sha);
            pages_written += 1;
        }

        let existing_reports: BTreeSet<(String, String)> = reports
            .iter()
            .map(|r| (r.app_slug.clone(), r.version.clone()))
            .collect();
        for diff in &diffs {
            let slug_seg = safe_path_segment(&diff.app_slug);
            let stem = diff_file_stem(diff);
            let diff_dir = staging_dir.join("diffs").join(&slug_seg);
            create_dir_all_durable(&diff_dir)?;
            let out_path = diff_dir.join(format!("{stem}.html"));
            let html = render_diff_page(diff, &existing_reports);
            let sha = write_dedup_asset(&objects_dir, &out_path, "html", html.as_bytes())?;
            let rel = format!("diffs/{slug_seg}/{stem}.html");
            expected_pages.push(rel.clone());
            page_digests.insert(rel, sha);
            pages_written += 1;
        }

        // Render root index ahead of `.committed.json` so `.committed.json` seals the exact
        // `indexSha256` digest of `site/index.html` alongside every expected generation page digest.
        let gen_prefix = format!("gens/{gen_id}/");
        let root_index_html = render_index_page(&reports, &diffs, &gen_prefix, Some(&gen_id));
        let idx_sha256 = sha256_hex(root_index_html.as_bytes());

        // Flush every staged directory handle (`FlushFileBuffers` on Windows NTFS / `fsync` on Unix)
        // + `objects/`, commit `staging_dir` -> `gen_dir`, write `.committed.json` with the full
        // page manifest + per-page SHA-256 digests + `indexSha256`, and flush the final committed
        // tree & parent dirs before flipping `site/index.html`.
        sync_tree_dirs(&staging_dir)?;
        sync_parent_dir(&objects_dir)?;
        durable_move_dir(&staging_dir, &gen_dir)?;
        let gen_marker = serde_json::json!({
            "genId": gen_id,
            "pagesWritten": pages_written,
            "pages": expected_pages,
            "pageDigests": page_digests,
            "indexSha256": idx_sha256,
            "committedAt": chrono::Utc::now().to_rfc3339(),
        });
        atomic_write_file(
            &gen_dir.join(".committed.json"),
            serde_json::to_string(&gen_marker)?.as_bytes(),
        )?;
        sync_tree_dirs(&gen_dir)?;
        sync_parent_dir(&gens_dir)?;
        sync_parent_dir(site_dir)?;

        Ok((pages_written, root_index_html))
    })();

    let (pages_written, root_index_html) = match gen_result {
        Ok(res) => res,
        Err(e) => {
            if staging_dir.exists() {
                let _ = fs::remove_dir_all(&staging_dir);
            }
            if gen_dir.exists() {
                let _ = fs::remove_dir_all(&gen_dir);
            }
            return Err(e);
        }
    };

    // Single atomic entry-point swap OUTSIDE the staging rollback guard so a post-rename sync
    // error can never delete a generation that `site/index.html` already references.
    // Prior generations remain intact during normal rebuilds so in-flight readers stay consistent;
    // explicit snapshot deletion (`delete_report_and_rebuild`) purges superseded generations/objects.
    atomic_write_file(&site_dir.join("index.html"), root_index_html.as_bytes())?;

    Ok((pages_written, site_dir.join("index.html")))
}

/// Strictly purges superseded `site/gens/*` directories and unreferenced `site/objects/*` files
/// not referenced by the active generation in `site/index.html`.
fn purge_superseded_site_artifacts(site_dir: &Path) -> Result<()> {
    let index_path = site_dir.join("index.html");
    let idx_html = fs::read_to_string(&index_path)
        .with_context(|| format!("Failed to read active site index {}", index_path.display()))?;
    let active_gen = extract_generation_id(&idx_html)
        .ok_or_else(|| anyhow::anyhow!("Active site index missing glassbox-generation metadata"))?;

    let mut errors: Vec<String> = Vec::new();
    let gens_dir = site_dir.join("gens");
    match fs::read_dir(&gens_dir) {
        Ok(entries) => {
            for entry_res in entries {
                let entry = entry_res?;
                let name = entry.file_name();
                if name.to_str() != Some(active_gen) {
                    let p = entry.path();
                    let res = if entry.file_type()?.is_dir() {
                        fs::remove_dir_all(&p)
                    } else {
                        fs::remove_file(&p)
                    };
                    if let Err(err) = res {
                        if err.kind() != std::io::ErrorKind::NotFound {
                            errors.push(format!("{}: {err}", p.display()));
                        }
                    }
                }
            }
            if let Err(err) = sync_parent_dir(&gens_dir) {
                errors.push(format!("sync {}: {err}", gens_dir.display()));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => errors.push(format!("{}: {err}", gens_dir.display())),
    }

    let marker_path = gens_dir.join(active_gen).join(".committed.json");
    let raw = fs::read_to_string(&marker_path)
        .with_context(|| format!("Failed to read active manifest {}", marker_path.display()))?;
    let val: serde_json::Value = serde_json::from_str(&raw)?;
    let mut live_hashes: BTreeSet<String> = BTreeSet::new();
    if let Some(digests) = val.get("pageDigests").and_then(|v| v.as_object()) {
        for h in digests.values().filter_map(|v| v.as_str()) {
            live_hashes.insert(h.to_string());
        }
    }
    if let Ok(icon_bytes) = fs::read(site_dir.join("icon.svg")) {
        live_hashes.insert(sha256_hex(&icon_bytes));
    }
    let objects_dir = site_dir.join("objects");
    match fs::read_dir(&objects_dir) {
        Ok(entries) => {
            for obj_res in entries {
                let obj = obj_res?;
                let p = obj.path();
                let keep = p
                    .file_stem()
                    .and_then(|s| s.to_str())
                    .is_some_and(|stem| live_hashes.contains(stem));
                if !keep {
                    if let Err(err) = fs::remove_file(&p) {
                        if err.kind() != std::io::ErrorKind::NotFound {
                            errors.push(format!("{}: {err}", p.display()));
                        }
                    }
                }
            }
            if let Err(err) = sync_parent_dir(&objects_dir) {
                errors.push(format!("sync {}: {err}", objects_dir.display()));
            }
        }
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
        Err(err) => errors.push(format!("{}: {err}", objects_dir.display())),
    }
    if let Err(err) = sync_parent_dir(site_dir) {
        errors.push(format!("sync {}: {err}", site_dir.display()));
    }
    if !errors.is_empty() {
        bail!(
            "Failed to purge superseded site artifacts ({} error(s)): {}",
            errors.len(),
            errors.join("; ")
        );
    }
    Ok(())
}

fn is_safe_manifest_rel_path(rel: &str) -> bool {
    use std::path::Component;
    if rel.is_empty() || rel.contains('\\') {
        return false;
    }
    let mut saw_any = false;
    for comp in Path::new(rel).components() {
        match comp {
            Component::Normal(_) => saw_any = true,
            Component::CurDir | Component::ParentDir | Component::RootDir | Component::Prefix(_) => {
                return false;
            }
        }
    }
    saw_any
}

fn extract_generation_id(idx: &str) -> Option<&str> {
    let meta_prefix = "<meta name=\"glassbox-generation\" content=\"";
    let meta_pos = idx.find(meta_prefix)?;
    let meta_rest = &idx[meta_pos + meta_prefix.len()..];
    let meta_end = meta_rest.find('"')?;
    let gen_id = &meta_rest[..meta_end];
    if gen_id.is_empty() || !gen_id.bytes().all(|b| b.is_ascii_alphanumeric()) {
        return None;
    }
    Some(gen_id)
}

/// Strictly verifies that the published `site/index.html` is intact (non-empty, matching the
/// sealed `indexSha256` in `.committed.json`), declares an explicit generation ID, references a
/// committed generation whose `.committed.json` manifest is complete and non-empty (including
/// `index.html`), has bidirectional coverage with every `gens/...` link in `site/index.html`,
/// and has every listed HTML file present and non-empty on disk.
pub fn verify_published_site(site_dir: &Path) -> bool {
    let Ok(idx_bytes) = fs::read(site_dir.join("index.html")) else {
        return false;
    };
    if idx_bytes.is_empty() {
        return false;
    }
    let Ok(idx) = std::str::from_utf8(&idx_bytes) else {
        return false;
    };
    if !idx.trim_end().ends_with("</html>") {
        return false;
    }
    let Some(gen_id) = extract_generation_id(idx) else {
        return false;
    };

    let gen_dir = site_dir.join("gens").join(gen_id);
    let Ok(marker_bytes) = fs::read(gen_dir.join(".committed.json")) else {
        return false;
    };
    let Ok(marker) = serde_json::from_slice::<serde_json::Value>(&marker_bytes) else {
        return false;
    };
    if marker.get("genId").and_then(|v| v.as_str()) != Some(gen_id) {
        return false;
    }
    let Some(expected_idx_sha) = marker.get("indexSha256").and_then(|v| v.as_str()) else {
        return false;
    };
    if sha256_hex(&idx_bytes) != expected_idx_sha {
        return false;
    }

    let Some(pages) = marker.get("pages").and_then(|v| v.as_array()) else {
        return false;
    };
    let Some(page_digests) = marker.get("pageDigests").and_then(|v| v.as_object()) else {
        return false;
    };
    if pages.is_empty() {
        return false;
    }
    if marker.get("pagesWritten").and_then(|v| v.as_u64()) != Some(pages.len() as u64) {
        return false;
    }

    let mut manifest_pages: BTreeSet<&str> = BTreeSet::new();
    for entry in pages {
        let Some(rel) = entry.as_str() else {
            return false;
        };
        if !is_safe_manifest_rel_path(rel) {
            return false;
        }
        let Some(expected_page_sha) = page_digests.get(rel).and_then(|v| v.as_str()) else {
            return false;
        };
        let page_path = gen_dir.join(rel);
        let Ok(page_bytes) = fs::read(&page_path) else {
            return false;
        };
        if page_bytes.is_empty() || sha256_hex(&page_bytes) != expected_page_sha {
            return false;
        }
        if !manifest_pages.insert(rel) {
            return false;
        }
    }
    if !manifest_pages.contains("index.html") {
        return false;
    }

    // Verify bidirectional link coverage: every `href="gens/<link_gen>/<rel>"` link in
    // `site/index.html` belongs to `gen_id` and is in `manifest_pages`, AND every non-index
    // page listed in `manifest_pages` is linked from `site/index.html`.
    let link_prefix = "href=\"gens/";
    let mut linked_pages: BTreeSet<&str> = BTreeSet::new();
    let mut scan = idx;
    while let Some(pos) = scan.find(link_prefix) {
        let after = &scan[pos + link_prefix.len()..];
        let Some(end) = after.find('"') else {
            return false;
        };
        let target = &after[..end];
        let Some((link_gen, rel)) = target.split_once('/') else {
            return false;
        };
        if link_gen != gen_id || !manifest_pages.contains(rel) {
            return false;
        }
        linked_pages.insert(rel);
        scan = &after[end + 1..];
    }

    for &rel in &manifest_pages {
        if rel != "index.html" && !linked_pages.contains(rel) {
            return false;
        }
    }

    true
}

/// Atomically writes a report JSON under the shared cross-process publish lock (never overwriting
/// a strictly newer report for the same `(app_slug, version)`) and optionally rebuilds the static
/// site inside the same lock so CLI and GUI writers never race snapshots.
pub fn publish_report(
    root: &Path,
    report: &TelemetryReport,
    rebuild_site: bool,
    cancel: Option<&AtomicBool>,
) -> Result<PathBuf> {
    let _lock = acquire_publish_lock(root, cancel)?;
    let reports_root = root.join("data").join("reports");
    let out_path = reports_root
        .join(safe_path_segment(&report.app_slug))
        .join(format!("{}.json", safe_path_segment(&report.version)));

    // Guard against stale writes and collect any older legacy-named report files for this snapshot
    // without following symlinks or opening non-regular files (e.g., FIFOs).
    let mut superseded_legacy = Vec::new();
    let canon_out_path = out_path.canonicalize().ok();
    if let Ok(canon_reports_root) = reports_root.canonicalize() {
        let mut stack = vec![canon_reports_root.clone()];
        while let Some(curr) = stack.pop() {
            let Ok(entries) = fs::read_dir(&curr) else {
                continue;
            };
            for entry in entries.flatten() {
                let Ok(ft) = entry.file_type() else {
                    continue;
                };
                if ft.is_symlink() {
                    continue;
                }
                let p = entry.path();
                if ft.is_dir() {
                    if let Ok(cp) = p.canonicalize() {
                        if cp.starts_with(&canon_reports_root) {
                            stack.push(cp);
                        }
                    }
                } else if ft.is_file() && p.extension().and_then(|e| e.to_str()) == Some("json") {
                    let Ok(cp) = p.canonicalize() else {
                        continue;
                    };
                    if !cp.starts_with(&canon_reports_root) {
                        continue;
                    }
                    let Some(existing) = fs::File::open(&cp)
                        .ok()
                        .and_then(|f| {
                            serde_json::from_reader::<_, TelemetryReport>(std::io::BufReader::new(f))
                                .ok()
                        })
                    else {
                        continue;
                    };
                    if existing.app_slug == report.app_slug && existing.version == report.version {
                        if compare_timestamps(&existing.generated_at, &report.generated_at)
                            == std::cmp::Ordering::Greater
                        {
                            if rebuild_site {
                                build_static_site_locked(
                                    &reports_root,
                                    &root.join("data").join("diffs"),
                                    &root.join("site"),
                                    &root.join("assets").join("icon.svg"),
                                )?;
                            }
                            return Ok(cp);
                        }
                        if canon_out_path.as_ref() != Some(&cp) && cp != out_path {
                            superseded_legacy.push(cp);
                        }
                    }
                }
            }
        }
    }

    // If `out_path` is occupied by a legacy-encoded report belonging to a DIFFERENT `(app_slug, version)`
    // (e.g., legacy `1|2` sitting at `1_2.json`), relocate that legacy report to its injective canonical
    // path before writing `out_path` so no legacy snapshot is ever overwritten.
    if is_regular_file_no_symlink(&out_path) {
        if let Some(occ) = fs::File::open(&out_path)
            .ok()
            .and_then(|f| {
                serde_json::from_reader::<_, TelemetryReport>(std::io::BufReader::new(f)).ok()
            })
        {
            if occ.app_slug != report.app_slug || occ.version != report.version {
                let occ_dest = reports_root
                    .join(safe_path_segment(&occ.app_slug))
                    .join(format!("{}.json", safe_path_segment(&occ.version)));
                if occ_dest != out_path {
                    let keep_existing_dest = is_regular_file_no_symlink(&occ_dest)
                        && fs::File::open(&occ_dest)
                            .ok()
                            .and_then(|f| {
                                serde_json::from_reader::<_, TelemetryReport>(
                                    std::io::BufReader::new(f),
                                )
                                .ok()
                            })
                            .map(|dest_rep| {
                                dest_rep.app_slug == occ.app_slug
                                    && dest_rep.version == occ.version
                                    && compare_timestamps(&dest_rep.generated_at, &occ.generated_at)
                                        != std::cmp::Ordering::Less
                            })
                            .unwrap_or(false);
                    if !keep_existing_dest {
                        if let Some(parent) = occ_dest.parent() {
                            create_dir_all_durable(parent)?;
                        }
                        if atomic_rename_durable(&out_path, &occ_dest).is_err() {
                            atomic_write_file(
                                &occ_dest,
                                serde_json::to_string_pretty(&occ)?.as_bytes(),
                            )?;
                            let _ = fs::remove_file(&out_path);
                        }
                    } else {
                        let _ = fs::remove_file(&out_path);
                    }
                }
            }
        }
    }

    atomic_write_file(&out_path, serde_json::to_string_pretty(report)?.as_bytes())?;
    for old_path in superseded_legacy {
        let _ = fs::remove_file(old_path);
    }
    if rebuild_site {
        build_static_site_locked(
            &reports_root,
            &root.join("data").join("diffs"),
            &root.join("site"),
            &root.join("assets").join("icon.svg"),
        )?;
    }
    Ok(out_path)
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "snake_case")]
enum DeleteStage {
    Staged,
    Committed,
}

fn default_delete_stage() -> DeleteStage {
    DeleteStage::Committed
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct StagedFilePair {
    original: PathBuf,
    backup: PathBuf,
}

#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
#[serde(rename_all = "camelCase")]
struct PendingDeleteEntry {
    slug: String,
    version: String,
    #[serde(default = "default_delete_stage")]
    stage: DeleteStage,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    previous_index_sha: Option<String>,
    #[serde(default)]
    staged_files: Vec<StagedFilePair>,
    /// Legacy field retained for compatibility with journals written by v0.2.2.
    #[serde(default)]
    backups: Vec<PathBuf>,
}

fn pending_delete_journal_path(root: &Path) -> PathBuf {
    root.join("data").join(".pending-delete.json")
}

/// Removes raw capture manifests and their associated `recordsFile` for `(slug, version)` under
/// `data/captures/` without following symlinks. Keeps a manifest intact if its `recordsFile` fails
/// to unlink so subsequent retries retain the exact records filename.
fn purge_captures_for_snapshot(root: &Path, slug: &str, version: &str) -> Result<()> {
    let captures_dir = root.join("data").join("captures");
    let canon_root = match captures_dir.canonicalize() {
        Ok(p) => p,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    let mut errors: Vec<String> = Vec::new();
    let mut dirty_dirs: BTreeSet<PathBuf> = BTreeSet::new();
    let mut stack = vec![canon_root.clone()];
    let mut candidate_dirs: Vec<PathBuf> = Vec::new();
    while let Some(dir) = stack.pop() {
        let entries = match fs::read_dir(&dir) {
            Ok(e) => e,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
            Err(err) => {
                errors.push(format!("{}: {err}", dir.display()));
                continue;
            }
        };
        for entry_res in entries {
            let entry = match entry_res {
                Ok(e) => e,
                Err(err) => {
                    errors.push(err.to_string());
                    continue;
                }
            };
            let p = entry.path();
            let ft = match entry.file_type() {
                Ok(ft) => ft,
                Err(err) => {
                    errors.push(format!("{}: {err}", p.display()));
                    continue;
                }
            };
            if ft.is_symlink() {
                continue;
            }
            if ft.is_dir() {
                match p.canonicalize() {
                    Ok(cp) if cp.starts_with(&canon_root) => {
                        stack.push(cp.clone());
                        candidate_dirs.push(cp);
                    }
                    Ok(_) => {}
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => {
                        errors.push(format!("{}: {err}", p.display()));
                    }
                }
            } else if ft.is_file() {
                let name = entry.file_name();
                let name_str = name.to_string_lossy();
                if name_str.starts_with("manifest") && name_str.ends_with(".json") {
                    let bytes = match fs::read(&p) {
                        Ok(b) => b,
                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                        Err(err) => {
                            errors.push(format!("Failed to read capture manifest {}: {err}", p.display()));
                            continue;
                        }
                    };
                    let mf = match serde_json::from_slice::<crate::types::CaptureManifest>(&bytes) {
                        Ok(mf) => mf,
                        Err(err) => {
                            errors.push(format!("Failed to parse capture manifest {}: {err}", p.display()));
                            continue;
                        }
                    };
                    if mf.app_slug == slug && mf.version == version {
                        let mut records_removed = true;
                        if let Some(parent) = p.parent() {
                            if let Some(rec_name) = Path::new(&mf.records_file).file_name() {
                                let rec_path = parent.join(rec_name);
                                // Never follow a symlinked records file; fail closed and retain
                                // the manifest so retries do not lose track of the capture.
                                match fs::symlink_metadata(&rec_path) {
                                    Ok(meta) if meta.file_type().is_symlink() => {
                                        records_removed = false;
                                        errors.push(format!(
                                            "Refusing to follow symlinked records file {}",
                                            rec_path.display()
                                        ));
                                    }
                                    Ok(_) => match fs::remove_file(&rec_path) {
                                        Ok(()) => {
                                            dirty_dirs.insert(parent.to_path_buf());
                                        }
                                        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                                        Err(err) => {
                                            records_removed = false;
                                            errors.push(format!("{}: {err}", rec_path.display()));
                                        }
                                    },
                                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                                    Err(err) => {
                                        records_removed = false;
                                        errors.push(format!("{}: {err}", rec_path.display()));
                                    }
                                }
                            }
                        }
                        // Only delete the manifest AFTER its records file was removed so retries never
                        // lose track of `records-<run_id>.jsonl`.
                        if records_removed {
                            match fs::remove_file(&p) {
                                Ok(()) => {
                                    if let Some(parent) = p.parent() {
                                        dirty_dirs.insert(parent.to_path_buf());
                                    }
                                }
                                Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                                Err(err) => errors.push(format!("{}: {err}", p.display())),
                            }
                        }
                    }
                }
            }
        }
    }
    // Also remove legacy manifest-less `captures/<safe_slug>/<safe_ver>/records.jsonl`, verifying
    // no path component is a symlink and surfacing any non-NotFound metadata errors.
    let slug_dir = canon_root.join(safe_path_segment(slug));
    let ver_dir = slug_dir.join(safe_path_segment(version));
    let legacy_rec = ver_dir.join("records.jsonl");
    let check_non_symlink = |p: &Path, errors: &mut Vec<String>| -> Option<bool> {
        match fs::symlink_metadata(p) {
            Ok(m) if m.file_type().is_symlink() => Some(false),
            Ok(_) => Some(true),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => {
                errors.push(format!("stat {}: {e}", p.display()));
                None
            }
        }
    };
    let manifest_state = match fs::symlink_metadata(ver_dir.join("manifest.json")) {
        Ok(_) => Some(true),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Some(false),
        Err(e) => {
            errors.push(format!("stat {}: {e}", ver_dir.join("manifest.json").display()));
            None
        }
    };
    if check_non_symlink(&slug_dir, &mut errors) == Some(true)
        && check_non_symlink(&ver_dir, &mut errors) == Some(true)
        && check_non_symlink(&legacy_rec, &mut errors) == Some(true)
        && manifest_state == Some(false)
    {
        let c_ver_res = ver_dir.canonicalize();
        let c_rec_res = legacy_rec.canonicalize();
        match (c_ver_res, c_rec_res) {
            (Ok(c_ver), Ok(c_rec))
                if c_ver.starts_with(&canon_root) && c_rec.starts_with(&c_ver) =>
            {
                match fs::remove_file(&c_rec) {
                    Ok(()) => {
                        dirty_dirs.insert(c_ver.clone());
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
                    Err(err) => errors.push(format!("{}: {err}", c_rec.display())),
                }
                candidate_dirs.push(c_ver);
            }
            (v_res, r_res) => {
                if let Err(err) = v_res {
                    if err.kind() != std::io::ErrorKind::NotFound {
                        errors.push(format!("canonicalize {}: {err}", ver_dir.display()));
                    }
                }
                if let Err(err) = r_res {
                    if err.kind() != std::io::ErrorKind::NotFound {
                        errors.push(format!("canonicalize {}: {err}", legacy_rec.display()));
                    }
                }
            }
        }
    }
    // Remove now-empty capture subdirectories bottom-up, then flush every surviving capture
    // directory (including nested dirs untouched on retry so a prior attempt's failed flush is
    // still made durable before the journal is cleared).
    candidate_dirs.sort_by_key(|d| std::cmp::Reverse(d.components().count()));
    for d in &candidate_dirs {
        if fs::remove_dir(d).is_ok() {
            if let Some(parent) = d.parent() {
                dirty_dirs.insert(parent.to_path_buf());
            }
        }
        dirty_dirs.insert(d.clone());
    }
    dirty_dirs.insert(canon_root.clone());
    for d in dirty_dirs {
        match fs::symlink_metadata(&d) {
            Ok(_) => {
                if let Err(err) = sync_parent_dir(&d) {
                    errors.push(format!("sync {}: {err}", d.display()));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => errors.push(format!("stat {}: {err}", d.display())),
        }
    }
    if !errors.is_empty() {
        bail!(
            "Failed to purge raw captures for {slug}/{version}: {}",
            errors.join("; ")
        );
    }
    Ok(())
}

/// Acquires the publish lock and completes any persisted deletion cleanup from an interrupted run.
pub fn resume_pending_deletions(root: &Path) -> Result<()> {
    let journal_path = pending_delete_journal_path(root);
    match fs::symlink_metadata(&journal_path) {
        Ok(_) => {}
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    }
    let _lock = acquire_publish_lock(root, None)?;
    let canon = root.canonicalize().unwrap_or_else(|_| root.to_path_buf());
    complete_pending_deletions_locked(&canon)
}

/// Resumes and completes any pending deletion journal entries persisted across crashes or prior
/// cleanup failures:
/// - `Staged` entries whose site index was NOT yet flipped are rolled back cleanly (`backup -> original`).
/// - `Committed` entries (or `Staged` entries whose site index already flipped to a valid generation)
///   purge backups, raw captures, and superseded site generations/objects.
///
/// Removes the journal only when every rollback/purge and parent-directory flush succeeds cleanly.
fn complete_pending_deletions_locked(root: &Path) -> Result<()> {
    let journal_path = pending_delete_journal_path(root);
    let bytes = match fs::read(&journal_path) {
        Ok(b) => b,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(()),
        Err(err) => return Err(err.into()),
    };
    let entries: Vec<PendingDeleteEntry> = serde_json::from_slice(&bytes)
        .with_context(|| format!("Failed to parse deletion journal {}", journal_path.display()))?;
    let site_dir = root.join("site");
    let current_index_sha = fs::read(site_dir.join("index.html"))
        .ok()
        .map(|b| sha256_hex(&b));
    let site_valid = verify_published_site(&site_dir);

    let mut remaining: Vec<PendingDeleteEntry> = Vec::new();
    let mut errors: Vec<String> = Vec::new();
    let mut any_committed = false;

    let sync_if_dir_exists = |dir: &Path| -> Result<()> {
        match fs::symlink_metadata(dir) {
            Ok(_) => sync_parent_dir(dir),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(err) => Err(err.into()),
        }
    };

    for entry in entries {
        let is_committed = entry.stage == DeleteStage::Committed
            || (site_valid && current_index_sha != entry.previous_index_sha);

        if !is_committed {
            // Crash occurred before `site/index.html` flipped: durably roll back any renamed files.
            // Flush parent directories even when `backup` is already `NotFound` so a retry after a
            // prior failed flush still makes the earlier rename durable before clearing the journal.
            let mut rollback_remaining = Vec::new();
            for pair in entry.staged_files {
                match fs::symlink_metadata(&pair.backup) {
                    Ok(_) => {
                        if let Err(err) = atomic_rename_durable(&pair.backup, &pair.original) {
                            errors.push(format!(
                                "Rollback {} -> {} failed: {err}",
                                pair.backup.display(),
                                pair.original.display()
                            ));
                            rollback_remaining.push(pair);
                        }
                    }
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                        let mut sync_failed = false;
                        for parent in [pair.original.parent(), pair.backup.parent()]
                            .into_iter()
                            .flatten()
                        {
                            if let Err(sync_err) = sync_if_dir_exists(parent) {
                                sync_failed = true;
                                errors.push(format!("sync {}: {sync_err}", parent.display()));
                            }
                        }
                        if sync_failed {
                            rollback_remaining.push(pair);
                        }
                    }
                    Err(err) => {
                        errors.push(format!(
                            "Stat rollback backup {} failed: {err}",
                            pair.backup.display()
                        ));
                        rollback_remaining.push(pair);
                    }
                }
            }
            if !rollback_remaining.is_empty() {
                remaining.push(PendingDeleteEntry {
                    slug: entry.slug,
                    version: entry.version,
                    stage: DeleteStage::Staged,
                    previous_index_sha: entry.previous_index_sha,
                    staged_files: rollback_remaining,
                    backups: Vec::new(),
                });
            }
            continue;
        }

        any_committed = true;
        let mut entry_failed = false;
        let mut remaining_staged = Vec::new();
        let mut remaining_backups = Vec::new();
        // Remove BOTH `backup` AND `original` (in case a power-loss crash before dir sync let an
        // original report/diff reappear after `site/index.html` already flipped) and flush parents
        // even on `NotFound` so a retry after an earlier flush failure cannot clear the journal early.
        for pair in entry.staged_files {
            let mut pair_failed = false;
            for path in [&pair.backup, &pair.original] {
                let unlinked_or_absent = match fs::remove_file(path) {
                    Ok(()) => true,
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
                    Err(err) => {
                        pair_failed = true;
                        errors.push(format!("{}: {err}", path.display()));
                        false
                    }
                };
                if unlinked_or_absent {
                    if let Some(parent) = path.parent() {
                        if let Err(err) = sync_if_dir_exists(parent) {
                            pair_failed = true;
                            errors.push(format!("sync {}: {err}", parent.display()));
                        }
                    }
                }
            }
            if pair_failed {
                entry_failed = true;
                remaining_staged.push(pair);
            }
        }
        for backup in entry.backups {
            let mut backup_failed = false;
            let unlinked_or_absent = match fs::remove_file(&backup) {
                Ok(()) => true,
                Err(err) if err.kind() == std::io::ErrorKind::NotFound => true,
                Err(err) => {
                    backup_failed = true;
                    errors.push(format!("{}: {err}", backup.display()));
                    false
                }
            };
            if unlinked_or_absent {
                if let Some(parent) = backup.parent() {
                    if let Err(err) = sync_if_dir_exists(parent) {
                        backup_failed = true;
                        errors.push(format!("sync {}: {err}", parent.display()));
                    }
                }
            }
            if backup_failed {
                entry_failed = true;
                remaining_backups.push(backup);
            }
        }
        if !entry.slug.is_empty() {
            if let Err(err) = purge_captures_for_snapshot(root, &entry.slug, &entry.version) {
                entry_failed = true;
                errors.push(err.to_string());
            }
        }
        if entry_failed {
            remaining.push(PendingDeleteEntry {
                slug: entry.slug,
                version: entry.version,
                stage: DeleteStage::Committed,
                previous_index_sha: None,
                staged_files: remaining_staged,
                backups: remaining_backups,
            });
        }
    }

    if any_committed {
        let index_path = site_dir.join("index.html");
        let purge_res = match fs::symlink_metadata(&index_path) {
            Ok(_) => purge_superseded_site_artifacts(&site_dir),
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
                // Only when `site/index.html` is genuinely absent (NotFound) do we remove orphaned
                // `site/gens/` and `site/objects/` and flush `site/` before clearing the journal.
                let mut orphan_errors = Vec::new();
                for sub in ["gens", "objects"] {
                    let p = site_dir.join(sub);
                    if let Err(rm_err) = fs::remove_dir_all(&p) {
                        if rm_err.kind() != std::io::ErrorKind::NotFound {
                            orphan_errors.push(format!("{}: {rm_err}", p.display()));
                        }
                    }
                }
                match fs::symlink_metadata(&site_dir) {
                    Ok(_) => {
                        if let Err(sync_err) = sync_parent_dir(&site_dir) {
                            orphan_errors.push(format!("sync {}: {sync_err}", site_dir.display()));
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => orphan_errors.push(format!("{}: {e}", site_dir.display())),
                }
                if orphan_errors.is_empty() {
                    Ok(())
                } else {
                    Err(anyhow::anyhow!(
                        "Failed to purge orphaned site directories: {}",
                        orphan_errors.join("; ")
                    ))
                }
            }
            Err(err) => Err(anyhow::anyhow!(
                "Failed to stat active site index {}: {err}",
                index_path.display()
            )),
        };
        if let Err(err) = purge_res {
            errors.push(err.to_string());
            // Keep a committed retry marker even if all report/capture unlinks succeeded so
            // subsequent recovery always retries site artifact purging.
            if remaining.is_empty() {
                remaining.push(PendingDeleteEntry {
                    slug: String::new(),
                    version: String::new(),
                    stage: DeleteStage::Committed,
                    previous_index_sha: None,
                    staged_files: Vec::new(),
                    backups: Vec::new(),
                });
            }
        }
    }

    if errors.is_empty() {
        match fs::remove_file(&journal_path) {
            Ok(()) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => {}
            Err(err) => return Err(err.into()),
        }
        if let Some(parent) = journal_path.parent() {
            sync_parent_dir(parent)?;
        }
        Ok(())
    } else {
        atomic_write_file(&journal_path, serde_json::to_string(&remaining)?.as_bytes())?;
        bail!(
            "Post-delete cleanup is incomplete (will retry on next operation): {}",
            errors.join("; ")
        );
    }
}

/// Collects diff JSON files (and their `.md` siblings) under `data/diffs/` that reference
/// `(slug, version)` as either the baseline or target snapshot, without following symlinks.
fn find_diffs_referencing_snapshot(root: &Path, slug: &str, version: &str) -> Result<Vec<PathBuf>> {
    let diffs_dir = root.join("data").join("diffs");
    let canon_root = match diffs_dir.canonicalize() {
        Ok(p) => p,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(err) => return Err(err.into()),
    };
    let mut matches = Vec::new();
    let mut pending = vec![canon_root.clone()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let kind = entry.file_type()?;
            if kind.is_symlink() {
                continue;
            }
            let path = entry.path();
            if kind.is_dir() {
                if let Ok(cp) = path.canonicalize() {
                    if cp.starts_with(&canon_root) {
                        pending.push(cp);
                    }
                }
            } else if kind.is_file() && path.extension().is_some_and(|ext| ext == "json") {
                if let Ok(cp) = path.canonicalize() {
                    if cp.starts_with(&canon_root) {
                        if let Ok(file) = fs::File::open(&cp) {
                            if let Ok(diff) =
                                serde_json::from_reader::<_, VersionDiff>(std::io::BufReader::new(file))
                            {
                                let refs_from =
                                    diff.effective_from_slug() == slug && diff.from_version == version;
                                let refs_to = diff.app_slug == slug && diff.to_version == version;
                                if refs_from || refs_to {
                                    let md = cp.with_extension("md");
                                    matches.push(cp);
                                    if is_regular_file_no_symlink(&md) {
                                        matches.push(md);
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    Ok(matches)
}

/// Deletes all stored copies of one report identity (plus referencing diffs, raw captures, and
/// superseded site generations/objects) using a write-ahead deletion journal written BEFORE any
/// file is renamed so crashes at any point either roll back cleanly or finish purging on restart.
pub(crate) fn delete_report_and_rebuild(
    root: &Path,
    slug: &str,
    version: &str,
    cancel: &AtomicBool,
) -> Result<bool> {
    let _lock = acquire_publish_lock(root, Some(cancel))?;
    let root = root.canonicalize()?;
    // Finish any previously interrupted deletion cleanup before proceeding.
    complete_pending_deletions_locked(&root)?;

    let reports_dir = root.join("data").join("reports");
    match reports_dir.canonicalize() {
        Ok(path) if path == reports_dir => {}
        Ok(_) => bail!("Report directory must be inside the workspace"),
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(false),
        Err(err) => return Err(err.into()),
    }

    // Legacy filenames can overlap the canonical path of a different report.
    let mut matches = Vec::new();
    let mut pending = vec![reports_dir.clone()];
    while let Some(dir) = pending.pop() {
        for entry in fs::read_dir(dir)? {
            let entry = entry?;
            let path = entry.path();
            let kind = entry.file_type()?;
            if kind.is_symlink() {
                continue;
            }
            if kind.is_dir() && path.canonicalize()? == path {
                pending.push(path);
            } else if kind.is_file()
                && path.extension().is_some_and(|ext| ext == "json")
                && path.canonicalize()? == path
            {
                let file = fs::File::open(&path)?;
                let reader = std::io::BufReader::new(file);
                if let Ok(report) = serde_json::from_reader::<_, TelemetryReport>(reader) {
                    if report.app_slug == slug && report.version == version {
                        matches.push(path);
                    }
                }
            }
        }
    }
    if matches.is_empty() {
        return Ok(false);
    }
    if cancel.load(Ordering::SeqCst) {
        bail!("Report deletion cancelled during shutdown");
    }

    // Also stage any orphaned diffs (`.json` + `.md`) referencing this deleted snapshot so its
    // field samples and domains never remain in `data/diffs/`, `/api/state`, or `site/`.
    let diff_matches = find_diffs_referencing_snapshot(&root, slug, version)?;
    matches.extend(diff_matches);

    let site_dir = root.join("site");
    let index_path = site_dir.join("index.html");
    let previous_index = fs::read(&index_path).ok();
    let previous_index_sha = previous_index.as_deref().map(sha256_hex);

    // Precompute backup paths and write the write-ahead deletion journal BEFORE renaming any file.
    let staged_pairs: Vec<StagedFilePair> = matches
        .into_iter()
        .map(|original| {
            let backup =
                original.with_file_name(format!(".{}.tmp", uuid::Uuid::new_v4().simple()));
            StagedFilePair { original, backup }
        })
        .collect();
    let journal_path = pending_delete_journal_path(&root);
    let mut journal_entries: Vec<PendingDeleteEntry> = fs::read(&journal_path)
        .ok()
        .and_then(|b| serde_json::from_slice(&b).ok())
        .unwrap_or_default();
    journal_entries.push(PendingDeleteEntry {
        slug: slug.to_string(),
        version: version.to_string(),
        stage: DeleteStage::Staged,
        previous_index_sha: previous_index_sha.clone(),
        staged_files: staged_pairs.clone(),
        backups: Vec::new(),
    });
    atomic_write_file(&journal_path, serde_json::to_string(&journal_entries)?.as_bytes())?;

    let result = (|| -> Result<()> {
        for pair in &staged_pairs {
            // Flush parent directory metadata on every staged rename before committing the new site.
            atomic_rename_durable(&pair.original, &pair.backup)?;
        }
        build_static_site_locked(
            &reports_dir,
            &root.join("data").join("diffs"),
            &site_dir,
            &root.join("assets").join("icon.svg"),
        )?;
        Ok(())
    })();
    if let Err(err) = result {
        // The final index rename can succeed before a durability flush reports an error.
        if fs::read(&index_path).ok() == previous_index || !verify_published_site(&site_dir) {
            // Inspect every planned staged pair so a rename that succeeded right before a
            // parent-directory flush error is still restored cleanly.
            let mut rollback = Ok(());
            for pair in &staged_pairs {
                match fs::symlink_metadata(&pair.backup) {
                    Ok(_) => {
                        if let Err(restore_err) = atomic_rename_durable(&pair.backup, &pair.original) {
                            rollback = Err(restore_err);
                        }
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
                    Err(e) => rollback = Err(e.into()),
                }
            }
            if rollback.is_ok() {
                let _ = fs::remove_file(&journal_path);
                if let Some(parent) = journal_path.parent() {
                    let _ = sync_parent_dir(parent);
                }
            }
            rollback
                .with_context(|| format!("Report restore failed after deletion failed: {err:#}"))?;
            return Err(err);
        }
    }

    // Promote journal entry to `Committed` and finish purging backups, captures, and site artifacts.
    if let Some(last) = journal_entries.last_mut() {
        last.stage = DeleteStage::Committed;
    }
    let _ = atomic_write_file(&journal_path, serde_json::to_string(&journal_entries)?.as_bytes());
    complete_pending_deletions_locked(&root)?;
    Ok(true)
}

/// Atomically writes diff JSON + Markdown under the shared cross-process publish lock (monotonically
/// preserving newer diffs) and optionally rebuilds the static site inside the same lock.
pub fn publish_diff(
    root: &Path,
    diff: &VersionDiff,
    rebuild_site: bool,
    cancel: Option<&AtomicBool>,
) -> Result<(PathBuf, PathBuf)> {
    let _lock = acquire_publish_lock(root, cancel)?;
    let paths = commit_diff_locked(root, diff)?;
    if rebuild_site {
        build_static_site_locked(
            &root.join("data").join("reports"),
            &root.join("data").join("diffs"),
            &root.join("site"),
            &root.join("assets").join("icon.svg"),
        )?;
    }
    Ok(paths)
}

/// Commits all diffs for a multi-version profile run (monotonically preserving newer diffs) and
/// rebuilds the static site ONCE under a single cross-process lock acquisition.
pub fn publish_profile_diffs_and_site(
    root: &Path,
    diffs: &[VersionDiff],
    cancel: Option<&AtomicBool>,
) -> Result<()> {
    let _lock = acquire_publish_lock(root, cancel)?;
    for diff in diffs {
        let _ = commit_diff_locked(root, diff)?;
    }
    build_static_site_locked(
        &root.join("data").join("reports"),
        &root.join("data").join("diffs"),
        &root.join("site"),
        &root.join("assets").join("icon.svg"),
    )?;
    Ok(())
}

pub fn build_static_site(
    reports_dir: &Path,
    diffs_dir: &Path,
    site_dir: &Path,
    icon_svg_path: &Path,
) -> Result<(usize, PathBuf)> {
    let site_parent = site_dir
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    let _lock = acquire_publish_lock(site_parent, None)?;
    build_static_site_locked(reports_dir, diffs_dir, site_dir, icon_svg_path)
}
