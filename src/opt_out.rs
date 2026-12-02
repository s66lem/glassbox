use crate::types::{OptOutStatus, OptOutVerification, RunHealth, TelemetryReport};
use std::collections::{BTreeMap, BTreeSet};

/// Standard ecosystem telemetry opt-out environment variables applied by `--verify-opt-out`.
pub const STANDARD_OPT_OUT_ENV: &[(&str, &str)] = &[
    ("DO_NOT_TRACK", "1"),
    ("OTEL_SDK_DISABLED", "true"),
    ("DISABLE_TELEMETRY", "1"),
    ("TELEMETRY_DISABLED", "1"),
    ("NEXT_TELEMETRY_DISABLED", "1"),
    ("ASTRO_TELEMETRY_DISABLED", "1"),
    ("NUXT_TELEMETRY_DISABLED", "1"),
    ("GATSBY_TELEMETRY_DISABLED", "1"),
    ("TURBO_TELEMETRY_DISABLED", "1"),
    ("STORYBOOK_DISABLE_TELEMETRY", "1"),
    ("CHECKPOINT_DISABLE", "1"),
    ("HOMEBREW_NO_ANALYTICS", "1"),
    ("DOTNET_CLI_TELEMETRY_OPTOUT", "1"),
    ("POWERSHELL_TELEMETRY_OPTOUT", "1"),
    ("AZURE_CORE_COLLECT_TELEMETRY", "false"),
    ("SAM_CLI_TELEMETRY", "0"),
    ("STRIPE_CLI_TELEMETRY_OPTOUT", "1"),
    ("HF_HUB_DISABLE_TELEMETRY", "1"),
    ("SCARF_NO_ANALYTICS", "true"),
    ("VSCODE_TELEMETRY_DISABLED", "1"),
    ("CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC", "1"),
];

fn plural<'a>(n: usize, singular: &'a str, plural: &'a str) -> &'a str {
    if n == 1 {
        singular
    } else {
        plural
    }
}

/// Builds the combined opt-out environment map from standard opt-out variables plus optional
/// user-provided `KEY=VALUE` overrides.
pub fn build_opt_out_env(extra: &[(String, String)]) -> BTreeMap<String, String> {
    let mut env = BTreeMap::new();
    for &(k, v) in STANDARD_OPT_OUT_ENV {
        env.insert(k.to_string(), v.to_string());
    }
    for (k, v) in extra {
        env.insert(k.clone(), v.clone());
    }
    env
}

/// Parses a `KEY=VALUE` flag string for `--opt-out-env`.
pub fn parse_env_assignment(raw: &str) -> anyhow::Result<(String, String)> {
    let Some((k, v)) = raw.split_once('=') else {
        anyhow::bail!("Invalid --opt-out-env value '{raw}' (expected KEY=VALUE)");
    };
    let key = k.trim();
    if key.is_empty() || key.contains('\0') || key.contains('\n') || key.contains('\r') {
        anyhow::bail!("Invalid environment variable name in --opt-out-env: '{raw}'");
    }
    Ok((key.to_string(), v.to_string()))
}

/// Builds an `Inconclusive` verification entry when the opt-out re-run itself failed to execute
/// or initialize, while preserving the completed baseline report.
pub fn inconclusive_opt_out(
    baseline: &TelemetryReport,
    env_vars_applied: Vec<String>,
    reason: String,
) -> OptOutVerification {
    let base_tel = baseline
        .domains
        .iter()
        .filter(|d| d.category.is_telemetry_like())
        .count();
    OptOutVerification {
        status: OptOutStatus::Inconclusive,
        status_label: OptOutStatus::Inconclusive.label().to_string(),
        summary: reason,
        env_vars_applied,
        baseline_requests: baseline.summary.total_requests,
        opt_out_requests: 0,
        baseline_telemetry_domains: base_tel,
        opt_out_telemetry_domains: 0,
        baseline_score: baseline.normal_summary.privacy_score,
        opt_out_score: None,
        silenced_domains: Vec::new(),
        remaining_telemetry_domains: Vec::new(),
    }
}

/// Compares a baseline capture report against an opt-out capture report to verify whether the
/// target honors telemetry opt-out signals.
pub fn evaluate_opt_out(
    baseline: &TelemetryReport,
    opt_out: &TelemetryReport,
    env_vars_applied: Vec<String>,
) -> OptOutVerification {
    let base_domains: BTreeSet<String> = baseline.domains.iter().map(|d| d.host.clone()).collect();
    let opt_domains: BTreeSet<String> = opt_out.domains.iter().map(|d| d.host.clone()).collect();
    let base_tel_domains: BTreeSet<String> = baseline
        .domains
        .iter()
        .filter(|d| d.category.is_telemetry_like())
        .map(|d| d.host.clone())
        .collect();
    let opt_tel_domains: BTreeSet<String> = opt_out
        .domains
        .iter()
        .filter(|d| d.category.is_telemetry_like())
        .map(|d| d.host.clone())
        .collect();

    let silenced_domains: Vec<String> = base_domains.difference(&opt_domains).cloned().collect();
    let remaining_telemetry_domains: Vec<String> = opt_tel_domains.iter().cloned().collect();

    let base_reqs = baseline.summary.total_requests;
    let opt_reqs = opt_out.summary.total_requests;
    let base_tel_reqs: usize = baseline
        .domains
        .iter()
        .filter(|d| d.category.is_telemetry_like())
        .map(|d| d.requests)
        .sum();
    let opt_tel_reqs: usize = opt_out
        .domains
        .iter()
        .filter(|d| d.category.is_telemetry_like())
        .map(|d| d.requests)
        .sum();
    let base_tel = base_tel_domains.len();
    let opt_tel = opt_tel_domains.len();
    let base_score = baseline.normal_summary.privacy_score;
    let opt_score = opt_out.normal_summary.privacy_score;

    // Both runs must be completely healthy and fully inspected to draw a reliable opt-out verdict.
    let inconclusive = baseline.health != RunHealth::Ok
        || opt_out.health != RunHealth::Ok
        || !baseline.bypassed_proxy_endpoints.is_empty()
        || !opt_out.bypassed_proxy_endpoints.is_empty()
        || !baseline.tls_blocked_hosts.is_empty()
        || !opt_out.tls_blocked_hosts.is_empty();

    let (status, status_label, summary) = if inconclusive {
        (
            OptOutStatus::Inconclusive,
            OptOutStatus::Inconclusive.label().to_string(),
            "Could not conclusively verify opt-out behavior because baseline or opt-out capture was degraded, failed, TLS-blocked, or bypassed the proxy.".to_string(),
        )
    } else if base_tel == 0 {
        if base_reqs == 0 {
            (
                OptOutStatus::NotApplicable,
                "Already offline".to_string(),
                "App already stayed offline in baseline capture; nothing to opt out of.".to_string(),
            )
        } else {
            (
                OptOutStatus::NotApplicable,
                "No telemetry to opt out of".to_string(),
                "No telemetry domains detected in baseline capture; nothing to opt out of.".to_string(),
            )
        }
    } else if opt_tel == 0 {
        (
            OptOutStatus::Respected,
            OptOutStatus::Respected.label().to_string(),
            format!(
                "Opt-out respected: telemetry domains dropped {base_tel} -> 0 and telemetry requests dropped {base_tel_reqs} -> 0."
            ),
        )
    } else if opt_tel < base_tel || opt_tel_reqs < base_tel_reqs {
        (
            OptOutStatus::PartiallyRespected,
            OptOutStatus::PartiallyRespected.label().to_string(),
            format!(
                "Opt-out partially respected: telemetry domains changed {base_tel} -> {opt_tel} and telemetry requests changed {base_tel_reqs} -> {opt_tel_reqs} (still contacted: {}).",
                remaining_telemetry_domains.join(", ")
            ),
        )
    } else {
        (
            OptOutStatus::Ignored,
            OptOutStatus::Ignored.label().to_string(),
            format!(
                "Opt-out ignored: target still sent {opt_tel_reqs} telemetry {} across {opt_tel} telemetry {} with standard opt-out variables enabled.",
                plural(opt_tel_reqs, "request", "requests"),
                plural(opt_tel, "domain", "domains"),
            ),
        )
    };

    OptOutVerification {
        status,
        status_label,
        summary,
        env_vars_applied,
        baseline_requests: base_reqs,
        opt_out_requests: opt_reqs,
        baseline_telemetry_domains: base_tel,
        opt_out_telemetry_domains: opt_tel,
        baseline_score: base_score,
        opt_out_score: opt_score,
        silenced_domains,
        remaining_telemetry_domains,
    }
}
