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
    let base_tel = base_tel_domains.len();
    let opt_tel = opt_tel_domains.len();
    let base_score = baseline.normal_summary.privacy_score;
    let opt_score = opt_out.normal_summary.privacy_score;

    let inconclusive = baseline.health == RunHealth::Failed
        || opt_out.health == RunHealth::Failed
        || !opt_out.bypassed_proxy_endpoints.is_empty()
        || !opt_out.tls_blocked_hosts.is_empty();

    let (status, summary) = if inconclusive {
        (
            OptOutStatus::Inconclusive,
            "Could not conclusively verify opt-out behavior because capture failed, was TLS-blocked, or bypassed the proxy.".to_string(),
        )
    } else if base_reqs == 0 && base_tel == 0 {
        (
            OptOutStatus::NotApplicable,
            "App already stayed offline in baseline capture; opt-out verification not needed."
                .to_string(),
        )
    } else if opt_reqs == 0 || (base_tel > 0 && opt_tel == 0) {
        (
            OptOutStatus::Respected,
            format!(
                "Opt-out respected: telemetry domains dropped {} -> {} and requests dropped {} -> {}.",
                base_tel, opt_tel, base_reqs, opt_reqs
            ),
        )
    } else if opt_tel < base_tel || opt_reqs < base_reqs || !silenced_domains.is_empty() {
        (
            OptOutStatus::PartiallyRespected,
            format!(
                "Opt-out partially respected: requests changed {} -> {} and telemetry domains changed {} -> {} (still contacted: {}).",
                base_reqs,
                opt_reqs,
                base_tel,
                opt_tel,
                if remaining_telemetry_domains.is_empty() {
                    opt_domains.into_iter().collect::<Vec<_>>().join(", ")
                } else {
                    remaining_telemetry_domains.join(", ")
                }
            ),
        )
    } else {
        (
            OptOutStatus::Ignored,
            format!(
                "Opt-out ignored: target still sent {} request(s) across {} telemetry domain(s) with standard opt-out variables enabled.",
                opt_reqs, opt_tel
            ),
        )
    };

    OptOutVerification {
        status,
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
