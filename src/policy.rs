use crate::classifier::disclosure::enforce_min_score;
use crate::types::{FieldRiskCategory, RunHealth, TelemetryReport};
use anyhow::{Context, Result};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default, deny_unknown_fields)]
pub struct PrivacyPolicy {
    #[serde(deserialize_with = "deserialize_min_score")]
    pub min_score: Option<u8>,
    pub require_healthy: bool,
    pub deny_tls_blocked: bool,
    pub deny_proxy_bypass: bool,
    pub deny_provisional: bool,
    pub deny_telemetry_domains: bool,
    pub deny_categories: Vec<FieldRiskCategory>,
    pub deny_domains: Vec<String>,
    pub allow_domains: Vec<String>,
    pub max_requests: Option<usize>,
    pub max_unique_domains: Option<usize>,
}

impl PrivacyPolicy {
    pub fn validate(&self) -> Result<()> {
        if self.min_score.is_some_and(|s| s > 100) {
            anyhow::bail!("minScore must be between 0 and 100");
        }
        for (field, list) in [
            ("denyDomains", &self.deny_domains),
            ("allowDomains", &self.allow_domains),
        ] {
            for pat in list {
                let norm = normalize_host(pat);
                if norm.is_empty() {
                    anyhow::bail!("{field} contains an empty domain pattern");
                }
                if norm.contains("://")
                    || norm.contains('/')
                    || norm.contains(':')
                    || norm.contains('?')
                    || norm.contains('#')
                    || norm.contains('@')
                    || norm.chars().any(char::is_whitespace)
                {
                    anyhow::bail!(
                        "{field} pattern \"{pat}\" must be a bare hostname or \"*.example.com\" (no scheme, path, query, or port)"
                    );
                }
                let host_part = if let Some(rest) = norm.strip_prefix("*.") {
                    if rest.is_empty() || rest.contains('*') {
                        anyhow::bail!("{field} contains invalid wildcard pattern \"{pat}\"");
                    }
                    rest
                } else if norm.contains('*') {
                    anyhow::bail!(
                        "{field} contains unsupported wildcard pattern \"{pat}\" (use exact host or \"*.example.com\")"
                    );
                } else {
                    norm.as_str()
                };
                if host_part.starts_with('.')
                    || host_part.contains("..")
                    || host_part.split('.').any(|label| {
                        label.is_empty()
                            || label.starts_with('-')
                            || label.ends_with('-')
                            || !label
                                .bytes()
                                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
                    })
                {
                    anyhow::bail!("{field} contains invalid hostname pattern \"{pat}\"");
                }
            }
        }
        Ok(())
    }
}

fn normalize_host(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn deserialize_min_score<'de, D: Deserializer<'de>>(
    deserializer: D,
) -> Result<Option<u8>, D::Error> {
    let score = Option::<u8>::deserialize(deserializer)?;
    if score.is_some_and(|score| score > 100) {
        return Err(serde::de::Error::custom(
            "minScore must be between 0 and 100",
        ));
    }
    Ok(score)
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyViolation {
    pub rule_id: String,
    pub message: String,
    pub host: Option<String>,
    pub category: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct PolicyEvaluation {
    pub passed: bool,
    pub violations: Vec<PolicyViolation>,
}

fn violation(rule_id: &str, message: impl Into<String>) -> PolicyViolation {
    PolicyViolation {
        rule_id: rule_id.to_string(),
        message: message.into(),
        host: None,
        category: None,
    }
}

fn any_pattern_matches(patterns: &[String], host: &str) -> bool {
    let norm_host = normalize_host(host);
    patterns.iter().any(|pattern| {
        let norm_pat = normalize_host(pattern);
        if let Some(suffix) = norm_pat.strip_prefix("*.") {
            !suffix.is_empty()
                && !suffix.contains('*')
                && norm_host
                    .strip_suffix(suffix)
                    .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.'))
        } else {
            !norm_pat.is_empty() && norm_host == norm_pat
        }
    })
}

pub fn evaluate_policy(report: &TelemetryReport, policy: &PrivacyPolicy) -> PolicyEvaluation {
    let mut violations = Vec::new();
    if let Some(min_score) = policy.min_score {
        if let Err(err) = enforce_min_score(report, min_score) {
            violations.push(violation("minScore", err.to_string()));
        }
    }
    if policy.require_healthy && report.health != RunHealth::Ok {
        violations.push(violation(
            "requireHealthy",
            format!(
                "Capture health is {}, but a healthy run is required",
                report.health.as_str()
            ),
        ));
    }
    if policy.deny_tls_blocked && !report.tls_blocked_hosts.is_empty() {
        for host in report
            .tls_blocked_hosts
            .iter()
            .map(|h| normalize_host(h))
            .filter(|h| !h.is_empty())
            .collect::<BTreeSet<_>>()
        {
            let mut item = violation(
                "denyTlsBlocked",
                format!("TLS inspection was blocked for {host}"),
            );
            item.host = Some(host);
            violations.push(item);
        }
    }
    if policy.deny_proxy_bypass && !report.bypassed_proxy_endpoints.is_empty() {
        for ep in &report.bypassed_proxy_endpoints {
            let target = format!("{}:{}:{}", ep.protocol, ep.remote_addr, ep.remote_port);
            let mut item = violation(
                "denyProxyBypass",
                format!("Target bypassed proxy with direct connection to {target}"),
            );
            item.host = Some(ep.remote_addr.clone());
            violations.push(item);
        }
    }
    if policy.deny_provisional
        && (report.normal_summary.score_provisional
            || report.normal_summary.privacy_score.is_none())
    {
        violations.push(violation(
            "denyProvisional",
            if report.normal_summary.privacy_score.is_none() {
                "Privacy score was withheld due to failed or uninspectable capture"
            } else {
                "Privacy score is provisional due to incomplete or TLS-blocked capture"
            },
        ));
    }
    if policy.deny_telemetry_domains && report.summary.telemetry_domains > 0 {
        violations.push(violation(
            "denyTelemetryDomains",
            format!(
                "Report contains {} telemetry domain(s)",
                report.summary.telemetry_domains
            ),
        ));
    }
    for category in policy.deny_categories.iter().collect::<BTreeSet<_>>() {
        let count = report
            .summary
            .risk_breakdown
            .get(category)
            .copied()
            .unwrap_or(0);
        if count > 0 {
            let mut item = violation(
                "denyCategories",
                format!("Report contains {count} field(s) in {}", category.as_str()),
            );
            item.category = Some(category.as_str().to_string());
            violations.push(item);
        }
    }

    let hosts: BTreeSet<_> = report
        .domains
        .iter()
        .map(|domain| &domain.host)
        .chain(&report.tls_blocked_hosts)
        .map(|host| normalize_host(host))
        .filter(|host| !host.is_empty())
        .collect();
    for host in &hosts {
        if any_pattern_matches(&policy.deny_domains, host) {
            let mut item = violation("denyDomains", format!("Domain {host} is denied by policy"));
            item.host = Some(host.clone());
            violations.push(item);
        }
        if !policy.allow_domains.is_empty() && !any_pattern_matches(&policy.allow_domains, host) {
            let mut item = violation(
                "allowDomains",
                format!("Domain {host} is not on the allowlist"),
            );
            item.host = Some(host.clone());
            violations.push(item);
        }
    }
    if let Some(max) = policy.max_requests {
        if report.summary.total_requests > max {
            violations.push(violation(
                "maxRequests",
                format!(
                    "Request count {} exceeds maximum {max}",
                    report.summary.total_requests
                ),
            ));
        }
    }
    if let Some(max) = policy.max_unique_domains {
        if report.summary.unique_domains > max {
            violations.push(violation(
                "maxUniqueDomains",
                format!(
                    "Unique domain count {} exceeds maximum {max}",
                    report.summary.unique_domains
                ),
            ));
        }
    }
    PolicyEvaluation {
        passed: violations.is_empty(),
        violations,
    }
}

pub fn load_policy(path: &Path) -> Result<PrivacyPolicy> {
    let bytes =
        std::fs::read(path).with_context(|| format!("Failed to read policy {}", path.display()))?;
    let policy: PrivacyPolicy = serde_json::from_slice(&bytes)
        .with_context(|| format!("Failed to parse policy {} as JSON", path.display()))?;
    policy
        .validate()
        .with_context(|| format!("Invalid policy in {}", path.display()))?;
    Ok(policy)
}
