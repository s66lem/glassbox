use crate::classifier::disclosure::enforce_min_score;
use crate::types::{FieldRiskCategory, RunHealth, TelemetryReport};
use anyhow::{Context, Result};
use serde::{Deserialize, Deserializer, Serialize};
use std::collections::BTreeSet;
use std::path::Path;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
#[serde(rename_all = "camelCase", default)]
pub struct PrivacyPolicy {
    #[serde(deserialize_with = "deserialize_min_score")]
    pub min_score: Option<u8>,
    pub require_healthy: bool,
    pub deny_telemetry_domains: bool,
    pub deny_categories: Vec<FieldRiskCategory>,
    pub deny_domains: Vec<String>,
    pub allow_domains: Vec<String>,
    pub max_requests: Option<usize>,
    pub max_unique_domains: Option<usize>,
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
    patterns.iter().any(|pattern| {
        if let Some(suffix) = pattern.strip_prefix("*.") {
            !suffix.is_empty()
                && host
                    .strip_suffix(&suffix.to_ascii_lowercase())
                    .is_some_and(|prefix| prefix.len() > 1 && prefix.ends_with('.'))
        } else {
            host.eq_ignore_ascii_case(pattern)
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
        .map(|host| host.to_ascii_lowercase())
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
    serde_json::from_slice(&bytes)
        .with_context(|| format!("Failed to parse policy {} as JSON", path.display()))
}
