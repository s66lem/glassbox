use crate::capture::harness::safe_path_segment;
use crate::classifier::domains::classify_domain;
use crate::policy::PolicyEvaluation;
use crate::site::atomic_write_file;
use crate::types::{FieldRiskCategory, RunHealth, TelemetryReport};
use anyhow::{Context, Result};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

fn normalize_host(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

const DISCLOSURE_RULES: [(FieldRiskCategory, &str, &str, &str); 4] = [
    (
        FieldRiskCategory::UserIdentity,
        "GB001",
        "User identity",
        "error",
    ),
    (
        FieldRiskCategory::DeviceFingerprint,
        "GB002",
        "Device fingerprint",
        "error",
    ),
    (
        FieldRiskCategory::SessionTracking,
        "GB003",
        "Session tracking",
        "warning",
    ),
    (
        FieldRiskCategory::UsageBehavior,
        "GB004",
        "Usage behavior",
        "note",
    ),
];
const TLS_BLOCKED_RULE: &str = "GB005";
const HEALTH_RULE: &str = "GB006";
const PROXY_BYPASS_RULE: &str = "GB007";
const POLICY_RULE: &str = "GB010";

pub fn build_sarif_log(report: &TelemetryReport, policy_eval: Option<&PolicyEvaluation>) -> Value {
    let mut rules: Vec<_> = DISCLOSURE_RULES.iter().map(|(_, id, name, _)| {
        json!({"id": id, "shortDescription": {"text": format!("{name} disclosure")}})
    }).collect();
    rules.extend([
        json!({"id": TLS_BLOCKED_RULE, "shortDescription": {"text": "TLS-blocked host"}}),
        json!({"id": HEALTH_RULE, "shortDescription": {"text": "Capture health degraded or failed"}}),
        json!({"id": PROXY_BYPASS_RULE, "shortDescription": {"text": "Direct connection bypassed proxy"}}),
        json!({"id": POLICY_RULE, "shortDescription": {"text": "Policy violation"}}),
    ]);

    let vendors: BTreeMap<_, _> = report
        .domains
        .iter()
        .map(|domain| (normalize_host(&domain.host), &domain.vendor))
        .collect();
    let artifact_uri = format!(
        "data/reports/{}/{}.json",
        safe_path_segment(&report.app_slug),
        safe_path_segment(&report.version)
    );
    let finding = |id: &str,
                   level: &str,
                   message: String,
                   host: Option<&str>,
                   mut properties: Value| {
        if let Some(host) = host {
            properties["host"] = json!(host);
            properties["vendor"] = match vendors.get(host) {
                Some(vendor) => json!(vendor),
                None => json!(classify_domain(host).vendor),
            };
        }
        let summary = &report.normal_summary;
        properties["score"] = json!(summary.privacy_score);
        properties["grade"] = json!(summary.privacy_grade);
        properties["scoreProvisional"] = json!(summary.score_provisional);
        let mut hasher = Sha256::new();
        hasher.update(report.app_slug.as_bytes());
        hasher.update(b"|");
        hasher.update(id.as_bytes());
        hasher.update(b"|");
        hasher.update(host.unwrap_or("").as_bytes());
        hasher.update(b"|");
        hasher.update(
            properties
                .get("category")
                .and_then(Value::as_str)
                .unwrap_or("")
                .as_bytes(),
        );
        hasher.update(b"|");
        hasher.update(
            properties
                .get("policyRuleId")
                .and_then(Value::as_str)
                .unwrap_or("")
                .as_bytes(),
        );
        let fp = format!("{:x}", hasher.finalize());
        json!({
            "ruleId": id,
            "level": level,
            "message": {"text": message},
            "locations": [{
                "physicalLocation": {
                    "artifactLocation": {"uri": artifact_uri},
                    "region": {"startLine": 1}
                }
            }],
            "partialFingerprints": {
                "glassbox/v1": fp
            },
            "properties": properties
        })
    };

    let mut results = Vec::new();
    for (category, id, name, level) in DISCLOSURE_RULES {
        let mut paths_by_host = BTreeMap::<_, BTreeSet<_>>::new();
        for field in report
            .fields
            .iter()
            .filter(|field| field.category == category)
        {
            if field.hosts.is_empty() {
                paths_by_host.entry(None).or_default().insert(&field.path);
            }
            for host in &field.hosts {
                paths_by_host
                    .entry(Some(normalize_host(host)))
                    .or_default()
                    .insert(&field.path);
            }
        }
        for (host, paths) in paths_by_host {
            let destination = host
                .as_ref()
                .map(|host| format!(" to {host}"))
                .unwrap_or_default();
            let sample_paths: Vec<_> = paths.iter().take(5).collect();
            results.push(finding(
                id,
                level,
                format!(
                    "{name} disclosure{destination} ({} field path(s))",
                    paths.len()
                ),
                host.as_deref(),
                json!({"category": category.as_str(), "samplePaths": sample_paths}),
            ));
        }
    }
    let blocked_hosts: BTreeSet<_> = report
        .tls_blocked_hosts
        .iter()
        .map(|host| host.trim().trim_end_matches('.').to_ascii_lowercase())
        .filter(|host| !host.is_empty())
        .collect();
    for host in &blocked_hosts {
        results.push(finding(
            TLS_BLOCKED_RULE,
            "warning",
            format!("TLS inspection was blocked for {host}"),
            Some(host),
            json!({}),
        ));
    }
    for ep in &report.bypassed_proxy_endpoints {
        let dest = format!("{}:{}:{}", ep.protocol, ep.remote_addr, ep.remote_port);
        results.push(finding(
            PROXY_BYPASS_RULE,
            "warning",
            format!("Direct connection bypassed proxy to {dest}"),
            Some(&ep.remote_addr),
            json!({
                "protocol": ep.protocol,
                "remotePort": ep.remote_port,
                "processName": ep.process_name,
            }),
        ));
    }
    if report.health != RunHealth::Ok {
        let health = report.health.as_str();
        let level = if report.health == RunHealth::Failed {
            "error"
        } else {
            "warning"
        };
        results.push(finding(
            HEALTH_RULE,
            level,
            format!("Capture health is {health}"),
            None,
            json!({"health": health, "healthNotes": report.health_notes}),
        ));
    }
    if let Some(evaluation) = policy_eval {
        for violation in &evaluation.violations {
            let mut properties = json!({"policyRuleId": violation.rule_id});
            if let Some(category) = &violation.category {
                properties["category"] = json!(category);
            }
            results.push(finding(
                POLICY_RULE,
                "error",
                violation.message.clone(),
                violation.host.as_deref(),
                properties,
            ));
        }
    }

    json!({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "Glassbox", "version": env!("CARGO_PKG_VERSION"), "rules": rules}},
            "results": results
        }]
    })
}

pub fn write_sarif(
    path: &Path,
    report: &TelemetryReport,
    policy_eval: Option<&PolicyEvaluation>,
) -> Result<()> {
    let bytes = serde_json::to_vec_pretty(&build_sarif_log(report, policy_eval))?;
    atomic_write_file(path, &bytes)
        .with_context(|| format!("Failed to write SARIF {}", path.display()))
}
