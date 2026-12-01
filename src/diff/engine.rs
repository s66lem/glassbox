use crate::types::{
    DiffVerdict, DomainDiffSection, EndpointDiffSection, FieldDiffSection, FieldRiskCategory,
    FieldTypeChange, NormalizedField, RunHealth, TelemetryReport, VersionDiff, VolumeDiffSection,
};
use chrono::Utc;
use std::collections::{BTreeMap, BTreeSet};

fn normalize_host(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn sensitivity_rank(cat: FieldRiskCategory) -> u8 {
    match cat {
        FieldRiskCategory::UserIdentity => 6,
        FieldRiskCategory::DeviceFingerprint => 5,
        FieldRiskCategory::SessionTracking => 4,
        FieldRiskCategory::UsageBehavior => 3,
        FieldRiskCategory::EnvironmentContext => 2,
        FieldRiskCategory::NetworkMetadata => 1,
        FieldRiskCategory::Other => 0,
    }
}

fn pct_delta(from: usize, to: usize) -> Option<f64> {
    if from == 0 {
        return if to == 0 { Some(0.0) } else { None };
    }
    let pct = ((to as f64 - from as f64) / (from as f64)) * 100.0;
    Some((pct * 10.0).round() / 10.0)
}

fn field_key(f: &NormalizedField) -> String {
    format!("{}:{}", f.source, f.path)
}

fn collect_parity_issues(
    from_report: &TelemetryReport,
    to_report: &TelemetryReport,
) -> Vec<String> {
    let mut issues = Vec::new();
    let from_lbl = crate::version_label(&from_report.version);
    let to_lbl = crate::version_label(&to_report.version);
    if from_report.health != RunHealth::Ok {
        for n in &from_report.health_notes {
            issues.push(format!("{from_lbl}: {n}"));
        }
        if from_report.health_notes.is_empty() {
            issues.push(format!(
                "{from_lbl} did not complete cleanly (health: {}).",
                from_report.health.as_str()
            ));
        }
    } else if !from_report.tls_blocked_hosts.is_empty() {
        issues.push(format!(
            "{from_lbl} had {} TLS-blocked host(s); payloads could not be fully inspected.",
            from_report.tls_blocked_hosts.len()
        ));
    }
    if to_report.health != RunHealth::Ok {
        for n in &to_report.health_notes {
            issues.push(format!("{to_lbl}: {n}"));
        }
        if to_report.health_notes.is_empty() {
            issues.push(format!(
                "{to_lbl} did not complete cleanly (health: {}).",
                to_report.health.as_str()
            ));
        }
    } else if !to_report.tls_blocked_hosts.is_empty() {
        issues.push(format!(
            "{to_lbl} had {} TLS-blocked host(s); payloads could not be fully inspected.",
            to_report.tls_blocked_hosts.len()
        ));
    }

    let from_names: BTreeSet<&str> = from_report
        .scenarios
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    let to_names: BTreeSet<&str> = to_report
        .scenarios
        .iter()
        .map(|s| s.name.as_str())
        .collect();
    if from_names != to_names {
        issues.push(format!(
            "Scenario sets differ between {from_lbl} and {to_lbl}."
        ));
    }
    issues
}

pub fn diff_telemetry_reports(
    from_report: &TelemetryReport,
    to_report: &TelemetryReport,
) -> VersionDiff {
    let from_domains: BTreeMap<String, _> = from_report
        .domains
        .iter()
        .map(|d| (normalize_host(&d.host), d))
        .collect();
    let to_domains: BTreeMap<String, _> = to_report
        .domains
        .iter()
        .map(|d| (normalize_host(&d.host), d))
        .collect();

    let added_domains: Vec<_> = to_report
        .domains
        .iter()
        .filter(|d| !from_domains.contains_key(&normalize_host(&d.host)))
        .cloned()
        .collect();
    let removed_domains: Vec<_> = from_report
        .domains
        .iter()
        .filter(|d| !to_domains.contains_key(&normalize_host(&d.host)))
        .cloned()
        .collect();
    let unchanged_domains_count = to_report
        .domains
        .iter()
        .filter(|d| from_domains.contains_key(&normalize_host(&d.host)))
        .count();

    let from_endpoints: BTreeMap<&str, _> = from_report
        .endpoints
        .iter()
        .map(|e| (e.key.as_str(), e))
        .collect();
    let to_endpoints: BTreeMap<&str, _> = to_report
        .endpoints
        .iter()
        .map(|e| (e.key.as_str(), e))
        .collect();

    let added_endpoints: Vec<_> = to_report
        .endpoints
        .iter()
        .filter(|e| !from_endpoints.contains_key(e.key.as_str()))
        .cloned()
        .collect();
    let removed_endpoints: Vec<_> = from_report
        .endpoints
        .iter()
        .filter(|e| !to_endpoints.contains_key(e.key.as_str()))
        .cloned()
        .collect();

    let from_fields: BTreeMap<String, &NormalizedField> = from_report
        .fields
        .iter()
        .map(|f| (field_key(f), f))
        .collect();
    let to_fields: BTreeMap<String, &NormalizedField> = to_report
        .fields
        .iter()
        .map(|f| (field_key(f), f))
        .collect();

    let added_fields: Vec<_> = to_report
        .fields
        .iter()
        .filter(|f| !from_fields.contains_key(&field_key(f)))
        .cloned()
        .collect();
    let removed_fields: Vec<_> = from_report
        .fields
        .iter()
        .filter(|f| !to_fields.contains_key(&field_key(f)))
        .cloned()
        .collect();

    let mut type_changed = Vec::new();
    let mut sensitive_host_expansions: Vec<(String, Vec<String>)> = Vec::new();
    let mut sensitive_category_escalations: Vec<(String, FieldRiskCategory, FieldRiskCategory)> =
        Vec::new();
    for (k, to_f) in &to_fields {
        if let Some(from_f) = from_fields.get(k) {
            if from_f.types != to_f.types {
                type_changed.push(FieldTypeChange {
                    path: to_f.path.clone(),
                    from_types: from_f.types.clone(),
                    to_types: to_f.types.clone(),
                    category: to_f.category,
                });
            }
            if to_f.category.is_high_sensitivity()
                && sensitivity_rank(to_f.category) > sensitivity_rank(from_f.category)
            {
                sensitive_category_escalations.push((
                    to_f.path.clone(),
                    from_f.category,
                    to_f.category,
                ));
            }
            if to_f.category.is_high_sensitivity() {
                let from_hosts: BTreeSet<String> = from_f
                    .hosts
                    .iter()
                    .map(|h| normalize_host(h))
                    .collect();
                let new_hosts: Vec<String> = to_f
                    .hosts
                    .iter()
                    .map(|h| normalize_host(h))
                    .filter(|h| !from_hosts.contains(h))
                    .collect::<BTreeSet<_>>()
                    .into_iter()
                    .collect();
                if !new_hosts.is_empty() {
                    sensitive_host_expansions.push((to_f.path.clone(), new_hosts));
                }
            }
        }
    }

    let from_requests = from_report.summary.total_requests;
    let to_requests = to_report.summary.total_requests;
    let request_delta = to_requests as isize - from_requests as isize;
    let request_delta_pct = pct_delta(from_requests, to_requests);

    let from_bytes = from_report.summary.total_request_bytes;
    let to_bytes = to_report.summary.total_request_bytes;
    let bytes_delta = to_bytes as isize - from_bytes as isize;
    let bytes_delta_pct = pct_delta(from_bytes, to_bytes);

    let cadence_spike = (request_delta >= 2
        && request_delta_pct.map(|p| p >= 50.0).unwrap_or(true))
        || (bytes_delta >= 512 && bytes_delta_pct.map(|p| p >= 75.0).unwrap_or(true));

    let new_telemetry_domains: Vec<_> = added_domains
        .iter()
        .filter(|d| d.category.is_telemetry_like())
        .collect();
    let removed_telemetry_domains: Vec<_> = removed_domains
        .iter()
        .filter(|d| d.category.is_telemetry_like())
        .collect();
    let added_sensitive_fields: Vec<_> = added_fields
        .iter()
        .filter(|f| f.category.is_high_sensitivity())
        .collect();
    let removed_sensitive_fields: Vec<_> = removed_fields
        .iter()
        .filter(|f| f.category.is_high_sensitivity())
        .collect();

    // Check run health & scenario parity FIRST so a crash with 0 requests never reports as Clean.
    let parity_issues = collect_parity_issues(from_report, to_report);

    let verdict = if !parity_issues.is_empty() {
        DiffVerdict::Inconclusive
    } else if from_requests == 0 && to_requests == 0 {
        DiffVerdict::Clean
    } else if !new_telemetry_domains.is_empty()
        || !added_sensitive_fields.is_empty()
        || !sensitive_host_expansions.is_empty()
        || !sensitive_category_escalations.is_empty()
    {
        DiffVerdict::PrivacyRegression
    } else if !added_domains.is_empty() || cadence_spike || added_fields.len() >= 3 {
        DiffVerdict::NotableIncrease
    } else if added_domains.is_empty()
        && added_fields.is_empty()
        && sensitive_host_expansions.is_empty()
        && sensitive_category_escalations.is_empty()
        && (!removed_telemetry_domains.is_empty()
            || !removed_sensitive_fields.is_empty()
            || !removed_domains.is_empty()
            || !removed_fields.is_empty()
            || request_delta < 0)
    {
        DiffVerdict::Improved
    } else if added_endpoints.is_empty()
        && removed_endpoints.is_empty()
        && added_fields.is_empty()
        && removed_fields.is_empty()
        && type_changed.is_empty()
        && sensitive_host_expansions.is_empty()
        && sensitive_category_escalations.is_empty()
        && request_delta == 0
    {
        DiffVerdict::Unchanged
    } else {
        DiffVerdict::MinorChange
    };

    let mut highlights = Vec::new();
    let mut plain_highlights = Vec::new();

    if !parity_issues.is_empty() {
        for issue in &parity_issues {
            highlights.push(format!("Parity check failed: {issue}"));
        }
        plain_highlights.push(
            "One of the versions did not finish running properly during testing, so comparing them could be misleading."
                .to_string(),
        );
    }

    if !sensitive_category_escalations.is_empty() {
        let details = sensitive_category_escalations
            .iter()
            .take(5)
            .map(|(path, from_c, to_c)| {
                format!("`{path}` ({} -> {})", from_c.as_str(), to_c.as_str())
            })
            .collect::<Vec<_>>()
            .join("; ");
        highlights.push(format!(
            "Existing fields escalated to higher-sensitivity data: {details}."
        ));
        plain_highlights.push(
            "Existing outbound fields started carrying more sensitive personal or tracking data."
                .to_string(),
        );
    }

    if !sensitive_host_expansions.is_empty() {
        let details = sensitive_host_expansions
            .iter()
            .take(5)
            .map(|(path, hosts)| format!("`{path}` -> {}", hosts.join(", ")))
            .collect::<Vec<_>>()
            .join("; ");
        highlights.push(format!(
            "Existing sensitive fields expanded to additional hosts: {details}."
        ));
        plain_highlights.push(
            "Sensitive data that was previously sent to fewer destinations is now shared with additional servers."
                .to_string(),
        );
    }

    if !new_telemetry_domains.is_empty() {
        let list = new_telemetry_domains
            .iter()
            .map(|d| format!("{} ({})", d.host, d.vendor))
            .collect::<Vec<_>>()
            .join(", ");
        highlights.push(format!("New telemetry/tracking domains: {list}."));
        let vendors = new_telemetry_domains
            .iter()
            .map(|d| d.vendor.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ");
        plain_highlights.push(format!("Started sending usage/tracking data to {vendors}."));
    }
    if added_domains.len() > new_telemetry_domains.len() {
        let others_hosts = added_domains
            .iter()
            .filter(|d| !d.category.is_telemetry_like())
            .map(|d| d.host.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        highlights.push(format!("New outbound domains: {others_hosts}."));
        let others_vendors: Vec<&str> = added_domains
            .iter()
            .filter(|d| !d.category.is_telemetry_like())
            .map(|d| d.vendor.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let prefix = if others_vendors.len() == 1 {
            "a new company"
        } else {
            "new companies"
        };
        plain_highlights.push(format!(
            "Started contacting {prefix}: {}.",
            others_vendors.join(", ")
        ));
    }
    if !removed_domains.is_empty() {
        let list = removed_domains
            .iter()
            .map(|d| d.host.as_str())
            .collect::<Vec<_>>()
            .join(", ");
        highlights.push(format!("Stopped contacting: {list}."));
        let vendors = removed_domains
            .iter()
            .map(|d| d.vendor.as_str())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect::<Vec<_>>()
            .join(", ");
        plain_highlights.push(format!("Stopped contacting {vendors}."));
    }
    if !added_sensitive_fields.is_empty() {
        let preview = added_sensitive_fields
            .iter()
            .take(6)
            .map(|f| format!("`{}`", f.path))
            .collect::<Vec<_>>()
            .join(", ");
        let suffix = if added_sensitive_fields.len() > 6 {
            format!(" (+{} more)", added_sensitive_fields.len() - 6)
        } else {
            String::new()
        };
        highlights.push(format!(
            "Newly collected identity/fingerprint/tracking fields: {preview}{suffix}."
        ));
        let n = added_sensitive_fields.len();
        let word = if n == 1 { "detail" } else { "details" };
        plain_highlights.push(format!(
            "Started collecting {n} new sensitive {word} about your device or identity."
        ));
    } else if !added_fields.is_empty() {
        let preview = added_fields
            .iter()
            .take(6)
            .map(|f| format!("`{}`", f.path))
            .collect::<Vec<_>>()
            .join(", ");
        let suffix = if added_fields.len() > 6 {
            format!(" (+{} more)", added_fields.len() - 6)
        } else {
            String::new()
        };
        let n = added_fields.len();
        let fword = if n == 1 { "field" } else { "fields" };
        highlights.push(format!(
            "Added {n} new payload/header {fword}: {preview}{suffix}."
        ));
        let pword = if n == 1 { "piece" } else { "pieces" };
        plain_highlights.push(format!(
            "Started sending {n} additional {pword} of diagnostic info."
        ));
    }
    if !removed_fields.is_empty() {
        let preview = removed_fields
            .iter()
            .take(6)
            .map(|f| format!("`{}`", f.path))
            .collect::<Vec<_>>()
            .join(", ");
        let suffix = if removed_fields.len() > 6 {
            format!(" (+{} more)", removed_fields.len() - 6)
        } else {
            String::new()
        };
        let n = removed_fields.len();
        let fword = if n == 1 { "field" } else { "fields" };
        highlights.push(format!(
            "Removed {n} previously collected {fword}: {preview}{suffix}."
        ));
        let pword = if n == 1 { "piece" } else { "pieces" };
        plain_highlights.push(format!(
            "Stopped collecting {n} previously sent {pword} of data."
        ));
    }
    if cadence_spike {
        highlights.push(format!(
            "Cadence/volume spike: {from_requests} -> {to_requests} requests ({from_bytes} B -> {to_bytes} B)."
        ));
        plain_highlights.push(format!(
            "Phones home more often now ({from_requests} → {to_requests} times during the same test)."
        ));
    } else if request_delta < 0 {
        highlights.push(format!(
            "Traffic delta: {from_requests} -> {to_requests} requests ({request_delta}), {from_bytes} B -> {to_bytes} B."
        ));
        plain_highlights.push(format!(
            "Phones home less often now ({from_requests} → {to_requests} times during the same test)."
        ));
    } else if request_delta > 0 || bytes_delta != 0 {
        let sign_req = if request_delta >= 0 { "+" } else { "" };
        let sign_bytes = if bytes_delta >= 0 { "+" } else { "" };
        highlights.push(format!(
            "Traffic delta: {from_requests} -> {to_requests} requests ({sign_req}{request_delta}), {from_bytes} B -> {to_bytes} B ({sign_bytes}{bytes_delta} B)."
        ));
    }

    if highlights.is_empty() {
        highlights.push(if from_requests == 0 {
            "Zero outbound network requests observed in either version.".to_string()
        } else {
            "No domain, endpoint, or payload schema changes detected.".to_string()
        });
    }
    if plain_highlights.is_empty() {
        plain_highlights.push(if from_requests == 0 {
            "Neither version contacted external servers during testing.".to_string()
        } else {
            "Sends the exact same information to the same servers as the previous version."
                .to_string()
        });
    }

    let from_lbl = crate::version_label(&from_report.version);
    let to_lbl = crate::version_label(&to_report.version);
    let (headline, plain_headline) = match verdict {
        DiffVerdict::Inconclusive => (
            format!(
                "Run failed or scenarios mismatched ({} -> {}) — no privacy conclusion",
                from_report.version, to_report.version
            ),
            format!(
                "We couldn't fairly compare {from_lbl} and {to_lbl} because one of the tests hit an error."
            ),
        ),
        DiffVerdict::Clean => (
            format!(
                "No outbound telemetry detected in {} or {}",
                from_report.version, to_report.version
            ),
            format!(
                "Both {from_lbl} and {to_lbl} stayed completely quiet with zero outbound data."
            ),
        ),
        DiffVerdict::Unchanged => (
            format!(
                "Telemetry footprint unchanged between {} and {}",
                from_report.version, to_report.version
            ),
            format!(
                "Nothing changed between {from_lbl} and {to_lbl} — it sends the same data as before."
            ),
        ),
        DiffVerdict::Improved => (
            format!(
                "Telemetry footprint reduced from {} to {}",
                from_report.version, to_report.version
            ),
            format!(
                "Good news: {to_lbl} sends less data or phones home less often than {from_lbl}."
            ),
        ),
        DiffVerdict::MinorChange => (
            format!(
                "Minor telemetry schema or traffic adjustments ({} -> {})",
                from_report.version, to_report.version
            ),
            format!(
                "Only minor diagnostic tweaks between {from_lbl} and {to_lbl}."
            ),
        ),
        DiffVerdict::NotableIncrease => (
            format!(
                "Telemetry volume or collected fields expanded ({} -> {})",
                from_report.version, to_report.version
            ),
            format!(
                "Heads up: {to_lbl} sends noticeably more data than {from_lbl}."
            ),
        ),
        DiffVerdict::PrivacyRegression => (
            format!(
                "Privacy regression: new tracking domain or sensitive fields in {}",
                to_report.version
            ),
            format!(
                "Watch out: {to_lbl} started sending new tracking or device-identifying info compared to {from_lbl}."
            ),
        ),
    };

    let from_score = from_report.normal_summary.privacy_score;
    let to_score = to_report.normal_summary.privacy_score;
    let score_delta = if verdict == DiffVerdict::Inconclusive {
        None
    } else {
        match (from_score, to_score) {
            (Some(a), Some(b)) => Some(b as i16 - a as i16),
            _ => None,
        }
    };

    VersionDiff {
        schema_version: "1.0".to_string(),
        generated_at: Utc::now().to_rfc3339(),
        from_app_slug: Some(from_report.app_slug.clone()),
        from_app_name: Some(from_report.app_name.clone()),
        app_slug: to_report.app_slug.clone(),
        app_name: to_report.app_name.clone(),
        from_version: from_report.version.clone(),
        to_version: to_report.version.clone(),
        verdict,
        from_score,
        to_score,
        score_delta,
        headline,
        plain_headline,
        highlights,
        plain_highlights,
        domains: DomainDiffSection {
            added: added_domains,
            removed: removed_domains,
            unchanged_count: unchanged_domains_count,
        },
        endpoints: EndpointDiffSection {
            added: added_endpoints,
            removed: removed_endpoints,
        },
        fields: FieldDiffSection {
            added: added_fields,
            removed: removed_fields,
            type_changed,
        },
        volume: VolumeDiffSection {
            from_requests,
            to_requests,
            request_delta,
            request_delta_pct,
            from_bytes,
            to_bytes,
            bytes_delta,
            bytes_delta_pct,
            cadence_spike,
        },
    }
}
