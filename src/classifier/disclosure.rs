use crate::classifier::domains::classify_domain;
use crate::classifier::fields::classify_field_with_signals;
use crate::decoder::normalizer::{extract_fields_from_value, extract_informative_headers};
use crate::decoder::payload::{decode_query_string, decode_request_body_for_path};
use crate::types::{
    CaptureManifest, CaptureOutcome, CaptureRecord, DisclosureItem, DomainCategory, DomainSummary,
    EndpointSummary, FieldRiskCategory, NormalBucket, NormalSummary, NormalizedField,
    PayloadEncoding, PayloadFormat, ProxyBypassEndpoint, ReportSummary, RunHealth,
    ScenarioRunSummary, TelemetryReport, TelemetryStatus,
};
use base64::Engine as _;
use chrono::Utc;
use std::collections::{BTreeMap, BTreeSet};

struct FieldAcc {
    path: String,
    source: &'static str,
    types: BTreeSet<String>,
    occurrences: usize,
    samples: Vec<String>,
    max_entropy: f64,
    saw_credential: bool,
    saw_email: bool,
    saw_home_path: bool,
    hosts: BTreeSet<String>,
    endpoints: BTreeSet<String>,
}

struct EndpointAcc {
    key: String,
    method: String,
    host: String,
    path: String,
    requests: usize,
    request_bytes: usize,
    formats: BTreeSet<PayloadFormat>,
    encodings: BTreeSet<PayloadEncoding>,
    scenarios: BTreeSet<String>,
    processes: BTreeSet<String>,
    fields: BTreeSet<String>,
}

struct DomainAcc {
    host: String,
    requests: usize,
    request_bytes: usize,
    endpoints: BTreeSet<String>,
    fields: BTreeSet<String>,
}

fn add_sample(samples: &mut Vec<String>, value: &str) {
    if value.is_empty() || samples.len() >= 3 || samples.iter().any(|s| s == value) {
        return;
    }
    samples.push(value.to_string());
}

fn evaluate_run_health(scenarios: &[ScenarioRunSummary]) -> (RunHealth, Vec<String>) {
    if scenarios.is_empty() {
        return (RunHealth::Ok, Vec::new());
    }
    let mut notes = Vec::new();
    let mut failed_count = 0usize;
    for sc in scenarios {
        if sc.user_stopped {
            continue;
        }
        if sc.timed_out {
            failed_count += 1;
            notes.push(format!("Scenario \"{}\" timed out before finishing.", sc.name));
        } else if let Some(code) = sc.exit_code {
            if code != 0 {
                failed_count += 1;
                notes.push(format!(
                    "Scenario \"{}\" exited with error code {code}.",
                    sc.name
                ));
            }
        }
    }
    let health = if failed_count == 0 {
        RunHealth::Ok
    } else if failed_count == scenarios.len() {
        RunHealth::Failed
    } else {
        RunHealth::Degraded
    };
    (health, notes)
}

fn plain_domain_reason(cat: DomainCategory) -> &'static str {
    match cat {
        DomainCategory::Telemetry => "usage reporting",
        DomainCategory::Analytics => "analytics tracking",
        DomainCategory::CrashReporting => "crash reports",
        DomainCategory::FeatureFlags => "feature experiments",
        DomainCategory::UpdateCheck => "update checks",
        DomainCategory::Registry => "package downloads/lookups",
        DomainCategory::AuthOrApi => "account or service API",
        DomainCategory::Unknown => "outbound internet contact",
    }
}

fn build_disclosure(
    domain: &DomainSummary,
    domain_fields: &[&NormalizedField],
) -> DisclosureItem {
    let mut by_category: BTreeMap<FieldRiskCategory, Vec<&NormalizedField>> = BTreeMap::new();
    for &f in domain_fields {
        by_category.entry(f.category).or_default().push(f);
    }

    // Technical summary (keeps exact field paths and sizes)
    let mut tech_phrases = Vec::new();
    for cat in FieldRiskCategory::ALL_ORDERED {
        if matches!(cat, FieldRiskCategory::Other | FieldRiskCategory::NetworkMetadata) {
            continue;
        }
        if let Some(list) = by_category.get(&cat) {
            if !list.is_empty() {
                let sample_keys = list
                    .iter()
                    .take(3)
                    .map(|f| format!("`{}`", f.path))
                    .collect::<Vec<_>>()
                    .join(", ");
                tech_phrases.push(format!("{} ({})", cat.label(), sample_keys));
            }
        }
    }

    let req_word = if domain.requests == 1 {
        "1 request".to_string()
    } else {
        format!("{} requests", domain.requests)
    };
    let times_word = if domain.requests == 1 {
        "once".to_string()
    } else {
        format!("{} times", domain.requests)
    };
    let size_note = if domain.request_bytes > 0 {
        format!("{} B body", domain.request_bytes)
    } else {
        format!("{} query/header fields", domain.field_count)
    };

    let summary = if !tech_phrases.is_empty() {
        format!(
            "Sends {} to {} ({} — {}) across {} ({}).",
            tech_phrases.join("; "),
            domain.host,
            domain.vendor,
            domain.purpose,
            req_word,
            size_note
        )
    } else {
        format!(
            "Contacts {} ({} — {}) across {} ({}).",
            domain.host, domain.vendor, domain.purpose, req_word, size_note
        )
    };

    // Normal Person plain-English summary (zero raw field paths, zero byte counts)
    let mut plain_things = Vec::new();
    if by_category.contains_key(&FieldRiskCategory::UserIdentity) {
        plain_things.push("personal details");
    }
    if by_category.contains_key(&FieldRiskCategory::DeviceFingerprint) {
        plain_things.push("your computer's hardware details");
    }
    if by_category.contains_key(&FieldRiskCategory::SessionTracking) {
        plain_things.push("a tracking ID");
    }
    if by_category.contains_key(&FieldRiskCategory::UsageBehavior) {
        plain_things.push("which commands you ran");
    }
    if by_category.contains_key(&FieldRiskCategory::EnvironmentContext) {
        plain_things.push("your operating system and app version");
    }

    let plain_summary = if plain_things.is_empty() {
        format!(
            "Contacted {} ({}) {}.",
            domain.vendor,
            plain_domain_reason(domain.category),
            times_word
        )
    } else {
        format!(
            "Sent {} to {} for {} ({}).",
            join_human_list(&plain_things),
            domain.vendor,
            plain_domain_reason(domain.category),
            times_word
        )
    };

    let severity = if by_category.contains_key(&FieldRiskCategory::UserIdentity)
        || (domain.category.is_telemetry_like()
            && by_category.contains_key(&FieldRiskCategory::DeviceFingerprint))
    {
        "high"
    } else if domain.category.is_telemetry_like()
        || by_category.contains_key(&FieldRiskCategory::DeviceFingerprint)
        || by_category.contains_key(&FieldRiskCategory::SessionTracking)
    {
        "medium"
    } else if domain.requests > 0 {
        "low"
    } else {
        "info"
    };

    DisclosureItem {
        severity: severity.to_string(),
        host: domain.host.clone(),
        vendor: domain.vendor.clone(),
        category: domain.category,
        summary,
        plain_summary,
        fields: domain_fields
            .iter()
            .take(12)
            .map(|f| f.path.clone())
            .collect(),
    }
}

fn join_human_list(items: &[&str]) -> String {
    match items.len() {
        0 => String::new(),
        1 => items[0].to_string(),
        2 => format!("{} and {}", items[0], items[1]),
        _ => format!("{}, and {}", items[..items.len() - 1].join(", "), items[items.len() - 1]),
    }
}

fn plural<'a>(n: usize, singular: &'a str, plural: &'a str) -> &'a str {
    if n == 1 { singular } else { plural }
}

fn is_tls_block_error(err: Option<&str>) -> bool {
    err.map(|e| e.contains("TLS handshake failed") || e.contains("Post-TLS protocol error"))
        .unwrap_or(false)
}

fn is_capture_upload_error(err: Option<&str>) -> bool {
    err.map(|e| {
        e.contains("Failed to read request body")
            || e.contains("Request body exceeded")
            || e.contains("Request body read timed out")
            || e.contains("Request body capacity exceeded")
            || e.contains("Request interrupted during shutdown")
            || e.contains("Interrupted during proxy shutdown")
            || e.contains("Downstream client disconnected during request")
            || e.contains("Proxy request body memory budget")
            || e.contains("Capture prefix memory budget exhausted")
            || e.contains("Timed out reading request body")
            || e.contains("Unexpected 101 Switching Protocols")
    })
    .unwrap_or(false)
}

fn normalize_host_key(raw: &str) -> String {
    raw.trim().trim_end_matches('.').to_ascii_lowercase()
}

fn is_interrupted_connect(rec: &CaptureRecord) -> bool {
    rec.method == "CONNECT"
        && rec
            .error
            .as_deref()
            .map(|e| e.contains("interrupted during proxy shutdown"))
            .unwrap_or(false)
}

#[allow(clippy::too_many_arguments)]
fn compute_privacy_score(
    health: RunHealth,
    non_tls_degraded: bool,
    inspected_requests: usize,
    interrupted_connects: usize,
    truncated_records: usize,
    inspected_domains: &[DomainSummary],
    tls_blocked_hosts: &[String],
    bypassed_proxy_endpoints: &[ProxyBypassEndpoint],
    pii: usize,
    hw: usize,
    track: usize,
    usage: usize,
    env_ctx: usize,
) -> (Option<u8>, String, bool, Vec<String>) {
    // Never award a numeric privacy score when no outbound traffic could be verified due to
    // failure, truncation, TLS blocking, proxy bypass, interruption, or early exit.
    if health == RunHealth::Failed
        || (inspected_requests == 0
            && (truncated_records > 0
                || interrupted_connects > 0
                || !tls_blocked_hosts.is_empty()
                || !bypassed_proxy_endpoints.is_empty()
                || health == RunHealth::Degraded))
    {
        let reason = if !bypassed_proxy_endpoints.is_empty() && inspected_requests == 0 {
            format!(
                "Score withheld: target made {} direct outbound {} bypassing the proxy.",
                bypassed_proxy_endpoints.len(),
                plural(bypassed_proxy_endpoints.len(), "connection", "connections")
            )
        } else {
            "Score withheld: capture did not complete cleanly with inspectable traffic.".to_string()
        };
        return (None, "—".to_string(), false, vec![reason]);
    }

    let mut score: i32 = 100;
    let mut provisional = false;
    let mut breakdown: Vec<String> = Vec::new();

    if pii > 0 {
        let pen = (28 + pii.saturating_sub(1) * 3).min(40) as i32;
        score -= pen;
        breakdown.push(format!(
            "-{pen} Personal info ({pii} {})",
            plural(pii, "field", "fields")
        ));
    }
    if hw > 0 {
        let pen = (18 + hw.saturating_sub(1) * 2).min(24) as i32;
        score -= pen;
        breakdown.push(format!(
            "-{pen} Hardware fingerprint ({hw} {})",
            plural(hw, "field", "fields")
        ));
    }
    if track > 0 {
        let pen = (10 + track.saturating_sub(1)).min(14) as i32;
        score -= pen;
        breakdown.push(format!(
            "-{pen} Tracking IDs ({track} {})",
            plural(track, "field", "fields")
        ));
    }
    if usage > 0 {
        let pen = (8 + usage.saturating_sub(1) / 2).min(14) as i32;
        score -= pen;
        breakdown.push(format!(
            "-{pen} Usage activity ({usage} {})",
            plural(usage, "field", "fields")
        ));
    }
    if env_ctx > 0 {
        let pen = (4 + env_ctx.saturating_sub(1) / 3).min(7) as i32;
        score -= pen;
        breakdown.push(format!(
            "-{pen} System/environment info ({env_ctx} {})",
            plural(env_ctx, "field", "fields")
        ));
    }

    let tel_doms = inspected_domains
        .iter()
        .filter(|d| d.category.is_telemetry_like())
        .count();
    let other_doms = inspected_domains.len().saturating_sub(tel_doms);
    if tel_doms > 0 {
        let pen = (tel_doms * 8).min(20) as i32;
        score -= pen;
        breakdown.push(format!(
            "-{pen} Telemetry {} ({tel_doms})",
            plural(tel_doms, "server", "servers")
        ));
    }
    if other_doms > 0 {
        let pen = (other_doms * 3).min(9) as i32;
        score -= pen;
        breakdown.push(format!(
            "-{pen} External {} ({other_doms})",
            plural(other_doms, "server", "servers")
        ));
    }
    if inspected_requests > 5 {
        let pen = ((inspected_requests - 5).div_ceil(10)).min(6) as i32;
        score -= pen;
        breakdown.push(format!("-{pen} Request volume ({inspected_requests} requests)"));
    }

    if !tls_blocked_hosts.is_empty() {
        provisional = true;
        score = (score - 12).min(69);
        let n = tls_blocked_hosts.len();
        breakdown.push(format!(
            "-12 Inspection blocked ({n} {})",
            plural(n, "server", "servers")
        ));
    }
    if !bypassed_proxy_endpoints.is_empty() {
        provisional = true;
        score = (score - 15).min(64);
        let n = bypassed_proxy_endpoints.len();
        breakdown.push(format!(
            "-15 Direct connections bypassed proxy ({n} {})",
            plural(n, "endpoint", "endpoints")
        ));
    }
    if non_tls_degraded || truncated_records > 0 || interrupted_connects > 0 {
        provisional = true;
        score = (score - 8).min(79);
        breakdown.push("-8 Partial capture (incomplete run)".to_string());
    }

    if breakdown.is_empty() {
        breakdown.push("No outbound network activity detected".to_string());
    }

    let clamped = score.clamp(0, 100) as u8;
    let grade = match clamped {
        90..=100 => "A",
        75..=89 => "B",
        55..=74 => "C",
        35..=54 => "D",
        _ => "F",
    }
    .to_string();

    (Some(clamped), grade, provisional, breakdown)
}

#[allow(clippy::too_many_arguments)]
fn build_normal_summary(
    app_name: &str,
    health: RunHealth,
    non_tls_degraded: bool,
    inspected_requests: usize,
    blocked_requests: usize,
    interrupted_connects: usize,
    truncated_records: usize,
    inspected_domains: &[DomainSummary],
    fields: &[NormalizedField],
    tls_blocked_hosts: &[String],
    bypassed_proxy_endpoints: &[ProxyBypassEndpoint],
    risk: &BTreeMap<FieldRiskCategory, usize>,
) -> NormalSummary {
    let pii = *risk.get(&FieldRiskCategory::UserIdentity).unwrap_or(&0);
    let hw = *risk.get(&FieldRiskCategory::DeviceFingerprint).unwrap_or(&0);
    let track = *risk.get(&FieldRiskCategory::SessionTracking).unwrap_or(&0);
    let usage = *risk.get(&FieldRiskCategory::UsageBehavior).unwrap_or(&0);
    let env_ctx = *risk.get(&FieldRiskCategory::EnvironmentContext).unwrap_or(&0);
    let telemetry_vendors: Vec<&str> = inspected_domains
        .iter()
        .filter(|d| d.category.is_telemetry_like())
        .map(|d| d.vendor.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    let unique_vendors: Vec<&str> = inspected_domains
        .iter()
        .map(|d| d.vendor.as_str())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();

    let mut buckets = vec![
        NormalBucket {
            title: "Personal Info".into(),
            level: if pii > 0 { "concerning" } else { "safe" }.into(),
            status: if pii > 0 {
                "Shared".into()
            } else {
                "None detected".into()
            },
            details: if pii > 0 {
                "Names, email addresses, or local folder paths appeared in outbound traffic.".into()
            } else {
                "No emails, usernames, or personal file paths were sent.".into()
            },
        },
        NormalBucket {
            title: "Your Computer & Hardware".into(),
            level: if hw > 0 {
                "concerning"
            } else if env_ctx > 0 {
                "watch"
            } else {
                "safe"
            }
            .into(),
            status: if hw > 0 {
                "Hardware fingerprint sent".into()
            } else if env_ctx > 0 {
                "Basic OS info only".into()
            } else {
                "Not sent".into()
            },
            details: if hw > 0 {
                "Shares identifying hardware traits such as CPU model, memory size, or a unique machine signature.".into()
            } else if env_ctx > 0 {
                "Shares basic details like your operating system, architecture, and app version.".into()
            } else {
                "Did not send computer or operating system details.".into()
            },
        },
        NormalBucket {
            title: "Tracking IDs".into(),
            level: if track > 0 { "watch" } else { "safe" }.into(),
            status: if track > 0 {
                "Uses tracking IDs".into()
            } else {
                "None detected".into()
            },
            details: if track > 0 {
                "Attaches an anonymous ID so multiple runs can be linked together over time.".into()
            } else {
                "Did not attach any persistent or session tracking IDs.".into()
            },
        },
        NormalBucket {
            title: "What You Did".into(),
            level: if usage > 0 { "watch" } else { "safe" }.into(),
            status: if usage > 0 {
                "Logs activity".into()
            } else {
                "Not logged".into()
            },
            details: if usage > 0 {
                "Reports which commands you ran and high-level project/configuration metadata.".into()
            } else {
                "Did not report which commands or actions you ran.".into()
            },
        },
    ];

    if !tls_blocked_hosts.is_empty() {
        let n = tls_blocked_hosts.len();
        buckets.push(NormalBucket {
            title: "Blocked Connections".into(),
            level: "watch".into(),
            status: format!("{n} locked {}", plural(n, "server", "servers")),
            details: format!(
                "Refused traffic inspection for {} ({}) — contents could not be read.",
                tls_blocked_hosts.join(", "),
                plural(n, "certificate locked", "certificates locked")
            ),
        });
    }

    if !bypassed_proxy_endpoints.is_empty() {
        let n = bypassed_proxy_endpoints.len();
        let sample = bypassed_proxy_endpoints
            .iter()
            .take(5)
            .map(|ep| ep.display_endpoint())
            .collect::<Vec<_>>()
            .join(", ");
        buckets.push(NormalBucket {
            title: "Uninspected Connections".into(),
            level: "concerning".into(),
            status: format!("{n} direct {}", plural(n, "connection", "connections")),
            details: format!(
                "Ignored proxy settings and connected directly to {} — those payloads could not be inspected.",
                sample
            ),
        });
    }

    let msg_word = plural(inspected_requests, "message", "messages");
    let co_word = plural(unique_vendors.len(), "company", "companies");
    let blocked_n = blocked_requests.max(tls_blocked_hosts.len());

    let interrupted_note = if interrupted_connects > 0 {
        format!(
            ", plus {interrupted_connects} interrupted {}",
            plural(interrupted_connects, "connection", "connections")
        )
    } else {
        String::new()
    };

    let caught_line = if !tls_blocked_hosts.is_empty() && inspected_requests == 0 {
        let n = tls_blocked_hosts.len();
        if truncated_records > 0 {
            format!(
                "Tried to contact {n} {} (inspection blocked){interrupted_note}, and {truncated_records} additional {} omitted at the capture limit.",
                plural(n, "server", "servers"),
                plural(truncated_records, "request was", "requests were")
            )
        } else {
            format!(
                "Tried to contact {n} {}, but blocked traffic inspection{interrupted_note}.",
                plural(n, "server", "servers")
            )
        }
    } else if inspected_requests == 0 {
        if !bypassed_proxy_endpoints.is_empty() {
            let n = bypassed_proxy_endpoints.len();
            format!(
                "Made {n} direct outbound {} bypassing the proxy (traffic could not be inspected).",
                plural(n, "connection", "connections")
            )
        } else if truncated_records > 0 {
            format!(
                "Hit the capture limit ({truncated_records} {} omitted — activity incomplete).",
                plural(truncated_records, "request", "requests")
            )
        } else if interrupted_connects > 0 {
            format!(
                "Attempted {interrupted_connects} encrypted {} before shutdown interrupted capture.",
                plural(interrupted_connects, "connection", "connections")
            )
        } else if health == RunHealth::Failed {
            "App did not finish running during the check.".into()
        } else if health == RunHealth::Degraded {
            "Sent 0 messages before part of the check exited early.".into()
        } else {
            "Sent 0 messages — stayed completely offline.".into()
        }
    } else if truncated_records > 0 {
        if !tls_blocked_hosts.is_empty() {
            format!(
                "Captured {inspected_requests} {msg_word} to {} {co_word} ({}) plus {blocked_n} blocked {}{interrupted_note} before hitting the capture limit ({truncated_records} more omitted).",
                unique_vendors.len(),
                join_human_list(&unique_vendors),
                plural(blocked_n, "connection", "connections")
            )
        } else {
            format!(
                "Captured {inspected_requests} {msg_word} to {} {co_word} ({}){interrupted_note} before hitting the capture limit ({truncated_records} more omitted).",
                unique_vendors.len(),
                join_human_list(&unique_vendors)
            )
        }
    } else if !tls_blocked_hosts.is_empty() {
        format!(
            "Sent {inspected_requests} {msg_word} to {} {co_word} ({}), plus {blocked_n} blocked {}{interrupted_note}.",
            unique_vendors.len(),
            join_human_list(&unique_vendors),
            plural(blocked_n, "connection", "connections")
        )
    } else {
        format!(
            "Sent {inspected_requests} {msg_word} to {} {co_word} ({}){interrupted_note}.",
            unique_vendors.len(),
            join_human_list(&unique_vendors)
        )
    };

    let partial_suffix = if non_tls_degraded && (!inspected_domains.is_empty() || !tls_blocked_hosts.is_empty()) {
        " (Partial result)"
    } else {
        ""
    };

    let mut truncation_mentioned = false;
    let (mut grade_label, mut grade_level, mut bottom_line, mut what_you_can_do): (
        String,
        String,
        String,
        String,
    ) = if !tls_blocked_hosts.is_empty() && inspected_requests == 0 {
        (
            "Blocked Inspection".into(),
            "watch".into(),
            format!(
                "{app_name} attempted encrypted connections to {} but refused Glassbox's inspection certificate.",
                tls_blocked_hosts.join(", ")
            ),
            "We saw which servers it tried to reach even though the contents stayed locked. Block those domains in your firewall if you want it offline.".into(),
        )
    } else if health == RunHealth::Failed && inspected_domains.is_empty() {
        (
            "Check Failed".into(),
            "inconclusive".into(),
            format!("{app_name} did not finish running cleanly during testing, so we cannot verify whether it phones home."),
            "Switch to Technical view to see the error exit code and re-run once the app starts cleanly.".into(),
        )
    } else if inspected_domains.is_empty() {
        if truncated_records > 0 {
            truncation_mentioned = true;
            (
                "Incomplete Capture".into(),
                "watch".into(),
                format!(
                    "{app_name} hit the capture safety limit and {truncated_records} {} omitted, so activity could not be fully verified.",
                    plural(truncated_records, "request was", "requests were")
                ),
                "Switch to Technical view for capture health notes and re-run a shorter scenario to inspect the omitted traffic.".into(),
            )
        } else if interrupted_connects > 0 {
            (
                "Incomplete Capture".into(),
                "watch".into(),
                format!(
                    "{app_name} started {interrupted_connects} encrypted {} that were interrupted when capture shut down, so no full requests were read.",
                    plural(interrupted_connects, "connection", "connections")
                ),
                "Re-run with a slightly longer hold duration so outbound connections can finish before capture stops.".into(),
            )
        } else if health == RunHealth::Degraded {
            (
                "Quiet (Partial result)".into(),
                "watch".into(),
                format!("{app_name} did not contact any external servers before part of the test exited early, so additional activity may not have been captured."),
                "Switch to Technical view to see which scenario exited early, then re-run for a complete check.".into(),
            )
        } else {
            (
                "Quiet".into(),
                "safe".into(),
                format!("{app_name} did not contact any external servers during clean-room testing."),
                "No action needed — this version stayed completely offline during our check.".into(),
            )
        }
    } else if pii > 0 {
        (
            "Shares Personal Info".into(),
            "concerning".into(),
            format!("{app_name} sent personal or path details to external servers during basic use."),
            "Turn off telemetry or crash reporting in the app's settings, or block these servers in your firewall.".into(),
        )
    } else if hw > 0 && !telemetry_vendors.is_empty() {
        let who = join_human_list(&telemetry_vendors);
        (
            "Collects Hardware & Usage".into(),
            "concerning".into(),
            format!("{app_name} sends hardware fingerprint details, tracking IDs, and usage activity back to {who} by default."),
            "Look for a telemetry or usage-sharing opt-out in the app's settings, or block these servers in your firewall if you prefer privacy.".into(),
        )
    } else if !telemetry_vendors.is_empty() || track > 0 {
        let who = if telemetry_vendors.is_empty() {
            "external servers".to_string()
        } else {
            join_human_list(&telemetry_vendors)
        };
        (
            "Sends Usage Telemetry".into(),
            "watch".into(),
            format!("{app_name} phones home to {who} with usage and system information during normal use."),
            "Check the app's settings for a telemetry opt-out if you prefer not to share usage reports.".into(),
        )
    } else {
        let n = fields.len();
        (
            "Light Network Use".into(),
            "safe".into(),
            format!(
                "{app_name} only made routine background checks ({n} {}) without dedicated tracking servers.",
                plural(n, "data point", "data points")
            ),
            "Nothing unusual stood out — review the contacted companies below if you want full details.".into(),
        )
    };

    // Never grade an app "safe" when it bypassed the proxy with direct connections.
    if !bypassed_proxy_endpoints.is_empty() && (grade_level == "safe" || grade_label == "Quiet (Partial result)") {
        let n = bypassed_proxy_endpoints.len();
        grade_level = "concerning".into();
        grade_label = "Uninspected Connections".into();
        bottom_line = format!(
            "{app_name} made {n} direct outbound {} ignoring Glassbox's proxy settings, so that traffic could not be inspected.",
            plural(n, "connection", "connections")
        );
        what_you_can_do = "Use OS firewall or network egress rules to block direct outbound traffic from apps that ignore HTTP_PROXY/HTTPS_PROXY.".into();
    }

    // Never grade an app "safe" when one or more servers blocked traffic inspection.
    if !tls_blocked_hosts.is_empty() && grade_level == "safe" {
        let n = tls_blocked_hosts.len();
        grade_level = "watch".into();
        grade_label = "Partly Hidden".into();
        bottom_line.push_str(&format!(
            " However, {n} {} blocked inspection, so what they received is unknown.",
            plural(n, "server", "servers")
        ));
        what_you_can_do = "Some servers refused inspection. Block those domains in your firewall if you want to prevent unreadable outbound traffic.".into();
    }

    if truncated_records > 0 {
        if grade_level == "safe" {
            grade_level = "watch".into();
            grade_label = "Incomplete Capture".into();
            what_you_can_do = "Capture hit its safety limit and omitted some requests. Re-run with a shorter test to inspect everything.".into();
        }
        if !truncation_mentioned {
            bottom_line.push_str(&format!(
                " Note: {truncated_records} additional {} omitted after hitting the capture safety limit.",
                plural(truncated_records, "request was", "requests were")
            ));
        }
    }

    if !partial_suffix.is_empty()
        && grade_label != "Partly Hidden"
        && grade_label != "Incomplete Capture"
        && grade_label != "Blocked Inspection"
        && grade_label != "Uninspected Connections"
        && !grade_label.ends_with(partial_suffix)
    {
        grade_label.push_str(partial_suffix);
        if truncated_records == 0 {
            bottom_line.push_str(" Note: part of the test exited early, so additional activity may not have been captured.");
        }
    }

    let (privacy_score, privacy_grade, score_provisional, score_breakdown) = compute_privacy_score(
        health,
        non_tls_degraded,
        inspected_requests,
        interrupted_connects,
        truncated_records,
        inspected_domains,
        tls_blocked_hosts,
        bypassed_proxy_endpoints,
        pii,
        hw,
        track,
        usage,
        env_ctx,
    );

    NormalSummary {
        grade_label,
        grade_level,
        privacy_score,
        privacy_grade,
        score_provisional,
        score_breakdown,
        caught_line,
        bottom_line,
        buckets,
        what_you_can_do,
    }
}

pub fn build_telemetry_report(
    manifest: &CaptureManifest,
    records: &[CaptureRecord],
) -> TelemetryReport {
    let mut field_map: BTreeMap<String, FieldAcc> = BTreeMap::new();
    let mut endpoint_map: BTreeMap<String, EndpointAcc> = BTreeMap::new();
    let mut domain_map: BTreeMap<String, DomainAcc> = BTreeMap::new();
    let mut tls_blocked_set: BTreeSet<String> = BTreeSet::new();
    let mut interrupted_connects = 0usize;
    let mut failed_uploads = 0usize;
    let mut inspected_requests = 0usize;
    let mut blocked_requests = 0usize;
    let mut inspected_hosts: BTreeSet<String> = BTreeSet::new();

    for rec in records {
        // Count shutdown-interrupted CONNECT handshakes BEFORE endpoint/domain aggregation so
        // an incomplete handshake never pollutes telemetry status or contacted-domain totals.
        let outcome = rec.outcome.unwrap_or_else(|| {
            if is_interrupted_connect(rec) {
                CaptureOutcome::InterruptedConnect
            } else if is_tls_block_error(rec.error.as_deref()) {
                CaptureOutcome::TlsBlocked
            } else if is_capture_upload_error(rec.error.as_deref()) {
                CaptureOutcome::UploadFailed
            } else {
                CaptureOutcome::Inspected
            }
        });
        if outcome == CaptureOutcome::InterruptedConnect {
            interrupted_connects += 1;
            continue;
        }
        let host_key = normalize_host_key(&rec.host);
        match outcome {
            CaptureOutcome::TlsBlocked => {
                blocked_requests += 1;
                tls_blocked_set.insert(host_key.clone());
            }
            CaptureOutcome::UploadFailed | CaptureOutcome::UnexpectedUpgrade => {
                failed_uploads += 1;
            }
            CaptureOutcome::Inspected => {
                inspected_requests += 1;
                inspected_hosts.insert(host_key.clone());
            }
            CaptureOutcome::InterruptedConnect => unreachable!(),
        }
        let endpoint_key = format!("{} {}://{}{}", rec.method, rec.protocol, host_key, rec.path);
        let raw_body = if rec.request_body_base64.is_empty() {
            Vec::new()
        } else {
            base64::engine::general_purpose::STANDARD
                .decode(&rec.request_body_base64)
                .unwrap_or_default()
        };

        let decoded_body =
            decode_request_body_for_path(&raw_body, &rec.request_headers, Some(&rec.path));
        let decoded_query = decode_query_string(&rec.query);

        let ep = endpoint_map
            .entry(endpoint_key.clone())
            .or_insert_with(|| EndpointAcc {
                key: endpoint_key.clone(),
                method: rec.method.clone(),
                host: host_key.clone(),
                path: rec.path.clone(),
                requests: 0,
                request_bytes: 0,
                formats: BTreeSet::new(),
                encodings: BTreeSet::new(),
                scenarios: BTreeSet::new(),
                processes: BTreeSet::new(),
                fields: BTreeSet::new(),
            });
        ep.requests += 1;
        ep.request_bytes += rec.request_body_bytes;
        ep.formats.insert(decoded_body.format);
        for enc in &decoded_body.encodings {
            ep.encodings.insert(*enc);
        }
        ep.scenarios.insert(rec.scenario.clone());
        if let Some(ref proc_name) = rec.process.name {
            let label = match rec.process.pid {
                Some(pid) => format!("{proc_name} (pid {pid})"),
                None => proc_name.clone(),
            };
            ep.processes.insert(label);
        }

        let dom = domain_map
            .entry(host_key.clone())
            .or_insert_with(|| DomainAcc {
                host: host_key.clone(),
                requests: 0,
                request_bytes: 0,
                endpoints: BTreeSet::new(),
                fields: BTreeSet::new(),
            });
        dom.requests += 1;
        dom.request_bytes += rec.request_body_bytes;
        dom.endpoints.insert(endpoint_key.clone());

        let mut observations = Vec::new();
        if let Some(ref val) = decoded_body.structured {
            extract_fields_from_value(val, "body", "", 0, &mut observations);
        }
        if let Some(ref qval) = decoded_query {
            extract_fields_from_value(qval, "query", "query", 0, &mut observations);
        }
        observations.extend(extract_informative_headers(&rec.request_headers));

        for obs in observations {
            let map_key = format!("{}:{}", obs.source, obs.path);
            let acc = field_map.entry(map_key).or_insert_with(|| FieldAcc {
                path: obs.path.clone(),
                source: obs.source,
                types: BTreeSet::new(),
                occurrences: 0,
                samples: Vec::new(),
                max_entropy: 0.0,
                saw_credential: false,
                saw_email: false,
                saw_home_path: false,
                hosts: BTreeSet::new(),
                endpoints: BTreeSet::new(),
            });
            acc.types.insert(obs.value_type.to_string());
            acc.occurrences += 1;
            add_sample(&mut acc.samples, &obs.sample);
            if obs.entropy > acc.max_entropy {
                acc.max_entropy = obs.entropy;
            }
            acc.saw_credential |= obs.saw_credential;
            acc.saw_email |= obs.saw_email;
            acc.saw_home_path |= obs.saw_home_path;
            acc.hosts.insert(host_key.clone());
            acc.endpoints.insert(endpoint_key.clone());
            ep.fields.insert(obs.path.clone());
            dom.fields.insert(obs.path);
        }
    }

    let mut fields: Vec<NormalizedField> = field_map
        .into_values()
        .map(|acc| {
            let cls = classify_field_with_signals(
                &acc.path,
                &acc.samples,
                acc.max_entropy,
                acc.saw_credential,
                acc.saw_email,
                acc.saw_home_path,
            );
            NormalizedField {
                path: acc.path,
                source: acc.source.to_string(),
                types: acc.types.into_iter().collect(),
                occurrences: acc.occurrences,
                sample_values: acc.samples,
                max_entropy: acc.max_entropy,
                category: cls.category,
                reason: cls.reason.to_string(),
                hosts: acc.hosts.into_iter().collect(),
                endpoints: acc.endpoints.into_iter().collect(),
            }
        })
        .collect();
    fields.sort_by(|a, b| a.category.cmp(&b.category).then_with(|| a.path.cmp(&b.path)));

    let mut risk_breakdown = BTreeMap::new();
    for cat in FieldRiskCategory::ALL_ORDERED {
        risk_breakdown.insert(cat, 0usize);
    }
    for f in &fields {
        *risk_breakdown.entry(f.category).or_insert(0) += 1;
    }

    let mut endpoints: Vec<EndpointSummary> = endpoint_map
        .into_values()
        .map(|ep| EndpointSummary {
            key: ep.key,
            method: ep.method,
            host: ep.host,
            path: ep.path,
            requests: ep.requests,
            request_bytes: ep.request_bytes,
            formats: ep.formats.into_iter().collect(),
            encodings: ep.encodings.into_iter().collect(),
            scenarios: ep.scenarios.into_iter().collect(),
            processes: ep.processes.into_iter().collect(),
            field_count: ep.fields.len(),
        })
        .collect();
    endpoints.sort_by(|a, b| b.requests.cmp(&a.requests).then_with(|| a.key.cmp(&b.key)));

    let mut domains: Vec<DomainSummary> = domain_map
        .into_values()
        .map(|dom| {
            let info = classify_domain(&dom.host);
            let categories_present: Vec<FieldRiskCategory> = FieldRiskCategory::ALL_ORDERED
                .iter()
                .copied()
                .filter(|cat| {
                    fields
                        .iter()
                        .any(|f| f.category == *cat && f.hosts.iter().any(|h| h == &dom.host))
                })
                .collect();
            DomainSummary {
                host: info.host,
                vendor: info.vendor,
                category: info.category,
                purpose: info.purpose,
                known: info.known,
                requests: dom.requests,
                request_bytes: dom.request_bytes,
                endpoints: dom.endpoints.into_iter().collect(),
                field_count: dom.fields.len(),
                categories_present,
            }
        })
        .collect();
    domains.sort_by(|a, b| b.requests.cmp(&a.requests).then_with(|| a.host.cmp(&b.host)));

    let mut disclosures: Vec<DisclosureItem> = domains
        .iter()
        .map(|dom| {
            let dom_fields: Vec<&NormalizedField> = fields
                .iter()
                .filter(|f| f.hosts.iter().any(|h| h == &dom.host))
                .collect();
            build_disclosure(dom, &dom_fields)
        })
        .collect();
    disclosures.sort_by_key(|d| match d.severity.as_str() {
        "high" => 0,
        "medium" => 1,
        "low" => 2,
        _ => 3,
    });

    let telemetry_domains = domains
        .iter()
        .filter(|d| d.category.is_telemetry_like())
        .count();
    let user_id_count = *risk_breakdown
        .get(&FieldRiskCategory::UserIdentity)
        .unwrap_or(&0);
    let fp_count = *risk_breakdown
        .get(&FieldRiskCategory::DeviceFingerprint)
        .unwrap_or(&0);

    let telemetry_status = if inspected_requests == 0 {
        if manifest.truncated_records > 0
            || interrupted_connects > 0
            || failed_uploads > 0
            || !manifest.bypassed_proxy_endpoints.is_empty()
        {
            TelemetryStatus::Incomplete
        } else if blocked_requests > 0 {
            TelemetryStatus::Minimal
        } else {
            TelemetryStatus::Silent
        }
    } else if telemetry_domains >= 2
        || user_id_count > 0
        || (telemetry_domains >= 1 && fields.len() >= 20)
    {
        TelemetryStatus::Heavy
    } else if telemetry_domains >= 1 || fp_count > 0 {
        TelemetryStatus::Active
    } else {
        TelemetryStatus::Minimal
    };

    let (mut health, mut health_notes) = evaluate_run_health(&manifest.scenarios);
    if manifest.truncated_records > 0 {
        if health == RunHealth::Ok {
            health = RunHealth::Degraded;
        }
        health_notes.push(format!(
            "Capture hit its safety limit and omitted {} {}; results are incomplete.",
            manifest.truncated_records,
            plural(manifest.truncated_records, "record", "records")
        ));
    }
    if interrupted_connects > 0 {
        if health == RunHealth::Ok {
            health = RunHealth::Degraded;
        }
        health_notes.push(format!(
            "{interrupted_connects} outbound TLS {} interrupted during proxy shutdown before completing.",
            plural(interrupted_connects, "connection was", "connections were")
        ));
    }
    if failed_uploads > 0 {
        if health == RunHealth::Ok {
            health = RunHealth::Degraded;
        }
        health_notes.push(format!(
            "{failed_uploads} outbound {} failed or timed out before body capture completed; results may be incomplete.",
            plural(failed_uploads, "request", "requests")
        ));
    }
    let non_tls_degraded = health != RunHealth::Ok;
    let tls_blocked_hosts: Vec<String> = tls_blocked_set.into_iter().collect();
    if !tls_blocked_hosts.is_empty() {
        if health == RunHealth::Ok {
            health = RunHealth::Degraded;
        }
        health_notes.push(format!(
            "TLS inspection was blocked or failed for {} {}; payloads sent there could not be inspected.",
            tls_blocked_hosts.len(),
            plural(tls_blocked_hosts.len(), "host", "hosts")
        ));
    }
    let bypassed_proxy_endpoints = manifest.bypassed_proxy_endpoints.clone();
    if !bypassed_proxy_endpoints.is_empty() {
        if health == RunHealth::Ok {
            health = RunHealth::Degraded;
        }
        let sample = bypassed_proxy_endpoints
            .iter()
            .take(5)
            .map(|ep| ep.display_endpoint())
            .collect::<Vec<_>>()
            .join(", ");
        health_notes.push(format!(
            "Detected {} direct outbound {} that bypassed the proxy ({sample}); those payloads could not be inspected.",
            bypassed_proxy_endpoints.len(),
            plural(bypassed_proxy_endpoints.len(), "connection", "connections")
        ));
    } else if manifest.clean_room.os_container {
        health_notes.push(
            "Container sandbox mode: host PID-tree proxy-bypass detection is unavailable; enforce container egress rules to block direct connections.".to_string(),
        );
    }
    let inspected_domains: Vec<DomainSummary> = domains
        .iter()
        .filter(|d| inspected_hosts.contains(d.host.as_str()))
        .cloned()
        .collect();
    let normal_summary = build_normal_summary(
        &manifest.app_name,
        health,
        non_tls_degraded,
        inspected_requests,
        blocked_requests,
        interrupted_connects,
        manifest.truncated_records,
        &inspected_domains,
        &fields,
        &tls_blocked_hosts,
        &bypassed_proxy_endpoints,
        &risk_breakdown,
    );

    TelemetryReport {
        schema_version: "1.0".to_string(),
        generated_at: Utc::now().to_rfc3339(),
        run_id: Some(manifest.run_id.clone()),
        app_slug: manifest.app_slug.clone(),
        app_name: manifest.app_name.clone(),
        app_kind: manifest.app_kind,
        version: manifest.version.clone(),
        captured_at: manifest.captured_at.clone(),
        platform: manifest.platform.clone(),
        arch: manifest.arch.clone(),
        proxy_backend: manifest.proxy_backend.clone(),
        scenarios: manifest.scenarios.clone(),
        health,
        health_notes,
        tls_blocked_hosts,
        bypassed_proxy_endpoints,
        opt_out_verification: None,
        summary: ReportSummary {
            total_requests: records.len(),
            total_request_bytes: records.iter().map(|r| r.request_body_bytes).sum(),
            unique_domains: domains.len(),
            telemetry_domains,
            unique_endpoints: endpoints.len(),
            unique_fields: fields.len(),
            telemetry_status,
            risk_breakdown,
        },
        normal_summary,
        disclosures,
        domains,
        endpoints,
        fields,
    }
}

/// Enforces a minimum privacy score threshold (0..=100) for CI privacy gating.
/// Fails closed if the score was withheld (failed or uninspectable capture) or falls below `min_score`.
pub fn enforce_min_score(report: &TelemetryReport, min_score: u8) -> anyhow::Result<()> {
    let ns = &report.normal_summary;
    let ver = crate::version_label(&report.version);
    match ns.privacy_score {
        None => {
            let reason = ns
                .score_breakdown
                .first()
                .map(String::as_str)
                .unwrap_or("capture did not produce an inspectable privacy score");
            anyhow::bail!(
                "Privacy score gate failed for {} {ver}: score withheld ({reason}); required >= {min_score}/100",
                report.app_name,
            );
        }
        Some(score) if score < min_score => {
            let star = if ns.score_provisional { "*" } else { "" };
            let reasons = if ns.score_breakdown.is_empty() {
                String::new()
            } else {
                format!(" [{}]", ns.score_breakdown.join("; "))
            };
            anyhow::bail!(
                "Privacy score gate failed for {} {ver}: got {score}{star}/100 ({}) < required {min_score}/100{reasons}",
                report.app_name,
                ns.privacy_grade
            );
        }
        Some(_) => Ok(()),
    }
}
