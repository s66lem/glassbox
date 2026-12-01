use crate::decoder::normalizer::{is_credential_path, is_redacted_sample};
use crate::types::FieldRiskCategory;
use regex::{Regex, RegexSet};
use std::sync::OnceLock;

pub struct FieldClassification {
    pub category: FieldRiskCategory,
    pub reason: &'static str,
}

struct CompiledFieldRules {
    set: RegexSet,
    meta: Vec<(FieldRiskCategory, &'static str)>,
}

fn uuid_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$").unwrap()
    })
}

pub(crate) fn email_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    // Match standalone or embedded emails (e.g. `Jane <jane@example.com>`, `mailto:jane@example.com`),
    // while requiring an alphabetic TLD (2..=24) so package versions like `lodash@4.17.21` never match.
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:^|[\s<:\x22'(\[,;=])([A-Za-z0-9.!#$%&'*+/=?^_`{|}~-]+@[A-Za-z0-9-]+(?:\.[A-Za-z0-9-]+)*\.[A-Za-z]{2,24})(?:$|[\s>:\x22'\)\],;])")
            .unwrap()
    })
}

pub(crate) fn home_path_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)(?:/Users/[^/\s]+|/home/[^/\s]+|[A-Za-z]:[/\\]Users[/\\][^/\\\s]+)").unwrap()
    })
}

fn url_or_iso_timestamp_re() -> &'static Regex {
    static RE: OnceLock<Regex> = OnceLock::new();
    RE.get_or_init(|| {
        Regex::new(r"(?i)^(?:https?://|wss?://|\d{4}-\d{2}-\d{2}[T ]\d{2}:\d{2}:\d{2})").unwrap()
    })
}

fn compiled_field_rules() -> &'static CompiledFieldRules {
    static RULES: OnceLock<CompiledFieldRules> = OnceLock::new();
    RULES.get_or_init(|| {
        let specs: &[(&str, FieldRiskCategory, &str)] = &[
            (
                r"(?i)(^|[._-])enduser\.id([._-]|$)",
                FieldRiskCategory::UserIdentity,
                "Collects an end-user identifier",
            ),
            (
                r"(?i)(^|[._-])(email|e_mail|user_?email|author_?email)([._-]|$)",
                FieldRiskCategory::UserIdentity,
                "Collects an email address",
            ),
            (
                r"(?i)(^|[._-])(user_?name|username|account_?id|user_?id|org_?id|github_?user|git_?user)([._-]|$)",
                FieldRiskCategory::UserIdentity,
                "Collects a user or account identifier",
            ),
            (
                r"(?i)(^|[._-])(home_?dir|cwd|working_?dir|file_?path|project_?path)([._-]|$)",
                FieldRiskCategory::UserIdentity,
                "May expose local filesystem paths or usernames",
            ),
            (
                r"(?i)(^|[._-])(host|device)\.id([._-]|$)",
                FieldRiskCategory::DeviceFingerprint,
                "Transmits a persistent host or device identifier",
            ),
            (
                r"(?i)(^|[._-])(machine_?id|device_?id|hardware_?id|hw_?id|hwid|signature|mac_?addr|host_?name|hostname|computer_?name)([._-]|$)",
                FieldRiskCategory::DeviceFingerprint,
                "Transmits a persistent machine or device fingerprint",
            ),
            (
                r"(?i)(^|[._-])(cpu|cpus|cpu_?count|cpu_?model|cpu_?speed|cores|memory|memory_?in_?mb|mem_?total|ram|gpu|screen|resolution|display|docker|is_?docker|is_?wsl|vm|chassis)([._-]|$)",
                FieldRiskCategory::DeviceFingerprint,
                "Collects hardware or virtualization fingerprinting traits",
            ),
            (
                r"(?i)(^|[._-])(anonymous_?id|anon_?id|distinct_?id|client_?id|visitor_?id|installation_?id|install_?id|telemetry_?id|device_?uuid|cid)([._-]|$)",
                FieldRiskCategory::SessionTracking,
                "Transmits a persistent cross-run tracking identifier",
            ),
            (
                r"(?i)(^|[._-])(session_?id|npm-session|trace_?id|traceparent|span_?id|run_?id|request_?id|correlation_?id|event_?id|client_?event_?id|previous_?client_?event_?id)([._-]|$)",
                FieldRiskCategory::SessionTracking,
                "Correlates requests via a session or trace identifier",
            ),
            (
                r"(?i)(^|[._-])(command|cli_?command|npm-command|subcommand|event|event_?name|action|operation|feature|features|flag|flags|experiment|schema_?hash|schema_?providers|schema_?generators_?providers|project_?hash|project_?id|anonymous_?project_?id|cli_?path_?hash|repo_?hash|package_?manager|generator|provider|binary_?targets|error|exception|stack|duration|elapsed|exit_?code|success|failed)([._-]|$)",
                FieldRiskCategory::UsageBehavior,
                "Reports commands run, feature usage, or project metadata",
            ),
            (
                r"(?i)(^|[._-])(host\.arch|os\.(type|version)|service\.name|telemetry\.sdk)([._-]|$)",
                FieldRiskCategory::EnvironmentContext,
                "Identifies the host environment, service, or telemetry SDK",
            ),
            (
                r"(?i)(^|[._-])(os|os_?name|os_?version|os_?release|system_?platform|system_?release|system_?architecture|platform|arch|architecture|node_?version|runtime|version|cli_?version|cli_?install_?type|app_?version|astro_?version|checkpoint_?version|product|sdk|locale|language|lang|timezone|tz|local_?timestamp|ci|ci_?name|npm-in-ci|is_?ci|is_?tty|shell|editor|ide|user-agent|distro)([._-]|$)",
                FieldRiskCategory::EnvironmentContext,
                "Reports OS, runtime, CI, timezone, or application version metadata",
            ),
            (
                r"(?i)(^|[._-])(ip|ip_?addr|referer|origin|baggage|proxy|host)([._-]|$)",
                FieldRiskCategory::NetworkMetadata,
                "Carries network or HTTP routing metadata",
            ),
        ];

        let patterns: Vec<&str> = specs.iter().map(|s| s.0).collect();
        let meta = specs.iter().map(|s| (s.1, s.2)).collect();
        CompiledFieldRules {
            set: RegexSet::new(patterns).unwrap(),
            meta,
        }
    })
}

pub fn classify_field(
    field_path: &str,
    samples: &[String],
    max_entropy: f64,
) -> FieldClassification {
    classify_field_with_signals(field_path, samples, max_entropy, false, false, false)
}

pub(crate) fn classify_field_with_signals(
    field_path: &str,
    samples: &[String],
    max_entropy: f64,
    saw_credential: bool,
    saw_email: bool,
    saw_home_path: bool,
) -> FieldClassification {
    if is_credential_path(field_path)
        || saw_credential
        || samples.iter().any(|sample| is_redacted_sample(sample))
    {
        return FieldClassification {
            category: FieldRiskCategory::UserIdentity,
            reason: "Transmits authentication credentials or a secret",
        };
    }

    if saw_email || samples.iter().any(|s| email_re().is_match(s)) {
        return FieldClassification {
            category: FieldRiskCategory::UserIdentity,
            reason: "Value matches an email address pattern",
        };
    }
    if saw_home_path || samples.iter().any(|s| home_path_re().is_match(s)) {
        return FieldClassification {
            category: FieldRiskCategory::UserIdentity,
            reason: "Value contains a local user home directory path",
        };
    }

    let rules = compiled_field_rules();
    if let Some(idx) = rules.set.matches(field_path).iter().next() {
        let (category, reason) = rules.meta[idx];
        return FieldClassification { category, reason };
    }

    for s in samples {
        if uuid_re().is_match(s) {
            return FieldClassification {
                category: FieldRiskCategory::SessionTracking,
                reason: "Value is a UUID identifier",
            };
        }
        if s.len() >= 24
            && s.len() <= 128
            && !s.chars().any(char::is_whitespace)
            && !url_or_iso_timestamp_re().is_match(s)
            && max_entropy >= 3.6
        {
            return FieldClassification {
                category: FieldRiskCategory::SessionTracking,
                reason: "High-entropy opaque token or identifier",
            };
        }
    }

    FieldClassification {
        category: FieldRiskCategory::Other,
        reason: "General payload field",
    }
}
