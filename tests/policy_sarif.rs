use base64::{engine::general_purpose::STANDARD, Engine as _};
use glassbox::classifier::disclosure::build_telemetry_report;
use glassbox::policy::{evaluate_policy, load_policy, PolicyEvaluation, PrivacyPolicy};
use glassbox::sarif::{build_sarif_log, write_sarif};
use glassbox::types::{
    CaptureManifest, CaptureRecord, FieldRiskCategory, RunHealth, TelemetryReport,
};
use serde::Serialize;
use serde_json::{json, Value};
use std::fs;
use std::path::Path;
use std::process::Command;

fn manifest(version: &str) -> CaptureManifest {
    serde_json::from_value(json!({
        "schemaVersion": "1.0", "runId": format!("test-{version}"),
        "appSlug": "demo", "appName": "Demo", "appKind": "cli", "version": version,
        "capturedAt": "2026-01-01T00:00:00Z", "platform": "test", "arch": "test",
        "runtime": "test", "proxyBackend": "test", "tlsMode": "ca_verified",
        "cleanRoom": {"isolatedHome": true, "caFingerprintSha256": "test"},
        "scenarios": [], "totalRequests": 0, "totalRequestBytes": 0,
        "recordsFile": "records.jsonl"
    }))
    .unwrap()
}

fn record(host: &str, body: Value) -> CaptureRecord {
    let body = serde_json::to_vec(&body).unwrap();
    serde_json::from_value(json!({
        "id": host, "timestamp": "2026-01-01T00:00:00Z", "elapsedMs": 0, "scenario": "audit",
        "protocol": "https", "method": "POST", "url": format!("https://{host}/ingest"),
        "host": host, "port": 443, "path": "/ingest", "query": "",
        "requestHeaders": {"content-type": "application/json"},
        "requestBodyBase64": STANDARD.encode(&body), "requestBodyBytes": body.len(),
        "responseStatus": 200, "durationMs": 0, "process": {"source": "test"}
    }))
    .unwrap()
}

fn observed_report(version: &str) -> TelemetryReport {
    build_telemetry_report(
        &manifest(version),
        &[
            record(
                "ingest.sentry.io",
                json!({
                    "user": {"email": "private-value@example.com"},
                    "machine_id": "fingerprint",
                    "distinct_id": "550e8400-e29b-41d4-a716-446655440000",
                    "event": "app_open"
                }),
            ),
            record("api.example.com", json!({"event": "app_close"})),
        ],
    )
}

fn violation_rules(eval: &PolicyEvaluation) -> Vec<&str> {
    eval.violations
        .iter()
        .map(|item| item.rule_id.as_str())
        .collect()
}

#[test]
fn policy_loads_camel_case_settings_and_rejects_invalid_scores() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("privacy.json");
    fs::write(&path, "{}").unwrap();
    let empty = load_policy(&path).unwrap();
    assert!(evaluate_policy(&observed_report("1"), &empty).passed);

    fs::write(
        &path,
        r#"{
        "minScore": 100, "requireHealthy": true, "denyTelemetryDomains": true,
        "denyCategories": ["user_identity"], "denyDomains": ["*.sentry.io"],
        "allowDomains": ["api.example.com"], "maxRequests": 1, "maxUniqueDomains": 1
    }"#,
    )
    .unwrap();
    let policy = load_policy(&path).unwrap();
    let result = evaluate_policy(&observed_report("1"), &policy);
    assert!(!result.passed);
    assert_eq!(
        violation_rules(&result),
        [
            "minScore",
            "denyTelemetryDomains",
            "denyCategories",
            "denyDomains",
            "allowDomains",
            "maxRequests",
            "maxUniqueDomains"
        ]
    );
    assert_eq!(
        result.violations[2].category.as_deref(),
        Some("user_identity")
    );
    assert_eq!(
        result.violations[3].host.as_deref(),
        Some("ingest.sentry.io")
    );

    for invalid in ["-1", "101", "256"] {
        fs::write(&path, format!(r#"{{"minScore": {invalid}}}"#)).unwrap();
        assert!(load_policy(&path).is_err());
    }
}

#[test]
fn policy_checks_threshold_boundaries_health_and_withheld_scores() {
    let mut report = observed_report("1");
    report.normal_summary.privacy_score = Some(70);
    let mut policy = PrivacyPolicy {
        min_score: Some(70),
        require_healthy: true,
        max_requests: Some(report.summary.total_requests),
        max_unique_domains: Some(report.summary.unique_domains),
        deny_categories: vec![FieldRiskCategory::Other],
        ..Default::default()
    };
    assert!(evaluate_policy(&report, &policy).passed);

    policy.min_score = Some(71);
    assert_eq!(
        violation_rules(&evaluate_policy(&report, &policy)),
        ["minScore"]
    );
    policy.min_score = Some(0);
    report.normal_summary.privacy_score = None;
    for health in [RunHealth::Degraded, RunHealth::Failed] {
        report.health = health;
        let result = evaluate_policy(&report, &policy);
        assert_eq!(violation_rules(&result), ["minScore", "requireHealthy"]);
        assert!(result.violations[0].message.contains("score withheld"));
        assert!(result.violations[1].message.contains(health.as_str()));
    }
    policy.min_score = None;
    assert_eq!(
        violation_rules(&evaluate_policy(&report, &policy)),
        ["requireHealthy"]
    );
}

#[test]
fn policy_matches_dns_labels_and_checks_tls_blocked_hosts() {
    let mut report = observed_report("1");
    report.tls_blocked_hosts = [
        "INGEST.SENTRY.IO",
        "Deep.Sub.Sentry.IO",
        "SENTRY.IO",
        "not-sentry.io",
        "sentry.io.example.com",
        "Blocked.Example.Com",
    ]
    .map(str::to_owned)
    .to_vec();
    let mut policy = PrivacyPolicy {
        deny_domains: vec!["*.SENTRY.io".into(), "BLOCKED.example.com".into()],
        ..Default::default()
    };
    let denied = evaluate_policy(&report, &policy);
    let hosts: Vec<_> = denied
        .violations
        .iter()
        .map(|item| item.host.as_deref().unwrap())
        .collect();
    assert_eq!(
        hosts,
        [
            "blocked.example.com",
            "deep.sub.sentry.io",
            "ingest.sentry.io"
        ]
    );

    policy.deny_domains.clear();
    policy.allow_domains = [
        "api.EXAMPLE.com",
        "*.sentry.io",
        "not-sentry.io",
        "sentry.io.example.com",
    ]
    .map(str::to_owned)
    .to_vec();
    let rejected = evaluate_policy(&report, &policy);
    let hosts: Vec<_> = rejected
        .violations
        .iter()
        .map(|item| item.host.as_deref().unwrap())
        .collect();
    assert_eq!(hosts, ["blocked.example.com", "sentry.io"]);
    policy
        .allow_domains
        .extend(["sentry.io".into(), "blocked.example.com".into()]);
    assert!(evaluate_policy(&report, &policy).passed);
}

#[test]
fn sarif_emits_deterministic_rules_results_and_context() {
    let mut report = observed_report("1");
    report.health = RunHealth::Degraded;
    report.health_notes = vec!["Capture was interrupted".into()];
    report.tls_blocked_hosts = vec!["blocked.example.com".into(), "another.example.com".into()];
    let policy = PrivacyPolicy {
        deny_domains: vec!["*.sentry.io".into()],
        deny_categories: vec![FieldRiskCategory::UserIdentity],
        ..Default::default()
    };
    let evaluation = evaluate_policy(&report, &policy);
    let sarif = build_sarif_log(&report, Some(&evaluation));
    assert_eq!(
        sarif["$schema"],
        "https://json.schemastore.org/sarif-2.1.0.json"
    );
    assert_eq!(sarif["version"], "2.1.0");
    let run = &sarif["runs"][0];
    let driver = &run["tool"]["driver"];
    assert_eq!(driver["name"], "Glassbox");
    assert_eq!(driver["version"], env!("CARGO_PKG_VERSION"));
    let rules: Vec<_> = driver["rules"]
        .as_array()
        .unwrap()
        .iter()
        .map(|rule| rule["id"].as_str().unwrap())
        .collect();
    assert_eq!(
        rules,
        ["GB001", "GB002", "GB003", "GB004", "GB005", "GB006", "GB007", "GB010"]
    );
    let results = run["results"].as_array().unwrap();
    let result_ids: Vec<_> = results
        .iter()
        .map(|result| result["ruleId"].as_str().unwrap())
        .collect();
    assert_eq!(
        result_ids,
        [
            "GB001", "GB002", "GB003", "GB004", "GB004", "GB005", "GB005", "GB006", "GB010",
            "GB010"
        ]
    );
    assert!(results
        .iter()
        .all(|result| !result["message"]["text"].as_str().unwrap().is_empty()));
    assert_eq!(results[0]["level"], "error");
    assert_eq!(results[0]["properties"]["host"], "ingest.sentry.io");
    assert_eq!(results[0]["properties"]["vendor"], "Sentry");
    assert_eq!(
        results[0]["properties"]["score"],
        json!(report.normal_summary.privacy_score)
    );
    assert_eq!(
        results[0]["properties"]["grade"],
        report.normal_summary.privacy_grade
    );
    assert_eq!(
        results[0]["properties"]["samplePaths"],
        json!(["user.email"])
    );
    assert_eq!(results[3]["level"], "note");
    assert_eq!(results[5]["properties"]["host"], "another.example.com");
    assert_eq!(results[7]["level"], "warning");
    assert_eq!(results[8]["properties"]["category"], "user_identity");
    assert_eq!(results[9]["properties"]["policyRuleId"], "denyDomains");
    assert!(!sarif.to_string().contains("private-value@example.com"));
    report.fields.reverse();
    report.domains.reverse();
    report.tls_blocked_hosts.reverse();
    assert_eq!(sarif, build_sarif_log(&report, Some(&evaluation)));

    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("artifacts").join("privacy.sarif");
    write_sarif(&path, &report, Some(&evaluation)).unwrap();
    assert_eq!(
        serde_json::from_slice::<Value>(&fs::read(&path).unwrap()).unwrap(),
        sarif
    );
}

fn write_json(path: &Path, value: &impl Serialize) {
    fs::write(path, serde_json::to_vec(value).unwrap()).unwrap();
}

#[test]
fn decode_writes_sarif_before_policy_failure() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let capture = manifest("1");
    write_json(&root.join("manifest.json"), &capture);
    write_json(
        &root.join(&capture.records_file),
        &record("ingest.sentry.io", json!({"event": "app_open"})),
    );
    write_json(
        &root.join("policy.json"),
        &json!({"denyTelemetryDomains": true, "maxRequests": 0}),
    );
    let output = Command::new(env!("CARGO_BIN_EXE_glassbox"))
        .current_dir(root)
        .args([
            "--data-dir",
            "workspace",
            "decode",
            "manifest.json",
            "--policy",
            "policy.json",
            "--sarif",
            "out/report.sarif",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("[policy] denyTelemetryDomains"), "{stderr}");
    assert!(stderr.contains("[policy] maxRequests"), "{stderr}");
    let sarif: Value =
        serde_json::from_slice(&fs::read(root.join("out/report.sarif")).unwrap()).unwrap();
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert_eq!(
        results
            .iter()
            .filter(|result| result["ruleId"] == "GB010")
            .count(),
        2
    );
}

#[test]
fn audit_writes_sarif_before_score_gate_failure() {
    let dir = tempfile::tempdir().unwrap();
    let bin = env!("CARGO_BIN_EXE_glassbox");
    let output = Command::new(bin)
        .current_dir(dir.path())
        .args([
            "--data-dir",
            "workspace",
            "audit",
            "--min-score",
            "0",
            "--sarif",
            "audit.sarif",
            "--",
            bin,
            "unknown-subcommand",
        ])
        .output()
        .unwrap();
    assert!(!output.status.success());
    let stderr = String::from_utf8_lossy(&output.stderr);
    assert!(stderr.contains("score withheld"), "{stderr}");
    let sarif: Value =
        serde_json::from_slice(&fs::read(dir.path().join("audit.sarif")).unwrap()).unwrap();
    assert_eq!(sarif["runs"][0]["results"][0]["ruleId"], "GB006");
    assert_eq!(sarif["runs"][0]["results"][0]["level"], "error");
}

#[test]
fn diff_cli_gates_regression_and_inconclusive_after_saving() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let baseline = build_telemetry_report(&manifest("1"), &[]);
    let regression = observed_report("2");
    let mut inconclusive = build_telemetry_report(&manifest("3"), &[]);
    inconclusive.health = RunHealth::Failed;
    write_json(&root.join("baseline.json"), &baseline);
    write_json(&root.join("regression.json"), &regression);
    write_json(&root.join("inconclusive.json"), &inconclusive);

    for (report, flag, other, verdict) in [
        (
            "regression",
            "--fail-on-regression",
            "--fail-on-inconclusive",
            "privacy_regression",
        ),
        (
            "inconclusive",
            "--fail-on-inconclusive",
            "--fail-on-regression",
            "inconclusive",
        ),
    ] {
        for (suffix, flags, fails) in [
            ("default", vec![], false),
            ("other", vec![other], false),
            ("gated", vec![flag], true),
            ("both", vec![flag, other], true),
        ] {
            let workspace = format!("{report}-{suffix}");
            let output = Command::new(env!("CARGO_BIN_EXE_glassbox"))
                .current_dir(root)
                .args([
                    "--data-dir",
                    &workspace,
                    "diff",
                    "baseline.json",
                    &format!("{report}.json"),
                ])
                .args(flags)
                .output()
                .unwrap();
            let stderr = String::from_utf8_lossy(&output.stderr);
            assert_eq!(output.status.success(), !fails, "{stderr}");
            if fails {
                assert!(stderr.contains(flag), "{stderr}");
            }
            let paths: Vec<_> = fs::read_dir(root.join(&workspace).join("data/diffs/demo"))
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect();
            let diff_path = paths
                .iter()
                .find(|path| path.extension().unwrap() == "json")
                .unwrap();
            let diff: Value = serde_json::from_slice(&fs::read(diff_path).unwrap()).unwrap();
            assert_eq!(diff["verdict"], verdict);
            assert!(diff_path.with_extension("md").is_file());
        }
    }
}

#[test]
fn policy_fails_closed_on_unknown_fields_bad_wildcards_and_trailing_dots_and_sarif_has_locations() {
    // Unknown field typo must fail deserialization instead of silently failing open.
    let bad_json = r#"{"min_score": 80}"#;
    assert!(serde_json::from_str::<PrivacyPolicy>(bad_json).is_err());

    // Invalid wildcard patterns fail validation.
    let mut bad_wild = PrivacyPolicy::default();
    bad_wild.deny_domains.push("*".into());
    assert!(bad_wild.validate().is_err());
    bad_wild.deny_domains = vec!["api.*.example.com".into()];
    assert!(bad_wild.validate().is_err());

    // Trailing-dot FQDN matches denyDomains cleanly.
    let mut mf = manifest("1.0.0");
    mf.app_slug = "dot-app".into();
    mf.app_name = "Dot App".into();
    let rec: CaptureRecord = serde_json::from_value(json!({
        "id": "1",
        "timestamp": "2026-01-01T00:00:00Z",
        "elapsedMs": 1,
        "scenario": "audit",
        "protocol": "https",
        "method": "POST",
        "url": "https://o1.ingest.sentry.io./api/1/envelope/",
        "host": "o1.ingest.sentry.io.",
        "port": 443,
        "path": "/api/1/envelope/",
        "query": "",
        "requestHeaders": {"content-type": "application/json"},
        "requestBodyBase64": STANDARD.encode(b"{\"email\":\"a@b.com\"}"),
        "requestBodyBytes": 19,
        "responseStatus": 200,
        "durationMs": 5,
        "process": {"pid": 1, "name": "dot-app", "source": "test"}
    }))
    .unwrap();
    let report = build_telemetry_report(&mf, &[rec]);
    let policy = PrivacyPolicy {
        deny_domains: vec!["*.sentry.io".into()],
        ..Default::default()
    };
    let eval = evaluate_policy(&report, &policy);
    assert!(!eval.passed);
    assert!(eval.violations.iter().any(|v| v.rule_id == "denyDomains"));

    // Every SARIF result must carry locations[].physicalLocation.artifactLocation.uri for GitHub Code Scanning.
    let sarif = build_sarif_log(&report, Some(&eval));
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    assert!(!results.is_empty());
    for res in results {
        let uri = res["locations"][0]["physicalLocation"]["artifactLocation"]["uri"]
            .as_str()
            .unwrap();
        assert_eq!(uri, "data/reports/dot-app/1.0.0.json");
    }
}
