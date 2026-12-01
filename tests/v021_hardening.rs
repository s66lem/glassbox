use base64::{engine::general_purpose::STANDARD, Engine as _};
use glassbox::classifier::disclosure::build_telemetry_report;
use glassbox::classifier::domains::classify_domain;
use glassbox::diff::engine::diff_telemetry_reports;
use glassbox::policy::{evaluate_policy, PrivacyPolicy};
use glassbox::sarif::build_sarif_log;
use glassbox::site::{
    build_static_site, publish_diff, publish_report, verify_published_site,
};
use glassbox::types::{
    CaptureManifest, CaptureRecord, DiffVerdict, DomainCategory, FieldRiskCategory, RunHealth,
    TelemetryReport,
};
use serde_json::{json, Value};
use std::collections::BTreeSet;
use std::fs;
use std::process::Command;

fn sample_manifest(slug: &str, version: &str) -> CaptureManifest {
    serde_json::from_value(json!({
        "schemaVersion": "1.0",
        "runId": format!("run-{slug}-{version}"),
        "appSlug": slug,
        "appName": "Demo App",
        "appKind": "cli",
        "version": version,
        "capturedAt": "2026-12-01T00:00:00Z",
        "platform": "windows",
        "arch": "x86_64",
        "runtime": "test",
        "proxyBackend": "builtin-rust-mitm",
        "tlsMode": "ca_verified",
        "cleanRoom": {"isolatedHome": true, "caFingerprintSha256": "abc"},
        "scenarios": [],
        "totalRequests": 0,
        "totalRequestBytes": 0,
        "recordsFile": "records.jsonl"
    }))
    .unwrap()
}

fn json_record(host: &str, path: &str, query: &str, headers: Value, body: Value) -> CaptureRecord {
    let bytes = serde_json::to_vec(&body).unwrap();
    let url = if query.is_empty() {
        format!("https://{host}{path}")
    } else {
        format!("https://{host}{path}?{query}")
    };
    serde_json::from_value(json!({
        "id": format!("rec-{host}-{path}"),
        "timestamp": "2026-12-01T00:00:00Z",
        "elapsedMs": 10,
        "scenario": "audit",
        "protocol": "https",
        "method": "POST",
        "url": url,
        "host": host,
        "port": 443,
        "path": path,
        "query": query,
        "requestHeaders": headers,
        "requestBodyBase64": STANDARD.encode(&bytes),
        "requestBodyBytes": bytes.len(),
        "responseStatus": 200,
        "durationMs": 5,
        "process": {"pid": 1, "name": "demo", "source": "test"}
    }))
    .unwrap()
}

#[test]
fn trailing_dot_fqdn_is_normalized_and_scored_accurately() {
    let rec = json_record(
        "o1.ingest.sentry.io.",
        "/api/1/envelope/",
        "",
        json!({"content-type": "application/json"}),
        json!({"user": {"email": "alice@example.com"}}),
    );
    let report = build_telemetry_report(&sample_manifest("dot-fqdn", "1.0.0"), &[rec]);
    assert_ne!(report.normal_summary.grade_label, "Quiet");
    assert_ne!(report.normal_summary.privacy_score, Some(100));
    assert_eq!(report.domains.len(), 1);
    assert_eq!(report.domains[0].host, "o1.ingest.sentry.io");
    assert_eq!(report.disclosures.len(), 1);
    assert_eq!(report.disclosures[0].host, "o1.ingest.sentry.io");
}

#[test]
fn classifier_eliminates_false_positives_and_catches_windows_paths_and_datadog() {
    let dd = classify_domain("browser-intake-datadoghq.com");
    assert_eq!(dd.vendor, "Datadog");
    assert_eq!(dd.category, DomainCategory::Telemetry);

    let rec = json_record(
        "api.example.com",
        "/v1/check",
        "",
        json!({"content-type": "application/json"}),
        json!({
            "dep": "lodash@4.17.21",
            "pkg": "prisma@5.19.0",
            "homepage": "https://example.com/docs/v1/guides/getting-started-2026",
            "timestamp": "2026-12-01T14:22:33.123456Z",
            "winPath": "C:/Users/alice/projects/demo",
            "authNote": "Basic Authentication",
            "authErr": "Bearer authentication failed"
        }),
    );
    let report = build_telemetry_report(&sample_manifest("fp-check", "1.0.0"), &[rec]);

    let by_path = |p: &str| report.fields.iter().find(|f| f.path == p);

    let dep = by_path("dep").expect("dep field");
    assert_ne!(dep.category, FieldRiskCategory::UserIdentity);
    let pkg = by_path("pkg").expect("pkg field");
    assert_ne!(pkg.category, FieldRiskCategory::UserIdentity);

    let homepage = by_path("homepage").expect("homepage field");
    assert_ne!(homepage.category, FieldRiskCategory::SessionTracking);
    let ts = by_path("timestamp").expect("timestamp field");
    assert_ne!(ts.category, FieldRiskCategory::SessionTracking);

    let win_path = by_path("winPath").expect("winPath field");
    assert_eq!(win_path.category, FieldRiskCategory::UserIdentity);

    // Benign prose mentioning Basic/Bearer must not be redacted or treated as credentials.
    let note = by_path("authNote").expect("authNote field");
    assert_ne!(note.category, FieldRiskCategory::UserIdentity);
    assert_eq!(note.sample_values[0], "Basic Authentication");

    let err_fld = by_path("authErr").expect("authErr field");
    assert_ne!(err_fld.category, FieldRiskCategory::UserIdentity);
    assert_eq!(err_fld.sample_values[0], "Bearer authentication failed");
}

#[test]
fn redacts_bare_token_url_userinfo_and_flattens_otlp_kvlist_and_bytes() {
    let rec = json_record(
        "collector.example.com",
        "/v1/traces",
        "token=synthetic_tok_9876543210",
        json!({
            "content-type": "application/json",
            "x-custom-token": "synthetic_hdr_1122334455"
        }),
        json!({
            "dsn": "https://synthUser:synthPass99@o1.ingest.sentry.io/42",
            "redirect": "https://app.example.com/cb#access_token=synth_frag_abcdef12345",
            "resourceSpans": [{
                "resource": {
                    "attributes": [
                        {
                            "key": "custom.map",
                            "value": {
                                "kvlistValue": {
                                    "values": [
                                        {"key": "env", "value": {"stringValue": "prod"}}
                                    ]
                                }
                            }
                        },
                        {
                            "key": "raw.blob",
                            "value": {
                                "bytesValue": "aGVsbG8="
                            }
                        }
                    ]
                }
            }]
        }),
    );
    let report = build_telemetry_report(&sample_manifest("redact-otlp", "1.0.0"), &[rec]);
    let dumped = serde_json::to_string(&report).unwrap();
    assert!(!dumped.contains("synthetic_tok_9876543210"));
    assert!(!dumped.contains("synthetic_hdr_1122334455"));
    assert!(!dumped.contains("synthPass99"));
    assert!(!dumped.contains("synth_frag_abcdef12345"));

    assert!(report.fields.iter().any(|f| f.path == "otel.custom.map.env"));
    assert!(report.fields.iter().any(|f| f.path == "otel.raw.blob"));
}

#[test]
fn diff_detects_sensitive_field_host_expansion_as_regression() {
    let v1 = build_telemetry_report(
        &sample_manifest("expand", "1.0.0"),
        &[json_record(
            "api.example.com",
            "/v1/profile",
            "",
            json!({"content-type": "application/json"}),
            json!({"user": {"email": "alice@example.com"}}),
        )],
    );
    let v2 = build_telemetry_report(
        &sample_manifest("expand", "2.0.0"),
        &[
            json_record(
                "api.example.com",
                "/v1/profile",
                "",
                json!({"content-type": "application/json"}),
                json!({"user": {"email": "alice@example.com"}}),
            ),
            json_record(
                "events.other-service.example",
                "/v1/events",
                "",
                json!({"content-type": "application/json"}),
                json!({"user": {"email": "alice@example.com"}}),
            ),
        ],
    );
    let diff = diff_telemetry_reports(&v1, &v2);
    assert_eq!(diff.verdict, DiffVerdict::PrivacyRegression);
    assert!(
        diff.highlights
            .iter()
            .any(|h| h.contains("events.other-service.example") && h.contains("user.email")),
        "expected host expansion highlight, got {:?}",
        diff.highlights
    );
}

#[test]
fn policy_enforces_tls_blocked_provisional_and_domain_pattern_validation_and_sarif_fingerprints() {
    // Reject URLs, ports, paths, and whitespace in domain policy patterns.
    for bad in [
        "https://sentry.io",
        "sentry.io/api",
        "sentry.io:443",
        "sentry .io",
    ] {
        let p = PrivacyPolicy {
            deny_domains: vec![bad.into()],
            ..Default::default()
        };
        assert!(p.validate().is_err(), "expected {bad} to fail validation");
    }

    // TLS-blocked record degrades health and trips requireHealthy, denyTlsBlocked, and denyProvisional.
    let inspected = json_record(
        "api.example.com",
        "/v1/ping",
        "",
        json!({"content-type": "application/json"}),
        json!({"event": "ping"}),
    );
    let blocked: CaptureRecord = serde_json::from_value(json!({
        "id": "blk-1",
        "timestamp": "2026-12-01T00:00:00Z",
        "elapsedMs": 12,
        "scenario": "audit",
        "protocol": "https",
        "method": "CONNECT",
        "url": "https://pinned.example.com.",
        "host": "pinned.example.com.",
        "port": 443,
        "path": "/",
        "query": "",
        "requestHeaders": {},
        "requestBodyBase64": "",
        "requestBodyBytes": 0,
        "durationMs": 4,
        "error": "TLS handshake failed: unknown ca",
        "process": {"pid": 1, "name": "demo", "source": "test"}
    }))
    .unwrap();
    let report = build_telemetry_report(&sample_manifest("tls-pol", "1.0.0"), &[inspected, blocked]);
    assert_eq!(report.health, RunHealth::Degraded);
    assert_eq!(report.tls_blocked_hosts, vec!["pinned.example.com"]);
    assert!(report.normal_summary.score_provisional);

    let policy = PrivacyPolicy {
        require_healthy: true,
        deny_tls_blocked: true,
        deny_provisional: true,
        ..Default::default()
    };
    let eval = evaluate_policy(&report, &policy);
    assert!(!eval.passed);
    let rules: Vec<&str> = eval.violations.iter().map(|v| v.rule_id.as_str()).collect();
    assert!(rules.contains(&"requireHealthy"));
    assert!(rules.contains(&"denyTlsBlocked"));
    assert!(rules.contains(&"denyProvisional"));

    // SARIF includes region.startLine=1 and unique partialFingerprints per finding.
    let sarif = build_sarif_log(&report, Some(&eval));
    let results = sarif["runs"][0]["results"].as_array().unwrap();
    let mut fps = BTreeSet::new();
    for res in results {
        assert_eq!(res["locations"][0]["physicalLocation"]["region"]["startLine"], 1);
        let fp = res["partialFingerprints"]["glassbox/v1"]
            .as_str()
            .expect("partialFingerprints.glassbox/v1");
        assert!(fps.insert(fp.to_string()), "duplicate fingerprint: {fp}");
    }
}

#[test]
fn cli_supports_slug_diff_decode_min_score_sarif_collision_guard_and_lenient_list() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let bin = env!("CARGO_BIN_EXE_glassbox");

    let v1 = build_telemetry_report(&sample_manifest("demo", "1.0.0"), &[]);
    let v2 = build_telemetry_report(
        &sample_manifest("demo", "2.0.0"),
        &[json_record(
            "ingest.sentry.io",
            "/api/1/envelope/",
            "",
            json!({"content-type": "application/json"}),
            json!({"user": {"email": "alice@example.com"}}),
        )],
    );
    publish_report(root, &v1, false, None).unwrap();
    let v2_path = publish_report(root, &v2, false, None).unwrap();

    // Corrupt JSON file in data/reports/ should warn, not abort `glassbox list`.
    fs::write(root.join("data/reports/corrupt.json"), "{not-json").unwrap();
    let list_out = Command::new(bin)
        .args(["--data-dir", root.to_str().unwrap(), "list"])
        .output()
        .unwrap();
    assert!(list_out.status.success(), "{}", String::from_utf8_lossy(&list_out.stderr));
    let list_stdout = String::from_utf8_lossy(&list_out.stdout);
    let list_stderr = String::from_utf8_lossy(&list_out.stderr);
    assert!(list_stdout.contains("Demo App"));
    assert!(list_stderr.contains("[warn]"));

    // Slug + version diff resolves from data/reports and enforces --fail-on-regression.
    let diff_out = Command::new(bin)
        .args([
            "--data-dir",
            root.to_str().unwrap(),
            "diff",
            "--fail-on-regression",
            "demo",
            "1.0.0",
            "2.0.0",
        ])
        .output()
        .unwrap();
    assert!(!diff_out.status.success());
    assert!(String::from_utf8_lossy(&diff_out.stderr).contains("--fail-on-regression"));

    // `decode --min-score` gates low scores, and `--sarif` refuses to overwrite report JSON.
    let cap_dir = root.join("cap");
    fs::create_dir_all(&cap_dir).unwrap();
    let mf = sample_manifest("demo", "2.0.0");
    fs::write(cap_dir.join("manifest.json"), serde_json::to_vec(&mf).unwrap()).unwrap();
    fs::write(
        cap_dir.join("records.jsonl"),
        serde_json::to_vec(&json_record(
            "ingest.sentry.io",
            "/api/1/envelope/",
            "",
            json!({"content-type": "application/json"}),
            json!({"user": {"email": "alice@example.com"}}),
        ))
        .unwrap(),
    )
    .unwrap();

    let min_score_out = Command::new(bin)
        .args([
            "--data-dir",
            root.to_str().unwrap(),
            "decode",
            "--min-score",
            "95",
            cap_dir.join("manifest.json").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!min_score_out.status.success());
    assert!(String::from_utf8_lossy(&min_score_out.stderr).contains("minScore"));

    let collide_out = Command::new(bin)
        .args([
            "--data-dir",
            root.to_str().unwrap(),
            "decode",
            "--sarif",
            v2_path.to_str().unwrap(),
            cap_dir.join("manifest.json").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!collide_out.status.success());
    assert!(String::from_utf8_lossy(&collide_out.stderr).contains("Refusing to overwrite"));
    // Verify the saved report JSON was not overwritten with SARIF.
    let saved: TelemetryReport = serde_json::from_slice(&fs::read(&v2_path).unwrap()).unwrap();
    assert_eq!(saved.app_slug, "demo");
}

#[test]
fn static_site_rejects_duplicate_manifest_pages_and_hides_zero_delta_on_improved_diff() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();

    let v1 = build_telemetry_report(
        &sample_manifest("improved-app", "1.0.0"),
        &[json_record(
            "ingest.sentry.io",
            "/api/1/envelope/",
            "",
            json!({"content-type": "application/json"}),
            json!({"event": "open", "extra_a": "x", "extra_b": "y"}),
        )],
    );
    let v2 = build_telemetry_report(
        &sample_manifest("improved-app", "2.0.0"),
        &[json_record(
            "ingest.sentry.io",
            "/api/1/envelope/",
            "",
            json!({"content-type": "application/json"}),
            json!({"event": "open"}),
        )],
    );
    publish_report(root, &v1, false, None).unwrap();
    publish_report(root, &v2, false, None).unwrap();
    let mut diff = diff_telemetry_reports(&v1, &v2);
    // Simulate equal score with Improved verdict (e.g., fewer fields within same score bucket).
    diff.verdict = DiffVerdict::Improved;
    diff.from_score = Some(46);
    diff.to_score = Some(46);
    diff.score_delta = Some(0);
    publish_diff(root, &diff, false, None).unwrap();

    let site_dir = root.join("site");
    build_static_site(
        &root.join("data/reports"),
        &root.join("data/diffs"),
        &site_dir,
        &root.join("assets/icon.svg"),
    )
    .unwrap();
    assert!(verify_published_site(&site_dir));

    let index_html = fs::read_to_string(site_dir.join("index.html")).unwrap();
    assert!(
        !index_html.contains("46 → 46 (0)") && !index_html.contains("46 &rarr; 46 (0)"),
        "zero-delta badge should be omitted on Improved verdict"
    );

    // Tamper .committed.json with a duplicate page entry -> verify_published_site must fail.
    let (_, gen_rest) = index_html
        .split_once("name=\"glassbox-generation\" content=\"")
        .unwrap();
    let (gen_id, _) = gen_rest.split_once('"').unwrap();
    let marker_path = site_dir.join("gens").join(gen_id).join(".committed.json");
    let mut marker: Value = serde_json::from_slice(&fs::read(&marker_path).unwrap()).unwrap();
    let pages = marker["pages"].as_array_mut().unwrap();
    let first = pages[0].clone();
    pages.push(first);
    fs::write(&marker_path, serde_json::to_vec(&marker).unwrap()).unwrap();
    assert!(!verify_published_site(&site_dir));
}
