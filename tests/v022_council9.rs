use base64::{engine::general_purpose::STANDARD, Engine as _};
use glassbox::capture::proxy::{GlassboxMitmProxy, MitmProxyOptions};
use glassbox::classifier::disclosure::build_telemetry_report;
use glassbox::diff::engine::diff_telemetry_reports;
use glassbox::policy::{evaluate_policy, PrivacyPolicy};
use glassbox::site::{
    build_static_site, publish_diff, publish_report, resume_pending_deletions,
    verify_published_site,
};
use glassbox::types::{
    CaptureManifest, CaptureOutcome, CaptureRecord, DiffVerdict, FieldRiskCategory, RunHealth,
    TelemetryReport,
};
use glassbox::ui::start_ui_server;
use glassbox::version_label;
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use serde_json::{json, Value};
use std::fs;
use std::process::Command;
use tokio::io::AsyncWriteExt;
use tokio::net::TcpStream;

fn sample_manifest(slug: &str, version: &str) -> CaptureManifest {
    serde_json::from_value(json!({
        "schemaVersion": "1.0",
        "runId": format!("run-{slug}-{version}"),
        "appSlug": slug,
        "appName": "Council App",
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
fn version_label_formats_local_prefixed_and_semver_consistently() {
    assert_eq!(version_label(""), "");
    assert_eq!(version_label("local"), "(local)");
    assert_eq!(version_label("LOCAL"), "(local)");
    assert_eq!(version_label("v1.2.3"), "v1.2.3");
    assert_eq!(version_label("V2.0"), "V2.0");
    assert_eq!(version_label("1.2.3"), "v1.2.3");
}

#[test]
fn legacy_and_typed_upload_errors_degrade_health_and_trip_deny_provisional() {
    let legacy_errors = [
        "Interrupted during proxy shutdown",
        "Downstream client disconnected during request",
        "Request body read timed out after 20s",
        "Request body capacity exceeded reserved forward permit",
        "Capture prefix memory budget exhausted; request payload omitted",
    ];
    let policy = PrivacyPolicy {
        require_healthy: true,
        deny_provisional: true,
        ..Default::default()
    };

    for err in legacy_errors {
        let mut rec = json_record(
            "api.example.com",
            "/upload",
            "",
            json!({"content-type": "application/json"}),
            json!({}),
        );
        rec.request_body_base64.clear();
        rec.request_body_bytes = 0;
        rec.error = Some(err.to_string());
        rec.outcome = None;

        let report = build_telemetry_report(&sample_manifest("upload-err", "1.0.0"), &[rec]);
        assert_eq!(report.health, RunHealth::Degraded, "for error: {err}");
        assert_eq!(report.normal_summary.privacy_score, None, "for error: {err}");
        let eval = evaluate_policy(&report, &policy);
        assert!(!eval.passed, "policy must fail closed for: {err}");
        let rules: Vec<&str> = eval.violations.iter().map(|v| v.rule_id.as_str()).collect();
        assert!(rules.contains(&"requireHealthy"), "for error: {err}");
        assert!(rules.contains(&"denyProvisional"), "for error: {err}");
    }
}

#[tokio::test]
async fn cancelled_upload_before_body_completion_records_upload_failed_outcome() {
    let proxy = GlassboxMitmProxy::start(MitmProxyOptions::default())
        .await
        .unwrap();
    // Open raw TCP connection, send HTTP POST with Content-Length: 1000, send 5 bytes, then drop.
    let mut stream = TcpStream::connect(("127.0.0.1", proxy.port)).await.unwrap();
    stream
        .write_all(
            b"POST http://upload-abort.example/ingest HTTP/1.1\r\nHost: upload-abort.example\r\nContent-Length: 1000\r\n\r\nhello",
        )
        .await
        .unwrap();
    stream.flush().await.unwrap();
    tokio::time::sleep(std::time::Duration::from_millis(60)).await;
    drop(stream);
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;

    let records = proxy.stop().await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].outcome, Some(CaptureOutcome::UploadFailed));

    let report = build_telemetry_report(&sample_manifest("abort-live", "1.0.0"), &records);
    assert_eq!(report.health, RunHealth::Degraded);
    assert_eq!(report.normal_summary.privacy_score, None);
}

#[test]
fn normalizer_catches_second_bearer_non_http_uris_deep_pii_and_fourth_sample_secret() {
    let long_pad = "x".repeat(160);
    let r1 = json_record(
        "collector.example.com",
        "/v1/events",
        "x-amz-signature=synthSig99887766&jwt=synthJwt55443322",
        json!({
            "content-type": "application/json",
            "x-openai-key": "synthetic_openai_key_123456"
        }),
        json!({
            "log": "Bearer authentication failed: Bearer synthetic_real_tok_9876543210",
            "pg": "postgres://synthUser:synthPass99@db.internal:5432/app",
            "redis": "redis://:synthRedisPass@cache.internal:6379/0",
            "sentry_dsn": "https://synthKey@o1.ingest.sentry.io/42",
            "aws_secret_access_key": "synthetic_aws_secret_val_99",
            "contact": "Jane Doe <jane@example.com>",
            "deepEmail": format!("{long_pad} mailto:deep@example.org"),
            "deepPath": format!("{long_pad} C:\\Users\\alice\\secret.txt"),
            "multi": "benign-1"
        }),
    );
    let r2 = json_record(
        "collector.example.com",
        "/v1/events",
        "",
        json!({"content-type": "application/json"}),
        json!({"multi": "benign-2"}),
    );
    let r3 = json_record(
        "collector.example.com",
        "/v1/events",
        "",
        json!({"content-type": "application/json"}),
        json!({"multi": "benign-3"}),
    );
    let r4 = json_record(
        "collector.example.com",
        "/v1/events",
        "",
        json!({"content-type": "application/json"}),
        json!({"multi": "Bearer synthetic_fourth_tok_9988776655"}),
    );

    let report = build_telemetry_report(
        &sample_manifest("redact-deep", "1.0.0"),
        &[r1, r2, r3, r4],
    );
    let dumped = serde_json::to_string(&report).unwrap();
    for secret in [
        "synthetic_real_tok_9876543210",
        "synthPass99",
        "synthRedisPass",
        "synthetic_openai_key_123456",
        "synthetic_aws_secret_val_99",
        "synthSig99887766",
        "synthJwt55443322",
        "synthetic_fourth_tok_9988776655",
    ] {
        assert!(!dumped.contains(secret), "secret leaked into report: {secret}");
    }

    let cat = |path: &str| {
        report
            .fields
            .iter()
            .find(|f| f.path == path)
            .unwrap_or_else(|| panic!("missing field {path}"))
            .category
    };
    assert_eq!(cat("log"), FieldRiskCategory::UserIdentity);
    assert_eq!(cat("pg"), FieldRiskCategory::UserIdentity);
    assert_eq!(cat("redis"), FieldRiskCategory::UserIdentity);
    assert_eq!(cat("sentry_dsn"), FieldRiskCategory::UserIdentity);
    assert_eq!(cat("aws_secret_access_key"), FieldRiskCategory::UserIdentity);
    assert_eq!(cat("header.x-openai-key"), FieldRiskCategory::UserIdentity);
    assert_eq!(cat("contact"), FieldRiskCategory::UserIdentity);
    assert_eq!(cat("deepEmail"), FieldRiskCategory::UserIdentity);
    assert_eq!(cat("deepPath"), FieldRiskCategory::UserIdentity);
    assert_eq!(cat("multi"), FieldRiskCategory::UserIdentity);
}

#[test]
fn diff_detects_field_sensitivity_escalation_and_policy_rejects_malformed_hostnames() {
    for bad in [".example.com", "a..b.com", "a.com?x=1", "a.com#frag", "u@a.com"] {
        let p = PrivacyPolicy {
            deny_domains: vec![bad.into()],
            ..Default::default()
        };
        assert!(p.validate().is_err(), "expected {bad} to fail policy validation");
    }

    let v1 = build_telemetry_report(
        &sample_manifest("escalate", "1.0.0"),
        &[json_record(
            "api.example.com",
            "/v1/event",
            "",
            json!({"content-type": "application/json"}),
            json!({"note": "hello world"}),
        )],
    );
    let v2 = build_telemetry_report(
        &sample_manifest("escalate", "2.0.0"),
        &[json_record(
            "api.example.com",
            "/v1/event",
            "",
            json!({"content-type": "application/json"}),
            json!({"note": "alice@example.com"}),
        )],
    );
    let diff = diff_telemetry_reports(&v1, &v2);
    assert_eq!(diff.verdict, DiffVerdict::PrivacyRegression);
    assert!(
        diff.highlights
            .iter()
            .any(|h| h.contains("note") && h.contains("user_identity")),
        "expected sensitivity escalation highlight, got {:?}",
        diff.highlights
    );
}

#[test]
fn sarif_refuses_hard_link_alias_of_saved_report_json() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let cap_dir = root.join("cap");
    fs::create_dir_all(&cap_dir).unwrap();
    let mf = sample_manifest("hl-demo", "1.0.0");
    fs::write(cap_dir.join("manifest.json"), serde_json::to_vec(&mf).unwrap()).unwrap();
    fs::write(cap_dir.join("records.jsonl"), b"").unwrap();

    // Pre-create saved report and a hard link pointing to the same file.
    let rep = build_telemetry_report(&mf, &[]);
    let report_path = publish_report(root, &rep, false, None).unwrap();
    let alias_path = root.join("alias.sarif");
    fs::hard_link(&report_path, &alias_path).unwrap();

    let out = Command::new(env!("CARGO_BIN_EXE_glassbox"))
        .args([
            "--data-dir",
            root.to_str().unwrap(),
            "decode",
            "--sarif",
            alias_path.to_str().unwrap(),
            cap_dir.join("manifest.json").to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!out.status.success());
    assert!(
        String::from_utf8_lossy(&out.stderr).contains("Refusing to overwrite"),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let intact: TelemetryReport = serde_json::from_slice(&fs::read(&report_path).unwrap()).unwrap();
    assert_eq!(intact.app_slug, "hl-demo");
}

#[tokio::test]
async fn delete_purges_raw_captures_and_journal_resumes_interrupted_cleanup() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    let mf = sample_manifest("purge-app", "1.0.0");
    let rec = json_record(
        "api.example.com",
        "/v1/ping",
        "",
        json!({"content-type": "application/json"}),
        json!({"event": "ping"}),
    );
    // Write raw capture manifest + records under data/captures/purge-app/1.0.0/
    let cap_dir = root.join("data/captures/purge-app/1.0.0");
    fs::create_dir_all(&cap_dir).unwrap();
    fs::write(cap_dir.join("manifest.json"), serde_json::to_vec(&mf).unwrap()).unwrap();
    fs::write(
        cap_dir.join("records.jsonl"),
        format!("{}\n", serde_json::to_string(&rec).unwrap()),
    )
    .unwrap();

    let report = build_telemetry_report(&mf, &[rec]);
    publish_report(root, &report, true, None).unwrap();

    // Also publish an Unchanged diff and verify static page omits `(0)` pill.
    let diff = diff_telemetry_reports(&report, &report);
    let (diff_json, diff_md) = publish_diff(root, &diff, false, None).unwrap();
    let site_dir = root.join("site");
    build_static_site(
        &root.join("data/reports"),
        &root.join("data/diffs"),
        &site_dir,
        &root.join("assets/icon.svg"),
    )
    .unwrap();
    let idx = fs::read_to_string(site_dir.join("index.html")).unwrap();
    assert!(!idx.contains("(0)"), "0-delta pill should be omitted on Unchanged diff");
    assert!(verify_published_site(&site_dir));

    // Delete via UI API and confirm raw captures AND orphaned diffs are purged and /api/records returns [].
    let mut server = start_ui_server(root.to_path_buf(), 0).await.unwrap();
    let stream = TcpStream::connect(("127.0.0.1", server.port)).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(conn);
    let del_req = Request::builder()
        .method(Method::DELETE)
        .uri("/api/reports/~purge-app/~1.0.0?prefixed=1")
        .header("host", format!("127.0.0.1:{}", server.port))
        .header("origin", server.url.trim_end_matches('/'))
        .header("sec-fetch-site", "same-origin")
        .header("x-glassbox-token", server.token.as_str())
        .body(Full::new(bytes::Bytes::new()))
        .unwrap();
    let del_resp = sender.send_request(del_req).await.unwrap();
    assert_eq!(del_resp.status(), StatusCode::NO_CONTENT);
    assert!(!cap_dir.join("records.jsonl").exists());
    assert!(!cap_dir.join("manifest.json").exists());
    assert!(!diff_json.exists(), "orphaned diff JSON should be purged on delete");
    assert!(!diff_md.exists(), "orphaned diff Markdown should be purged on delete");

    let rec_req = Request::builder()
        .method(Method::GET)
        .uri("/api/records?slug=purge-app&version=1.0.0")
        .header("host", format!("127.0.0.1:{}", server.port))
        .header("x-glassbox-token", server.token.as_str())
        .body(Full::new(bytes::Bytes::new()))
        .unwrap();
    let rec_resp = sender.send_request(rec_req).await.unwrap();
    let rec_bytes = rec_resp.into_body().collect().await.unwrap().to_bytes();
    let recs: Value = serde_json::from_slice(&rec_bytes).unwrap();
    assert_eq!(recs, json!([]));
    server.stop().await;

    // 1. Simulate a pre-swap crash (`stage: "staged"` with matching `previousIndexSha`):
    //    `resume_pending_deletions` must roll back `backup -> original` cleanly.
    let orig = root.join("data/reports/rollback.json");
    let bak = root.join("data/reports/.rollback.tmp");
    fs::create_dir_all(orig.parent().unwrap()).unwrap();
    fs::write(&bak, b"{\"kept\":true}").unwrap();
    let cur_idx_bytes = fs::read(site_dir.join("index.html")).unwrap();
    let cur_idx_sha = {
        use sha2::{Digest, Sha256};
        format!("{:x}", Sha256::digest(&cur_idx_bytes))
    };
    let journal = root.join("data/.pending-delete.json");
    fs::write(
        &journal,
        serde_json::to_vec(&json!([{
            "slug": "purge-app",
            "version": "1.0.0",
            "stage": "staged",
            "previousIndexSha": cur_idx_sha,
            "stagedFiles": [{
                "original": orig.to_string_lossy(),
                "backup": bak.to_string_lossy()
            }]
        }]))
        .unwrap(),
    )
    .unwrap();
    resume_pending_deletions(root).unwrap();
    assert!(orig.exists(), "pre-swap crash must restore backup to original");
    assert!(!bak.exists());
    assert!(!journal.exists());

    // 2. Simulate a crash immediately AFTER `site/index.html` flipped while journal still says
    //    `stage: "staged"` (with an old `previousIndexSha`) AND a resurrected original file:
    //    `resume_pending_deletions` must promote to committed, delete BOTH backup and original,
    //    purge any stale generation, and remove the journal.
    let stale_gen = site_dir.join("gens/stale999");
    fs::create_dir_all(&stale_gen).unwrap();
    fs::write(stale_gen.join("old.html"), b"stale").unwrap();
    let resurrected_orig = root.join("data/reports/resurrected.json");
    let post_swap_bak = root.join("data/reports/.resurrected.tmp");
    fs::write(&resurrected_orig, b"{}").unwrap();
    fs::write(&post_swap_bak, b"{}").unwrap();
    fs::write(
        &journal,
        serde_json::to_vec(&json!([{
            "slug": "purge-app",
            "version": "1.0.0",
            "stage": "staged",
            "previousIndexSha": "0000000000000000000000000000000000000000000000000000000000000000",
            "stagedFiles": [{
                "original": resurrected_orig.to_string_lossy(),
                "backup": post_swap_bak.to_string_lossy()
            }]
        }]))
        .unwrap(),
    )
    .unwrap();
    resume_pending_deletions(root).unwrap();
    assert!(!resurrected_orig.exists(), "post-swap recovery must remove resurrected original");
    assert!(!post_swap_bak.exists(), "post-swap recovery must remove backup");
    assert!(!stale_gen.exists(), "post-swap recovery must purge stale generation");
    assert!(!journal.exists());

    // 3. Simulate a post-commit crash (`stage: "committed"`) leaving a stranded backup file.
    let stranded = root.join("data/reports/.stranded.tmp");
    fs::write(&stranded, b"stale").unwrap();
    fs::write(
        &journal,
        serde_json::to_vec(&json!([{
            "slug": "purge-app",
            "version": "1.0.0",
            "stage": "committed",
            "backups": [stranded.to_string_lossy()]
        }]))
        .unwrap(),
    )
    .unwrap();
    resume_pending_deletions(root).unwrap();
    assert!(!stranded.exists());
    assert!(!journal.exists());

    // 4. Verify site-artifact purge failure retains a non-empty committed retry entry (never `[]`).
    let stale_gen2 = site_dir.join("gens/stale_retry");
    fs::create_dir_all(&stale_gen2).unwrap();
    let locked_file = stale_gen2.join("locked.html");
    fs::write(&locked_file, b"stale").unwrap();
    // Corrupt active generation manifest temporarily so `purge_superseded_site_artifacts` returns Err.
    let active_idx = fs::read_to_string(site_dir.join("index.html")).unwrap();
    let (_, gen_rest) = active_idx
        .split_once("name=\"glassbox-generation\" content=\"")
        .unwrap();
    let (active_gen, _) = gen_rest.split_once('"').unwrap();
    let marker_path = site_dir.join("gens").join(active_gen).join(".committed.json");
    let saved_marker = fs::read(&marker_path).unwrap();
    fs::write(&marker_path, b"not-json").unwrap();
    fs::write(
        &journal,
        serde_json::to_vec(&json!([{
            "slug": "purge-app",
            "version": "1.0.0",
            "stage": "committed",
            "backups": []
        }]))
        .unwrap(),
    )
    .unwrap();
    assert!(resume_pending_deletions(root).is_err());
    let persisted: Value = serde_json::from_slice(&fs::read(&journal).unwrap()).unwrap();
    assert!(
        !persisted.as_array().unwrap().is_empty(),
        "journal must NOT be rewritten to [] when site artifact purge fails"
    );
    // Restore marker and verify the next retry succeeds and clears the journal.
    fs::write(&marker_path, saved_marker).unwrap();
    resume_pending_deletions(root).unwrap();
    assert!(!journal.exists());

    // 5. Verify committed recovery with a missing `site/index.html` still purges orphaned
    //    `site/gens/` and `site/objects/` instead of silently skipping them.
    fs::remove_file(site_dir.join("index.html")).unwrap();
    let orphan_gen = site_dir.join("gens/orphan_no_idx");
    fs::create_dir_all(&orphan_gen).unwrap();
    fs::write(orphan_gen.join("old.html"), b"stale").unwrap();
    fs::write(
        &journal,
        serde_json::to_vec(&json!([{
            "slug": "purge-app",
            "version": "1.0.0",
            "stage": "committed",
            "backups": []
        }]))
        .unwrap(),
    )
    .unwrap();
    resume_pending_deletions(root).unwrap();
    assert!(!site_dir.join("gens").exists(), "orphaned site/gens must be purged when index is missing");
    assert!(!site_dir.join("objects").exists(), "orphaned site/objects must be purged when index is missing");
    assert!(!journal.exists());
}
