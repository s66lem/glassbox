use bytes::Bytes;
use glassbox::site::{publish_report, verify_published_site};
use glassbox::types::{NormalSummary, ReportSummary, TargetKind, TelemetryReport, TelemetryStatus};
use glassbox::ui::{start_ui_server, UiServerHandle};
use http::{Method, Request, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper_util::rt::TokioIo;
use std::fs;
use tokio::net::TcpStream;

fn report(name: &str, version: &str) -> TelemetryReport {
    TelemetryReport {
        schema_version: "1.0".into(),
        generated_at: "2026-11-30T00:00:00Z".into(),
        run_id: None,
        app_slug: "demo".into(),
        app_name: name.into(),
        app_kind: TargetKind::Electron,
        version: version.into(),
        captured_at: "2026-11-30T00:00:00Z".into(),
        platform: "windows".into(),
        arch: "x86_64".into(),
        proxy_backend: "builtin-rust-mitm".into(),
        scenarios: vec![],
        health: Default::default(),
        health_notes: vec![],
        tls_blocked_hosts: vec![],
        bypassed_proxy_endpoints: vec![],
        opt_out_verification: None,
        summary: ReportSummary {
            total_requests: 0,
            total_request_bytes: 0,
            unique_domains: 0,
            telemetry_domains: 0,
            unique_endpoints: 0,
            unique_fields: 0,
            telemetry_status: TelemetryStatus::Silent,
            risk_breakdown: Default::default(),
        },
        normal_summary: NormalSummary {
            privacy_grade: "A".into(),
            privacy_score: Some(100),
            ..NormalSummary::default()
        },
        disclosures: vec![],
        domains: vec![],
        endpoints: vec![],
        fields: vec![],
    }
}

async fn request(
    server: &UiServerHandle,
    method: Method,
    path: &str,
    headers: &[(&str, &str)],
) -> (StatusCode, Bytes) {
    let stream = TcpStream::connect(("127.0.0.1", server.port))
        .await
        .unwrap();
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .unwrap();
    tokio::spawn(connection);
    let mut builder = Request::builder().method(method).uri(path);
    if !headers.iter().any(|(key, _)| *key == "host") {
        builder = builder.header("host", format!("127.0.0.1:{}", server.port));
    }
    for (key, value) in headers {
        builder = builder.header(*key, *value);
    }
    let response = sender
        .send_request(builder.body(Full::new(Bytes::new())).unwrap())
        .await
        .unwrap();
    let status = response.status();
    let body = response.into_body().collect().await.unwrap().to_bytes();
    (status, body)
}

#[tokio::test]
async fn delete_requires_mutation_auth_and_updates_state_and_site() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    let deleted = report("Delete me", "1|2");
    let deleted_path = publish_report(root, &deleted, false, None).unwrap();
    let dot_path = publish_report(root, &report("Dot version", "."), false, None).unwrap();
    let retained_path = publish_report(root, &report("Keep me", "1_2"), true, None).unwrap();
    let legacy = deleted_path.with_file_name("legacy.json");
    fs::copy(&deleted_path, &legacy).unwrap();
    let outside = root.join("data/outside.json");
    fs::copy(&deleted_path, &outside).unwrap();
    #[cfg(unix)]
    std::os::unix::fs::symlink(&outside, deleted_path.with_file_name("linked.json")).unwrap();

    let mut server = start_ui_server(root.to_path_buf(), 0).await.unwrap();
    let path = "/api/reports/demo/1%7C2";
    let origin = ("origin", server.url.trim_end_matches('/'));
    let token = ("x-glassbox-token", server.token.as_str());
    let auth = [token, origin, ("sec-fetch-site", "same-origin")];
    for headers in [
        &[origin][..],
        &[token][..],
        &[token, ("origin", "https://example.org")][..],
        &[token, origin, ("sec-fetch-site", "cross-site")][..],
        &[token, origin, ("host", "example.org")][..],
    ] {
        assert_eq!(
            request(&server, Method::DELETE, path, headers).await.0,
            StatusCode::FORBIDDEN
        );
    }
    for unknown in [
        "/api/reports/demo/unknown",
        "/api/reports/demo/../../outside",
        "/api/reports/demo/%2e%2e%2f%2e%2e%2foutside",
        "/api/reports/%2e%2e/outside",
        "/api/reports/demo/%2e%2e%5coutside",
    ] {
        assert_eq!(
            request(&server, Method::DELETE, unknown, &auth).await.0,
            StatusCode::NOT_FOUND
        );
    }
    assert!(deleted_path.is_file());

    let site = root.join("site");
    let before = fs::read_to_string(site.join("index.html")).unwrap();
    assert!(before.contains("Delete me"));

    // Force a rebuild failure after staging the report locally.
    let invalid_diff = root.join("data/diffs/invalid.json");
    fs::create_dir_all(invalid_diff.parent().unwrap()).unwrap();
    fs::write(&invalid_diff, "invalid JSON").unwrap();
    assert_eq!(
        request(&server, Method::DELETE, path, &auth).await.0,
        StatusCode::INTERNAL_SERVER_ERROR
    );
    assert!(deleted_path.is_file() && legacy.is_file());
    assert_eq!(fs::read_to_string(site.join("index.html")).unwrap(), before);
    fs::remove_file(invalid_diff).unwrap();

    assert_eq!(
        request(&server, Method::DELETE, path, &auth).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        request(&server, Method::DELETE, path, &auth).await.0,
        StatusCode::NOT_FOUND
    );
    assert!(!deleted_path.exists() && !legacy.exists());
    assert!(retained_path.is_file() && outside.is_file());
    assert_eq!(
        request(
            &server,
            Method::DELETE,
            "/api/reports/~demo/~.?prefixed=1",
            &auth
        )
        .await
        .0,
        StatusCode::NO_CONTENT
    );
    assert!(!dot_path.exists());

    let (status, body) = request(&server, Method::GET, "/api/state", &[token]).await;
    assert_eq!(status, StatusCode::OK);
    let state: serde_json::Value = serde_json::from_slice(&body).unwrap();
    let reports = state["reports"].as_array().unwrap();
    assert_eq!(reports.len(), 1);
    assert_eq!(reports[0]["version"], "1_2");
    let after = fs::read_to_string(site.join("index.html")).unwrap();
    assert!(after.contains("Keep me"));
    assert!(!after.contains("Delete me"));
    let gens: Vec<_> = fs::read_dir(site.join("gens"))
        .unwrap()
        .map(|e| e.unwrap().path())
        .collect();
    assert_eq!(gens.len(), 1, "superseded generations should be purged on delete");
    assert!(verify_published_site(&site));
    server.stop().await;
}

#[test]
fn static_indexes_include_filters_and_escape_report_data() {
    let workspace = tempfile::tempdir().unwrap();
    let root = workspace.path();
    let name = r#"Écran "><img src=x onerror=alert(1)> & 'App'"#;
    publish_report(root, &report(name, "v1"), false, None).unwrap();
    let mut ungraded = report("Legacy app", "v2");
    ungraded.normal_summary = NormalSummary::default();
    publish_report(root, &ungraded, true, None).unwrap();
    let site = root.join("site");
    let index = fs::read_to_string(site.join("index.html")).unwrap();
    let (_, generation) = index
        .split_once("name=\"glassbox-generation\" content=\"")
        .unwrap();
    let (generation, _) = generation.split_once('"').unwrap();
    let generation_index =
        fs::read_to_string(site.join("gens").join(generation).join("index.html")).unwrap();

    for html in [&index, &generation_index] {
        assert_eq!(html.matches("placeholder=\"Search apps...\"").count(), 1);
        for grade in ["", "A", "B", "C", "D", "F", "—"] {
            assert!(html.contains(&format!("data-filter-grade=\"{grade}\"")));
        }
        assert_eq!(html.matches("data-grade=\"A\" data-row=").count(), 2);
        assert_eq!(html.matches("data-grade=\"—\" data-row=").count(), 2);
        assert!(
            html.contains("Écran &quot;&gt;&lt;img src=x onerror=alert(1)&gt; &amp; &#39;App&#39;")
        );
        assert!(html.contains("data-row=\"écran &quot;&gt;&lt;img"));
        assert!(!html.contains("<img src=x"));
    }
    assert!(verify_published_site(&site));
}
