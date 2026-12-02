use base64::Engine as _;
use bytes::Bytes;
use flate2::write::GzEncoder;
use flate2::Compression;
use glassbox::capture::ca::CleanRoomCA;
use glassbox::capture::proxy::{ensure_crypto_provider, GlassboxMitmProxy, MitmProxyOptions};
use glassbox::classifier::disclosure::build_telemetry_report;
use glassbox::classifier::domains::classify_domain;
use glassbox::classifier::fields::classify_field;
use glassbox::decoder::decompress::decompress_payload;
use glassbox::decoder::msgpack::decode_msgpack;
use glassbox::decoder::payload::{decode_query_string, decode_request_body};
use glassbox::decoder::protobuf::decode_protobuf_wire;
use glassbox::diff::engine::diff_telemetry_reports;
use glassbox::diff::markdown::render_diff_markdown;
use glassbox::site::build_static_site;
use glassbox::types::{
    CaptureManifest, CaptureRecord, CleanRoomInfo, DiffVerdict, DomainCategory, FieldRiskCategory,
    PayloadEncoding, PayloadFormat, ProcessAttribution, RunHealth, ScenarioRunSummary, TargetKind,
    TelemetryStatus, TlsMode,
};
use http::{Request, Response, StatusCode};
use http_body_util::{BodyExt, Full};
use hyper::server::conn::http1 as server_http1;
use hyper::service::service_fn;
use hyper_util::rt::TokioIo;
use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{ClientConfig, RootCertStore, ServerConfig};
use serde_json::json;
use std::collections::BTreeMap;
use std::io::Write;
use std::sync::Arc;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn gzip_bytes(input: &[u8]) -> Vec<u8> {
    let mut enc = GzEncoder::new(Vec::new(), Compression::default());
    enc.write_all(input).unwrap();
    enc.finish().unwrap()
}

fn brotli_bytes(input: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    {
        let mut writer = brotli::CompressorWriter::new(&mut out, 4096, 4, 22);
        writer.write_all(input).unwrap();
    }
    out
}

#[test]
fn decompress_gzip_brotli_chained_and_magic() {
    let raw = br#"{"event":"cli_run","ok":true}"#;
    let gz = gzip_bytes(raw);
    assert_eq!(decompress_payload(&gz, Some("gzip")).bytes, raw);
    assert_eq!(decompress_payload(&gz, None).bytes, raw);

    let br = brotli_bytes(raw);
    assert_eq!(decompress_payload(&br, Some("br")).bytes, raw);

    let chained = brotli_bytes(&gz);
    let res = decompress_payload(&chained, Some("gzip, br"));
    assert_eq!(res.bytes, raw);
    assert_eq!(res.encodings, vec![PayloadEncoding::Br, PayloadEncoding::Gzip]);
}

#[test]
fn decode_sentry_form_b64_msgpack_protobuf_and_query() {
    // Sentry envelope
    let envelope = format!(
        "{}\n{}\n{}",
        json!({"event_id":"a1b2c3d4","sdk":{"name":"sentry.javascript.electron"}}),
        json!({"type":"event"}),
        json!({"level":"error","user":{"email":"dev@example.com"}})
    );
    let mut hdrs = BTreeMap::new();
    hdrs.insert("content-type".into(), "application/x-sentry-envelope".into());
    let sres = decode_request_body(envelope.as_bytes(), &hdrs);
    assert_eq!(sres.format, PayloadFormat::SentryEnvelope);
    assert_eq!(
        sres.structured.unwrap()["envelopeHeader"]["event_id"],
        "a1b2c3d4"
    );

    // Form-urlencoded with base64(gzip(JSON))
    let inner = gzip_bytes(br#"{"distinct_id":"anon-123","$os":"Windows"}"#);
    let b64 = base64::engine::general_purpose::STANDARD.encode(inner);
    let form_body = format!("data={}&ver=1", form_urlencoded::byte_serialize(b64.as_bytes()).collect::<String>());
    hdrs.insert("content-type".into(), "application/x-www-form-urlencoded".into());
    let fres = decode_request_body(form_body.as_bytes(), &hdrs);
    assert_eq!(fres.format, PayloadFormat::Form);
    let fval = fres.structured.unwrap();
    assert_eq!(fval["data"]["distinct_id"], "anon-123");
    assert_eq!(fval["data"]["$os"], "Windows");

    // MessagePack: fixmap(2) { "os": "win32", "v": 2 }
    let mp_buf: &[u8] = &[
        0x82, 0xa2, b'o', b's', 0xa5, b'w', b'i', b'n', b'3', b'2', 0xa1, b'v', 0x02,
    ];
    let mp = decode_msgpack(mp_buf).unwrap();
    assert_eq!(mp, json!({"os":"win32","v":2}));
    hdrs.insert("content-type".into(), "application/msgpack".into());
    assert_eq!(decode_request_body(mp_buf, &hdrs).format, PayloadFormat::Msgpack);

    // Protobuf wire: f1="darwin", f2=42
    let mut pb_buf = vec![0x0a, 0x06];
    pb_buf.extend_from_slice(b"darwin");
    pb_buf.extend_from_slice(&[0x10, 0x2a]);
    let pb = decode_protobuf_wire(&pb_buf).unwrap();
    assert_eq!(pb, json!({"f1":"darwin","f2":42}));
    hdrs.insert("content-type".into(), "application/x-protobuf".into());
    assert_eq!(decode_request_body(&pb_buf, &hdrs).format, PayloadFormat::Protobuf);

    // Query string base64 JSON
    let qb64 = base64::engine::general_purpose::URL_SAFE_NO_PAD
        .encode(br#"{"event":"launch","machine_id":"abc"}"#);
    let q = decode_query_string(&format!("data={qb64}&v=2")).unwrap();
    assert_eq!(q["data"]["machine_id"], "abc");
    assert_eq!(q["v"], "2");
}

fn sample_manifest(version: &str) -> CaptureManifest {
    CaptureManifest {
        schema_version: "1.0".into(),
        run_id: format!("run-{version}"),
        app_slug: "demo-ide".into(),
        app_name: "Demo IDE".into(),
        app_kind: TargetKind::Electron,
        version: version.into(),
        captured_at: "2026-11-30T00:00:00Z".into(),
        platform: "windows".into(),
        arch: "x86_64".into(),
        runtime: "rust-0.1.0".into(),
        proxy_backend: "builtin-rust-mitm".into(),
        tls_mode: TlsMode::CaVerified,
        clean_room: CleanRoomInfo {
            isolated_home: true,
            isolation_level: "env_sandbox".into(),
            os_container: false,
            ca_fingerprint_sha256: "AA".into(),
        },
        scenarios: vec![],
        total_requests: 0,
        total_request_bytes: 0,
        records_file: "records.jsonl".into(),
        truncated_records: 0,
        bypassed_proxy_endpoints: vec![],
    }
}

fn sample_record(host: &str, path: &str, body: serde_json::Value) -> CaptureRecord {
    let raw = serde_json::to_vec(&body).unwrap();
    let mut headers = BTreeMap::new();
    headers.insert("content-type".into(), "application/json".into());
    CaptureRecord {
        id: uuid::Uuid::new_v4().to_string(),
        timestamp: "2026-11-30T00:00:00Z".into(),
        elapsed_ms: 50,
        scenario: "idle".into(),
        protocol: "https".into(),
        method: "POST".into(),
        url: format!("https://{host}{path}"),
        host: host.into(),
        port: 443,
        path: path.into(),
        query: String::new(),
        request_headers: headers,
        request_body_base64: base64::engine::general_purpose::STANDARD.encode(&raw),
        request_body_bytes: raw.len(),
        response_status: Some(200),
        response_headers: None,
        response_body_bytes: Some(2),
        duration_ms: 15,
        process: ProcessAttribution {
            pid: Some(1234),
            name: Some("demo-ide".into()),
            source: "spawned_root".into(),
        },
        outcome: None,
        error: None,
    }
}

#[test]
fn classifier_and_diff_engine_detect_regression_and_improvement() {
    let dom = classify_domain("checkpoint.prisma.io");
    assert_eq!(dom.vendor, "Prisma");
    assert_eq!(dom.category, DomainCategory::Telemetry);
    assert_eq!(
        classify_field("signature", &["abc".into()], 2.0).category,
        FieldRiskCategory::DeviceFingerprint
    );
    assert_eq!(
        classify_field("user.email", &["a@b.com".into()], 2.0).category,
        FieldRiskCategory::UserIdentity
    );

    let r1 = build_telemetry_report(
        &sample_manifest("1.0.0"),
        &[sample_record(
            "api.github.com",
            "/releases/latest",
            json!({"app_version": "1.0.0"}),
        )],
    );
    assert_eq!(r1.summary.telemetry_status, TelemetryStatus::Minimal);

    let r2 = build_telemetry_report(
        &sample_manifest("2.0.0"),
        &[
            sample_record(
                "api.github.com",
                "/releases/latest",
                json!({"app_version": "2.0.0"}),
            ),
            sample_record(
                "us.i.posthog.com",
                "/capture/",
                json!({
                    "event": "app_open",
                    "distinct_id": "550e8400-e29b-41d4-a716-446655440000",
                    "machine_id": "hw-fp-999"
                }),
            ),
        ],
    );
    assert_eq!(r2.summary.telemetry_status, TelemetryStatus::Active);

    let diff = diff_telemetry_reports(&r1, &r2);
    assert_eq!(diff.verdict, DiffVerdict::PrivacyRegression);
    assert_eq!(diff.domains.added.len(), 1);
    assert_eq!(diff.domains.added[0].host, "us.i.posthog.com");
    assert!(diff.fields.added.iter().any(|f| f.path == "machine_id"));

    let md = render_diff_markdown(&diff);
    assert!(md.contains("PRIVACY REGRESSION"));
    assert!(md.contains("us.i.posthog.com"));

    let empty = build_telemetry_report(&sample_manifest("3.0.0"), &[]);
    assert_eq!(diff_telemetry_reports(&r2, &empty).verdict, DiffVerdict::Improved);
    assert_eq!(diff_telemetry_reports(&empty, &empty).verdict, DiffVerdict::Clean);
}

#[tokio::test]
async fn mitm_proxy_intercepts_https_connect_gzip_json() {
    ensure_crypto_provider();

    // Local upstream HTTPS server with its own test CA
    let upstream_ca = Arc::new(CleanRoomCA::generate().unwrap());
    let resolver = upstream_ca.resolver_for_host("localhost".to_string(), None);
    let upstream_tls_cfg = ServerConfig::builder()
        .with_no_client_auth()
        .with_cert_resolver(resolver);
    let acceptor = TlsAcceptor::from(Arc::new(upstream_tls_cfg));
    let upstream_listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let upstream_port = upstream_listener.local_addr().unwrap().port();

    let upstream_task = tokio::spawn(async move {
        if let Ok((stream, _)) = upstream_listener.accept().await {
            if let Ok(tls) = acceptor.accept(stream).await {
                let svc = service_fn(|req: Request<hyper::body::Incoming>| async move {
                    let body = req.into_body().collect().await.unwrap().to_bytes();
                    let resp_json = format!(r#"{{"receivedBytes":{}}}"#, body.len());
                    Ok::<_, hyper::Error>(
                        Response::builder()
                            .status(StatusCode::OK)
                            .header("content-type", "application/json")
                            .body(Full::new(Bytes::from(resp_json)))
                            .unwrap(),
                    )
                });
                let _ = server_http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            }
        }
    });

    // Start Glassbox MITM proxy trusting the local upstream test CA
    let proxy = GlassboxMitmProxy::start(MitmProxyOptions {
        upstream_ca_der: Some(upstream_ca.cert_der.clone()),
        ..Default::default()
    })
    .await
    .unwrap();
    proxy.set_scenario("integration");

    // Client connects to MITM proxy via CONNECT + strict TLS verifying proxy's ephemeral CA
    let tcp = TcpStream::connect(("127.0.0.1", proxy.port)).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let connect_req = Request::builder()
        .method("CONNECT")
        .uri(format!("localhost:{upstream_port}"))
        .body(Full::new(Bytes::new()))
        .unwrap();
    let connect_resp = sender.send_request(connect_req).await.unwrap();
    assert_eq!(connect_resp.status(), StatusCode::OK);
    let upgraded = hyper::upgrade::on(connect_resp).await.unwrap();

    let mut client_roots = RootCertStore::empty();
    client_roots
        .add(CertificateDer::from(proxy.ca.cert_der.clone()))
        .unwrap();
    let client_tls_cfg = ClientConfig::builder()
        .with_root_certificates(client_roots)
        .with_no_client_auth();
    let tls_conn = TlsConnector::from(Arc::new(client_tls_cfg))
        .connect(ServerName::try_from("localhost").unwrap(), TokioIo::new(upgraded))
        .await
        .unwrap();

    let (mut inner_sender, inner_conn) =
        hyper::client::conn::http1::handshake(TokioIo::new(tls_conn))
            .await
            .unwrap();
    tokio::spawn(async move {
        let _ = inner_conn.await;
    });

    let payload = json!({
        "event": "ide_startup",
        "anonymous_id": "8b7d09c2-9d72-4a2b-a21c-f33c3b55a019",
        "os": "windows"
    });
    let gz = gzip_bytes(&serde_json::to_vec(&payload).unwrap());
    let req = Request::builder()
        .method("POST")
        .uri("/v1/telemetry?sdk=rust-test")
        .header("host", format!("localhost:{upstream_port}"))
        .header("content-type", "application/json")
        .header("content-encoding", "gzip")
        .header("user-agent", "glassbox-test/1.0")
        .body(Full::new(Bytes::from(gz.clone())))
        .unwrap();

    let resp = inner_sender.send_request(req).await.unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let resp_bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed_resp: serde_json::Value = serde_json::from_slice(&resp_bytes).unwrap();
    assert_eq!(parsed_resp["receivedBytes"], gz.len());

    let records = proxy.stop().await;
    let _ = upstream_task.await;

    assert_eq!(records.len(), 1);
    assert_eq!(records[0].protocol, "https");
    assert_eq!(records[0].host, "localhost");
    assert_eq!(records[0].path, "/v1/telemetry");
    assert_eq!(records[0].query, "sdk=rust-test");

    let raw_captured = base64::engine::general_purpose::STANDARD
        .decode(&records[0].request_body_base64)
        .unwrap();
    let decoded = decode_request_body(&raw_captured, &records[0].request_headers);
    assert_eq!(decoded.format, PayloadFormat::Json);
    assert_eq!(decoded.encodings, vec![PayloadEncoding::Gzip]);
    assert_eq!(decoded.structured.unwrap(), payload);
}

#[test]
fn failed_run_with_zero_requests_is_inconclusive_never_clean() {
    let mut mf1 = sample_manifest("1.0.0");
    mf1.scenarios = vec![ScenarioRunSummary {
        name: "build".into(),
        command: "app build".into(),
        started_at: "2026-11-30T00:00:00Z".into(),
        duration_ms: 100,
        exit_code: Some(1),
        timed_out: false,
        user_stopped: false,
    }];
    let mut mf2 = sample_manifest("2.0.0");
    mf2.scenarios = vec![ScenarioRunSummary {
        name: "build".into(),
        command: "app build".into(),
        started_at: "2026-11-30T00:00:00Z".into(),
        duration_ms: 100,
        exit_code: Some(0),
        timed_out: false,
        user_stopped: false,
    }];

    let r1 = build_telemetry_report(&mf1, &[]);
    let r2 = build_telemetry_report(&mf2, &[]);
    assert_eq!(r1.health, RunHealth::Failed);
    assert_eq!(r2.health, RunHealth::Ok);

    let diff = diff_telemetry_reports(&r1, &r2);
    assert_eq!(diff.verdict, DiffVerdict::Inconclusive);
    assert!(diff.headline.contains("no privacy conclusion"));
}

#[test]
fn multipart_preserves_case_sensitive_boundary() {
    let body = "----MixedCaseBoundary99\r\nContent-Disposition: form-data; name=\"event\"\r\n\r\napp_start\r\n----MixedCaseBoundary99--\r\n";
    let mut hdrs = BTreeMap::new();
    hdrs.insert(
        "content-type".into(),
        "multipart/form-data; boundary=--MixedCaseBoundary99".into(),
    );
    let res = decode_request_body(body.as_bytes(), &hdrs);
    assert_eq!(res.format, PayloadFormat::Multipart);
    assert_eq!(res.structured.unwrap()["event"], "app_start");
}

#[test]
fn normal_and_technical_views_render_into_static_site() {
    let tmp = tempfile::tempdir().unwrap();
    let reports_dir = tmp.path().join("reports");
    let diffs_dir = tmp.path().join("diffs");
    let site_dir = tmp.path().join("site");
    let icon_path = tmp.path().join("icon.svg");
    std::fs::create_dir_all(&reports_dir).unwrap();
    std::fs::create_dir_all(&diffs_dir).unwrap();
    std::fs::write(&icon_path, "<svg/>").unwrap();

    let r1 = build_telemetry_report(
        &sample_manifest("1.0.0"),
        &[sample_record(
            "telemetry.astro.build",
            "/api/v1/record",
            json!({"meta": {"cpuModel": "TestCPU"}, "context": {"anonymousId": "abc"}}),
        )],
    );
    assert_eq!(r1.normal_summary.buckets.len(), 4);
    assert!(!r1.disclosures[0].plain_summary.contains('`'));

    std::fs::write(
        reports_dir.join("1.0.0.json"),
        serde_json::to_string(&r1).unwrap(),
    )
    .unwrap();

    let (pages, index_path) =
        build_static_site(&reports_dir, &diffs_dir, &site_dir, &icon_path).unwrap();
    assert_eq!(pages, 2);
    let html = std::fs::read_to_string(index_path).unwrap();
    assert!(html.contains(r#"data-view="normal""#));
    assert!(html.contains(r#"data-set-view="normal""#));
    assert!(html.contains(r#"data-set-view="tech""#));
    assert!(html.contains("view-normal"));
    assert!(html.contains("view-tech"));
}

#[tokio::test]
async fn ui_server_serves_spa_state_and_enforces_csrf_token() {
    let tmp = tempfile::tempdir().unwrap();
    let mut handle = glassbox::ui::start_ui_server(tmp.path().to_path_buf(), 0)
        .await
        .unwrap();

    // 1. GET / returns interactive HTML containing Normal/Technical toggle
    let tcp = TcpStream::connect(("127.0.0.1", handle.port)).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.await;
    });

    let res = sender
        .send_request(
            Request::builder()
                .method("GET")
                .uri("/")
                .header("host", format!("127.0.0.1:{}", handle.port))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res.status(), StatusCode::OK);
    let body = String::from_utf8(res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(body.contains("data-set-view=\"normal\""));
    assert!(body.contains("data-set-view=\"tech\""));
    // Never embed the session token in GET / HTML (browser receives it via #token= fragment)
    assert!(!body.contains(&handle.token));
    assert!(handle.launch_url.contains(&format!("#token={}", handle.token)));
    // Guard against colliding with Wry's non-writable `window.ipc` global
    assert!(!body.contains("function ipc("));

    // 2. POST /api/audit without X-Glassbox-Token is rejected with 403 Forbidden (CSRF protection)
    let res_unauth = sender
        .send_request(
            Request::builder()
                .method("POST")
                .uri("/api/audit")
                .header("host", format!("127.0.0.1:{}", handle.port))
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from_static(br#"{"command":"node"}"#)))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_unauth.status(), StatusCode::FORBIDDEN);

    // 2b. GET /api/state without X-Glassbox-Token is also rejected with 403 in browser mode
    let res_unauth_get = sender
        .send_request(
            Request::builder()
                .method("GET")
                .uri("/api/state")
                .header("host", format!("127.0.0.1:{}", handle.port))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_unauth_get.status(), StatusCode::FORBIDDEN);

    // 3. GET /api/state with spoofed DNS-rebinding Host header is rejected with 403
    let res_rebind = sender
        .send_request(
            Request::builder()
                .method("GET")
                .uri("/api/state")
                .header("host", "evil.example.com")
                .header("x-glassbox-token", &handle.token)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_rebind.status(), StatusCode::FORBIDDEN);

    // 4. GET /api/state with valid token returns valid JSON + CSP + X-Frame-Options: DENY
    let res_state = sender
        .send_request(
            Request::builder()
                .method("GET")
                .uri("/api/state")
                .header("host", format!("127.0.0.1:{}", handle.port))
                .header("x-glassbox-token", &handle.token)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(res_state.status(), StatusCode::OK);
    assert_eq!(
        res_state.headers().get("x-frame-options").unwrap(),
        "DENY"
    );
    let state_json: serde_json::Value = serde_json::from_slice(
        &res_state.into_body().collect().await.unwrap().to_bytes(),
    )
    .unwrap();
    assert!(state_json["reports"].is_array());
    assert!(state_json["diffs"].is_array());

    // 5. Desktop mode omits token from GET / HTML (prevents local HTML scraping token theft)
    let mut desk_handle = glassbox::ui::start_ui_server_desktop(tmp.path().to_path_buf(), 0)
        .await
        .unwrap();
    let d_tcp = TcpStream::connect(("127.0.0.1", desk_handle.port))
        .await
        .unwrap();
    let (mut d_sender, d_conn) = hyper::client::conn::http1::handshake(TokioIo::new(d_tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = d_conn.await;
    });
    let d_res = d_sender
        .send_request(
            Request::builder()
                .method("GET")
                .uri("/")
                .header("host", format!("127.0.0.1:{}", desk_handle.port))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    let d_body =
        String::from_utf8(d_res.into_body().collect().await.unwrap().to_bytes().to_vec()).unwrap();
    assert!(!d_body.contains(&desk_handle.token));

    // 5b. Desktop mode requires X-Glassbox-Token even on GET /api/* (blocks local audited-app exfiltration)
    let d_unauth_get = d_sender
        .send_request(
            Request::builder()
                .method("GET")
                .uri("/api/state")
                .header("host", format!("127.0.0.1:{}", desk_handle.port))
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(d_unauth_get.status(), StatusCode::FORBIDDEN);

    let d_auth_get = d_sender
        .send_request(
            Request::builder()
                .method("GET")
                .uri("/api/state")
                .header("host", format!("127.0.0.1:{}", desk_handle.port))
                .header("x-glassbox-token", &desk_handle.token)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(d_auth_get.status(), StatusCode::OK);
    desk_handle.stop().await;

    // 6. safe_path_segment is injective, NTFS-safe, and never returns `.` or `..`
    let s_dot = glassbox::capture::harness::safe_path_segment(".");
    let s_dotdot = glassbox::capture::harness::safe_path_segment("..");
    let s_dots3 = glassbox::capture::harness::safe_path_segment("...");
    for seg in [&s_dot, &s_dotdot, &s_dots3] {
        assert!(!seg.is_empty() && !seg.starts_with('.') && !seg.ends_with('.'));
    }
    assert_ne!(s_dot, s_dotdot);
    assert_ne!(s_dotdot, s_dots3);
    assert_ne!(
        glassbox::capture::harness::safe_path_segment("1|2"),
        glassbox::capture::harness::safe_path_segment("1_2")
    );
    assert_ne!(
        glassbox::capture::harness::safe_path_segment("v1"),
        glassbox::capture::harness::safe_path_segment("V1")
    );
    assert_ne!(
        glassbox::capture::harness::safe_path_segment(""),
        glassbox::capture::harness::safe_path_segment("\0")
    );
    assert_eq!(glassbox::capture::harness::safe_path_segment("1.0.0"), "1.0.0");

    // 7. Query-param /api/records accepts `.` / `..` / `|` without URL path dot-normalization,
    //    resolves legacy-encoded snapshots (both Packet Drawer and Compare /api/diff),
    //    and /api/audit rejects `.` / `..` version labels.
    let legacy_cap_dir = tmp.path().join("data").join("captures").join("MyApp").join("1.0_RC1");
    std::fs::create_dir_all(&legacy_cap_dir).unwrap();
    let mut legacy_mf = sample_manifest("1.0|RC1");
    legacy_mf.run_id = "run-published-1".into();
    legacy_mf.app_slug = "MyApp".into();
    legacy_mf.app_name = "MyApp".into();
    legacy_mf.records_file = "records-run-published-1.jsonl".into();
    let legacy_rec = sample_record("api.github.com", "/legacy", json!({"v": "1"}));
    std::fs::write(
        legacy_cap_dir.join("manifest.json"),
        serde_json::to_string_pretty(&legacy_mf).unwrap(),
    )
    .unwrap();
    std::fs::write(
        legacy_cap_dir.join("records-run-published-1.jsonl"),
        format!("{}\n", serde_json::to_string(&legacy_rec).unwrap()),
    )
    .unwrap();
    // Simulate a newer unpublished recapture whose report failed to publish: Packet Drawer must
    // still serve ONLY the published report's run (`api.github.com`), NEVER the unpublished run!
    let unpub_cap_dir = tmp
        .path()
        .join("data")
        .join("captures")
        .join(glassbox::capture::harness::safe_path_segment("MyApp"))
        .join(glassbox::capture::harness::safe_path_segment("1.0|RC1"));
    std::fs::create_dir_all(&unpub_cap_dir).unwrap();
    let mut unpub_mf = sample_manifest("1.0|RC1");
    unpub_mf.run_id = "run-unpublished-2".into();
    unpub_mf.app_slug = "MyApp".into();
    unpub_mf.app_name = "MyApp".into();
    unpub_mf.captured_at = "2027-01-01T00:00:00Z".into();
    unpub_mf.records_file = "records-run-unpublished-2.jsonl".into();
    let unpub_rec = sample_record("unpublished.example.com", "/wrong", json!({"x": "y"}));
    std::fs::write(
        unpub_cap_dir.join("manifest.json"),
        serde_json::to_string_pretty(&unpub_mf).unwrap(),
    )
    .unwrap();
    std::fs::write(
        unpub_cap_dir.join("records-run-unpublished-2.jsonl"),
        format!("{}\n", serde_json::to_string(&unpub_rec).unwrap()),
    )
    .unwrap();
    let legacy_rep_dir = tmp.path().join("data").join("reports").join("MyApp");
    std::fs::create_dir_all(&legacy_rep_dir).unwrap();
    let mut legacy_rep_1 = build_telemetry_report(&legacy_mf, &[legacy_rec]);
    legacy_rep_1.generated_at = "2026-11-30T12:00:00Z".into();
    std::fs::write(
        legacy_rep_dir.join("1.0_RC1.json"),
        serde_json::to_string_pretty(&legacy_rep_1).unwrap(),
    )
    .unwrap();
    // Also place an OLDER canonical copy of the exact same `(MyApp, 1.0|RC1)` with 0 requests;
    // Compare must pick the NEWER legacy copy (matching `/api/state`), not the stale canonical one.
    let canonical_rep_dir = tmp
        .path()
        .join("data")
        .join("reports")
        .join(glassbox::capture::harness::safe_path_segment("MyApp"));
    std::fs::create_dir_all(&canonical_rep_dir).unwrap();
    let mut stale_canonical_rep_1 = build_telemetry_report(&legacy_mf, &[]);
    stale_canonical_rep_1.generated_at = "2020-01-01T00:00:00Z".into();
    std::fs::write(
        canonical_rep_dir.join(format!(
            "{}.json",
            glassbox::capture::harness::safe_path_segment("1.0|RC1")
        )),
        serde_json::to_string_pretty(&stale_canonical_rep_1).unwrap(),
    )
    .unwrap();
    let mut legacy_mf_2 = sample_manifest("2.0|RC1");
    legacy_mf_2.app_slug = "MyApp".into();
    legacy_mf_2.app_name = "MyApp".into();
    let legacy_rep_2 = build_telemetry_report(&legacy_mf_2, &[]);
    std::fs::write(
        legacy_rep_dir.join("2.0_RC1.json"),
        serde_json::to_string_pretty(&legacy_rep_2).unwrap(),
    )
    .unwrap();

    let rec_q = sender
        .send_request(
            Request::builder()
                .method("GET")
                .uri("/api/records?slug=demo-ide&version=..")
                .header("host", format!("127.0.0.1:{}", handle.port))
                .header("x-glassbox-token", &handle.token)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(rec_q.status(), StatusCode::OK);

    let legacy_rec_res = sender
        .send_request(
            Request::builder()
                .method("GET")
                .uri("/api/records?slug=MyApp&version=1.0%7CRC1")
                .header("host", format!("127.0.0.1:{}", handle.port))
                .header("x-glassbox-token", &handle.token)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(legacy_rec_res.status(), StatusCode::OK);
    let legacy_rec_body: serde_json::Value =
        serde_json::from_slice(&legacy_rec_res.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(
        legacy_rec_body.as_array().map(|a| a.len()),
        Some(1),
        "legacy capture lookup should return 1 record, got: {legacy_rec_body}"
    );
    assert_eq!(
        legacy_rec_body[0]["host"], "api.github.com",
        "Packet Drawer returned packets from an unpublished recapture instead of the displayed report!"
    );

    let legacy_diff_res = sender
        .send_request(
            Request::builder()
                .method("POST")
                .uri("/api/diff")
                .header("host", format!("127.0.0.1:{}", handle.port))
                .header("origin", &handle.url)
                .header("x-glassbox-token", &handle.token)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(
                    r#"{"fromSlug":"MyApp","fromVersion":"1.0|RC1","toSlug":"MyApp","toVersion":"2.0|RC1"}"#,
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(
        legacy_diff_res.status(),
        StatusCode::OK,
        "Compare /api/diff must find legacy-encoded snapshots"
    );
    let legacy_diff_json: serde_json::Value =
        serde_json::from_slice(&legacy_diff_res.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(
        legacy_diff_json["volume"]["fromRequests"], 1,
        "Compare used stale canonical snapshot instead of newer legacy snapshot: {legacy_diff_json}"
    );

    // Even if a CLI recapture publishes a NEWER report after the GUI rendered `run-published-1`,
    // passing `&runId=run-published-1` (as the GUI does) must still return `run-published-1` packets.
    let mut cli_newer_rep = build_telemetry_report(&unpub_mf, &[unpub_rec]);
    cli_newer_rep.generated_at = "2028-01-01T00:00:00Z".into();
    glassbox::site::publish_report(tmp.path(), &cli_newer_rep, false, None).unwrap();
    let pinned_rec_res = sender
        .send_request(
            Request::builder()
                .method("GET")
                .uri("/api/records?slug=MyApp&version=1.0%7CRC1&runId=run-published-1")
                .header("host", format!("127.0.0.1:{}", handle.port))
                .header("x-glassbox-token", &handle.token)
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(pinned_rec_res.status(), StatusCode::OK);
    let pinned_rec_body: serde_json::Value =
        serde_json::from_slice(&pinned_rec_res.into_body().collect().await.unwrap().to_bytes())
            .unwrap();
    assert_eq!(
        pinned_rec_body[0]["host"], "api.github.com",
        "Pinned Packet Drawer request returned packets from newer CLI recapture instead of rendered runId!"
    );

    // Bundled/legacy report with NO `runId` (only `capturedAt`): start with ONLY a legacy
    // `manifest.json`, run `commit_capture_manifest` twice for two recaptures, and verify the
    // harness itself archives the legacy manifest AND writes each new run's own immutable
    // `manifest-<run_id>.json` so Packet Drawer resolves every run by `capturedAt`.
    let bundled_dir = tmp.path().join("data").join("captures").join("bundled-app").join("1.0.0");
    std::fs::create_dir_all(&bundled_dir).unwrap();
    let mut old_bundled_mf = sample_manifest("1.0.0");
    old_bundled_mf.run_id = "old-bundled-run".into();
    old_bundled_mf.app_slug = "bundled-app".into();
    old_bundled_mf.captured_at = "2025-05-01T10:00:00Z".into();
    old_bundled_mf.records_file = "records.jsonl".into();
    let old_bundled_rec = sample_record("bundled-old.example.com", "/old", json!({"v": "1"}));
    std::fs::write(
        bundled_dir.join("manifest.json"),
        serde_json::to_string_pretty(&old_bundled_mf).unwrap(),
    )
    .unwrap();
    std::fs::write(
        bundled_dir.join("records.jsonl"),
        format!("{}\n", serde_json::to_string(&old_bundled_rec).unwrap()),
    )
    .unwrap();

    let mut new_bundled_mf = sample_manifest("1.0.0");
    new_bundled_mf.run_id = "new-bundled-run".into();
    new_bundled_mf.app_slug = "bundled-app".into();
    new_bundled_mf.captured_at = "2026-11-30T10:00:00Z".into();
    new_bundled_mf.records_file = "records-new-bundled-run.jsonl".into();
    let new_bundled_rec = sample_record("bundled-new.example.com", "/new", json!({"v": "2"}));
    std::fs::write(
        bundled_dir.join("records-new-bundled-run.jsonl"),
        format!("{}\n", serde_json::to_string(&new_bundled_rec).unwrap()),
    )
    .unwrap();
    glassbox::capture::harness::commit_capture_manifest(&bundled_dir, &new_bundled_mf).unwrap();

    let mut third_bundled_mf = sample_manifest("1.0.0");
    third_bundled_mf.run_id = "third-bundled-run".into();
    third_bundled_mf.app_slug = "bundled-app".into();
    third_bundled_mf.captured_at = "2026-12-01T10:00:00Z".into();
    third_bundled_mf.records_file = "records-third-bundled-run.jsonl".into();
    let third_bundled_rec = sample_record("bundled-third.example.com", "/third", json!({"v": "3"}));
    std::fs::write(
        bundled_dir.join("records-third-bundled-run.jsonl"),
        format!("{}\n", serde_json::to_string(&third_bundled_rec).unwrap()),
    )
    .unwrap();
    glassbox::capture::harness::commit_capture_manifest(&bundled_dir, &third_bundled_mf).unwrap();

    assert!(bundled_dir.join("manifest-old-bundled-run.json").exists());
    assert!(bundled_dir.join("manifest-new-bundled-run.json").exists());
    assert!(bundled_dir.join("manifest-third-bundled-run.json").exists());

    for (ts_enc, expected_host) in [
        ("2025-05-01T10%3A00%3A00Z", "bundled-old.example.com"),
        ("2026-11-30T10%3A00%3A00Z", "bundled-new.example.com"),
        ("2026-12-01T10%3A00%3A00Z", "bundled-third.example.com"),
    ] {
        let bundled_res = sender
            .send_request(
                Request::builder()
                    .method("GET")
                    .uri(format!(
                        "/api/records?slug=bundled-app&version=1.0.0&capturedAt={ts_enc}"
                    ))
                    .header("host", format!("127.0.0.1:{}", handle.port))
                    .header("x-glassbox-token", &handle.token)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(bundled_res.status(), StatusCode::OK);
        let bundled_body: serde_json::Value =
            serde_json::from_slice(&bundled_res.into_body().collect().await.unwrap().to_bytes())
                .unwrap();
        assert_eq!(
            bundled_body[0]["host"], expected_host,
            "Report with capturedAt={ts_enc} lost access to archived capture: {bundled_body}"
        );
    }

    let bad_ver = sender
        .send_request(
            Request::builder()
                .method("POST")
                .uri("/api/audit")
                .header("host", format!("127.0.0.1:{}", handle.port))
                .header("origin", &handle.url)
                .header("x-glassbox-token", &handle.token)
                .header("content-type", "application/json")
                .body(Full::new(Bytes::from(
                    r#"{"command":"node","args":["--version"],"version":".."}"#,
                )))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bad_ver.status(), StatusCode::BAD_REQUEST);

    handle.stop().await;
}

#[tokio::test]
async fn tls_pinning_rejection_is_recorded_and_never_graded_quiet() {
    ensure_crypto_provider();
    let proxy = GlassboxMitmProxy::start(MitmProxyOptions::default())
        .await
        .unwrap();

    // Verify leaf SPKI pin list includes distinct leaf + root pins
    assert_ne!(proxy.ca.leaf_spki_pin_base64, proxy.ca.spki_pin_base64);
    assert!(proxy
        .ca
        .chromium_spki_pin_list()
        .contains(&proxy.ca.leaf_spki_pin_base64));

    // Client connects via CONNECT but intentionally does NOT trust the ephemeral proxy CA (simulating TLS pinning).
    let tcp = TcpStream::connect(("127.0.0.1", proxy.port)).await.unwrap();
    let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
        .await
        .unwrap();
    tokio::spawn(async move {
        let _ = conn.with_upgrades().await;
    });

    let connect_resp = sender
        .send_request(
            Request::builder()
                .method("CONNECT")
                .uri("pinned.example.com:443")
                .body(Full::new(Bytes::new()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(connect_resp.status(), StatusCode::OK);
    let upgraded = hyper::upgrade::on(connect_resp).await.unwrap();

    // Empty root store forces client to reject the MITM leaf cert.
    let empty_roots = RootCertStore::empty();
    let strict_client = ClientConfig::builder()
        .with_root_certificates(empty_roots)
        .with_no_client_auth();
    let tls_err = TlsConnector::from(Arc::new(strict_client))
        .connect(
            ServerName::try_from("pinned.example.com").unwrap(),
            TokioIo::new(upgraded),
        )
        .await;
    assert!(tls_err.is_err());

    tokio::time::sleep(std::time::Duration::from_millis(80)).await;
    let records = proxy.stop().await;
    assert_eq!(records.len(), 1);
    assert_eq!(records[0].host, "pinned.example.com");
    assert!(records[0]
        .error
        .as_deref()
        .unwrap_or("")
        .contains("TLS handshake failed"));

    let report = build_telemetry_report(&sample_manifest("1.0.0"), &records);
    assert_eq!(report.tls_blocked_hosts, vec!["pinned.example.com"]);
    assert_eq!(report.normal_summary.grade_label, "Blocked Inspection");
    assert_ne!(report.normal_summary.grade_label, "Quiet");
}

#[tokio::test]
async fn proxy_rejects_self_loop_with_508() {
    ensure_crypto_provider();
    let proxy = GlassboxMitmProxy::start(MitmProxyOptions::default())
        .await
        .unwrap();
    for target in [
        format!("127.0.0.1:{}", proxy.port),
        format!("127.0.0.2:{}", proxy.port),
        format!("0.0.0.0:{}", proxy.port),
        format!("localhost.:{}", proxy.port),
    ] {
        let tcp = TcpStream::connect(("127.0.0.1", proxy.port)).await.unwrap();
        let (mut sender, conn) = hyper::client::conn::http1::handshake(TokioIo::new(tcp))
            .await
            .unwrap();
        tokio::spawn(async move {
            let _ = conn.with_upgrades().await;
        });
        let resp = sender
            .send_request(
                Request::builder()
                    .method("CONNECT")
                    .uri(&target)
                    .body(Full::new(Bytes::new()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(resp.status(), StatusCode::LOOP_DETECTED, "expected 508 for {target}");
    }
    let _ = proxy.stop().await;
}

#[test]
fn decompression_bomb_is_rejected_without_oom() {
    // 18 MiB of zeroes compresses to ~18 KiB gzip, well above the 16 MiB safety cap.
    let big = vec![0u8; 18 * 1024 * 1024];
    let bomb = gzip_bytes(&big);
    assert!(bomb.len() < 64 * 1024);
    let res = decompress_payload(&bomb, Some("gzip"));
    assert!(res.warnings.iter().any(|w| w.contains("safety limit")));
    assert_eq!(res.bytes.len(), bomb.len());
}

#[test]
fn truncated_capture_degrades_health_and_never_grades_quiet() {
    let mut mf = sample_manifest("1.0.0");
    mf.truncated_records = 5;
    let rep = build_telemetry_report(&mf, &[]);
    assert_eq!(rep.health, RunHealth::Degraded);
    assert_eq!(rep.summary.telemetry_status, TelemetryStatus::Incomplete);
    assert!(rep.health_notes.iter().any(|n| n.contains("omitted 5 records")));
    assert!(rep.health_notes.iter().all(|n| !n.contains("32 MiB")));
    assert_eq!(rep.normal_summary.grade_level, "watch");
    assert_eq!(rep.normal_summary.grade_label, "Incomplete Capture");
    assert!(!rep.normal_summary.caught_line.contains("stayed completely offline"));
    assert!(rep.normal_summary.caught_line.contains("5 requests omitted"));
    assert_eq!(
        rep.normal_summary.bottom_line.matches("omitted").count(),
        1,
        "bottom_line duplicated omission text: {}",
        rep.normal_summary.bottom_line
    );

    // Retained records + omissions must qualify the observed count instead of claiming it is total.
    let mut mf_partial = sample_manifest("1.0.1");
    mf_partial.truncated_records = 3;
    let rec = sample_record("api.github.com", "/v1", json!({"v": "1"}));
    let rep_partial = build_telemetry_report(&mf_partial, &[rec]);
    assert!(
        rep_partial.normal_summary.caught_line.contains("Captured 1 message")
            && rep_partial.normal_summary.caught_line.contains("3 more omitted"),
        "unexpected partial caught_line: {}",
        rep_partial.normal_summary.caught_line
    );
    assert!(!rep_partial.normal_summary.bottom_line.contains("32 MiB"));
}

#[test]
fn degraded_zero_request_run_is_not_graded_safe_quiet() {
    let mut mf = sample_manifest("1.0.0");
    mf.scenarios = vec![
        ScenarioRunSummary {
            name: "version".into(),
            command: "app --version".into(),
            started_at: "2026-11-30T00:00:00Z".into(),
            duration_ms: 50,
            exit_code: Some(0),
            timed_out: false,
            user_stopped: false,
        },
        ScenarioRunSummary {
            name: "build".into(),
            command: "app build".into(),
            started_at: "2026-11-30T00:00:01Z".into(),
            duration_ms: 100,
            exit_code: Some(1),
            timed_out: false,
            user_stopped: false,
        },
    ];
    let rep = build_telemetry_report(&mf, &[]);
    assert_eq!(rep.health, RunHealth::Degraded);
    assert_eq!(rep.normal_summary.grade_level, "watch");
    assert_eq!(rep.normal_summary.grade_label, "Quiet (Partial result)");
    assert_eq!(rep.normal_summary.privacy_score, None);
    assert_eq!(rep.normal_summary.privacy_grade, "—");
    assert!(!rep.normal_summary.caught_line.contains("stayed completely offline"));
    assert!(rep.normal_summary.bottom_line.contains("exited early"));
}

#[test]
fn privacy_score_rewards_quiet_penalizes_tracking_and_withholds_incomplete() {
    // 1. Clean offline run -> 100/100 (A), non-provisional
    let quiet = build_telemetry_report(&sample_manifest("1.0.0"), &[]);
    assert_eq!(quiet.normal_summary.privacy_score, Some(100));
    assert_eq!(quiet.normal_summary.privacy_grade, "A");
    assert!(!quiet.normal_summary.score_provisional);

    // 2. Heavy tracker with email + machine_id + posthog -> low score, detailed breakdown
    let heavy_rec = sample_record(
        "us.i.posthog.com",
        "/capture",
        json!({
            "email": "user@example.com",
            "machine_id": "a1b2c3d4e5f6a1b2c3d4e5f6a1b2c3d4",
            "session_id": "sess-12345",
            "command": "build",
            "os": "win32"
        }),
    );
    let heavy = build_telemetry_report(&sample_manifest("2.0.0"), &[heavy_rec]);
    let heavy_score = heavy.normal_summary.privacy_score.expect("score expected");
    assert!(heavy_score < 45, "expected low score for heavy tracker, got {heavy_score}");
    assert!(!heavy.normal_summary.score_breakdown.is_empty());

    // 3. Diff computes signed score delta (100 -> heavy_score < 0)
    let diff = diff_telemetry_reports(&quiet, &heavy);
    assert_eq!(diff.from_score, Some(100));
    assert_eq!(diff.to_score, Some(heavy_score));
    assert_eq!(diff.score_delta, Some(heavy_score as i16 - 100));

    // 4. Truncated zero-request run -> score withheld (None, "—")
    let mut mf_trunc = sample_manifest("3.0.0");
    mf_trunc.truncated_records = 4;
    let trunc = build_telemetry_report(&mf_trunc, &[]);
    assert_eq!(trunc.normal_summary.privacy_score, None);
    assert_eq!(trunc.normal_summary.privacy_grade, "—");
}

#[test]
fn static_site_escapes_versions_and_allowlists_css_classes() {
    let tmp = tempfile::tempdir().unwrap();
    let reports_dir = tmp.path().join("reports");
    let diffs_dir = tmp.path().join("diffs");
    let site_dir = tmp.path().join("site");
    let icon_path = tmp.path().join("icon.svg");
    std::fs::create_dir_all(&reports_dir).unwrap();
    std::fs::create_dir_all(&diffs_dir).unwrap();
    std::fs::write(&icon_path, "<svg/>").unwrap();

    let mut r1 = build_telemetry_report(
        &sample_manifest("<script>x</script>"),
        &[sample_record("api.github.com", "/v1", json!({"v": "1"}))],
    );
    r1.normal_summary.grade_level = "safe\" onclick=\"evil()".into();
    r1.disclosures[0].severity = "high\" onmouseover=\"evil()".into();
    let r2 = build_telemetry_report(
        &sample_manifest("2.0<img src=x>"),
        &[sample_record("api.github.com", "/v2", json!({"v": "2"}))],
    );
    let diff = diff_telemetry_reports(&r1, &r2);

    std::fs::write(reports_dir.join("r1.json"), serde_json::to_string(&r1).unwrap()).unwrap();
    std::fs::write(reports_dir.join("r2.json"), serde_json::to_string(&r2).unwrap()).unwrap();
    std::fs::write(diffs_dir.join("d1.json"), serde_json::to_string(&diff).unwrap()).unwrap();

    let (_, index_path) =
        build_static_site(&reports_dir, &diffs_dir, &site_dir, &icon_path).unwrap();
    let gens_dir = site_dir.join("gens");
    let gen_dir = std::fs::read_dir(&gens_dir)
        .unwrap()
        .flatten()
        .find(|e| e.path().is_dir())
        .expect("immutable site generation dir missing")
        .path();
    let safe_v1 = glassbox::capture::harness::safe_path_segment(&r1.version);
    let diff_stem = glassbox::site::diff_file_stem(&diff);
    let report_path = gen_dir.join("apps").join("demo-ide").join(format!("{safe_v1}.html"));
    let diff_path = gen_dir
        .join("diffs")
        .join("demo-ide")
        .join(format!("{diff_stem}.html"));

    for p in [index_path, report_path, diff_path] {
        let html = std::fs::read_to_string(&p).unwrap();
        assert!(!html.contains("<script>x</script>"), "raw script in {}", p.display());
        assert!(!html.contains("<img src=x>"), "raw img in {}", p.display());
        assert!(!html.contains("onclick=\"evil()"), "raw onclick in {}", p.display());
        assert!(!html.contains("onmouseover=\"evil()"), "raw onmouseover in {}", p.display());
    }
}

#[test]
fn interrupted_connect_handshake_not_counted_as_inspected_message() {
    let mut rec = sample_record("us.i.posthog.com", "/", json!({}));
    rec.method = "CONNECT".into();
    rec.request_body_base64.clear();
    rec.request_body_bytes = 0;
    rec.response_status = None;
    rec.error = Some("TLS handshake interrupted during proxy shutdown".into());

    let rep = build_telemetry_report(&sample_manifest("1.0.0"), &[rec.clone()]);
    assert_eq!(rep.health, RunHealth::Degraded);
    assert_eq!(rep.summary.telemetry_status, TelemetryStatus::Incomplete);
    assert_eq!(rep.summary.telemetry_domains, 0);
    assert!(rep.domains.is_empty());
    assert!(rep.tls_blocked_hosts.is_empty());
    assert_eq!(rep.normal_summary.grade_level, "watch");
    assert_eq!(rep.normal_summary.grade_label, "Incomplete Capture");
    assert!(!rep.normal_summary.caught_line.contains("Sent 1 message"));
    assert!(rep.normal_summary.caught_line.contains("Attempted 1 encrypted connection"));

    // A routine HTTP request + an interrupted CONNECT to an analytics host must stay Minimal (never Active).
    let routine = sample_record("api.github.com", "/releases/latest", json!({"app_version": "1.0"}));
    let mixed = build_telemetry_report(&sample_manifest("1.0.1"), &[routine, rec]);
    assert_eq!(mixed.health, RunHealth::Degraded);
    assert_eq!(mixed.summary.telemetry_status, TelemetryStatus::Minimal);
    assert_eq!(mixed.summary.telemetry_domains, 0);
    assert_eq!(mixed.domains.len(), 1);
    assert!(mixed
        .health_notes
        .iter()
        .any(|n| n.contains("interrupted during proxy shutdown")));
}

#[test]
fn cmd_arg_and_bin_name_validation_fail_closed() {
    use glassbox::capture::harness::{validate_bin_name, validate_cmd_batch_arg};
    assert!(validate_cmd_batch_arg("prisma@6.6.0").is_ok());
    assert!(validate_cmd_batch_arg("--no-audit").is_ok());
    assert!(validate_cmd_batch_arg(r"C:\Program Files\App\app.cmd").is_ok());
    for bad in [
        "foo&calc.exe",
        "foo|whoami",
        "foo\"bar",
        "%PATH%",
        "!VAR!",
        "a>b",
        "a<b",
        "a^b",
        "a\nb",
        "a\0b",
    ] {
        assert!(validate_cmd_batch_arg(bad).is_err(), "expected err for {bad}");
    }

    assert!(validate_bin_name("prisma").is_ok());
    assert!(validate_bin_name("astro").is_ok());
    for bad in ["", "..", "../evil", r"..\evil", "a/b", r"a\b", "C:evil"] {
        assert!(validate_bin_name(bad).is_err(), "expected err for {bad}");
    }
}

#[test]
fn mixed_blocked_and_inspected_records_do_not_double_count_and_avoid_jargon() {
    let ok_rec = sample_record("api.github.com", "/releases/latest", json!({"app_version": "1.0"}));
    let mut blocked_rec = sample_record("locked.example.com", "/", json!({}));
    blocked_rec.method = "CONNECT".into();
    blocked_rec.request_body_base64.clear();
    blocked_rec.request_body_bytes = 0;
    blocked_rec.response_status = None;
    blocked_rec.error = Some("TLS handshake failed (likely certificate pinning)".into());

    let report = build_telemetry_report(&sample_manifest("1.0.0"), &[ok_rec, blocked_rec]);
    assert_eq!(report.normal_summary.grade_level, "watch");
    assert_eq!(report.normal_summary.grade_label, "Partly Hidden");
    assert!(report.normal_summary.bottom_line.contains("blocked inspection"));
    assert!(!report.normal_summary.what_you_can_do.contains("Nothing unusual"));
    assert!(report.normal_summary.what_you_can_do.contains("firewall"));
    assert!(
        report
            .normal_summary
            .caught_line
            .contains("Sent 1 message to 1 company (GitHub), plus 1 blocked connection."),
        "unexpected caught_line: {}",
        report.normal_summary.caught_line
    );
    for b in &report.normal_summary.buckets {
        assert!(!b.status.to_ascii_lowercase().contains("pinned"));
        assert!(!b.details.to_ascii_lowercase().contains("pinned"));
    }

    // Verify plural grammar + vendor dedup on diffs
    let r_empty = build_telemetry_report(&sample_manifest("1.0.0"), &[]);
    let r_two = build_telemetry_report(
        &sample_manifest("2.0.0"),
        &[
            sample_record("api.github.com", "/v1", json!({"v": "1"})),
            sample_record("registry.npmjs.org", "/pkg", json!({"v": "1"})),
        ],
    );
    let diff = diff_telemetry_reports(&r_empty, &r_two);
    assert!(
        diff.plain_highlights
            .iter()
            .any(|h| h.contains("Started contacting new companies:")),
        "unexpected plain_highlights: {:?}",
        diff.plain_highlights
    );
    assert!(diff
        .plain_highlights
        .iter()
        .all(|h| !h.contains("a new companies")));
}

#[test]
fn cross_app_diffs_preserve_identities_dedup_objects_and_hide_false_quiet_copy() {
    use glassbox::site::{publish_diff, publish_report};
    use std::sync::atomic::AtomicBool;

    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();

    let mut mf_a = sample_manifest("1.0.0");
    mf_a.app_slug = "alpha-app".into();
    mf_a.app_name = "Alpha App".into();
    let rep_a = build_telemetry_report(
        &mf_a,
        &[sample_record("api.github.com", "/v1", json!({"v": "1"}))],
    );

    let mut mf_b = sample_manifest("1.0.0");
    mf_b.app_slug = "beta-app".into();
    mf_b.app_name = "Beta App".into();
    let rep_b = build_telemetry_report(
        &mf_b,
        &[sample_record("us.i.posthog.com", "/e", json!({"uid": "abc"}))],
    );

    let mut mf_c = sample_manifest("1.0.0");
    mf_c.app_slug = "gamma-app".into();
    mf_c.app_name = "Gamma App".into();
    let mut interrupted = sample_record("us.i.posthog.com", "/", json!({}));
    interrupted.method = "CONNECT".into();
    interrupted.request_body_base64.clear();
    interrupted.request_body_bytes = 0;
    interrupted.response_status = None;
    interrupted.error = Some("TLS handshake interrupted during proxy shutdown".into());
    let rep_c = build_telemetry_report(&mf_c, &[interrupted]);

    publish_report(root, &rep_a, false, None).unwrap();
    publish_report(root, &rep_b, false, None).unwrap();
    publish_report(root, &rep_c, false, None).unwrap();

    // Two distinct cross-app diffs targeting the same (beta-app, 1.0.0) with same fromVersion (1.0.0)
    // must NOT overwrite each other on disk or in the generated static site.
    let diff_ab = diff_telemetry_reports(&rep_a, &rep_b);
    let diff_cb = diff_telemetry_reports(&rep_c, &rep_b);
    assert_eq!(diff_ab.effective_from_slug(), "alpha-app");
    assert_eq!(diff_cb.effective_from_slug(), "gamma-app");

    let (diff_ab_json, _) = publish_diff(root, &diff_ab, true, None).unwrap();
    let (diff_cb_json, _) = publish_diff(root, &diff_cb, true, None).unwrap();

    let stem_ab = glassbox::site::diff_file_stem(&diff_ab);
    let stem_cb = glassbox::site::diff_file_stem(&diff_cb);
    assert_ne!(stem_ab, stem_cb);
    assert_ne!(diff_ab_json, diff_cb_json);
    assert!(diff_ab_json.exists());
    assert!(diff_cb_json.exists());

    // Boundary-ambiguous cross-app pairs (`alpha-beta` @ `1.2.3` vs `alpha` @ `beta-1.2.3`, both -> `gamma` @ `2.0.0`)
    // must produce distinct stems and never overwrite each other's JSON, MD, or static HTML.
    let mut mf_ab_left = sample_manifest("1.2.3");
    mf_ab_left.app_slug = "alpha-beta".into();
    mf_ab_left.app_name = "Alpha Beta".into();
    let rep_ab_left = build_telemetry_report(
        &mf_ab_left,
        &[sample_record("api.github.com", "/ab", json!({"v": "1"}))],
    );
    let mut mf_a_left = sample_manifest("beta-1.2.3");
    mf_a_left.app_slug = "alpha".into();
    mf_a_left.app_name = "Alpha".into();
    let rep_a_left = build_telemetry_report(
        &mf_a_left,
        &[sample_record("registry.npmjs.org", "/a", json!({"v": "2"}))],
    );
    let mut mf_g = sample_manifest("2.0.0");
    mf_g.app_slug = "gamma".into();
    mf_g.app_name = "Gamma".into();
    let rep_g = build_telemetry_report(&mf_g, &[]);
    let diff_ambig_1 = diff_telemetry_reports(&rep_ab_left, &rep_g);
    let diff_ambig_2 = diff_telemetry_reports(&rep_a_left, &rep_g);
    let stem_ambig_1 = glassbox::site::diff_file_stem(&diff_ambig_1);
    let stem_ambig_2 = glassbox::site::diff_file_stem(&diff_ambig_2);
    assert_ne!(stem_ambig_1, stem_ambig_2);
    let (ambig1_json, ambig1_md) = publish_diff(root, &diff_ambig_1, false, None).unwrap();
    let (ambig2_json, ambig2_md) = publish_diff(root, &diff_ambig_2, true, None).unwrap();
    assert_ne!(ambig1_json, ambig2_json);
    assert!(ambig1_json.exists() && ambig1_md.exists());
    assert!(ambig2_json.exists() && ambig2_md.exists());

    // Content-addressed object store must exist and be populated across rebuilds.
    let objects_dir = root.join("site").join("objects");
    assert!(objects_dir.is_dir(), "site/objects directory missing");
    assert!(
        std::fs::read_dir(&objects_dir).unwrap().count() > 0,
        "site/objects should contain deduplicated assets"
    );

    // Find latest generation dir (pointed to by site/index.html href="gens/<gen_id>/...").
    let root_idx = std::fs::read_to_string(root.join("site").join("index.html")).unwrap();
    let marker = "href=\"gens/";
    let pos = root_idx.find(marker).expect("root index missing gens/ link");
    let rest = &root_idx[pos + marker.len()..];
    let gen_id = rest.split('/').next().unwrap();
    let gen_dir = root.join("site").join("gens").join(gen_id);
    assert!(
        gen_dir.join(".committed.json").exists(),
        "generation commit durability marker missing in {}",
        gen_dir.display()
    );
    assert!(
        glassbox::site::verify_published_site(&root.join("site")),
        "published site failed completeness verification"
    );

    // Negative verifier tests: zero-byte index, empty-site missing generation, empty/incomplete
    // pages manifest, and missing linked page must ALL fail verification.
    let v_tmp = tempfile::tempdir().unwrap();
    let v_empty_site = v_tmp.path().join("empty-site");
    let v_icon = v_tmp.path().join("icon.svg");
    std::fs::write(&v_icon, "<svg/>").unwrap();
    build_static_site(
        &v_tmp.path().join("no-reports"),
        &v_tmp.path().join("no-diffs"),
        &v_empty_site,
        &v_icon,
    )
    .unwrap();
    assert!(glassbox::site::verify_published_site(&v_empty_site));
    // Remove empty site's generation dir -> must fail (never pass just because no `gens/` links exist).
    std::fs::remove_dir_all(v_empty_site.join("gens")).unwrap();
    assert!(!glassbox::site::verify_published_site(&v_empty_site));
    // Zero-byte index.html -> must fail.
    std::fs::write(v_empty_site.join("index.html"), b"").unwrap();
    assert!(!glassbox::site::verify_published_site(&v_empty_site));

    // Populated site with tampered empty `pages: []` or missing linked page -> must fail.
    let v_pop_site = v_tmp.path().join("pop-site");
    build_static_site(
        &root.join("data").join("reports"),
        &root.join("data").join("diffs"),
        &v_pop_site,
        &v_icon,
    )
    .unwrap();
    assert!(glassbox::site::verify_published_site(&v_pop_site));
    let pop_gen = std::fs::read_dir(v_pop_site.join("gens"))
        .unwrap()
        .flatten()
        .find(|e| e.path().is_dir())
        .unwrap()
        .path();
    let orig_marker = std::fs::read_to_string(pop_gen.join(".committed.json")).unwrap();
    let pop_gen_id = pop_gen.file_name().unwrap().to_string_lossy().to_string();
    std::fs::write(
        pop_gen.join(".committed.json"),
        serde_json::json!({"genId": pop_gen_id, "pagesWritten": 0, "pages": []}).to_string(),
    )
    .unwrap();
    assert!(!glassbox::site::verify_published_site(&v_pop_site));
    // Restore marker with only `index.html` (missing linked report/diff pages) -> must still fail.
    std::fs::write(
        pop_gen.join(".committed.json"),
        serde_json::json!({"genId": pop_gen_id, "pagesWritten": 1, "pages": ["index.html"]})
            .to_string(),
    )
    .unwrap();
    assert!(!glassbox::site::verify_published_site(&v_pop_site));
    // Restore full marker, then test truncated root index (right after <meta>) -> must fail!
    std::fs::write(pop_gen.join(".committed.json"), &orig_marker).unwrap();
    assert!(glassbox::site::verify_published_site(&v_pop_site));
    let full_pop_idx = std::fs::read_to_string(v_pop_site.join("index.html")).unwrap();
    let meta_end_pos = full_pop_idx.find("</head>").unwrap();
    std::fs::write(v_pop_site.join("index.html"), &full_pop_idx[..meta_end_pos]).unwrap();
    assert!(
        !glassbox::site::verify_published_site(&v_pop_site),
        "truncated root index after generation meta must fail verification"
    );
    // Restore root index, then truncate a linked report page to 10 non-empty bytes -> must fail!
    std::fs::write(v_pop_site.join("index.html"), &full_pop_idx).unwrap();
    assert!(glassbox::site::verify_published_site(&v_pop_site));
    let alpha_page = pop_gen.join("apps").join("alpha-app").join("1.0.0.html");
    std::fs::write(&alpha_page, b"<!doctype>").unwrap();
    assert!(
        !glassbox::site::verify_published_site(&v_pop_site),
        "truncated non-empty report page must fail digest verification"
    );
    // Corrupting the hard-linked object in-place must self-heal on rebuild (publisher verifies
    // existing object bytes before reuse and replaces corrupted objects cleanly).
    build_static_site(
        &root.join("data").join("reports"),
        &root.join("data").join("diffs"),
        &v_pop_site,
        &v_icon,
    )
    .unwrap();
    assert!(
        glassbox::site::verify_published_site(&v_pop_site),
        "rebuild after in-place object corruption failed to self-heal"
    );
    // Deleting one linked page from the newly rebuilt generation must fail verification.
    let healed_idx = std::fs::read_to_string(v_pop_site.join("index.html")).unwrap();
    let healed_meta = "<meta name=\"glassbox-generation\" content=\"";
    let hm_pos = healed_idx.find(healed_meta).unwrap();
    let hm_rest = &healed_idx[hm_pos + healed_meta.len()..];
    let healed_gen_id = &hm_rest[..hm_rest.find('"').unwrap()];
    std::fs::remove_file(
        v_pop_site
            .join("gens")
            .join(healed_gen_id)
            .join("apps")
            .join("alpha-app")
            .join("1.0.0.html"),
    )
    .unwrap();
    assert!(!glassbox::site::verify_published_site(&v_pop_site));

    // Version label containing consecutive interior dots (`build..42`) must pass verification.
    let v_dots_reports = v_tmp.path().join("dots-reports");
    let v_dots_site = v_tmp.path().join("dots-site");
    std::fs::create_dir_all(&v_dots_reports).unwrap();
    let mut mf_dots = sample_manifest("build..42");
    mf_dots.app_slug = "dots-app".into();
    let rep_dots = build_telemetry_report(&mf_dots, &[]);
    std::fs::write(
        v_dots_reports.join("build..42.json"),
        serde_json::to_string_pretty(&rep_dots).unwrap(),
    )
    .unwrap();
    build_static_site(
        &v_dots_reports,
        &v_tmp.path().join("no-diffs"),
        &v_dots_site,
        &v_icon,
    )
    .unwrap();
    assert!(
        glassbox::site::verify_published_site(&v_dots_site),
        "healthy site with interior-dot version `build..42` failed verification"
    );

    // Both cross-app diff pages exist and link back to their true source app report pages.
    let diff_ab_html = std::fs::read_to_string(
        gen_dir.join("diffs").join("beta-app").join(format!("{stem_ab}.html")),
    )
    .unwrap();
    let diff_cb_html = std::fs::read_to_string(
        gen_dir.join("diffs").join("beta-app").join(format!("{stem_cb}.html")),
    )
    .unwrap();
    assert!(diff_ab_html.contains("apps/alpha-app/1.0.0.html"));
    assert!(diff_ab_html.contains("apps/beta-app/1.0.0.html"));
    assert!(diff_cb_html.contains("apps/gamma-app/1.0.0.html"));
    assert!(diff_cb_html.contains("apps/beta-app/1.0.0.html"));
    assert!(gen_dir
        .join("diffs")
        .join("gamma")
        .join(format!("{stem_ambig_1}.html"))
        .exists());
    assert!(gen_dir
        .join("diffs")
        .join("gamma")
        .join(format!("{stem_ambig_2}.html"))
        .exists());

    // Colliding output page within a rebuild must NEVER mutate previously published generations
    // or shared content-addressed objects in `site/objects/`.
    let older_alpha_page = gen_dir.join("apps").join("alpha-app").join("1.0.0.html");
    let older_alpha_before = std::fs::read_to_string(&older_alpha_page).unwrap();
    let mut mf_a_dup = sample_manifest("1.0.0");
    mf_a_dup.app_slug = "alpha-app".into();
    mf_a_dup.app_name = "Alpha App MUTATED".into();
    let rep_a_dup = build_telemetry_report(
        &mf_a_dup,
        &[sample_record("us.i.posthog.com", "/mut", json!({"x": "y"}))],
    );
    std::fs::write(
        root.join("data").join("reports").join("alpha-app").join("1.0.0-dup.json"),
        serde_json::to_string_pretty(&rep_a_dup).unwrap(),
    )
    .unwrap();
    build_static_site(
        &root.join("data").join("reports"),
        &root.join("data").join("diffs"),
        &root.join("site"),
        &root.join("assets").join("icon.svg"),
    )
    .unwrap();
    let older_alpha_after = std::fs::read_to_string(&older_alpha_page).unwrap();
    assert_eq!(
        older_alpha_before, older_alpha_after,
        "site rebuild mutated an existing historical generation via shared hard link!"
    );

    // Distinct snapshot labels `1|2` and `1_2` must NEVER overwrite each other on disk.
    let mut mf_pipe = sample_manifest("1|2");
    mf_pipe.app_slug = "label-app".into();
    let rep_pipe = build_telemetry_report(&mf_pipe, &[]);
    let mut mf_under = sample_manifest("1_2");
    mf_under.app_slug = "label-app".into();
    let rep_under = build_telemetry_report(&mf_under, &[]);
    let p_pipe = publish_report(root, &rep_pipe, false, None).unwrap();
    let p_under = publish_report(root, &rep_under, false, None).unwrap();
    assert_ne!(p_pipe, p_under);
    assert!(p_pipe.exists() && p_under.exists());

    // Legacy un-fingerprinted diff + re-compare: deduplicate_diffs keeps newest, and publish_diff
    // removes the superseded legacy `.json`/`.md` files so stale diffs can never shadow fresh ones.
    let mut legacy_diff = diff_telemetry_reports(&rep_a, &rep_b);
    legacy_diff.generated_at = "2020-01-01T00:00:00Z".into();
    legacy_diff.headline = "STALE LEGACY HEADLINE".into();
    let beta_diffs_dir = root.join("data").join("diffs").join("beta-app");
    let legacy_json = beta_diffs_dir.join("alpha-app-1.0.0-to-beta-app-1.0.0.json");
    let legacy_md = beta_diffs_dir.join("alpha-app-1.0.0-to-beta-app-1.0.0.md");
    std::fs::write(&legacy_json, serde_json::to_string_pretty(&legacy_diff).unwrap()).unwrap();
    std::fs::write(&legacy_md, "# stale").unwrap();

    let mut fresh_diff = diff_telemetry_reports(&rep_a, &rep_b);
    fresh_diff.generated_at = "2099-01-01T00:00:00Z".into();
    fresh_diff.headline = "FRESH CANONICAL HEADLINE".into();
    let deduped = glassbox::site::deduplicate_diffs(vec![legacy_diff.clone(), fresh_diff.clone()]);
    assert_eq!(deduped.len(), 1);
    assert_eq!(deduped[0].headline, "FRESH CANONICAL HEADLINE");

    let (_fresh_json, fresh_md_path) = publish_diff(root, &fresh_diff, true, None).unwrap();
    assert!(!legacy_json.exists(), "superseded legacy diff JSON should be removed");
    assert!(!legacy_md.exists(), "superseded legacy diff MD should be removed");
    let refreshed_idx = std::fs::read_to_string(root.join("site").join("index.html")).unwrap();
    assert!(!refreshed_idx.contains("STALE LEGACY HEADLINE"));

    // Publishing an older diff must NEVER overwrite a newer diff already on disk,
    // AND must scan ALL matching copies to repair the single global newest's `.md` (even when
    // an intermediate-timestamp duplicate also exists on disk).
    let mut mid_diff = diff_telemetry_reports(&rep_a, &rep_b);
    mid_diff.generated_at = "2050-06-01T00:00:00Z".into();
    mid_diff.headline = "INTERMEDIATE DIFF".into();
    let mid_json = beta_diffs_dir.join("mid-legacy.json");
    std::fs::write(&mid_json, serde_json::to_string_pretty(&mid_diff).unwrap()).unwrap();

    std::fs::remove_file(&fresh_md_path).unwrap();
    let (kept_json, kept_md) = publish_diff(root, &legacy_diff, true, None).unwrap();
    let kept_diff: glassbox::types::VersionDiff =
        serde_json::from_str(&std::fs::read_to_string(&kept_json).unwrap()).unwrap();
    assert_eq!(
        kept_diff.headline, "FRESH CANONICAL HEADLINE",
        "older diff overwrote or missed the global newest diff on disk!"
    );
    assert!(!mid_json.exists(), "intermediate duplicate diff was not pruned!");
    assert!(kept_md.exists(), "missing Markdown sibling was not healed!");
    assert!(
        std::fs::read_to_string(&kept_md)
            .unwrap()
            .contains("FRESH CANONICAL HEADLINE"),
        "healed Markdown does not match global newest JSON!"
    );

    // Legacy `1|2` report sitting at `1_2.json` must be relocated (never overwritten) when a
    // brand-new snapshot literally named `1_2` is published.
    let occ_dir = root.join("data").join("reports").join("occ-app");
    std::fs::create_dir_all(&occ_dir).unwrap();
    let mut mf_occ_legacy = sample_manifest("1|2");
    mf_occ_legacy.app_slug = "occ-app".into();
    mf_occ_legacy.app_name = "Legacy Pipe Version".into();
    let rep_occ_legacy = build_telemetry_report(&mf_occ_legacy, &[]);
    std::fs::write(
        occ_dir.join("1_2.json"),
        serde_json::to_string_pretty(&rep_occ_legacy).unwrap(),
    )
    .unwrap();

    let mut mf_occ_new = sample_manifest("1_2");
    mf_occ_new.app_slug = "occ-app".into();
    mf_occ_new.app_name = "Literal Underscore Version".into();
    let rep_occ_new = build_telemetry_report(&mf_occ_new, &[]);
    publish_report(root, &rep_occ_new, false, None).unwrap();

    let relocated: glassbox::types::TelemetryReport =
        serde_json::from_str(&std::fs::read_to_string(occ_dir.join("1~7c2.json")).unwrap())
            .unwrap();
    let literal: glassbox::types::TelemetryReport =
        serde_json::from_str(&std::fs::read_to_string(occ_dir.join("1_2.json")).unwrap())
            .unwrap();
    assert_eq!(relocated.version, "1|2");
    assert_eq!(relocated.app_name, "Legacy Pipe Version");
    assert_eq!(literal.version, "1_2");
    assert_eq!(literal.app_name, "Literal Underscore Version");

    // Concurrent recaptures targeting `occ-app/1_2` while a legacy `1|2` capture occupies that dir
    // must serialize cleanly: legacy `1|2` relocates ONCE to `1~7c2`, and no writer's spool or dir
    // is ever renamed away by a racing peer.
    let cap_root = root.join("data").join("captures");
    let legacy_occ_cap = cap_root.join("occ-app").join("1_2");
    std::fs::create_dir_all(&legacy_occ_cap).unwrap();
    let mut legacy_occ_mf = sample_manifest("1|2");
    legacy_occ_mf.app_slug = "occ-app".into();
    legacy_occ_mf.run_id = "legacy-pipe-cap".into();
    std::fs::write(
        legacy_occ_cap.join("manifest.json"),
        serde_json::to_string_pretty(&legacy_occ_mf).unwrap(),
    )
    .unwrap();
    std::fs::write(legacy_occ_cap.join("records.jsonl"), "{}\n").unwrap();

    let barrier = std::sync::Arc::new(std::sync::Barrier::new(4));
    let mut threads = Vec::new();
    for idx in 0..4 {
        let cap_root_c = cap_root.clone();
        let b = std::sync::Arc::clone(&barrier);
        threads.push(std::thread::spawn(move || {
            b.wait();
            let dir =
                glassbox::capture::harness::prepare_capture_dir(&cap_root_c, "occ-app", "1_2")
                    .unwrap();
            let spool = dir.join(format!("records-worker-{idx}.jsonl"));
            std::fs::write(&spool, format!("{{\"worker\":{idx}}}\n")).unwrap();
            spool
        }));
    }
    let spools: Vec<_> = threads.into_iter().map(|t| t.join().unwrap()).collect();
    for spool in &spools {
        assert!(
            spool.exists(),
            "concurrent recapture renamed away a peer's spool: {}",
            spool.display()
        );
    }
    let relocated_cap = cap_root.join("occ-app").join("1~7c2");
    assert!(
        relocated_cap.join("manifest.json").exists()
            && relocated_cap.join("records.jsonl").exists(),
        "legacy 1|2 capture was not relocated intact to 1~7c2"
    );

    // Long 64-char cross-app slugs and versions must stay well under NTFS 255-char filename limit.
    let long_s1 = "a".repeat(64);
    let long_v1 = "1".repeat(64);
    let long_s2 = "b".repeat(64);
    let long_v2 = "2".repeat(64);
    let mut mf_l1 = sample_manifest(&long_v1);
    mf_l1.app_slug = long_s1;
    let mut mf_l2 = sample_manifest(&long_v2);
    mf_l2.app_slug = long_s2;
    let long_diff = diff_telemetry_reports(
        &build_telemetry_report(&mf_l1, &[]),
        &build_telemetry_report(&mf_l2, &[]),
    );
    let long_stem = glassbox::site::diff_file_stem(&long_diff);
    assert!(
        long_stem.len() <= 140,
        "diff stem too long for NTFS ({} chars): {long_stem}",
        long_stem.len()
    );
    let (long_json, _) = publish_diff(root, &long_diff, true, None).unwrap();
    assert!(long_json.exists());

    // Incomplete zero-disclosure report page (gamma-app) must NOT render false green quiet copy.
    let rep_c_html =
        std::fs::read_to_string(gen_dir.join("apps").join("gamma-app").join("1.0.0.html"))
            .unwrap();
    assert!(
        !rep_c_html.contains("Did not talk to any outside servers"),
        "incomplete report rendered false offline copy"
    );
    assert!(
        rep_c_html.contains("No outbound requests could be inspected"),
        "incomplete report missing honest empty-disclosure copy"
    );

    // Shutdown cancellation flag unblocks lock wait promptly when another handle holds .site.lock.
    let lock_file = std::fs::OpenOptions::new()
        .create(true)
        .truncate(false)
        .read(true)
        .write(true)
        .open(root.join(".site.lock"))
        .unwrap();
    lock_file.lock().unwrap();
    let cancelled = std::sync::Arc::new(AtomicBool::new(false));
    let cancel_trigger = std::sync::Arc::clone(&cancelled);
    let stopper = std::thread::spawn(move || {
        std::thread::sleep(std::time::Duration::from_millis(75));
        cancel_trigger.store(true, std::sync::atomic::Ordering::SeqCst);
    });
    let start = std::time::Instant::now();
    let err = publish_report(root, &rep_a, false, Some(&cancelled)).unwrap_err();
    stopper.join().unwrap();
    assert!(
        err.to_string().contains("cancelled"),
        "expected cancellation error, got: {err}"
    );
    assert!(
        start.elapsed() < std::time::Duration::from_secs(2),
        "cancellation took too long: {:?}",
        start.elapsed()
    );
    drop(lock_file);
}

#[test]
fn resolve_workspace_root_respects_priority_and_falls_back_to_user_data_dir() {
    let tmp = tempfile::tempdir().unwrap();
    let explicit = tmp.path().join("explicit");
    let env_home = tmp.path().join("env-home");
    let repo_cwd = tmp.path().join("repo-cwd");
    let plain_cwd = tmp.path().join("downloads");
    let exe_root = tmp.path().join("exe-workspace");
    let exe_path = exe_root.join("target").join("release").join("glassbox-gui.exe");
    let standalone_exe = plain_cwd.join("glassbox-gui.exe");
    let user_data = tmp.path().join("user-data").join("Glassbox");

    std::fs::create_dir_all(repo_cwd.join("profiles")).unwrap();
    std::fs::create_dir_all(&plain_cwd).unwrap();
    std::fs::create_dir_all(exe_root.join("data").join("reports")).unwrap();

    // 1. Explicit --data-dir beats everything.
    assert_eq!(
        glassbox::resolve_workspace_root_with(
            Some(&explicit),
            Some(&env_home),
            Some(&repo_cwd),
            Some(&exe_path),
            Some(user_data.clone()),
        ),
        explicit
    );

    // 2. GLASSBOX_HOME beats cwd workspace and exe ancestors.
    assert_eq!(
        glassbox::resolve_workspace_root_with(
            None,
            Some(&env_home),
            Some(&repo_cwd),
            Some(&exe_path),
            Some(user_data.clone()),
        ),
        env_home
    );

    // 3. Existing Glassbox workspace in cwd is used when no override is set.
    assert_eq!(
        glassbox::resolve_workspace_root_with(
            None,
            None,
            Some(&repo_cwd),
            Some(&standalone_exe),
            Some(user_data.clone()),
        ),
        repo_cwd
    );

    // 4. Exe ancestor containing data/reports or profiles/ is detected (GUI launched from target/release).
    assert_eq!(
        glassbox::resolve_workspace_root_with(
            None,
            None,
            Some(&plain_cwd),
            Some(&exe_path),
            Some(user_data.clone()),
        ),
        exe_root
    );

    // 5. Standalone install outside any repo falls back to platform user data dir, not Downloads/.
    assert_eq!(
        glassbox::resolve_workspace_root_with(
            None,
            None,
            Some(&plain_cwd),
            Some(&standalone_exe),
            Some(user_data.clone()),
        ),
        user_data
    );

    // 6. Plain cwd with an unrelated generic `data/` folder does NOT hijack standalone installs.
    std::fs::create_dir_all(plain_cwd.join("data")).unwrap();
    assert_eq!(
        glassbox::resolve_workspace_root_with(
            None,
            None,
            Some(&plain_cwd),
            Some(&standalone_exe),
            Some(user_data.clone()),
        ),
        user_data
    );
}

#[test]
fn build_static_site_falls_back_to_embedded_icon_when_missing() {
    let tmp = tempfile::tempdir().unwrap();
    let root = tmp.path();
    let missing_icon = root.join("assets").join("icon.svg");
    assert!(!missing_icon.exists());

    let (pages, index_path) = build_static_site(
        &root.join("data").join("reports"),
        &root.join("data").join("diffs"),
        &root.join("site"),
        &missing_icon,
    )
    .unwrap();
    assert!(pages >= 1);
    assert!(index_path.exists());
    let site_icon = root.join("site").join("icon.svg");
    assert!(site_icon.exists(), "expected embedded icon.svg fallback");
    let svg = std::fs::read_to_string(&site_icon).unwrap();
    assert!(svg.contains("<svg"), "embedded fallback is not valid SVG");
}

#[test]
fn enforce_min_score_gates_low_and_withheld_scores() {
    use glassbox::classifier::disclosure::enforce_min_score;

    // Clean quiet run scores 100 -> passes 90 and 100.
    let mf_ok = sample_manifest("1.0.0");
    let rep_ok = build_telemetry_report(&mf_ok, &[]);
    assert_eq!(rep_ok.normal_summary.privacy_score, Some(100));
    enforce_min_score(&rep_ok, 90).unwrap();
    enforce_min_score(&rep_ok, 100).unwrap();

    // Failed run withholds score -> fails closed even for min_score = 0.
    let mut mf_fail = sample_manifest("1.0.1");
    mf_fail.scenarios.push(ScenarioRunSummary {
        name: "audit".into(),
        command: "app --version".into(),
        started_at: "2026-01-01T00:00:00Z".into(),
        duration_ms: 50,
        exit_code: Some(1),
        timed_out: false,
        user_stopped: false,
    });
    let rep_fail = build_telemetry_report(&mf_fail, &[]);
    assert_eq!(rep_fail.normal_summary.privacy_score, None);
    let err = enforce_min_score(&rep_fail, 0).unwrap_err();
    assert!(err.to_string().contains("withheld"));

    // Tracking run scores below 90 -> fails 90, passes 0.
    let tracking_rec = sample_record(
        "telemetry.example.com",
        "/v1/track",
        serde_json::json!({
            "email": "alice@example.com",
            "machineId": "hw-12345",
            "sessionId": "sess-9"
        }),
    );
    let rep_track = build_telemetry_report(&mf_ok, &[tracking_rec]);
    let score = rep_track.normal_summary.privacy_score.unwrap();
    assert!(score < 70, "expected low score, got {score}");
    assert!(enforce_min_score(&rep_track, 90).is_err());
    enforce_min_score(&rep_track, 0).unwrap();
}
